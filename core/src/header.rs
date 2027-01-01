//! The start of a KeePass file, which is not encrypted. Anyone who can write to the synced folder
//! can change it without the password, and the library does what it says before it can check the
//! password. So a file that asks for an absurd amount of work is refused here first.

/// Far above what KeePass or KeePassXC pick, even when told to take several seconds.
const MAX_MEMORY: u64 = 2 << 30;
const MAX_LANES: u64 = 128;
/// Bytes gone through in all passes together: about a minute at most
const MAX_WORK: u64 = 64 << 30;
pub(crate) const TOO_MUCH: &str = "opening it would take far too much time or memory";
/// Starting a thread costs about as much as going through this many bytes
const LANE_WORK: u64 = 256 << 10;
/// One round of the older AES derivation, by the time it takes
const ROUND_WORK: u64 = 64;

fn take<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (head, tail) = (b.get(..n)?, b.get(n..)?);
    *b = tail;
    Some(head)
}

/// The number at the start of `b`, which may be of any length.
fn number(b: &[u8]) -> u64 {
    b.iter().take(8).rev().fold(0, |n, &x| n << 8 | u64::from(x))
}

/// The header's fields by number, in a KDBX file with lengths of `width` bytes.
fn fields(file: &[u8], width: usize) -> Option<Vec<(u8, &[u8])>> {
    let (mut b, mut out) = (file.get(12..)?, Vec::new());
    loop {
        let id = take(&mut b, 1)?[0];
        let n = number(take(&mut b, width)?) as usize;
        let data = take(&mut b, n)?;
        if id == 0 {
            return Some(out);
        }
        out.push((id, data));
    }
}

/// The items of a header field that is itself a list, as type, name and value.
fn items(mut b: &[u8]) -> Option<Vec<(u8, &[u8], &[u8])>> {
    let mut out = Vec::new();
    take(&mut b, 2)?;
    loop {
        let kind = take(&mut b, 1)?[0];
        if kind == 0 {
            return Some(out);
        }
        let n = number(take(&mut b, 4)?) as usize;
        let name = take(&mut b, n)?;
        let n = number(take(&mut b, 4)?) as usize;
        out.push((kind, name, take(&mut b, n)?));
    }
}

/// KeePass 1, KDBX 3 or KDBX 4. `None` is for anything else, which the library refuses by itself.
fn version(file: &[u8]) -> Option<u8> {
    match (file.get(..8)?, file.get(10..12)?) {
        ([0x03, 0xd9, 0xa2, 0x9a, 0x65, 0xfb, 0x4b, 0xb5], _) => Some(1),
        ([0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5], [v @ (3 | 4), 0]) => Some(*v),
        _ => None,
    }
}

/// One byte-array value from the public custom data of a KDBX 4 file. `None` if it is there twice,
/// because the library might go by the other one.
pub(crate) fn public_value(file: &[u8], key: &str) -> Option<Vec<u8>> {
    if version(file)? != 4 {
        return None;
    }
    let mut found = Vec::new();
    for (_, data) in fields(file, 4)?.into_iter().filter(|(id, _)| *id == 12) {
        found.extend(items(data)?.into_iter().filter(|(_, k, _)| *k == key.as_bytes()));
    }
    match found[..] {
        [(0x42, _, v)] => Some(v.to_vec()),
        _ => None,
    }
}

/// How much work it is to derive a key, in bytes to go through.
pub(crate) fn work(memory: u64, passes: u64, lanes: u64, rounds: u64) -> u64 {
    passes
        .saturating_mul(memory.max(lanes.saturating_mul(LANE_WORK)))
        .saturating_add(rounds.saturating_mul(ROUND_WORK))
}

/// The [`work`] a file asks for. Says why not if that is an absurd amount of time or memory.
pub(crate) fn check(file: &[u8]) -> Result<u64, &'static str> {
    const BROKEN: &str = "its first part can't be read";
    // Where a setting is there twice, the highest one counts.
    let (mut memory, mut passes, mut lanes, mut rounds) = (0, 0, 0, 0);
    match version(file) {
        None => {}
        Some(1) => rounds = number(file.get(120..124).ok_or(BROKEN)?),
        Some(3) => {
            for (_, v) in fields(file, 2).ok_or(BROKEN)?.iter().filter(|(id, _)| *id == 6) {
                rounds = number(v).max(rounds);
            }
        }
        Some(_) => {
            for (_, data) in fields(file, 4).ok_or(BROKEN)?.iter().filter(|(id, _)| *id == 11) {
                for (_, name, v) in items(data).ok_or(BROKEN)? {
                    let setting = match name {
                        b"M" => &mut memory,
                        b"I" => &mut passes,
                        b"P" => &mut lanes,
                        b"R" => &mut rounds,
                        _ => continue,
                    };
                    *setting = number(v).max(*setting);
                }
            }
        }
    }
    let work = work(memory, passes, lanes, rounds);
    let ok = memory <= MAX_MEMORY && lanes <= MAX_LANES && work <= MAX_WORK;
    ok.then_some(work).ok_or(TOO_MUCH)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(settings: &[(&str, u64)]) -> Vec<u8> {
        let mut list = vec![0, 1];
        for (name, v) in settings {
            list.push(5);
            list.extend([name.len() as u8, 0, 0, 0]);
            list.extend(name.as_bytes());
            list.extend([8, 0, 0, 0]);
            list.extend(v.to_le_bytes());
        }
        list.push(0);
        let mut f = vec![0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, 1, 0, 4, 0, 11];
        f.extend((list.len() as u32).to_le_bytes());
        f.extend(list);
        f.extend([0; 5]);
        f
    }

    #[test]
    fn high_but_sensible_settings_are_fine() {
        const MB: u64 = 1 << 20;
        for (memory, passes, lanes) in [
            (64 * MB, 6, 2),     // this app
            (2048 * MB, 1, 4),   // the most the Argon2 standard recommends
            (1024 * MB, 20, 8),  // KeePassXC with a lot of memory
            (64 * MB, 1000, 32), // KeePassXC set to 5 seconds on a fast computer
            (MB, 2000, 2),       // KeePass with its older default of 1 MB
        ] {
            let settings = [("M", memory), ("I", passes), ("P", lanes)];
            assert_eq!(check(&file(&settings)), Ok(memory * passes));
        }
        assert!(check(&file(&[("R", 600_000_000)])).is_ok());
    }

    #[test]
    fn a_setting_given_twice_does_not_hide_the_high_one() {
        assert!(check(&file(&[("R", u64::MAX), ("R", 1)])).is_err());
        assert!(check(&file(&[("R", 1), ("R", u64::MAX)])).is_err());
        assert!(check(&file(&[("M", 1 << 30), ("I", u64::MAX)])).is_err());
        assert!(check(&file(&[("I", 1), ("P", u64::MAX)])).is_err());
    }

    #[test]
    fn garbage_is_not_a_panic() {
        assert!(public_value(b"", "x").is_none());
        let mut f = vec![0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, 1, 0, 4, 0];
        assert!(check(&f).is_err());
        f.extend([12, 255, 255, 255, 255, 1]);
        assert!(public_value(&f, "x").is_none());
        assert!(check(&f).is_err());
    }
}
