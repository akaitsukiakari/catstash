//! The printable recovery key.
//!
//! The recovery key is 160 random bits. A key pair is derived from it, and the master password is
//! sealed to the public half. Both the public key and the sealed password live in the vault file's
//! public header, which can be read before the vault is unlocked, so the vault file plus the
//! printed key is all that is needed.

use chrono::{Datelike, NaiveDateTime};
use keepass::{
    config::VariantDictionary,
    db::{CustomDataItem, CustomDataValue},
    Database,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    header::public_value,
    seal::{random_bytes, seal_to, Keypair},
    store::after,
};

const PURPOSE: &str = "vault recovery key v1";
const HDR_PUBLIC: &str = "pm.recovery.public";
const HDR_SEALED: &str = "pm.recovery.sealed";
/// Stored inside the encrypted part: which password `HDR_SEALED` holds. Its time is when the key
/// was made, which tells which of two keys is newer. Sealing another password to a key keeps it.
const META_CHECK: &str = "pm.recovery.check";

/// Crockford base32: no I, L, O or U, so it survives being copied by hand.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

fn encode(bytes: &[u8]) -> String {
    let (mut acc, mut bits, mut out) = (0u32, 0, String::new());
    for &b in bytes {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[(acc >> bits) as usize & 31] as char);
        }
        acc &= (1 << bits) - 1;
    }
    debug_assert_eq!(bits, 0);
    out
}

fn decode(text: &str) -> Option<Vec<u8>> {
    let (mut acc, mut bits, mut out) = (0u32, 0, Vec::new());
    for c in text.chars().filter(|c| !c.is_whitespace() && *c != '-') {
        let c = match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        };
        let v = ALPHABET.iter().position(|&a| a as char == c)? as u32;
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// Create a new recovery key as text: 9 groups of 4 characters, the last 5 characters or so
/// being a checksum so that typing mistakes are caught.
pub fn new_key() -> Zeroizing<String> {
    // 20 random bytes + 2.5 bytes of checksum = 36 characters.
    let secret: Zeroizing<[u8; 20]> = Zeroizing::new(random_bytes());
    let body = Zeroizing::new(encode(&secret[..]));
    let full = Zeroizing::new(format!("{}{}", *body, checksum(&secret[..])));
    let groups: Vec<&str> = (0..9).map(|i| &full[i * 4..i * 4 + 4]).collect();
    Zeroizing::new(groups.join("-"))
}

fn checksum(secret: &[u8]) -> String {
    encode(&Sha256::digest(secret)[..5])[..4].to_string()
}

/// `None` if the text is not a complete, correctly typed recovery key.
fn keypair(text: &str) -> Option<Keypair> {
    let clean: String = text.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    if clean.len() != 36 {
        return None;
    }
    let secret = Zeroizing::new(decode(&clean[..32])?);
    let given = clean[32..].to_ascii_uppercase().replace('O', "0").replace(['I', 'L'], "1");
    (checksum(&secret) == given).then(|| Keypair::derive(PURPOSE, &secret))
}

fn hash(password: &str) -> String {
    encode(&Sha256::digest(password.as_bytes())[..20])
}

/// The colon matters: the library reads any custom data that is valid base64 back as binary.
fn check(password: &str, made: Option<NaiveDateTime>) -> CustomDataItem {
    CustomDataItem {
        value: Some(CustomDataValue::String(format!("sha256:{}", hash(password)))),
        last_modification_time: made,
    }
}

/// Whether the sealed password is this one. 0.1.0 wrote no colon, so there it is the hash that was read
/// as base64. It never recognises that itself, and writes it again whenever it reads the file. If this
/// did the same, neither would ever stop.
fn fits(item: &CustomDataItem, password: &str) -> bool {
    match &item.value {
        Some(CustomDataValue::Binary(b)) => *b == from_base64(&hash(password)),
        value => *value == check(password, None).value,
    }
}

/// Only for what [`encode`] makes of 20 bytes: 32 capital letters and digits.
fn from_base64(text: &str) -> Vec<u8> {
    let value = |c: u8| u32::from(if c.is_ascii_digit() { c - b'0' + 52 } else { c - b'A' });
    let four = |c: &[u8]| c.iter().fold(0, |n, &c| n << 6 | value(c)).to_be_bytes();
    text.as_bytes().chunks(4).flat_map(|c| four(c).into_iter().skip(1)).collect()
}

pub fn is_enabled(db: &Database) -> bool {
    db.config
        .public_custom_data
        .as_ref()
        .is_some_and(|d| d.contains_key(HDR_PUBLIC) && d.contains_key(HDR_SEALED))
}

/// The public half of the recovery key, which tells keys apart.
pub fn public(db: &Database) -> Option<[u8; 32]> {
    let dict = db.config.public_custom_data.as_ref()?;
    dict.get_typed::<Vec<u8>>(HDR_PUBLIC).ok()?.as_slice().try_into().ok()
}

/// Every device must read a time the same way, so one that can't be right is left out whatever the
/// clock here says.
fn sensible(time: Option<NaiveDateTime>) -> Option<NaiveDateTime> {
    time.filter(|t| t.year() < 2200)
}

/// When the key was made. KeePassXC leaves that out when it saves. See [`keep_time`].
fn made(db: &Database) -> Option<NaiveDateTime> {
    let check = db.meta.custom_data.get(META_CHECK).and_then(|i| i.last_modification_time);
    sensible(check).or(sensible(db.meta.settings_changed))
}

/// Before saving: KeePassXC does keep when the vault's settings were changed, which stands in for when
/// the key was made. So that must not be earlier.
pub fn keep_time(db: &mut Database) {
    if is_enabled(db) {
        db.meta.settings_changed = sensible(db.meta.settings_changed).max(made(db));
    }
}

/// KeePassXC leaves out when the key was made. That is no change as long as [`made`] gives the same.
pub fn same_custom_data(a: &Database, b: &Database) -> bool {
    let without_time = |db: &Database| {
        let mut all = db.meta.custom_data.clone();
        all.entry(META_CHECK.into()).and_modify(|i| i.last_modification_time = None);
        all
    };
    let made = |db| is_enabled(db).then(|| made(db));
    made(a) == made(b) && without_time(a) == without_time(b)
}

fn store(db: &mut Database, public: [u8; 32], password: &str, made: Option<NaiveDateTime>) {
    let dict = db.config.public_custom_data.get_or_insert_with(VariantDictionary::new);
    dict.set(HDR_PUBLIC, public.to_vec());
    dict.set(HDR_SEALED, seal_to(&public, password));
    db.meta.custom_data.insert(META_CHECK.into(), check(password, made));
}

/// Turn recovery on, replacing any earlier recovery key. The returned text is never stored.
pub fn enable(db: &mut Database, password: &str) -> Zeroizing<String> {
    let text = new_key();
    let kp = keypair(&text).expect("a freshly made key is valid");
    let now = after(made(db).max(sensible(db.meta.settings_changed)));
    store(db, kp.public(), password, Some(now));
    text
}

/// Re-seal after a password change, including one made in another KeePass app.
/// Returns true if anything changed.
pub fn refresh(db: &mut Database, password: &str) -> bool {
    let Some(public) = public(db) else { return false };
    let made = made(db);
    if is_enabled(db) {
        if let Some(item) = db.meta.custom_data.get_mut(META_CHECK).filter(|i| fits(i, password)) {
            item.last_modification_time = made; // for the next save
            return false;
        }
    }
    store(db, public, password, made);
    true
}

/// `db` was made by merging `ours` and `theirs`, but the library leaves the header as it was. Take
/// the newer of the two recovery keys, with all that belongs to it. Every device must choose the same
/// one, so if they are from the same second it goes by the key itself.
pub fn take_newer(db: &mut Database, ours: &Database, theirs: &Database) {
    let age = |db: &Database| public(db).filter(|_| is_enabled(db)).map(|p| (made(db), p));
    let newer = if age(theirs) > age(ours) { theirs } else { ours };
    let Some(from) = newer.config.public_custom_data.as_ref().filter(|_| is_enabled(newer)) else {
        return;
    };
    let to = db.config.public_custom_data.get_or_insert_with(VariantDictionary::new);
    for key in [HDR_PUBLIC, HDR_SEALED] {
        if let Ok(value) = from.get_typed::<Vec<u8>>(key) {
            to.set(key, value.clone());
        }
    }
    match newer.meta.custom_data.get(META_CHECK) {
        Some(check) => {
            let check = CustomDataItem { last_modification_time: made(newer), ..check.clone() };
            db.meta.custom_data.insert(META_CHECK.into(), check)
        }
        None => db.meta.custom_data.remove(META_CHECK),
    };
}

/// Leave the recovery key out of `db`.
pub fn forget(db: &mut Database) {
    if let Some(dict) = &mut db.config.public_custom_data {
        dict.remove(HDR_PUBLIC);
        dict.remove(HDR_SEALED);
    }
    db.meta.custom_data.remove(META_CHECK);
    db.meta.settings_changed = None; // It could make another key look newer. See [`keep_time`].
}

/// Whether the next password would be sealed to this recovery key.
pub fn belongs_to(db: &Database, text: &str) -> bool {
    keypair(text).is_some_and(|kp| public(db) == Some(kp.public()))
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RecoverError {
    #[error("That doesn't look like a complete recovery key. Check it for typing mistakes.")]
    Mistyped,
    #[error("This vault has no recovery key.")]
    NotEnabled,
    #[error(
        "This recovery key belongs to a different vault, or has been replaced by a newer one."
    )]
    WrongKey,
}

/// Get the master password from the raw vault file and the recovery key. Anyone can seal something to
/// the public key, so that the box opens doesn't mean that the file is the owner's. It must also name
/// that public key, because the next password will be sealed to the one it names.
pub fn recover(file: &[u8], text: &str) -> Result<Zeroizing<String>, RecoverError> {
    let kp = keypair(text).ok_or(RecoverError::Mistyped)?;
    let sealed = public_value(file, HDR_SEALED).ok_or(RecoverError::NotEnabled)?;
    if public_value(file, HDR_PUBLIC).as_deref() != Some(&kp.public()) {
        return Err(RecoverError::WrongKey);
    }
    kp.open(&sealed).ok_or(RecoverError::WrongKey)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_text() {
        for _ in 0..200 {
            let k = new_key();
            assert_eq!(k.len(), 44);
            assert!(keypair(&k).is_some());
            assert!(keypair(
                &k.to_lowercase().replace('-', " ").replace('0', "o").replace('1', "l")
            )
            .is_some());
        }
        let k = new_key();
        let mut chars: Vec<char> = k.chars().collect();
        chars[3] = if chars[3] == '7' { '8' } else { '7' };
        assert!(keypair(&chars.iter().collect::<String>()).is_none());
        assert!(keypair(&k[..40]).is_none());
        assert!(keypair("").is_none());
    }
}
