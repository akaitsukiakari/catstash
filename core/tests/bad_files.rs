//! Files that are broken, or made to stop the app. The first part of a vault file is not encrypted,
//! so anyone who can write to the synced folder can make these without knowing the password.

use std::{
    fs,
    path::PathBuf,
    sync::mpsc,
    time::{Duration, Instant},
};

use keepass::{config::KdfConfig, Database, DatabaseKey};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use vault_core::{EntryInput, FieldInput, Store, StoreError};

const PW: &str = "correct horse battery";

struct World {
    dir: TempDir,
}

impl World {
    fn new() -> Self {
        World { dir: tempfile::tempdir().unwrap() }
    }
    fn app(&self) -> PathBuf {
        self.dir.path().join("app")
    }
    fn vault(&self) -> PathBuf {
        self.dir.path().join("Vault.kdbx")
    }
    fn create(&self) -> Store {
        Store::create(&self.app(), &self.vault(), PW).unwrap()
    }
    fn open(&self) -> Option<Result<Store, StoreError>> {
        let (app, vault) = (self.app(), self.vault());
        within(move || Store::open(&app, &vault, PW))
    }
}

/// `None` if it panicked or is still busy after 10 seconds.
fn within<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || tx.send(f()));
    rx.recv_timeout(Duration::from_secs(10)).ok()
}

type Fields = Vec<(u8, Vec<u8>)>;

/// Change the header of a KDBX 4 file the way someone without the password can: its plain checksum
/// is right again afterwards.
fn with_header(file: &[u8], change: impl FnOnce(&mut Fields)) -> Vec<u8> {
    let (mut pos, mut fields) = (12, Fields::new());
    while fields.last().is_none_or(|(id, _)| *id != 0) {
        let n = u32::from_le_bytes(file[pos + 1..pos + 5].try_into().unwrap()) as usize;
        fields.push((file[pos], file[pos + 5..pos + 5 + n].to_vec()));
        pos += 5 + n;
    }
    change(&mut fields);
    let mut out = file[..12].to_vec();
    for (id, data) in &fields {
        out.push(*id);
        out.extend((data.len() as u32).to_le_bytes());
        out.extend(data);
    }
    let sum = Sha256::digest(&out);
    out.extend(sum);
    out.extend(&file[pos + 32..]);
    out
}

fn with_field(file: &[u8], id: u8, data: Vec<u8>) -> Vec<u8> {
    with_header(file, |f| f.iter_mut().find(|(i, _)| *i == id).unwrap().1 = data)
}

fn dictionary(items: &[(u8, &str, Vec<u8>)]) -> Vec<u8> {
    let mut b = vec![0, 1];
    for (kind, k, v) in items {
        b.push(*kind);
        for part in [k.as_bytes(), v] {
            b.extend((part.len() as u32).to_le_bytes());
            b.extend(part);
        }
    }
    b.push(0);
    b
}

fn argon2(memory: u64, passes: u64, lanes: Vec<u8>) -> Vec<u8> {
    let id = [158, 41, 139, 25, 86, 219, 71, 115, 178, 61, 252, 62, 198, 240, 161, 230];
    dictionary(&[
        (0x42, "$UUID", id.to_vec()),
        (0x05, "M", memory.to_le_bytes().to_vec()),
        (0x42, "S", vec![7; 32]),
        (0x05, "I", passes.to_le_bytes().to_vec()),
        (0x04, "P", lanes),
        (0x04, "V", vec![0x13, 0, 0, 0]),
    ])
}

fn aes(rounds: u64) -> Vec<u8> {
    let id = [124, 2, 187, 130, 121, 167, 74, 192, 146, 125, 17, 74, 0, 100, 130, 56];
    dictionary(&[
        (0x42, "$UUID", id.to_vec()),
        (0x05, "R", rounds.to_le_bytes().to_vec()),
        (0x42, "S", vec![7; 32]),
    ])
}

/// The older formats, up to where their endless key derivation would start.
fn kdbx3(rounds: u64) -> Vec<u8> {
    let mut f = vec![0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, 1, 0, 3, 0];
    let cipher = [49, 193, 242, 230, 191, 113, 67, 80, 190, 88, 5, 33, 106, 252, 90, 255];
    for (id, data) in [
        (2, cipher.to_vec()),
        (3, vec![1, 0, 0, 0]),
        (4, vec![1; 32]),
        (5, vec![2; 32]),
        (6, rounds.to_le_bytes().to_vec()),
        (7, vec![3; 16]),
        (8, vec![4; 32]),
        (9, vec![5; 32]),
        (10, vec![2, 0, 0, 0]),
        (0, vec![]),
    ] {
        f.push(id);
        f.extend((data.len() as u16).to_le_bytes());
        f.extend(data);
    }
    f.extend([6; 64]);
    f
}

fn kdb(rounds: u32) -> Vec<u8> {
    let mut f = vec![0x03, 0xd9, 0xa2, 0x9a, 0x65, 0xfb, 0x4b, 0xb5, 3, 0, 0, 0, 4, 0, 3, 0];
    f.resize(120, 1);
    f.extend(rounds.to_le_bytes());
    f.extend([6; 64]);
    f
}

fn crafted(good: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("a number that is too short", with_field(good, 3, vec![1])),
        ("a setting that is too short", with_field(good, 11, argon2(64 << 20, 2, vec![]))),
        (
            "other data that is too short",
            with_header(good, |f| f.insert(0, (12, dictionary(&[(0x05, "x", vec![1])])))),
        ),
        ("endless rounds", with_field(good, 11, aes(u64::MAX))),
        (
            "endless passes",
            with_field(good, 11, argon2(64 << 20, u32::MAX.into(), vec![2, 0, 0, 0])),
        ),
        ("endless threads", with_field(good, 11, argon2(1 << 20, 1 << 16, vec![128, 0, 0, 0]))),
        ("KDBX 3, endless rounds", kdbx3(u64::MAX)),
        ("KDB, endless rounds", kdb(u32::MAX)),
    ]
}

#[test]
fn a_crafted_vault_file_is_reported_as_damaged() {
    let w = World::new();
    drop(w.create());
    let good = fs::read(w.vault()).unwrap();
    let mut wrong = Vec::new();
    for (name, bad) in crafted(&good) {
        fs::write(w.vault(), bad).unwrap();
        if !matches!(w.open(), Some(Err(StoreError::Damaged(_)))) {
            wrong.push(name);
            continue;
        }
        // And the way out that the app offers then works.
        drop(Store::repair(&w.app(), &w.vault(), PW).unwrap());
        assert_eq!(fs::read(w.vault()).unwrap(), good, "{name}");
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn a_crafted_vault_file_is_a_sync_problem_while_open() {
    let w = World::new();
    drop(w.create());
    let good = fs::read(w.vault()).unwrap();
    let mut wrong = Vec::new();
    for (name, bad) in crafted(&good) {
        let mut store = w.open().unwrap().unwrap();
        fs::write(w.vault(), bad).unwrap();
        if !matches!(within(move || store.sync()), Some(Err(StoreError::Damaged(_)))) {
            wrong.push(name);
        }
        fs::write(w.vault(), &good).unwrap();
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn a_crafted_conflict_copy_is_left_alone() {
    let w = World::new();
    drop(w.create());
    let good = fs::read(w.vault()).unwrap();
    let copy = w.dir.path().join("Vault (1).kdbx");
    let mut wrong = Vec::new();
    for (name, bad) in crafted(&good) {
        let mut store = w.open().unwrap().unwrap();
        fs::write(&copy, &bad).unwrap();
        if !matches!(within(move || store.sync()), Some(Ok(false))) {
            wrong.push(name);
        } else {
            assert!(w.open().unwrap().is_ok(), "{name}");
            assert_eq!(fs::read(&copy).unwrap(), bad, "{name}");
        }
        fs::remove_file(&copy).unwrap();
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Running out of memory ends the whole process, so this happens in a second one.
#[test]
fn a_file_that_asks_for_too_much_memory() {
    const DIR: &str = "VAULT_TEST_MEMORY_DIR";
    if let Some(dir) = std::env::var_os(DIR) {
        let dir = PathBuf::from(dir);
        let r = Store::open(&dir.join("app"), &dir.join("Vault.kdbx"), PW);
        assert!(matches!(r, Err(StoreError::Damaged(_))));
        return;
    }
    let w = World::new();
    drop(w.create());
    let good = fs::read(w.vault()).unwrap();
    // 4 TB: refused at once, so never really used
    let kdf = argon2(u64::from(u32::MAX) * 1024, 2, vec![2, 0, 0, 0]);
    fs::write(w.vault(), with_field(&good, 11, kdf)).unwrap();
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "a_file_that_asks_for_too_much_memory"])
        .env(DIR, w.dir.path())
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

/// It isn't damaged, and waiting for Google Drive doesn't help.
#[test]
fn a_file_that_takes_too_long_says_so() {
    let w = World::new();
    let mut store = w.create();
    let good = fs::read(w.vault()).unwrap();
    let kdf = argon2(64 << 20, 1_000_000, vec![2, 0, 0, 0]);
    fs::write(w.vault(), with_field(&good, 11, kdf)).unwrap();
    for e in [store.sync().unwrap_err(), w.open().unwrap().err().unwrap()] {
        assert_eq!(
            e.to_string(),
            "Opening the vault file would take far too much time or memory. If you chose that in another KeePass app, choose less there."
        );
        assert_eq!(e.code(), "damaged", "the last good copy can be restored");
    }
}

/// Made with KeePass' older format and the password "older".
#[test]
fn an_older_file_says_so() {
    let w = World::new();
    fs::write(w.vault(), include_bytes!("older-format.kdbx")).unwrap();
    let e = Store::open(&w.app(), &w.vault(), "older").err().unwrap();
    assert!(e.to_string().contains("uses an older format"), "{e}");
}

/// Allowed for the vault itself, because someone may have chosen it. Several of them next to the
/// vault would add up to minutes of waiting at every unlock.
#[test]
fn conflict_copies_that_are_much_slower_than_the_vault_are_left_alone() {
    let w = World::new();
    drop(w.create());
    let good = fs::read(w.vault()).unwrap();
    for i in 1..=6 {
        let slow = with_header(&good, |f| {
            f.iter_mut().find(|(id, _)| *id == 11).unwrap().1 = aes(1_000_000_000);
            f.iter_mut().find(|(id, _)| *id == 4).unwrap().1 = vec![i; 32];
        });
        fs::write(w.dir.path().join(format!("Vault ({i}).kdbx")), slow).unwrap();
    }
    assert!(w.open().expect("quick").is_ok());
    assert!(w.dir.path().join("Vault (6).kdbx").exists());
}

#[test]
fn a_conflict_copy_with_a_higher_setting_is_still_merged() {
    let w = World::new();
    let mut store = w.create();
    let note =
        EntryInput { kind: "note".into(), title: "Mine".into(), tags: vec![], fields: vec![] };
    let before = fs::read(w.vault()).unwrap();
    store.add(&note).unwrap();
    // The same vault, as another KeePass app may have saved it
    let key = || DatabaseKey::new().with_password(PW);
    let mut db = Database::parse(&fs::read(w.vault()).unwrap(), key()).unwrap();
    db.config.kdf_config = KdfConfig::Aes { rounds: 20_000_000 };
    let mut copy = Vec::new();
    db.save(&mut copy, key()).unwrap();
    drop(store);
    fs::write(w.vault(), before).unwrap();
    fs::write(w.dir.path().join("Vault (1).kdbx"), copy).unwrap();
    let elsewhere = w.dir.path().join("other-app");
    assert_eq!(Store::open(&elsewhere, &w.vault(), PW).unwrap().list().len(), 1);
}

#[test]
fn a_vault_file_that_cannot_be_opened_is_only_tried_once() {
    let w = World::new();
    let mut store = w.create();
    let good = fs::read(w.vault()).unwrap();
    fs::write(w.vault(), with_field(&good, 11, aes(60_000_000))).unwrap();
    let mut sync = || {
        let start = Instant::now();
        (store.sync().map_err(|e| e.code()), start.elapsed())
    };
    let (first, slow) = sync();
    let (second, again) = sync();
    assert_eq!((first, second), (Err("password_changed"), Err("password_changed")));
    assert!(again < slow / 4, "{again:?}, after {slow:?} the first time");
    // Until the file changes
    fs::write(w.vault(), &good).unwrap();
    assert_eq!(sync().0, Ok(false));

    // or the password does
    let mut other = Store::open(&w.dir.path().join("b"), &w.vault(), PW).unwrap();
    other.change_password(PW, "new password 1").unwrap();
    assert_eq!(sync().0, Err("password_changed"));
    store.adopt_password("new password 1").unwrap();
    store.sync().unwrap();
}

/// Ten thousand times the same long field
#[test]
fn a_combined_field_has_a_limit() {
    let w = World::new();
    let mut store = w.create();
    let field = |label: &str, value: String, computed| FieldInput {
        key: String::new(),
        label: label.into(),
        value,
        secret: false,
        multiline: false,
        in_list: true,
        computed,
    };
    let input = EntryInput {
        kind: "x".into(),
        title: "Long".into(),
        tags: Vec::new(),
        fields: vec![
            field("a", "x".repeat(20_000), false),
            field("fits", "{a}{a}{a}".into(), true),
            field("too long", "{a}".repeat(10_000), true),
        ],
    };
    store.add(&input).unwrap();
    let text = store.list().remove(0).text;
    let lengths: Vec<_> = text.iter().map(String::len).collect();
    assert_eq!(lengths, [20_000, 60_000], "all of it or nothing: half a command is worse");
}

#[test]
fn a_combined_field_full_of_braces_is_quick() {
    let w = World::new();
    let mut store = w.create();
    let field = |label: &str, value: String, computed| FieldInput {
        key: String::new(),
        label: label.into(),
        value,
        secret: false,
        multiline: false,
        in_list: true,
        computed,
    };
    let braces = "{".repeat(1_000_000);
    let input = EntryInput {
        kind: "x".into(),
        title: "Braces".into(),
        tags: Vec::new(),
        fields: vec![
            field("Host", "h".into(), false),
            field("Open", braces.clone(), true),
            field("Closed", format!("{braces}Host}}"), true),
        ],
    };
    let text = within(move || {
        store.add(&input).unwrap();
        store.list().remove(0).text
    })
    .expect("quick");
    assert_eq!(text[1], braces);
    assert_eq!(text[2], format!("{}h", &braces[1..]), "and still filled in");
}
