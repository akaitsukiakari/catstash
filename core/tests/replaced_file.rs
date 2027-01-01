//! Someone who can write to the synced folder can put another file in place of the vault. They know
//! everything that isn't encrypted, such as the public half of the recovery key, but no password.

use std::{fs, path::PathBuf};

use keepass::{
    config::{KdfConfig, VariantDictionary},
    Database, DatabaseKey,
};
use tempfile::TempDir;
use vault_core::{
    seal::{seal_to, Keypair},
    EntryInput, Store,
};

const PW: &str = "correct horse battery";
const NEW: &str = "a brand new password";
const THEIRS: &str = "someone else's password";

struct World {
    dir: TempDir,
}

impl World {
    fn new() -> Self {
        World { dir: tempfile::tempdir().unwrap() }
    }
    fn device(&self, n: &str) -> PathBuf {
        self.dir.path().join(n)
    }
    fn vault(&self) -> PathBuf {
        self.dir.path().join("Vault.kdbx")
    }
    fn file(&self) -> Vec<u8> {
        fs::read(self.vault()).unwrap()
    }
    fn put(&self, bytes: &[u8]) {
        fs::write(self.vault(), bytes).unwrap();
    }
    /// A vault with one entry, made on device "a". Returns the recovery key.
    fn create(&self) -> String {
        let mut s = Store::create(&self.device("a"), &self.vault(), PW).unwrap();
        s.add(&note("Mine")).unwrap();
        s.new_recovery_key(PW).unwrap().to_string()
    }
    fn open(&self, device: &str, password: &str) -> Result<Store, &'static str> {
        Store::open(&self.device(device), &self.vault(), password).map_err(|e| e.code())
    }
    fn recover(&self, device: &str, key: &str, restore: bool) -> Result<Store, &'static str> {
        Store::recover(&self.device(device), &self.vault(), key, NEW, restore).map_err(|e| e.code())
    }
    fn backups(&self, device: &str) -> Vec<Vec<u8>> {
        let vaults = fs::read_dir(self.device(device).join("vaults")).unwrap();
        let files = vaults.flat_map(|v| fs::read_dir(v.unwrap().path().join("backups")).unwrap());
        files.map(|f| fs::read(f.unwrap().path()).unwrap()).collect()
    }
}

fn note(title: &str) -> EntryInput {
    EntryInput { kind: "note".into(), title: title.into(), tags: vec![], fields: vec![] }
}

fn titles(s: &Store) -> Vec<String> {
    s.list().into_iter().map(|e| e.title).collect()
}

fn parse(file: &[u8], password: &str) -> Database {
    Database::parse(file, DatabaseKey::new().with_password(password)).unwrap()
}

fn save(db: &Database, password: &str) -> Vec<u8> {
    let mut out = Vec::new();
    db.save(&mut out, DatabaseKey::new().with_password(password)).unwrap();
    out
}

fn public(file: &[u8], password: &str) -> [u8; 32] {
    let db = parse(file, password);
    let dict = db.config.public_custom_data.as_ref().unwrap();
    dict.get_typed::<Vec<u8>>("pm.recovery.public").unwrap().clone().try_into().unwrap()
}

/// Another vault, made so that the owner's recovery key opens it.
fn planted(owners: [u8; 32], names: [u8; 32]) -> Vec<u8> {
    let mut db = Database::new();
    db.config.kdf_config = KdfConfig::Aes { rounds: 1 };
    let mut dict = VariantDictionary::new();
    dict.set("pm.recovery.public", names.to_vec());
    dict.set("pm.recovery.sealed", seal_to(&owners, THEIRS));
    db.config.public_custom_data = Some(dict);
    save(&db, THEIRS)
}

/// The new password would be sealed to their key.
#[test]
fn recovery_refuses_a_file_that_names_another_public_key() {
    let w = World::new();
    let key = w.create();
    let theirs = Keypair::derive("test", b"not the owner's").public();
    let fake = planted(public(&w.file(), PW), theirs);
    w.put(&fake);
    assert_eq!(w.recover("a", &key, false).err(), Some("key_changed"));
    assert_eq!(w.recover("a", &key, true).err(), Some("key_changed"), "may be a real change");
    assert_eq!(w.recover("new pc", &key, false).err(), Some("invalid"));
    assert_eq!(w.file(), fake, "untouched");
}

/// They can't read the new password then, but the owner would go on in a vault that isn't theirs.
#[test]
fn recovery_notices_a_different_vault_that_names_the_right_key() {
    let w = World::new();
    let key = w.create();
    let owners = public(&w.file(), PW);
    let fake = planted(owners, owners);
    w.put(&fake);
    assert_eq!(w.recover("a", &key, false).err(), Some("other_vault"));
    assert_eq!(w.file(), fake, "untouched");

    let s = w.recover("a", &key, true).unwrap();
    assert_eq!(titles(&s), ["Mine"]);
    assert!(w.backups("a").contains(&fake), "nothing is thrown away");
    drop(s);
    assert_eq!(titles(&w.open("b", NEW).unwrap()), ["Mine"]);
    assert_eq!(titles(&w.recover("a", &key, false).unwrap()), ["Mine"], "the key still works");
}

/// A computer that has never seen the vault can't tell. What they planted must not help them after.
#[test]
fn a_planted_vault_does_not_stay_weak() {
    let w = World::new();
    let key = w.create();
    let owners = public(&w.file(), PW);
    w.put(&planted(owners, owners));
    drop(w.recover("new pc", &key, false).unwrap());
    assert_eq!(public(&w.file(), NEW), owners);
    assert!(is_default(&w.file(), NEW));
}

#[test]
fn a_damaged_file_can_be_restored_with_the_recovery_key() {
    let w = World::new();
    let key = w.create();
    let cut = w.file()[..w.file().len() - 1].to_vec();
    w.put(&cut);
    assert_eq!(w.recover("new pc", &key, true).err(), Some("invalid"), "nothing to go back to");
    assert_eq!(w.recover("a", &key, false).err(), Some("damaged"));
    assert_eq!(w.file(), cut);
    assert_eq!(titles(&w.recover("a", &key, true).unwrap()), ["Mine"]);
}

#[test]
fn a_different_vault_with_the_same_password_is_not_opened_silently() {
    let w = World::new();
    w.create();
    let elsewhere = w.dir.path().join("elsewhere.kdbx");
    drop(Store::create(&w.device("b"), &elsewhere, PW).unwrap());
    let other = fs::read(&elsewhere).unwrap();
    let mine = w.file();

    w.put(&other);
    assert_eq!(w.open("a", PW).err(), Some("other_vault"));
    assert_eq!((w.file(), w.backups("a").contains(&other)), (other.clone(), false), "untouched");
    let s = Store::repair(&w.device("a"), &w.vault(), PW).unwrap();
    assert_eq!(titles(&s), ["Mine"]);
    assert_eq!((w.file(), w.backups("a").contains(&other)), (mine.clone(), true));

    // Unless it is what they want
    w.put(&other);
    let s = Store::open_picked(&w.device("a"), &w.vault(), PW).unwrap();
    assert!(titles(&s).is_empty());
    assert!(w.backups("a").contains(&mine));
    assert!(w.open("a", PW).is_ok(), "only asked once");
}

/// It looks the same as a planted file. Going back to the last copy would undo the change.
#[test]
fn the_old_password_after_a_change_elsewhere() {
    let w = World::new();
    let key = w.create();
    let mut b = w.open("b", PW).unwrap();
    b.change_password(PW, NEW).unwrap();
    b.add(&note("After")).unwrap();
    let newer = w.file();
    assert_eq!(w.open("a", PW).err(), Some("password_changed"));
    assert_eq!(w.open("a", "a typing mistake").err(), Some("wrong_password"));
    let r = Store::repair(&w.device("a"), &w.vault(), PW).map_err(|e| e.code());
    assert_eq!(r.err(), Some("password_changed"));
    assert_eq!(w.file(), newer, "untouched");

    // The key that was there before
    b.new_recovery_key(NEW).unwrap();
    let newer = w.file();
    assert_eq!(w.recover("a", &key, true).err(), Some("key_changed"));
    assert_eq!(w.file(), newer, "untouched");
    assert_eq!(titles(&w.open("a", NEW).unwrap()), ["After", "Mine"]);
}

fn is_default(file: &[u8], password: &str) -> bool {
    matches!(
        parse(file, password).config.kdf_config,
        KdfConfig::Argon2id { iterations: 6, memory: 0x400_0000, parallelism: 2, .. }
    )
}

#[test]
fn a_new_password_replaces_a_weak_key_derivation() {
    let version = argon2::Version::Version13;
    let argon2 = |memory: u64, iterations| KdfConfig::Argon2 {
        iterations,
        memory: memory << 20,
        parallelism: 2,
        version,
    };
    for (kdf, weak) in [
        (KdfConfig::Aes { rounds: 1 }, true),
        (KdfConfig::Aes { rounds: 60_000 }, true), // KeePass, before Argon2
        (KdfConfig::Aes { rounds: 10_000_000 }, false),
        (argon2(64, 2), true), // KeePass
        (argon2(1, 500), true),
        (argon2(64, 10), false), // KeePassXC
        (argon2(512, 1), false),
    ] {
        let w = World::new();
        let mut db = Database::new();
        db.config.kdf_config = kdf.clone();
        w.put(&save(&db, PW));
        let mut s = w.open("a", PW).unwrap();
        s.add(&note("X")).unwrap();
        assert_eq!(parse(&w.file(), PW).config.kdf_config, kdf, "not by an ordinary save");
        s.change_password(PW, NEW).unwrap();
        let now = parse(&w.file(), NEW).config.kdf_config;
        assert!(if weak { is_default(&w.file(), NEW) } else { now == kdf }, "{kdf:?} -> {now:?}");
    }
}

/// Cut off, emptied, zeroed or replaced by an error page: that is damage, not another recovery key.
#[test]
fn a_file_damaged_at_its_start_can_be_restored_with_the_recovery_key() {
    let w = World::new();
    let key = w.create();
    let good = w.file();
    let flipped = |at: usize| {
        let mut b = good.clone();
        b[at] ^= 0x10;
        b
    };
    // Four bytes: one could by chance be what an earlier file had there, and that is a save that was cut off.
    let other_key = |at: usize| {
        let mut b = good.clone();
        b[at..at + 4].iter_mut().for_each(|b| *b ^= 0x10);
        b
    };
    let zeroed = [vec![0; 512], good[512..].to_vec()].concat();
    let name = good.windows(18).position(|w| w == b"pm.recovery.public").unwrap();
    for (what, bad) in [
        ("empty", vec![]),
        ("cut", good[..name + 30].to_vec()),
        ("zeroed", zeroed),
        ("error page", b"<html>Service unavailable</html>".to_vec()),
        ("magic number", flipped(5)),
        ("name of the key", flipped(name)),
        ("the key", other_key(name + 18 + 4)),
    ] {
        w.put(&bad);
        assert_eq!(w.recover("a", &key, false).err(), Some("damaged"), "{what}");
        assert_eq!(w.recover("new pc", &key, false).err(), Some("damaged"), "{what}, no copy here");
        assert_eq!(w.recover("new pc", &key, true).err(), Some("invalid"), "{what}, no copy here");
        assert!(w.file() == bad, "{what}: untouched");
    }
    assert_eq!(titles(&w.recover("a", &key, true).unwrap()), ["Mine"]);
    assert!(w.backups("a").contains(&other_key(name + 18 + 4)), "nothing is thrown away");

    // A key that opens neither must not hear that there is no copy.
    let other = Store::create(&w.device("x"), &w.dir.path().join("other.kdbx"), PW)
        .and_then(|mut s| s.new_recovery_key(PW))
        .unwrap();
    w.put(b"");
    let e = Store::recover(&w.device("a"), &w.vault(), &other, NEW, true).err().unwrap();
    assert!(e.to_string().contains("recovery key"), "{e}");
}

/// The rest of the file arrives while Restore is at work.
#[test]
fn restoring_does_not_overwrite_a_file_that_just_arrived() {
    for by_key in [false, true] {
        let w = World::new();
        let key = w.create();
        w.open("b", PW).unwrap().add(&note("From B")).unwrap();
        let newer = w.file();
        w.put(&newer[..newer.len() - 40]);
        // Most of the time goes into deriving the key, twice.
        let start = std::time::Instant::now();
        parse(&newer, PW);
        let halfway = start.elapsed() * 3 / 2;
        let (path, bytes) = (w.vault(), newer.clone());
        let arrives = std::thread::spawn(move || {
            std::thread::sleep(halfway);
            fs::write(path, bytes).unwrap();
        });
        let restored = match by_key {
            true => w.recover("a", &key, true).map(drop),
            false => Store::repair(&w.device("a"), &w.vault(), PW).map(drop).map_err(|e| e.code()),
        };
        arrives.join().unwrap();
        assert!(w.file() == newer, "by key: {by_key}, {restored:?}");
    }
}

/// Another app changes the password, or someone plants a file that names the owner's key.
#[test]
fn a_recovery_key_whose_password_is_out_of_date() {
    let w = World::new();
    let key = w.create();
    w.put(&save(&parse(&w.file(), PW), "changed in another app"));
    for device in ["a", "new pc"] {
        assert_eq!(w.recover(device, &key, true).err(), Some("key_outdated"));
    }
}

/// The library and this app could each go by another one of the two.
#[test]
fn a_header_that_names_two_keys_is_refused() {
    let w = World::new();
    let key = w.create();
    let good = w.file();
    let at = good.windows(18).position(|w| w == b"pm.recovery.public").unwrap() - 5;
    let item = &good[at..at + 5 + 18 + 4 + 32];
    let mut twice = [&good[..at], item, &good[at..]].concat();
    // the length of the list that they are in
    let mut field = 12;
    while twice[field] != 12 {
        field += 5 + u32::from_le_bytes(twice[field + 1..field + 5].try_into().unwrap()) as usize;
    }
    let len = u32::from_le_bytes(twice[field + 1..field + 5].try_into().unwrap());
    twice[field + 1..field + 5].copy_from_slice(&(len + item.len() as u32).to_le_bytes());
    w.put(&twice);
    assert!(Store::recover_password(&w.vault(), &key).is_err());
}

/// Refused with the previous password doesn't mean refused with this one.
#[test]
fn a_file_is_tried_again_after_a_password_change() {
    let w = World::new();
    w.create();
    let mut a = w.open("a", PW).unwrap();
    let before = w.file();
    let mut b = w.open("b", PW).unwrap();
    b.change_password(PW, NEW).unwrap();
    b.add(&note("From B")).unwrap();
    let from_b = w.file();
    assert_eq!(a.sync().map_err(|e| e.code()), Err("password_changed"));
    w.put(&before);
    a.sync().unwrap();
    a.change_password(PW, NEW).unwrap();
    w.put(&from_b);
    a.sync().unwrap();
    assert_eq!(titles(&a), ["From B", "Mine"]);
}
