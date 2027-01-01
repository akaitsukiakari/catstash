//! The recovery key is in the part of the file that merging doesn't look at. A new one must still
//! survive when two computers save at about the same time, whichever file the sync client keeps.

use std::{fs, path::PathBuf, time::Duration};

use chrono::Datelike;
use keepass::{config::KdfConfig, db::Times, Database, DatabaseKey};
use tempfile::TempDir;
use vault_core::{EntryInput, Store, StoreError};

const PW: &str = "correct horse battery";
const NEW: &str = "a brand new password";

/// The file is the one in the cloud. Putting back an earlier version of it imitates a computer that
/// hasn't received the latest one yet.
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
    fn put_copy(&self, bytes: &[u8]) {
        fs::write(self.dir.path().join("Vault (1).kdbx"), bytes).unwrap();
    }
    /// Two computers that have the vault open
    fn two(&self) -> (Store, Store) {
        drop(Store::create(&self.device("new"), &self.vault(), PW).unwrap());
        // The tests save it hundreds of times.
        let quick = |db: &mut Database| db.config.kdf_config = KdfConfig::Aes { rounds: 1 };
        self.put(&elsewhere(&self.file(), PW, PW, quick));
        let a = self.open("a", PW).unwrap();
        (a, self.open("b", PW).unwrap())
    }
    fn open(&self, device: &str, password: &str) -> Result<Store, &'static str> {
        Store::open(&self.device(device), &self.vault(), password).map_err(|e| e.code())
    }
    fn recover(&self, device: &str, key: &str) -> Result<Store, &'static str> {
        Store::recover(&self.device(device), &self.vault(), key, NEW, false).map_err(|e| e.code())
    }
    /// The master password that the key gives, if any
    fn gives(&self, key: &str) -> Option<String> {
        Store::recover_password(&self.vault(), key).ok().map(|p| p.to_string())
    }
    /// All computers take in the last changes. After that nobody has anything more to write.
    fn settle(&self, stores: &mut [&mut Store]) {
        for s in stores.iter_mut() {
            s.sync().unwrap();
        }
        let settled = self.file();
        for s in stores.iter_mut().rev() {
            s.sync().unwrap();
        }
        assert!(self.file() == settled, "computers must not keep rewriting the file");
        for s in stores {
            let device = format!("fresh {}", s.password());
            drop(self.open(&device, s.password()).unwrap());
        }
        assert!(self.file() == settled, "nor by unlocking");
    }
}

fn note(title: &str) -> EntryInput {
    EntryInput { kind: "note".into(), title: title.into(), tags: vec![], fields: vec![] }
}

fn titles(s: &Store) -> Vec<String> {
    s.list().into_iter().map(|e| e.title).collect()
}

fn a_second() {
    std::thread::sleep(Duration::from_millis(1100));
}

/// Change the file in another app: `f`, then save with another password.
fn elsewhere(file: &[u8], password: &str, new: &str, f: impl FnOnce(&mut Database)) -> Vec<u8> {
    let mut db = Database::parse(file, DatabaseKey::new().with_password(password)).unwrap();
    f(&mut db);
    let mut out = Vec::new();
    db.save(&mut out, DatabaseKey::new().with_password(new)).unwrap();
    out
}

#[test]
fn a_new_key_survives_an_older_save() {
    for replaced in [false, true] {
        for copy in [false, true] {
            for locked in [false, true] {
                println!("replaced {replaced}, conflict copy {copy}, locked {locked}");
                let w = World::new();
                let (mut a, mut b) = w.two();
                let old = replaced.then(|| a.new_recovery_key(PW).unwrap());
                b.sync().unwrap();
                let before = w.file();
                let new = a.new_recovery_key(PW).unwrap();
                let from_a = w.file();
                w.put(&before);
                a_second();
                b.add(&note("From B")).unwrap();
                if copy {
                    w.put_copy(&from_a);
                }
                if locked {
                    drop(a);
                    a = w.open("a", PW).unwrap();
                }
                a.sync().unwrap();
                assert!(a.recovery_enabled());
                assert_eq!(w.gives(&new).as_deref(), Some(PW), "the key that was just printed");
                assert!(old.is_none_or(|k| w.gives(&k).is_none()), "the one it replaced");
                w.settle(&mut [&mut b, &mut a]);
                assert_eq!(w.gives(&new).as_deref(), Some(PW));
                assert_eq!(titles(&a), ["From B"]);
            }
        }
    }
}

/// Neither the computer that made the key nor the file with it is there any more, only the copy.
#[test]
fn a_new_key_in_a_conflict_copy() {
    let w = World::new();
    let (mut a, mut b) = w.two();
    let old = a.new_recovery_key(PW).unwrap();
    b.sync().unwrap();
    let before = w.file();
    let new = a.new_recovery_key(PW).unwrap();
    drop(a);
    let from_a = w.file();
    w.put(&before);
    b.add(&note("From B")).unwrap();
    w.put_copy(&from_a);
    b.sync().unwrap();
    assert_eq!((w.gives(&new).as_deref(), w.gives(&old)), (Some(PW), None));
    // An older one doesn't bring its key back.
    w.put_copy(&before);
    let mut c = w.open("c", PW).unwrap();
    assert_eq!((w.gives(&new).as_deref(), w.gives(&old)), (Some(PW), None));
    w.settle(&mut [&mut b, &mut c]);
}

/// A new password is sealed to the key again. That doesn't make it a newer key.
#[test]
fn a_password_change_does_not_bring_back_the_old_key() {
    for asked in [false, true] {
        let w = World::new();
        let (mut a, mut b) = w.two();
        let old = a.new_recovery_key(PW).unwrap();
        b.sync().unwrap();
        let before = w.file();
        let new = a.new_recovery_key(PW).unwrap();
        w.put(&before);
        a_second();
        b.change_password(PW, NEW).unwrap();
        assert_eq!(w.gives(&old).as_deref(), Some(NEW));
        if asked {
            assert!(matches!(a.sync(), Err(StoreError::PasswordChanged)));
        }
        a.adopt_password(NEW).unwrap();
        assert_eq!((w.gives(&new).as_deref(), w.gives(&old)), (Some(NEW), None));
        w.settle(&mut [&mut b, &mut a]);
        assert_eq!(w.gives(&new).as_deref(), Some(NEW));
    }
}

#[test]
fn both_computers_make_a_key() {
    for same_second in [false, true] {
        let w = World::new();
        let (mut a, mut b) = w.two();
        let before = w.file();
        let first = a.new_recovery_key(PW).unwrap();
        let from_a = w.file();
        w.put(&before);
        if !same_second {
            a_second();
        }
        let second = b.new_recovery_key(PW).unwrap();
        let from_b = w.file();

        // Each gets the other's file, and both must choose the same key.
        let chosen: Vec<bool> = [(&mut a, &from_b), (&mut b, &from_a)]
            .into_iter()
            .map(|(s, file)| {
                w.put(file);
                s.sync().unwrap();
                assert_ne!(w.gives(&first).is_some(), w.gives(&second).is_some());
                w.gives(&second).is_some()
            })
            .collect();
        assert_eq!(chosen[0], chosen[1]);
        assert!(chosen[0] || same_second, "the later one");
        w.settle(&mut [&mut a, &mut b]);
        assert_eq!(w.gives(&second).is_some(), chosen[0]);
    }
}

/// Another app changes the password without sealing it to the key again. What is then taken from
/// which side must fit together.
#[test]
fn the_key_gives_the_password_that_opens_the_file() {
    let w = World::new();
    let (mut a, mut b) = w.two();
    let key = a.new_recovery_key(PW).unwrap();
    let theirs = elsewhere(&w.file(), PW, NEW, |_| {});
    w.put(&theirs);
    for s in [&mut a, &mut b] {
        s.adopt_password(NEW).unwrap();
        assert_eq!(w.gives(&key).as_deref(), Some(NEW));
    }
    // The other app saves the old box again.
    w.put(&theirs);
    a.sync().unwrap();
    assert_eq!(w.gives(&key).as_deref(), Some(NEW));
    // An app that drops what it doesn't know from either part
    let dropped = |db: &mut Database| db.config.public_custom_data = None;
    w.put(&elsewhere(&w.file(), NEW, NEW, dropped));
    a.sync().unwrap();
    assert_eq!(w.gives(&key).as_deref(), Some(NEW));
    let cleared = elsewhere(&w.file(), NEW, NEW, |db| db.meta.custom_data.clear());
    w.put(&cleared);
    let mut c = w.open("c", NEW).unwrap();
    assert_eq!(w.gives(&key).as_deref(), Some(NEW));
    w.settle(&mut [&mut c]);
    w.put(&cleared);
    a.sync().unwrap();
    assert_eq!(w.gives(&key).as_deref(), Some(NEW));
    // An app, or an earlier version, that takes in only what is in the encrypted part
    let before = w.file();
    let new = a.new_recovery_key(NEW).unwrap();
    let mixed = elsewhere(&before, NEW, NEW, |db| {
        let item = db.meta.custom_data.get_mut("pm.recovery.check").unwrap();
        item.last_modification_time = Some(Times::now());
    });
    w.put(&elsewhere(&mixed, NEW, NEW, dropped));
    a.sync().unwrap();
    assert_eq!(w.gives(&new).as_deref(), Some(NEW));
    w.settle(&mut [&mut b, &mut a]);
}

/// KeePassXC leaves out when an item was changed, but keeps when the settings were.
fn drop_times(db: &mut Database) {
    db.meta.custom_data.values_mut().for_each(|i| i.last_modification_time = None);
    db.meta.settings_changed.get_or_insert(Times::now());
}

#[test]
fn a_new_key_survives_an_app_that_drops_its_time() {
    for new_password in [PW, NEW] {
        for old_file in [false, true] {
            println!("password {new_password}, saved from an older file {old_file}");
            let w = World::new();
            let (mut a, mut b) = w.two();
            let old = a.new_recovery_key(PW).unwrap();
            // Up to 0.3.0 only the key itself had a time.
            w.put(&elsewhere(&w.file(), PW, PW, |db| db.meta.settings_changed = None));
            b.sync().unwrap();
            b.add(&note("Any change")).unwrap();
            let before = w.file();
            a_second();
            let new = a.new_recovery_key(PW).unwrap();
            let last = if old_file { &mut a } else { &mut b };
            let file = if old_file { before } else { w.file() };
            w.put(&elsewhere(&file, PW, new_password, drop_times));
            last.adopt_password(new_password).unwrap();
            assert_eq!(w.gives(&new).as_deref(), Some(new_password), "the key made last");
            assert_eq!(w.gives(&old), None, "the one it replaced");
            for s in [&mut a, &mut b] {
                let _ = s.adopt_password(new_password);
            }
            w.settle(&mut [&mut b, &mut a]);
            assert_eq!((w.gives(&new).as_deref(), w.gives(&old)), (Some(new_password), None));
        }
    }
}

/// That alone is no reason for another save, as long as the file still tells when the key was made.
#[test]
fn a_dropped_time_is_only_put_back_if_it_is_needed() {
    for needed in [false, true] {
        for locked in [false, true] {
            println!("needed {needed}, locked {locked}");
            let w = World::new();
            let (mut a, mut b) = w.two();
            a.new_recovery_key(PW).unwrap();
            b.sync().unwrap();
            w.put(&elsewhere(&w.file(), PW, PW, |db| {
                drop_times(db);
                if needed {
                    db.meta.settings_changed = Some(Times::now() - chrono::Duration::days(1));
                }
            }));
            let saved = w.file();
            if locked {
                drop(a);
                a = w.open("a", PW).unwrap();
            }
            a.sync().unwrap();
            assert_eq!(w.file() == saved, !needed);
            w.settle(&mut [&mut b, &mut a]);
            assert_eq!(w.file() == saved, !needed);
        }
    }
}

/// B takes in A's changes, but without the key because they are under the previous password. The time
/// that was with it must not end up with the old key.
#[test]
fn a_key_that_is_left_out_takes_its_time_with_it() {
    let w = World::new();
    let (mut a, mut b) = w.two();
    let old = a.new_recovery_key(PW).unwrap();
    b.sync().unwrap();
    let before = w.file();
    a_second();
    let new = a.new_recovery_key(PW).unwrap();
    let later = Some(Times::now() + chrono::Duration::seconds(9));
    let from_a = elsewhere(&w.file(), PW, PW, |db| db.meta.settings_changed = later);
    w.put(&before);
    b.change_password(PW, NEW).unwrap();
    w.put(&from_a);
    b.sync().unwrap();
    assert_eq!(w.gives(&old).as_deref(), Some(NEW));
    w.put(&elsewhere(&w.file(), NEW, NEW, drop_times));
    a.adopt_password(NEW).unwrap();
    assert_eq!((w.gives(&new).as_deref(), w.gives(&old)), (Some(NEW), None));
    w.settle(&mut [&mut b, &mut a]);
}

/// A date that can't be right, from a broken clock or app
#[test]
fn an_absurd_time_does_not_make_a_key_the_newest() {
    for year in [9999, 262142] {
        let w = World::new();
        let (mut a, _) = w.two();
        let old = a.new_recovery_key(PW).unwrap();
        let absurd = elsewhere(&w.file(), PW, PW, |db| {
            let item = db.meta.custom_data.get_mut("pm.recovery.check").unwrap();
            let time = Times::now().with_year(year);
            item.last_modification_time = time;
            db.meta.settings_changed = time;
        });
        let new = a.new_recovery_key(PW).unwrap();
        w.put(&absurd);
        a.sync().unwrap();
        assert_eq!((w.gives(&new).as_deref(), w.gives(&old)), (Some(PW), None));
        // A computer that starts with it can still replace the key.
        w.put(&absurd);
        let mut c = w.open("c", PW).unwrap();
        let newest = c.new_recovery_key(PW).unwrap();
        assert_eq!((w.gives(&newest).as_deref(), w.gives(&old)), (Some(PW), None));
        w.settle(&mut [&mut c]);
    }
}

/// The key that was made last must work on this computer even if its file was overwritten while the
/// app was locked, and the one before it must not come back to life.
#[test]
fn recovery_when_an_older_file_has_come_back() {
    let w = World::new();
    let (mut a, _) = w.two();
    let old = a.new_recovery_key(PW).unwrap();
    a.add(&note("Mine")).unwrap();
    let before = w.file();
    let new = a.new_recovery_key(PW).unwrap();
    drop(a);

    w.put(&before);
    assert_eq!(w.recover("a", &old).err(), Some("key_changed"));
    w.put(&before);
    let s = w.recover("a", &new).unwrap();
    assert_eq!((titles(&s), s.password()), (vec!["Mine".to_string()], NEW));
    assert_eq!((w.gives(&new).as_deref(), w.gives(&old)), (Some(NEW), None));
}

/// Someone who can write to the folder, but has no password
#[test]
fn a_changed_header_is_refused() {
    let w = World::new();
    let (mut a, _) = w.two();
    let key = a.new_recovery_key(PW).unwrap();
    let good = w.file();
    let name = b"pm.recovery.public";
    let at = good.windows(name.len()).position(|w| w == name).unwrap() + name.len() + 4;
    let mut bad = good.clone();
    bad[at] ^= 1;
    w.put(&bad);
    w.put_copy(&bad);
    assert!(a.sync().is_err());
    assert!(a.add(&note("X")).is_err());
    assert_eq!(w.open("a", PW).err(), Some("damaged"));
    assert!(w.recover("a", &key).is_err());
    w.put(&good);
    a.sync().unwrap();
    assert!(w.file() == good, "nothing was taken from it");
}
