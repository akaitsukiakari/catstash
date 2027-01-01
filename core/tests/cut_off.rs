//! A save that stops half way. The vault file is written in place, so it then has the start of the new
//! content and the rest of the one before.

use std::{fs, path::PathBuf};

use keepass::{config::KdfConfig, Database, DatabaseKey};
use tempfile::TempDir;
use vault_core::{EntryInput, Store};

const PW: &str = "correct horse battery";
const NEW: &str = "a brand new password";

struct World {
    dir: TempDir,
}

impl World {
    /// With one entry, a recovery key and quick key derivation. Device "a" has it open.
    fn new() -> (Self, Store, String) {
        let w = World { dir: tempfile::tempdir().unwrap() };
        let mut s = Store::create(&w.device("new"), &w.vault(), PW).unwrap();
        let key = s.new_recovery_key(PW).unwrap().to_string();
        let mut db = parse(&w.file(), PW).unwrap();
        db.config.kdf_config = KdfConfig::Aes { rounds: 1 };
        let mut out = Vec::new();
        db.save(&mut out, DatabaseKey::new().with_password(PW)).unwrap();
        w.put(&out);
        let mut s = w.open("a", PW).unwrap();
        s.add(&note("Before")).unwrap();
        (w, s, key)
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
    fn open(&self, device: &str, password: &str) -> Result<Store, &'static str> {
        Store::open(&self.device(device), &self.vault(), password).map_err(|e| e.code())
    }
    fn is_under(&self, password: &str) -> bool {
        parse(&self.file(), password).is_some()
    }
}

fn parse(file: &[u8], password: &str) -> Option<Database> {
    Database::parse(file, DatabaseKey::new().with_password(password)).ok()
}

fn note(title: &str) -> EntryInput {
    EntryInput { kind: "note".into(), title: title.into(), tags: vec![], fields: vec![] }
}

fn titles(s: &Store) -> Vec<String> {
    s.list().into_iter().map(|e| e.title).collect()
}

fn backups(s: &Store) -> Vec<Vec<u8>> {
    let files = fs::read_dir(s.backups_dir()).unwrap();
    files.map(|f| fs::read(f.unwrap().path()).unwrap()).collect()
}

/// The end of the header. It is followed by its hash, and then by a check value that depends on the
/// password: if that is half old and half new, no password fits.
fn header(file: &[u8]) -> usize {
    let mut i = 12;
    loop {
        let (id, n) = (file[i], u32::from_le_bytes(file[i + 1..i + 5].try_into().unwrap()));
        i += 5 + n as usize;
        if id == 0 {
            return i;
        }
    }
}

/// After how many bytes to stop
fn cuts(file: &[u8]) -> Vec<usize> {
    let h = header(file);
    // The first random bytes are at 47. After only one of them, the file could still be the same.
    vec![56, 100, h, h + 31, h + 33, h + 48, h + 63, h + 65, h + 300, usize::MAX]
}

#[test]
fn the_running_app_finishes_a_cut_off_save() {
    let (w, mut s, _) = World::new();
    for (i, cut) in cuts(&w.file()).into_iter().enumerate() {
        s.cut_next_write_for_test(cut);
        s.add(&note(&format!("During {i}"))).expect("it is safe on this device");
        assert!(s.unsynced().is_some());
        let count = backups(&s).len();
        if i % 2 == 1 {
            // Something else is saved first.
            s.add(&note(&format!("After {i}"))).unwrap();
        }
        assert!(!s.sync().unwrap(), "cut after {cut}: nothing new to show");
        assert_eq!(s.unsynced(), None);
        assert_eq!(titles(&w.open("b", PW).unwrap()), titles(&s));
        assert_eq!(backups(&s).len(), count, "a half-written file isn't worth keeping");
    }
}

#[test]
fn trying_again_does_not_fill_the_backups() {
    let (w, mut s, _) = World::new();
    let before = w.file();
    for cut in [0, 100, 200, 900].into_iter().cycle().take(40) {
        s.cut_next_write_for_test(cut);
        s.add(&note("Again")).unwrap();
        s.cut_next_write_for_test(cut / 2);
        s.sync().unwrap();
    }
    assert!(backups(&s).contains(&before));
    assert!(backups(&s).len() < 5, "{}", backups(&s).len());
    s.sync().unwrap();
    assert_eq!(titles(&w.open("b", PW).unwrap()), titles(&s));
}

#[test]
fn only_its_own_half_written_file_is_replaced() {
    let (w, mut s, _) = World::new();
    let mut b = w.open("b", PW).unwrap();
    let before = w.file();
    b.add(&note("From B")).unwrap();
    let from_b = w.file();
    w.put(&before);
    s.cut_next_write_for_test(600);
    s.add(&note("From A")).unwrap();
    let torn = w.file();

    let mut other = torn.clone();
    other[700] ^= 1;
    for bad in [&other[..], &torn[..500], b"something else"] {
        w.put(bad);
        assert_eq!(s.sync().unwrap_err().code(), "damaged");
        assert_eq!(w.file(), bad);
        assert!(s.add(&note("Never")).is_err());
    }
    w.put(&from_b);
    assert!(s.sync().unwrap());
    assert_eq!(titles(&s), ["Before", "From A", "From B"]);
    assert_eq!(s.unsynced(), None);
    assert_eq!(titles(&w.open("c", PW).unwrap()), titles(&s));
}

/// The app stops there too, for example because the power fails.
#[test]
fn unlocking_puts_a_cut_off_save_right() {
    let (w, s, key) = World::new();
    let before = w.file();
    drop(s);
    for cut in cuts(&before) {
        w.put(&before);
        fs::remove_dir_all(w.device("a")).unwrap();
        let mut s = w.open("a", PW).unwrap();
        s.cut_next_write_for_test(cut);
        s.add(&note("During")).unwrap();
        drop(s);
        let torn = w.file();
        assert_eq!(w.open("a", "a wrong guess").err(), Some("wrong_password"), "cut after {cut}");
        assert_eq!(w.file(), torn);
        let s = w.open("a", PW).unwrap_or_else(|e| panic!("cut after {cut}: {e}"));
        assert_eq!(titles(&s), ["Before", "During"]);
        assert!(w.is_under(PW));
        assert!(cut == usize::MAX || backups(&s).contains(&torn), "in case it is needed after all");
        drop(s);

        w.put(&torn);
        let s = Store::recover(&w.device("a"), &w.vault(), &key, NEW, false).unwrap();
        assert_eq!(titles(&s), ["Before", "During"]);
    }
}

/// Or while the sync client is still bringing the other computer's save.
#[test]
fn another_computer_sees_that_the_file_is_damaged() {
    let (w, mut a, _) = World::new();
    let before = w.file();
    let mut b = w.open("b", PW).unwrap();
    for cut in cuts(&before).into_iter().filter(|c| *c < before.len()) {
        w.put(&before);
        a.sync().unwrap();
        b.sync().unwrap();
        a.cut_next_write_for_test(cut);
        a.add(&note("During")).unwrap();
        let torn = w.file();
        assert_eq!(b.sync().unwrap_err().code(), "damaged", "cut after {cut}");
        assert_eq!(w.open("b", PW).err(), Some("damaged"), "cut after {cut}");
        assert_eq!(w.file(), torn, "it could still be on its way");
        assert!(Store::repair(&w.device("b"), &w.vault(), PW).is_ok());
        a.sync().unwrap();
        assert!(titles(&a).contains(&"During".into()));
        b.sync().unwrap();
        assert_eq!(titles(&b), titles(&a));
    }
}

#[test]
fn a_password_change_that_is_cut_off() {
    let (w, s, _) = World::new();
    let before = w.file();
    drop(s);
    for cut in cuts(&before).into_iter().chain([0]) {
        for password in [NEW, PW] {
            w.put(&before);
            fs::remove_dir_all(w.device("a")).unwrap();
            let mut s = w.open("a", PW).unwrap();
            s.cut_next_write_for_test(cut);
            assert!(s.change_password(PW, NEW).is_err());
            assert_eq!(s.password(), PW);
            drop(s);
            let expected = match (cut, password) {
                (0, NEW) => Err("wrong_password"), // it never got that far
                (usize::MAX, PW) => Err("password_changed"),
                _ => Ok(password),
            };
            let opened = w.open("a", password);
            assert_eq!(opened.as_ref().map(|s| s.password()).map_err(|e| *e), expected, "{cut}");
            let Ok(mut s) = opened else { continue };
            assert_eq!((titles(&s), s.waiting()), (vec!["Before".into()], None));
            assert!(w.is_under(password));
            s.add(&note("After")).unwrap();
            drop(s);
            assert_eq!(w.open("a", password).unwrap().waiting(), None);
        }
    }
}

/// Without the app stopping, the change just failed, and can be made again.
#[test]
fn a_password_change_that_fails() {
    let (w, mut s, _) = World::new();
    for cut in cuts(&w.file()).into_iter().chain([0]) {
        s.cut_next_write_for_test(cut);
        assert!(s.change_password(PW, NEW).is_err());
        assert!(!s.sync().unwrap(), "cut after {cut}");
        assert_eq!((s.password(), s.unsynced()), (PW, None));
        assert!(w.is_under(PW));
        assert_eq!(w.open("a", NEW).err(), Some("wrong_password"));
    }
    s.change_password(PW, NEW).unwrap();
    assert!(w.is_under(NEW));
}

/// The one that nobody has seen must not take the place of the printed one.
#[test]
fn a_new_recovery_key_that_is_cut_off() {
    let (w, mut s, key) = World::new();
    s.cut_next_write_for_test(600);
    assert!(s.new_recovery_key(PW).is_err());
    drop(s);
    let s = w.open("a", PW).unwrap();
    assert_eq!(titles(&s), ["Before"]);
    assert_eq!(Store::recover_password(&w.vault(), &key).unwrap().as_str(), PW);
}

/// A password that was never set must not be found again when something else goes wrong later.
#[test]
fn nothing_is_left_of_a_password_change_that_failed() {
    let (w, mut s, _) = World::new();
    s.cut_next_write_for_test(700);
    assert!(s.change_password(PW, NEW).is_err());
    s.add(&note("After")).unwrap();
    assert!(w.is_under(PW));
    s.cut_next_write_for_test(700);
    s.add(&note("Cut off")).unwrap();
    drop(s);
    assert_eq!(w.open("a", NEW).err(), Some("wrong_password"));
    assert_eq!(titles(&w.open("a", PW).unwrap()), ["After", "Before", "Cut off"]);
}

#[test]
fn the_same_bad_file_is_only_kept_once() {
    let (w, s, _) = World::new();
    let good = w.file();
    let count = backups(&s).len();
    for _ in 0..3 {
        w.put(&good[..700]);
        Store::repair(&w.device("a"), &w.vault(), PW).unwrap();
    }
    assert_eq!(backups(&s).len(), count + 1);
}
