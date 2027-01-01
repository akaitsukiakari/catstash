//! The master password is changed on one computer while another one still has, or saves, a version of
//! the vault under the previous one. The change must stay, and nothing may be left out silently.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use keepass::{config::KdfConfig, db::EntryId, Database, DatabaseKey};
use tempfile::TempDir;
use vault_core::{EntryInput, FieldInput, Store, StoreError, TemplateField, TypeInput, Waiting};

const PW: &str = "correct horse battery";
const NEW: &str = "a brand new password";
const OTHER: &str = "yet another password";

/// The file is the one in the cloud. Putting back an earlier version of it imitates a computer that
/// hasn't received the latest one yet.
struct World {
    dir: TempDir,
}

impl World {
    /// With an empty vault that is quick to save
    fn new() -> Self {
        let w = World { dir: tempfile::tempdir().unwrap() };
        w.create(&w.vault(), PW);
        w
    }
    fn create(&self, path: &PathBuf, password: &str) {
        drop(Store::create(&self.device("new"), path, password).unwrap());
        let mut db = parse(&fs::read(path).unwrap(), password).unwrap();
        db.config.kdf_config = KdfConfig::Aes { rounds: 1 };
        fs::write(path, save(&db, password)).unwrap();
    }
    fn device(&self, n: &str) -> PathBuf {
        self.dir.path().join(n)
    }
    fn vault(&self) -> PathBuf {
        self.dir.path().join("Vault.kdbx")
    }
    fn copy(&self) -> PathBuf {
        self.dir.path().join("Vault (1).kdbx")
    }
    fn file(&self) -> Vec<u8> {
        fs::read(self.vault()).unwrap()
    }
    fn put(&self, bytes: &[u8]) {
        fs::write(self.vault(), bytes).unwrap();
    }
    fn open(&self, device: &str, password: &str) -> Store {
        self.try_open(device, password).unwrap()
    }
    fn try_open(&self, device: &str, password: &str) -> Result<Store, StoreError> {
        Store::open(&self.device(device), &self.vault(), password)
    }
    fn is_under(&self, password: &str) -> bool {
        parse(&self.file(), password).is_some()
    }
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
            assert_eq!(s.waiting(), None);
        }
        assert!(self.file() == settled, "computers must not keep rewriting the file");
        drop(self.open("fresh", stores[0].password()));
        assert!(self.file() == settled, "nor by unlocking");
    }
}

fn parse(file: &[u8], password: &str) -> Option<Database> {
    Database::parse(file, DatabaseKey::new().with_password(password)).ok()
}

fn save(db: &Database, password: &str) -> Vec<u8> {
    let mut out = Vec::new();
    db.save(&mut out, DatabaseKey::new().with_password(password)).unwrap();
    out
}

fn note(title: &str) -> EntryInput {
    EntryInput { kind: "note".into(), title: title.into(), tags: vec![], fields: vec![] }
}

fn router() -> TypeInput {
    let pin = TemplateField {
        key: String::new(),
        label: "PIN".into(),
        secret: true,
        multiline: false,
        in_list: false,
        computed: false,
        value: String::new(),
    };
    TypeInput { name: "Router".into(), fields: vec![pin] }
}

fn titles(s: &Store) -> Vec<String> {
    s.list().into_iter().filter(|e| !e.deleted).map(|e| e.title).collect()
}

fn a_second() {
    std::thread::sleep(Duration::from_millis(1100));
}

fn asks(r: Result<bool, StoreError>) -> bool {
    matches!(r, Err(StoreError::PasswordChanged))
}

#[test]
fn an_older_save_does_not_undo_a_password_change() {
    for copy in ["none", "with the change", "the older save"] {
        println!("conflict copy: {copy}");
        let w = World::new();
        let (mut a, mut b, mut c) = (w.open("a", PW), w.open("b", PW), w.open("c", PW));
        let before = w.file();
        a.change_password(PW, NEW).unwrap();
        a.add(&note("From A")).unwrap();
        let from_a = w.file();
        w.put(&before);
        b.add(&note("From B")).unwrap();
        match copy {
            "with the change" => fs::write(w.copy(), from_a).unwrap(),
            "the older save" => {
                fs::rename(w.vault(), w.copy()).unwrap();
                w.put(&from_a);
            }
            _ => {}
        }
        assert!(a.sync().unwrap(), "no question");
        assert_eq!((a.password(), titles(&a)), (NEW, vec!["From A".into(), "From B".into()]));
        assert!(w.is_under(NEW));
        assert!(!w.copy().exists());

        for s in [&mut b, &mut c] {
            assert!(asks(s.sync()));
            s.adopt_password(NEW).unwrap();
        }
        w.settle(&mut [&mut a, &mut b, &mut c]);
        assert!(w.is_under(NEW));
    }
}

/// Both computers change it. The later one stays, whichever file does.
#[test]
fn a_newer_change_elsewhere_wins_and_asks() {
    let w = World::new();
    let (mut a, mut b) = (w.open("a", PW), w.open("b", PW));
    let before = w.file();
    a.change_password(PW, NEW).unwrap();
    let from_a = w.file();
    w.put(&before);
    a_second();
    b.change_password(PW, OTHER).unwrap();
    let from_b = w.file();

    assert!(asks(a.sync()));
    assert!(matches!(a.adopt_password(NEW), Err(StoreError::WrongPassword)));
    a.adopt_password(OTHER).unwrap();
    assert_eq!(a.password(), OTHER);

    w.put(&from_a);
    assert!(asks(b.sync()));
    b.adopt_password(NEW).unwrap();
    assert_eq!(b.password(), OTHER, "that was the older one");
    assert!(w.is_under(OTHER));
    w.put(&from_a);
    b.sync().expect("only asked once");
    w.settle(&mut [&mut a, &mut b]);

    // Going back to an earlier password is also a newer change. But it could be someone who only has that
    // one, so where it was replaced it has to be done again.
    a_second();
    b.change_password(OTHER, PW).unwrap();
    assert!(asks(a.sync()), "though it was used here before");
    a.adopt_password(PW).unwrap();
    assert_eq!(a.password(), OTHER);
    a.change_password(OTHER, PW).unwrap();
    b.sync().unwrap();
    w.put(&from_b);
    a.sync().unwrap();
    assert!(w.is_under(PW));
    w.settle(&mut [&mut a, &mut b]);
}

/// "B" saved while it was offline, was locked, and is then unlocked with the new password.
#[test]
fn changes_under_the_previous_password_wait_for_it() {
    let w = World::new();
    let mut a = w.open("a", PW);
    let old_key = a.new_recovery_key(PW).unwrap();
    let before = w.file();
    a_second();
    let mut b = w.open("b", PW);
    b.add(&note("Made offline")).unwrap();
    let key = b.new_recovery_key(PW).unwrap();
    let from_b = w.file();
    drop(b);
    w.put(&before);
    a.change_password(PW, NEW).unwrap();

    let mut b = w.open("b", NEW);
    assert_eq!(b.waiting(), Some(Waiting::Changes));
    assert!(titles(&b).is_empty());
    // It stays, also when there are many newer copies and backups.
    for i in 0..30 {
        b.add(&note(&format!("Later {i:02}"))).unwrap();
    }
    drop(b);
    let mut b = w.open("b", NEW);
    assert_eq!(b.waiting(), Some(Waiting::Changes));
    assert!(matches!(b.bring_in("a guess"), Err(StoreError::WrongPassword)));
    assert!(matches!(b.bring_in(NEW), Err(StoreError::WrongPassword)), "that is the current one");
    assert_eq!(b.waiting(), Some(Waiting::Changes));

    assert!(b.bring_in(PW).unwrap(), "with another recovery key");
    assert_eq!((b.waiting(), b.password()), (None, NEW));
    assert_eq!((titles(&b).len(), titles(&b).contains(&"Made offline".into())), (31, true));
    assert_eq!((w.gives(&key).as_deref(), w.gives(&old_key)), (Some(NEW), None));
    let backups = fs::read_dir(b.backups_dir()).unwrap();
    assert!(backups.flatten().any(|f| fs::read(f.path()).unwrap() == from_b));
    a.sync().unwrap();
    w.settle(&mut [&mut a, &mut b]);
    drop(b);
    assert_eq!(w.open("b", NEW).waiting(), None, "only once");
}

/// The ordinary case: this computer had saved nothing that the other one didn't get.
#[test]
fn an_ordinary_password_change_asks_nothing() {
    let w = World::new();
    let (mut a, mut b) = (w.open("a", PW), w.open("b", PW));
    let ids: Vec<String> =
        ["Edited", "Trashed", "Purged", "Same"].iter().map(|t| b.add(&note(t)).unwrap()).collect();
    b.save_type(None, &router()).unwrap();
    b.new_recovery_key(PW).unwrap();
    drop(b);
    a.sync().unwrap();
    for i in 0..25 {
        a.update(&ids[0], &note(&format!("Edited {i}"))).unwrap(); // more than are kept
    }
    a.delete(&ids[1]).unwrap();
    a.delete(&ids[2]).unwrap();
    a.purge(&ids[2]).unwrap();
    let kind = a.templates().into_iter().find(|t| t.custom).unwrap().kind;
    a.delete_type(&kind).unwrap();
    a.new_recovery_key(PW).unwrap();
    a.change_password(PW, NEW).unwrap();
    a.add(&note("After")).unwrap();

    let mut b = w.open("b", NEW);
    assert_eq!(b.waiting(), None);
    assert_eq!(titles(&b), ["After", "Edited 24", "Same"]);
    w.settle(&mut [&mut a, &mut b]);
}

/// The other computer had them after all, or got them from a conflict copy.
#[test]
fn what_comes_in_by_another_way_does_not_wait_any_more() {
    let w = World::new();
    let mut a = w.open("a", PW);
    let before = w.file();
    w.open("b", PW).add(&note("Made offline")).unwrap();
    fs::rename(w.vault(), w.copy()).unwrap();
    w.put(&before);
    a.change_password(PW, NEW).unwrap();
    let mut b = w.open("b", NEW);
    assert_eq!(b.waiting(), Some(Waiting::Changes));
    a.sync().unwrap();
    assert_eq!(titles(&a), ["Made offline"], "it still knows the previous password");
    b.sync().unwrap();
    assert_eq!((b.waiting(), titles(&b)), (None, titles(&a)));
    w.settle(&mut [&mut a, &mut b]);
}

/// This computer was restarted after the change, so it doesn't know the previous password any more.
#[test]
fn a_conflict_copy_under_the_previous_password_waits_for_it() {
    let w = World::new();
    let mut a = w.open("a", PW);
    let before = w.file();
    let mut b = w.open("b", PW);
    b.add(&note("From B")).unwrap();
    let key = b.new_recovery_key(PW).unwrap();
    drop(b);
    fs::rename(w.vault(), w.copy()).unwrap();
    w.put(&before);
    a.change_password(PW, NEW).unwrap();
    drop(a);

    let waiting = Some(Waiting::Copies(vec!["Vault (1).kdbx".into()]));
    drop(w.open("a", NEW));
    let mut a = w.open("a", NEW);
    assert_eq!(a.waiting(), waiting);
    a.sync().unwrap();
    assert_eq!(a.waiting(), waiting);
    assert!(matches!(a.bring_in("a guess"), Err(StoreError::WrongPassword)));
    assert_eq!(a.waiting(), waiting);
    a.bring_in(PW).unwrap();
    assert_eq!((a.waiting(), a.password(), titles(&a)), (None, NEW, vec!["From B".into()]));
    assert!(!w.copy().exists());
    assert_eq!(
        w.gives(&key),
        None,
        "it could be anyone's. The computer where it was made brings it in."
    );
    w.settle(&mut [&mut a]);

    // Someone else tidies it away.
    fs::write(w.copy(), &before).unwrap();
    drop(a);
    let mut a = w.open("a", NEW);
    assert_eq!(a.waiting(), waiting);
    fs::remove_file(w.copy()).unwrap();
    a.sync().unwrap();
    assert_eq!(a.waiting(), None);
}

#[test]
fn a_copy_that_is_something_else() {
    let w = World::new();
    w.create(&w.copy(), OTHER);
    let other = fs::read(w.copy()).unwrap();
    // Without its password there is no telling, but it is asked only once.
    let mut a = w.open("a", PW);
    assert!(matches!(a.waiting(), Some(Waiting::Copies(_))));
    let e = a.bring_in(OTHER).unwrap_err().to_string();
    assert!(e.contains("Vault (1).kdbx") && e.contains("different vault"), "{e}");
    assert_eq!((a.waiting(), a.password()), (None, PW));
    a.sync().unwrap();
    drop(a);
    assert_eq!(w.open("a", PW).waiting(), None);
    assert!(fs::read(w.copy()).unwrap() == other, "untouched");

    let mut b = w.open("b", PW);
    b.leave_out().unwrap();
    assert_eq!(b.waiting(), None);
    b.sync().unwrap();
    b.change_password(PW, NEW).unwrap();
    b.sync().unwrap();
    assert_eq!(b.waiting(), None);
    drop(b);
    assert_eq!(w.open("b", NEW).waiting(), None);
    assert!(fs::read(w.copy()).unwrap() == other, "untouched");

    // Only half of it has arrived, or ever will.
    fs::write(w.copy(), &other[..other.len() - 1]).unwrap();
    let mut b = w.open("b", NEW);
    assert!(b.waiting().is_some());
    assert!(b.bring_in(OTHER).unwrap_err().to_string().contains("can't be read"));
    assert_eq!(b.waiting(), None);
    drop(b);
    assert_eq!(w.open("b", NEW).waiting(), None);

    // Not even once
    let mine = w.file();
    w.create(&w.dir.path().join("Other.kdbx"), NEW);
    let same_password = fs::read(w.dir.path().join("Other.kdbx")).unwrap();
    for copy in [&same_password[..], &mine[..mine.len() / 2], b"not a vault"] {
        fs::write(w.copy(), copy).unwrap();
        assert_eq!(w.open("c", NEW).waiting(), None);
        assert!(w.copy().exists());
    }
}

/// The computer where it was changed was restarted, and then the other one saved an older version.
#[test]
fn a_password_change_that_was_undone_while_locked_can_be_put_back() {
    for with_copy in [false, true] {
        let w = World::new();
        let mut a = w.open("a", PW);
        let before = w.file();
        a.change_password(PW, NEW).unwrap();
        drop(a);
        let from_a = w.file();
        w.put(&before);
        let mut b = w.open("b", PW);
        b.add(&note("From B")).unwrap();
        if with_copy {
            fs::write(w.copy(), from_a).unwrap();
        }

        assert!(asks(w.try_open("a", NEW).map(|_| true)));
        let mut a = w.open("a", PW);
        assert_eq!(a.waiting(), Some(Waiting::NewPassword));
        a.add(&note("From A")).unwrap();
        a.bring_in(NEW).unwrap();
        assert_eq!((a.waiting(), a.password()), (None, NEW));
        assert!(w.is_under(NEW) && !w.copy().exists());
        assert_eq!(titles(&a), ["From A", "From B"]);
        assert!(asks(b.sync()));
        b.adopt_password(NEW).unwrap();
        w.settle(&mut [&mut a, &mut b]);
    }
}

/// The same while it is open: only the previous password opens the file.
#[test]
fn asked_for_the_password_before_this_one() {
    let w = World::new();
    let mut a = w.open("a", PW);
    let before = w.file();
    a.change_password(PW, NEW).unwrap();
    drop(a);
    let mut a = w.open("a", NEW);
    w.put(&before);
    w.open("b", PW).add(&note("From B")).unwrap();
    assert!(asks(a.sync()));
    a.adopt_password(PW).unwrap();
    assert_eq!((a.password(), titles(&a)), (NEW, vec!["From B".into()]));
    assert!(w.is_under(NEW));
}

#[test]
fn leaving_out_changes_keeps_them_as_a_backup() {
    let w = World::new();
    let mut a = w.open("a", PW);
    let before = w.file();
    w.open("b", PW).add(&note("Made offline")).unwrap();
    let from_b = w.file();
    w.put(&before);
    a.change_password(PW, NEW).unwrap();
    let mut b = w.open("b", NEW);
    b.leave_out().unwrap();
    assert_eq!(b.waiting(), None);
    let backups = fs::read_dir(b.backups_dir()).unwrap();
    assert!(backups.flatten().any(|f| fs::read(f.path()).unwrap() == from_b));
    drop(b);
    assert_eq!(w.open("b", NEW).waiting(), None);
}

/// Copies from before this app kept track of what is in them
#[test]
fn a_copy_that_nothing_is_known_about_waits_too() {
    let w = World::new();
    let mut a = w.open("a", PW);
    let outline = a.backups_dir().with_file_name("last.json");
    drop(w.open("b", PW));
    assert!(outline.exists());
    drop(a);
    fs::remove_file(&outline).unwrap();
    drop(w.open("a", PW));
    assert!(outline.exists(), "made at the first unlock after an update");
    fs::remove_file(&outline).unwrap();
    w.open("b", PW).change_password(PW, NEW).unwrap();
    a = w.open("a", NEW);
    assert_eq!(a.waiting(), Some(Waiting::Changes));
    a.bring_in(PW).unwrap();
    assert_eq!(a.waiting(), None);
}

/// Someone with the previous password can write to the folder. That must not get them the new one.
#[test]
fn a_recovery_key_under_a_previous_password_is_not_taken_silently() {
    for as_copy in [false, true] {
        let w = World::new();
        let mut a = w.open("a", PW);
        let key = a.new_recovery_key(PW).unwrap();
        let before = w.file();
        a.change_password(PW, NEW).unwrap();
        let from_a = w.file();
        a_second();
        w.put(&before);
        let theirs = w.open("theirs", PW).new_recovery_key(PW).unwrap();
        if as_copy {
            fs::rename(w.vault(), w.copy()).unwrap();
            w.put(&from_a);
        }
        a.sync().unwrap();
        assert!(!w.copy().exists());
        assert_eq!((w.gives(&key).as_deref(), w.gives(&theirs)), (Some(NEW), None));
        w.settle(&mut [&mut a]);
    }
}

/// The same with a password that is typed because the app asks for it, at the lock screen or later. What
/// they changed goes in, but nothing that would let them in again.
#[test]
fn a_previous_password_that_is_typed_gives_no_way_in() {
    for at_lock_screen in [false, true] {
        let w = World::new();
        let mut a = w.open("a", PW);
        let key = a.new_recovery_key(PW).unwrap();
        let before = w.file();
        a.change_password(PW, NEW).unwrap();
        let strong = format!("{:?}", parse(&w.file(), NEW).unwrap().config.kdf_config);
        drop(a);
        a_second();
        if !at_lock_screen {
            a = w.open("a", NEW);
            w.put(&before);
        } else {
            w.put(&before);
            a = w.open("a", PW);
        }
        let mut b = w.open("b", PW);
        b.add(&note("From B")).unwrap();
        let theirs = b.new_recovery_key(PW).unwrap();
        if at_lock_screen {
            a.sync().unwrap();
            assert_eq!(a.waiting(), Some(Waiting::NewPassword));
            a.bring_in(NEW).unwrap();
        } else {
            assert!(asks(a.sync()));
            assert!(!a.adopt_password(PW).unwrap(), "the same recovery key as before");
        }
        assert_eq!((a.password(), titles(&a)), (NEW, vec!["From B".into()]));
        assert_eq!((w.gives(&key).as_deref(), w.gives(&theirs)), (Some(NEW), None));
        let now = format!("{:?}", parse(&w.file(), NEW).unwrap().config.kdf_config);
        assert_eq!(now, strong, "nor passwords that are quick to guess");
        w.settle(&mut [&mut a]);
    }
}

/// Someone with the previous password can also say that it was set last.
#[test]
fn a_previous_password_does_not_come_back_by_its_date() {
    let w = World::new();
    let mut a = w.open("a", PW);
    let before = w.file();
    a.change_password(PW, NEW).unwrap();
    let from_a = w.file();
    a_second();
    let mut db = parse(&before, PW).unwrap();
    db.meta.master_key_changed = Some(keepass::db::Times::now());
    let theirs = save(&db, PW);

    // While the app still knows that password
    w.put(&theirs);
    assert!(asks(a.sync()));
    a.adopt_password(PW).unwrap();
    assert_eq!(a.password(), NEW);
    assert!(w.is_under(NEW));
    w.settle(&mut [&mut a]);
    drop(a);

    // As a conflict copy, which the notice asks the password for
    w.put(&from_a);
    fs::write(w.copy(), &theirs).unwrap();
    let mut a = w.open("a", NEW);
    assert!(matches!(a.waiting(), Some(Waiting::Copies(_))));
    a.bring_in(PW).unwrap();
    assert_eq!((a.waiting(), a.password()), (None, NEW));
    assert!(w.is_under(NEW));
    w.settle(&mut [&mut a]);
}

/// The copy with the newer password comes first, and then the vault file. The notice asks for the password, so
/// it must do what entering it for the vault file does.
#[test]
fn a_newer_password_that_was_entered_for_a_copy() {
    let w = World::new();
    let mut a = w.open("a", PW);
    let mut b = w.open("b", PW);
    let before = w.file();
    a_second();
    b.change_password(PW, NEW).unwrap();
    b.add(&note("Under the new one")).unwrap();
    let from_b = w.file();
    fs::rename(w.vault(), w.copy()).unwrap();
    w.put(&before);
    a.sync().unwrap();
    assert_eq!((a.password(), titles(&a)), (PW, vec![]), "not by itself");
    a.bring_in(NEW).unwrap();
    assert_eq!((a.password(), titles(&a)), (NEW, vec!["Under the new one".into()]));
    assert!(w.is_under(NEW) && !w.is_under(PW), "or whoever has the previous one could read it");
    assert!(!w.copy().exists());
    w.put(&from_b);
    w.settle(&mut [&mut a, &mut b]);
}

/// Someone who only has the previous password can make a copy of the newer file, without being able to read it,
/// and put their own in its place.
#[test]
fn a_copy_of_the_newer_file_does_not_give_it_away() {
    let w = World::new();
    let (mut a, mut b) = (w.open("a", PW), w.open("b", PW));
    let before = w.file();
    a_second();
    a.change_password(PW, NEW).unwrap();
    a.add(&note("Under the new one")).unwrap();
    fs::copy(w.vault(), w.copy()).unwrap();
    a_second();
    forged(&w, &before);
    b.sync().unwrap();
    assert_eq!(b.waiting(), Some(Waiting::Copies(vec!["Vault (1).kdbx".into()])));
    b.bring_in(NEW).unwrap();
    assert_eq!(b.password(), NEW);
    assert!(w.is_under(NEW));
    w.settle(&mut [&mut a, &mut b]);
}

/// It got into a computer that was still using the previous password.
#[test]
fn a_recovery_key_from_before_the_change_does_not_come_along() {
    let w = World::new();
    let mut a = w.open("a", PW);
    let key = a.new_recovery_key(PW).unwrap();
    let mut b = w.open("b", PW);
    let before = w.file();
    a.change_password(PW, NEW).unwrap();
    a_second();
    w.put(&before);
    let theirs = w.open("theirs", PW).new_recovery_key(PW).unwrap();
    b.sync().unwrap();
    a.sync().unwrap();
    assert!(asks(b.sync()));
    assert!(b.adopt_password(NEW).unwrap(), "and that is said");
    assert_eq!((w.gives(&key).as_deref(), w.gives(&theirs)), (Some(NEW), None));

    // One that the owner has just made there does.
    let mut c = w.open("c", NEW);
    let before = w.file();
    a.sync().unwrap();
    a.change_password(NEW, OTHER).unwrap();
    let from_a = w.file();
    a_second();
    w.put(&before);
    let new_key = c.new_recovery_key(NEW).unwrap();
    w.put(&from_a);
    assert!(asks(c.sync()));
    assert!(!c.adopt_password(OTHER).unwrap());
    assert_eq!(w.gives(&new_key).as_deref(), Some(OTHER));
    a.sync().unwrap();
    w.settle(&mut [&mut a, &mut c]);
}

/// Nor can they delete anything for good, or make the new password quicker to guess.
#[test]
fn what_is_taken_in_silently_deletes_nothing_for_good() {
    for as_copy in [false, true] {
        let w = World::new();
        let mut a = w.open("a", PW);
        let id = a.add(&note("Bank")).unwrap();
        let mut b = w.open("b", PW);
        let before = w.file();
        a.change_password(PW, NEW).unwrap();
        let from_a = w.file();
        let kdf = |file: &[u8]| format!("{:?}", parse(file, NEW).unwrap().config.kdf_config);
        w.put(&before);
        b.delete(&id).unwrap();
        b.purge(&id).unwrap();
        if as_copy {
            fs::rename(w.vault(), w.copy()).unwrap();
            w.put(&from_a);
        }
        a.sync().unwrap();
        assert_eq!(titles(&a), ["Bank"]);
        assert_eq!(kdf(&w.file()), kdf(&from_a));

        // If it was the owner, that computer does it again.
        assert!(asks(b.sync()));
        b.adopt_password(NEW).unwrap();
        a.sync().unwrap();
        assert!(titles(&a).is_empty());
        w.settle(&mut [&mut a, &mut b]);
    }
}

#[test]
fn a_damaged_file_does_not_hold_up_the_others() {
    let w = World::new();
    let mut a = w.open("a", PW);
    let before = w.file();
    w.open("b", PW).add(&note("Made offline")).unwrap();
    w.put(&before);
    a.change_password(PW, NEW).unwrap();
    let b = w.open("b", NEW);
    let waiting = b.backups_dir().with_file_name("waiting");
    drop(b);
    for name in ["0.kdbx", "zz.kdbx"] {
        fs::write(waiting.join(name), b"damaged").unwrap();
    }
    let mut b = w.open("b", NEW);
    b.bring_in(PW).unwrap();
    assert_eq!((b.waiting(), titles(&b)), (None, vec!["Made offline".into()]));
}

/// KeePassXC leaves out when custom types and the recovery key were changed.
#[test]
fn a_password_change_in_keepassxc_asks_nothing() {
    let w = World::new();
    let mut a = w.open("a", PW);
    a.add(&note("One")).unwrap();
    a.new_recovery_key(PW).unwrap();
    a.save_type(None, &router()).unwrap();
    drop(a);
    let mut c = match Command::new("keepassxc-cli")
        .args(["db-edit", "-q", "--set-password"])
        .arg(w.vault())
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return eprintln!("skipped: keepassxc-cli is not installed"),
    };
    c.stdin.take().unwrap().write_all(format!("{PW}\n{NEW}\n{NEW}\n").as_bytes()).unwrap();
    assert!(c.wait().unwrap().success());
    let a = w.open("a", NEW);
    assert_eq!((a.waiting(), titles(&a)), (None, vec!["One".into()]));
}

/// The same after a restart, when all that still knows the previous password is the backups.
#[test]
fn a_previous_password_is_recognised_after_a_restart() {
    let w = World::new();
    let mut a = w.open("a", PW);
    let before = w.file();
    a.change_password(PW, NEW).unwrap();
    drop(a);
    let mut a = w.open("a", NEW);
    a_second();
    w.put(&before);
    let theirs = w.open("theirs", PW).new_recovery_key(PW).unwrap();
    let mut db = parse(&w.file(), PW).unwrap();
    db.meta.master_key_changed = Some(keepass::db::Times::now());
    w.put(&save(&db, PW));
    assert!(asks(a.sync()));
    a.adopt_password(PW).unwrap();
    assert_eq!((a.password(), w.gives(&theirs)), (NEW, None));
    assert!(w.is_under(NEW));
    w.settle(&mut [&mut a]);
}

/// Someone with the previous password changed the file before this computer heard of the new one. So what
/// they did is in this computer's own copy.
#[test]
fn a_waiting_copy_gives_no_way_in_either() {
    for says_it_is_newer in [false, true] {
        let w = World::new();
        let key = w.open("a", PW).new_recovery_key(PW).unwrap();
        let mut b = w.open("b", PW);
        let before = w.file();
        b.change_password(PW, NEW).unwrap();
        let from_b = w.file();
        a_second();
        w.put(&before);
        let theirs = w.open("theirs", PW).new_recovery_key(PW).unwrap();
        if says_it_is_newer {
            let mut db = parse(&w.file(), PW).unwrap();
            db.meta.master_key_changed = Some(keepass::db::Times::now());
            w.put(&save(&db, PW));
        }
        w.open("a", PW).add(&note("From A")).unwrap();
        w.put(&from_b);
        let mut a = w.open("a", NEW);
        assert!(!a.bring_in(PW).unwrap(), "the same recovery key as before");
        assert_eq!((a.password(), titles(&a)), (NEW, vec!["From A".into()]));
        assert_eq!((w.gives(&key).as_deref(), w.gives(&theirs)), (Some(NEW), None));
        w.settle(&mut [&mut a, &mut b]);
    }
}

#[test]
fn the_first_recovery_key_comes_along_without_a_warning() {
    let w = World::new();
    let mut a = w.open("a", PW);
    let before = w.file();
    let mut b = w.open("b", PW);
    let key = b.new_recovery_key(PW).unwrap();
    drop(b);
    drop(w.open("b", PW));
    w.put(&before);
    a.change_password(PW, NEW).unwrap();
    let mut b = w.open("b", NEW);
    assert!(!b.bring_in(PW).unwrap(), "there was none that could stop working");
    assert_eq!(w.gives(&key).as_deref(), Some(NEW));
}

#[test]
fn an_older_save_does_not_choose_the_recycle_bin() {
    let w = World::new();
    let mut a = w.open("a", PW);
    let id = a.add(&note("Bank")).unwrap();
    let before = w.file();
    a.change_password(PW, NEW).unwrap();
    let mut db = parse(&before, PW).unwrap();
    db.meta.recyclebin_uuid = Some(db.root().id().uuid());
    db.meta.recyclebin_changed = Some(keepass::db::Times::now() + chrono::Duration::hours(2));
    w.put(&save(&db, PW));
    a.sync().unwrap();
    assert_eq!(titles(&a), ["Bank"]);
    a.delete(&id).unwrap();
    assert!(titles(&a).is_empty());
}

/// The ordinary case, on a computer with many backups. Each takes as long as unlocking.
#[test]
fn a_new_password_does_not_try_all_backups() {
    let w = World { dir: tempfile::tempdir().unwrap() };
    let mut a = Store::create(&w.device("a"), &w.vault(), PW).unwrap(); // with the usual key derivation
    a.add(&note("From A")).unwrap();
    for day in 1..=25 {
        let name = format!("2026-01-{day:02}_100000000.kdbx");
        fs::write(a.backups_dir().join(name), w.file()).unwrap();
    }
    let mut b = w.open("b", PW);
    let start = Instant::now();
    drop(w.open("c", PW));
    let unlock = start.elapsed();
    // The second time nothing has been saved since the first.
    for (old, new) in [(PW, NEW), (NEW, OTHER)] {
        b.change_password(old, new).unwrap();
        assert!(asks(a.sync()));
        let start = Instant::now();
        a.adopt_password(new).unwrap();
        assert_eq!(a.password(), new);
        let took = start.elapsed();
        assert!(took < unlock * 8, "{took:?}, and unlocking takes {unlock:?}");
    }
}

/// Someone who has PW puts this in the place of the vault file.
fn forged(w: &World, from: &[u8]) -> (Vec<u8>, String) {
    let elsewhere = World { dir: tempfile::tempdir().unwrap() };
    elsewhere.put(from);
    let key = elsewhere.open("theirs", PW).new_recovery_key(PW).unwrap().to_string();
    let mut db = parse(&elsewhere.file(), PW).unwrap();
    db.meta.master_key_changed = Some(keepass::db::Times::now());
    let file = save(&db, PW);
    w.put(&file);
    (file, key)
}

/// However it was replaced, and whatever happened since
#[test]
fn a_previous_password_is_still_recognised_later() {
    for how in ["changed here", "entered while open", "entered at the lock screen"] {
        println!("{how}");
        let w = World::new();
        let ago = |days| Some(keepass::db::Times::now() - chrono::Duration::days(days));
        let mut db = parse(&w.file(), PW).unwrap();
        db.meta.master_key_changed = ago(3);
        w.put(&save(&db, PW));
        let mut a = w.open("a", PW);
        a.add(&note("Before")).unwrap();
        let before = w.file();
        match how {
            "changed here" => a.change_password(PW, NEW).unwrap(),
            _ => {
                if how == "entered at the lock screen" {
                    drop(a);
                    a = w.open("elsewhere", PW);
                }
                // Yesterday, and this computer only hears of it now.
                w.open("b", PW).change_password(PW, NEW).unwrap();
                let mut db = parse(&w.file(), NEW).unwrap();
                db.meta.master_key_changed = ago(1);
                w.put(&save(&db, NEW));
                if how == "entered while open" {
                    assert!(asks(a.sync()));
                    a.adopt_password(NEW).unwrap();
                } else {
                    a = w.open("a", NEW);
                }
            }
        }
        // There have been many saves since.
        for n in 10..40 {
            fs::write(a.backups_dir().join(format!("2099-01-01_0000000{n}.kdbx")), "x").unwrap();
        }
        a.add(&note("Later")).unwrap();
        drop(a);
        let mut a = w.open("a", NEW);
        a_second();
        let (_, theirs) = forged(&w, &before);
        assert!(asks(a.sync()));
        a.adopt_password(PW).unwrap();
        assert_eq!((a.password(), w.gives(&theirs)), (NEW, None));
        assert_eq!(titles(&a), ["Before", "Later"]);
        w.settle(&mut [&mut a]);
    }
}

/// Someone who only has the previous password can't know what was saved since.
#[test]
fn a_password_that_was_really_changed_back() {
    for restarted in [false, true] {
        let w = World::new();
        let mut a = w.open("a", PW);
        let before = w.file();
        a.change_password(PW, NEW).unwrap();
        a_second();
        a.add(&note("Since then")).unwrap();
        if restarted {
            drop(a);
            a = w.open("a", NEW);
        }

        // They may have seen when it was, and guessed what is in it, but its id is random.
        let mut db = parse(&before, PW).unwrap();
        let ours = parse(&w.file(), NEW).unwrap();
        let real = ours.iter_all_entries().next().unwrap();
        let mut root = db.root_mut();
        let mut guess = root.add_entry();
        guess.fields = real.fields.clone();
        guess.times = real.times.clone();
        let (_, theirs) = forged(&w, &save(&db, PW));
        assert!(asks(a.sync()));
        a.adopt_password(PW).unwrap();
        assert_eq!((a.password(), w.gives(&theirs)), (NEW, None));

        let mut b = w.open("b", NEW);
        a_second();
        b.change_password(NEW, PW).unwrap();
        let key = b.new_recovery_key(PW).unwrap();
        b.add(&note("From B")).unwrap();
        assert!(asks(a.sync()), "though it was used here before");
        a.adopt_password(PW).unwrap();
        assert_eq!((a.password(), w.gives(&key).as_deref()), (PW, Some(PW)));
        w.settle(&mut [&mut a, &mut b]);
    }
}

fn login(password: &str) -> EntryInput {
    let password = FieldInput {
        key: "Password".into(),
        label: "Password".into(),
        value: password.into(),
        secret: true,
        multiline: false,
        in_list: false,
        computed: false,
    };
    EntryInput { kind: "login".into(), title: "Bank".into(), tags: vec![], fields: vec![password] }
}

/// The owner is asked, and types the previous password.
fn is_held(w: &World, a: &mut Store, theirs: &str) {
    assert!(asks(a.sync()));
    a.adopt_password(PW).unwrap();
    assert_eq!((a.password(), w.gives(theirs)), (NEW, None));
    assert!(w.is_under(NEW));
}

/// Another computer saved something under the previous password after the change. Someone who has that
/// password knows what it was.
#[test]
fn what_came_in_under_the_previous_password_proves_nothing() {
    for (restarted, copy) in [(false, false), (false, true), (true, false), (true, true)] {
        println!("restarted {restarted}, conflict copy {copy}");
        let w = World::new();
        let (mut a, mut b) = (w.open("a", PW), w.open("b", PW));
        let before = w.file();
        a.change_password(PW, NEW).unwrap();
        let from_a = w.file();
        a_second();
        w.put(&before);
        b.add(&note("From B")).unwrap();
        let from_b = w.file();
        if copy {
            w.put(&from_a);
            fs::write(w.copy(), &from_b).unwrap();
        }
        a.sync().unwrap();
        assert_eq!(titles(&a), ["From B"]);
        if restarted {
            drop(a);
            a = w.open("a", NEW);
        }
        a_second();
        let (_, theirs) = forged(&w, &from_b);
        is_held(&w, &mut a, &theirs);
    }
}

/// Nor does anything that was in the vault before, though it was saved again since.
#[test]
fn what_was_known_before_the_change_proves_nothing() {
    for how in ["restore a backup", "go back to a version", "undelete", "a clock that is ahead"] {
        println!("{how}");
        let w = World::new();
        let mut a = w.open("a", PW);
        let id = a.add(&login("one")).unwrap();
        let entry = EntryId::from_uuid(uuid::Uuid::parse_str(&id).unwrap());
        let then = w.file();
        a_second();
        a.update(&id, &login("two")).unwrap();
        if how == "undelete" {
            a.delete(&id).unwrap();
        }
        if how == "a clock that is ahead" {
            let mut db = parse(&w.file(), PW).unwrap();
            db.entry_mut(entry).unwrap().times.last_modification =
                Some(keepass::db::Times::now() + chrono::Duration::minutes(10));
            w.put(&save(&db, PW));
            a.sync().unwrap();
        }
        let before = w.file();
        a_second();
        a.change_password(PW, NEW).unwrap();
        a_second();
        match how {
            "restore a backup" => {
                let is_it = |name: &String| fs::read(a.backups_dir().join(name)).unwrap() == then;
                let name = a.backups().into_iter().map(|b| b.name).find(is_it).unwrap();
                a.restore_backup(&name, Some(PW)).unwrap();
            }
            "go back to a version" => {
                let version = a.history(&id, false).unwrap()[0].version.unwrap();
                a.restore_version(&id, version).unwrap();
            }
            "undelete" => a.undelete(&id).unwrap(),
            _ => {}
        }
        let saved = keepass::db::Times::now(); // as the folder shows
        a_second();
        let mut db = parse(&before, PW).unwrap();
        let mut e = db.entry_mut(entry).unwrap();
        let mut versions = e.history.as_ref().map_or(vec![], |h| h.get_entries().clone());
        versions.push((*e).clone());
        let mut all = keepass::db::History::default();
        for mut v in versions {
            v.history = None;
            all.add_entry(v.clone());
            for s in -2..=2 {
                v.times.last_modification = Some(saved + chrono::Duration::seconds(s));
                all.add_entry(v.clone());
            }
        }
        e.history = Some(all);
        let later = Some(saved + chrono::Duration::seconds(9));
        (e.times.last_modification, e.times.location_changed) = (later, later);
        let (_, theirs) = forged(&w, &save(&db, PW));
        is_held(&w, &mut a, &theirs);
    }
}

/// At the lock screen the previous password opens the file, or nobody could get in after a real change back.
/// But the file doesn't get to say that it is the latest one.
#[test]
fn a_previous_password_at_the_lock_screen_can_be_undone() {
    for locked_again in [false, true] {
        let w = World::new();
        let mut a = w.open("a", PW);
        let before = w.file();
        a.change_password(PW, NEW).unwrap();
        a.add(&note("Since then")).unwrap();
        drop(a);
        a_second();
        let (_, theirs) = forged(&w, &before);
        assert!(asks(w.try_open("a", NEW).map(|_| true)));
        let mut a = w.open("a", PW);
        if locked_again {
            a.add(&note("Later")).unwrap();
            drop(a);
            a = w.open("a", PW);
        }
        assert_eq!(a.waiting(), Some(Waiting::NewPassword));
        a.bring_in(NEW).unwrap();
        assert_eq!((a.waiting(), a.password(), w.gives(&theirs)), (None, NEW, None));
        assert!(w.is_under(NEW) && titles(&a).contains(&"Since then".into()));
        w.settle(&mut [&mut a]);
    }
}

/// The same after a real change back, which is what the owner is told to do.
#[test]
fn a_password_that_was_changed_back_elsewhere_can_be_used_at_the_lock_screen() {
    for provable in [false, true] {
        let w = World::new();
        let mut a = w.open("a", PW);
        a.change_password(PW, NEW).unwrap();
        if provable {
            a.add(&note("Since then")).unwrap();
        }
        let mut b = w.open("b", NEW);
        b.change_password(NEW, PW).unwrap();
        let key = b.new_recovery_key(PW).unwrap();
        assert!(asks(a.sync()));
        if !provable {
            a.adopt_password(PW).unwrap();
            assert_eq!(a.password(), NEW);
            b.sync().unwrap();
            assert!(asks(a.sync()));
        }
        drop(a);
        let mut a = w.open("a", PW);
        assert_eq!(a.waiting(), (!provable).then_some(Waiting::NewPassword));
        a.leave_out().unwrap();
        a.add(&note("From A")).unwrap();
        w.settle(&mut [&mut b, &mut a]);
        assert_eq!((a.password(), b.password()), (PW, PW));
        assert_eq!(w.gives(&key).as_deref(), Some(PW));
        drop(a);
        assert_eq!(w.open("a", PW).waiting(), None, "only asked once");
    }
}

/// This computer hasn't heard of the change when someone with the previous password says that it is a newer one.
#[test]
fn a_file_under_the_same_password_does_not_make_that_newer() {
    for restarted in [false, true] {
        let w = World::new();
        let mut a = w.open("a", PW);
        let before = w.file();
        a_second();
        w.open("b", PW).change_password(PW, NEW).unwrap();
        let from_b = w.file();
        a_second();
        let (_, theirs) = forged(&w, &before);
        a.sync().unwrap();
        if restarted {
            drop(a);
            a = w.open("a", PW);
        }
        w.put(&from_b);
        assert!(asks(a.sync()));
        a.adopt_password(NEW).unwrap();
        assert_eq!((a.password(), w.gives(&theirs)), (NEW, None));
        w.settle(&mut [&mut a]);
    }
}

/// The same when it is this computer's own change back that is waiting.
#[test]
fn a_password_that_was_changed_back_here() {
    let w = World::new();
    let mut a = w.open("a", PW);
    a.change_password(PW, NEW).unwrap();
    let older = w.file();
    a_second();
    a.change_password(NEW, PW).unwrap();
    a_second();
    a.add(&note("Since then")).unwrap();
    drop(a);
    w.put(&older);
    let mut a = w.open("a", NEW);
    assert_eq!(a.waiting(), Some(Waiting::NewPassword));
    a.bring_in(PW).unwrap();
    assert_eq!((a.password(), titles(&a)), (PW, vec!["Since then".into()]));
    w.settle(&mut [&mut a]);
}

/// The drive wasn't there. That must not make a computer forget which password was set last.
#[test]
fn a_password_change_that_failed_changes_nothing() {
    let w = World::new();
    let mut a = w.open("a", PW);
    let before = w.file();
    a_second();
    a.change_password(PW, NEW).unwrap();
    a.add(&note("From A")).unwrap();
    fs::remove_file(w.vault()).unwrap();
    assert!(a.change_password(NEW, OTHER).is_err());
    drop(a);
    w.put(&before);
    let mut a = w.open("a", PW);
    assert_eq!(a.waiting(), Some(Waiting::NewPassword));
    a.bring_in(NEW).unwrap();
    assert_eq!((a.password(), titles(&a)), (NEW, vec!["From A".into()]));
}

/// The app checks its own settings for Windows Hello with a code that only someone with the open vault can
/// make: from the id of the vault, which is in the encrypted part. So that must not be anywhere else.
#[test]
fn the_id_of_the_vault_is_only_inside_it() {
    fn files(dir: &Path, all: &mut Vec<PathBuf>) {
        for f in fs::read_dir(dir).unwrap().map(|f| f.unwrap().path()) {
            if f.is_dir() {
                files(&f, all);
            } else {
                all.push(f);
            }
        }
    }
    let w = World::new();
    let mut a = w.open("a", PW);
    let before = w.file();
    a.new_recovery_key(PW).unwrap();
    let code = a.code("test", b"message");
    a.add(&note("Made offline")).unwrap();
    drop(a);
    // So that there is something waiting as well
    w.put(&before);
    w.open("b", PW).change_password(PW, NEW).unwrap();
    let a = w.open("a", NEW);
    assert_eq!(a.waiting(), Some(Waiting::Changes));

    assert_eq!(a.code("test", b"message"), code, "stays the same");
    assert_ne!(a.code("other", b"message"), code);
    assert_ne!(a.code("test", b"Message"), code);
    assert_ne!(a.code("tes", b"tmessage"), code);

    let id = parse(&w.file(), NEW).unwrap().root().id().uuid();
    let forms = [
        id.as_bytes().to_vec(),
        id.hyphenated().to_string().into_bytes(),
        id.simple().to_string().into_bytes(),
        id.as_u128().to_string().into_bytes(),
    ];
    let mut all = Vec::new();
    files(w.dir.path(), &mut all);
    assert!(all.iter().any(|f| f.ends_with("last.json")) && all.len() > 6, "{all:?}");
    for file in all {
        let text = fs::read(&file).unwrap().to_ascii_lowercase();
        let lower = |form: &Vec<u8>| form.to_ascii_lowercase();
        let is_in = forms.iter().map(lower).any(|f| text.windows(f.len()).any(|w| w == f));
        assert!(!is_in, "{file:?}");
    }
}

/// The password was changed, and nothing was added since. So the earlier file has everything but the password.
#[test]
fn an_earlier_password_is_pointed_out_until_that_is_answered() {
    for again in ["unlocked", "delivered"] {
        println!("{again} again");
        let w = World::new();
        let mut a = w.open("a", PW);
        a.add(&note("Before")).unwrap();
        let before = w.file();
        a_second();
        a.change_password(PW, NEW).unwrap();
        drop(a);
        a_second();
        let (_, theirs) = forged(&w, &before);
        assert!(asks(w.try_open("a", NEW).map(|_| true)));
        let mut a = w.open("a", PW);
        assert_eq!(a.waiting(), Some(Waiting::NewPassword));
        if again == "unlocked" {
            drop(a);
            a = w.open("a", PW);
        } else {
            forged(&w, &before);
            a.sync().unwrap();
        }
        assert_eq!(a.waiting(), Some(Waiting::NewPassword));
        a.bring_in(NEW).unwrap();
        assert_eq!((a.password(), a.waiting(), w.gives(&theirs)), (NEW, None, None));
        w.settle(&mut [&mut a]);
    }
}

/// Up to 0.3.0 the app kept no list next to its copy. The password was changed on another computer, and this one
/// was updated in the meantime.
#[test]
fn a_replaced_password_with_an_unknown_date() {
    let w = World::new();
    let a = w.open("a", PW);
    let list = a.backups_dir().with_file_name("last.json");
    drop(a);
    let before = w.file();
    a_second();
    w.open("b", PW).change_password(PW, NEW).unwrap();
    fs::remove_file(list).unwrap();
    let mut a = w.open("a", NEW);
    a.add(&note("Since then")).unwrap();
    a.leave_out().unwrap();
    a_second();
    let (_, theirs) = forged(&w, &before);
    is_held(&w, &mut a, &theirs);
    w.settle(&mut [&mut a]);
}

/// Nor does a date that is far ahead go over to the next password. Two computers would disagree for ever.
#[test]
fn a_date_that_is_ahead_stays_with_its_password() {
    let w = World::new();
    let (mut a, mut b) = (w.open("a", PW), w.open("b", PW));
    let before = w.file();
    a_second();
    b.change_password(PW, NEW).unwrap();
    let from_b = w.file();
    let mut db = parse(&before, PW).unwrap();
    db.meta.master_key_changed = Some(keepass::db::Times::now() + chrono::Duration::days(1000));
    w.put(&save(&db, PW));
    a.sync().unwrap();
    w.put(&from_b);
    assert!(asks(a.sync()));
    a.adopt_password(NEW).unwrap();

    // It is changed once more before B has what A saved.
    w.put(&from_b);
    a_second();
    b.sync().unwrap();
    b.change_password(NEW, OTHER).unwrap();
    assert!(asks(a.sync()));
    a.adopt_password(OTHER).unwrap();
    assert_eq!((a.password(), b.password()), (OTHER, OTHER));
    w.settle(&mut [&mut a, &mut b]);
}

/// The first file that this computer ever had said that it was from years ahead. So it takes the newer password
/// for an earlier one, until the owner chooses to stay with that.
#[test]
fn staying_with_a_password_settles_which_one_is_newer() {
    let w = World::new();
    let mut b = w.open("b", PW);
    let mut db = parse(&w.file(), PW).unwrap();
    a_second();
    b.change_password(PW, NEW).unwrap();
    let from_b = w.file();
    db.meta.master_key_changed = Some(keepass::db::Times::now() + chrono::Duration::days(1000));
    let ahead = save(&db, PW);
    w.put(&ahead);
    drop(w.open("a", PW));
    w.put(&from_b);
    let mut a = w.open("a", NEW);
    assert_eq!(a.waiting(), Some(Waiting::NewPassword));
    a.leave_out().unwrap();
    for as_copy in [true, false] {
        if as_copy {
            fs::write(w.copy(), &ahead).unwrap();
            a.sync().unwrap();
            a.bring_in(PW).unwrap();
        } else {
            w.put(&ahead);
            assert!(asks(a.sync()));
            a.adopt_password(PW).unwrap();
        }
        assert_eq!((a.password(), w.is_under(NEW)), (NEW, true));
    }
    w.settle(&mut [&mut a, &mut b]);
}

/// What this computer has noted about its own copy of the vault
fn noted(s: &Store) -> PathBuf {
    s.backups_dir().with_file_name("last.json")
}

/// Version 0.3.0 was used on this computer for a while. It keeps the copy, but not what is noted next to it.
#[test]
fn a_password_that_was_changed_in_an_older_version_here() {
    for copy in [false, true] {
        println!("conflict copy {copy}");
        let w = World::new();
        let mut a = w.open("a", PW);
        a.add(&note("Before")).unwrap();
        let older = w.file();
        let list = noted(&a);
        let before = fs::read(&list).unwrap();
        a_second();
        a.change_password(PW, NEW).unwrap();
        a.add(&note("After")).unwrap();
        drop(a);
        fs::write(&list, before).unwrap();

        let mut a = w.open("a", NEW);
        assert_eq!(a.waiting(), None);
        // Another computer saves something without having the change yet.
        let current = w.file();
        w.put(&older);
        w.open("b", PW).add(&note("From B")).unwrap();
        if copy {
            fs::rename(w.vault(), w.copy()).unwrap();
            w.put(&current);
            a.sync().unwrap();
            a.bring_in(PW).unwrap();
        } else {
            assert!(asks(a.sync()));
            a.adopt_password(PW).unwrap();
        }
        assert_eq!((a.password(), w.is_under(NEW)), (NEW, true), "it is the later one");
        assert_eq!(titles(&a), ["After", "Before", "From B"]);
        w.settle(&mut [&mut a]);
    }
}

/// The app stopped after its copy was written and before what is noted about that. It must not look like the above.
#[test]
fn a_save_that_stopped_before_it_was_noted() {
    for (reached_the_file, changed_back) in
        [(false, false), (false, true), (true, false), (true, true)]
    {
        println!("in the vault file {reached_the_file}, changed back {changed_back}");
        let w = World::new();
        let mut a = w.open("a", PW);
        let first = w.file();
        a_second();
        a.change_password(PW, NEW).unwrap();
        a.add(&note("One")).unwrap();
        let (list, file) = (noted(&a), w.file());
        let before = fs::read(&list).unwrap();
        a.add(&note("Two")).unwrap();
        drop(a);
        fs::write(&list, before).unwrap();
        if !reached_the_file {
            w.put(&file);
        }

        let mut a = w.open("a", NEW);
        assert_eq!((a.waiting(), titles(&a)), (None, vec!["One".into(), "Two".into()]));
        a_second();
        if changed_back {
            w.open("b", NEW).change_password(NEW, PW).unwrap();
            assert!(asks(a.sync()));
            a.adopt_password(PW).unwrap();
            assert_eq!(a.password(), PW, "it was really changed back");
        } else {
            let (_, theirs) = forged(&w, &first);
            is_held(&w, &mut a, &theirs);
        }
        assert_eq!(a.waiting(), None);
        w.settle(&mut [&mut a]);
    }
}

/// The same with the password change itself
#[test]
fn a_password_change_that_stopped_before_it_was_noted() {
    let w = World::new();
    let mut a = w.open("a", PW);
    let (first, list) = (w.file(), noted(&a));
    a_second();
    a.change_password(PW, NEW).unwrap();
    let mut old: serde_json::Value = serde_json::from_slice(&fs::read(&list).unwrap()).unwrap();
    old["is_replaced"] = true.into();
    old["file"] = "of the copy before".into();
    old["password_changed"] = "2020-01-01T00:00:00".into();
    drop(a);
    fs::write(&list, old.to_string()).unwrap();
    let mut a = w.open("a", NEW);
    assert_eq!(a.waiting(), None);
    a_second();
    let (_, theirs) = forged(&w, &first);
    is_held(&w, &mut a, &theirs);
    w.settle(&mut [&mut a]);
}

#[test]
fn nothing_is_noted_from_an_earlier_vault_with_the_same_name() {
    let w = World::new();
    let mut a = w.open("a", PW);
    let list = noted(&a);
    a.change_password(PW, NEW).unwrap();
    a.new_recovery_key(NEW).unwrap();
    a.add(&note("One")).unwrap();
    let read = |path: &PathBuf| -> serde_json::Value {
        serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
    };
    let before = read(&list);
    assert!(before["replaced"][0].is_array() && before["added"].is_string());
    assert!(before["made_key"].is_string());
    drop(a);
    fs::remove_file(w.vault()).unwrap();
    a_second();
    let a = Store::create(&w.device("a"), &w.vault(), PW).unwrap();
    let now = read(&noted(&a));
    assert_eq!(now["replaced"], serde_json::json!([]));
    assert!(now["added"].is_null() && now["made_key"].is_null());
    let set = |v: &serde_json::Value| v["password_changed"].as_str().unwrap().to_string();
    assert!(set(&now) > set(&before), "{} and {}", set(&now), set(&before));
}

/// The notice about a conflict copy is answered after the copy went away.
#[test]
fn a_copy_that_is_gone_when_its_password_is_entered() {
    let w = World::new();
    let before = w.file();
    a_second();
    let mut b = w.open("b", PW);
    b.change_password(PW, NEW).unwrap();
    b.add(&note("From B")).unwrap();
    let from_b = w.file();
    w.put(&before);
    let second = w.vault().with_file_name("Vault (2).kdbx");
    for others in [false, true] {
        let mut a = w.open("a", PW);
        fs::write(w.copy(), &from_b).unwrap();
        if others {
            fs::write(&second, &from_b).unwrap();
        }
        a.sync().unwrap();
        fs::remove_file(w.copy()).unwrap();
        let e = a.bring_in(NEW).unwrap_err().to_string();
        assert_eq!(e, "“Vault (1).kdbx” is no longer there, or can't be read now.");
        assert_eq!(a.waiting(), None);
        assert_eq!(a.password(), if others { NEW } else { PW }, "the other one is brought in");
        let e = a.bring_in(NEW).unwrap_err().to_string();
        assert_eq!(e, "Nothing is waiting for a password any more.", "a sync found out before");
    }
}
