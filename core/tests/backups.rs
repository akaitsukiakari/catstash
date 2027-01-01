//! Going back to a backup: the entries become what they were, on every computer, and nothing is lost.

use std::{
    fs,
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
    time::Duration,
};

use keepass::{config::KdfConfig, db::EntryId, Database, DatabaseKey};
use tempfile::TempDir;
use vault_core::{EntryInput, FieldInput, Store, StoreError, TemplateField, TypeInput};

const PW: &str = "correct horse battery";
const NEW: &str = "a brand new password";

struct World {
    dir: TempDir,
}

impl World {
    /// With an empty vault that is quick to save
    fn new() -> Self {
        let w = World { dir: tempfile::tempdir().unwrap() };
        drop(Store::create(&w.device("new"), &w.vault(), PW).unwrap());
        w.change(PW, |db| db.config.kdf_config = KdfConfig::Aes { rounds: 1 });
        w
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
    fn open(&self, device: &str, password: &str) -> Store {
        Store::open(&self.device(device), &self.vault(), password).unwrap()
    }
    fn gives(&self, key: &str) -> Option<String> {
        Store::recover_password(&self.vault(), key).ok().map(|p| p.to_string())
    }
    /// Change the file in another app.
    fn change(&self, password: &str, f: impl FnOnce(&mut Database)) {
        let key = || DatabaseKey::new().with_password(password);
        let mut db = Database::parse(&self.file(), key()).unwrap();
        f(&mut db);
        let mut out = Vec::new();
        db.save(&mut out, key()).unwrap();
        self.put(&out);
    }
    /// All computers have `want`, and nobody has anything more to write.
    fn settle(&self, stores: &mut [&mut Store], want: &[&str]) {
        for s in stores.iter_mut() {
            s.sync().unwrap();
            assert_eq!(view(s), want);
        }
        let settled = self.file();
        for s in stores.iter_mut().rev() {
            s.sync().unwrap();
        }
        assert_eq!(view(&self.open("fresh", stores[0].password())), want);
        assert!(self.file() == settled, "computers must not keep rewriting the file");
    }
}

fn login(title: &str, password: &str) -> EntryInput {
    let password = FieldInput {
        key: "Password".into(),
        label: "Password".into(),
        value: password.into(),
        secret: true,
        multiline: false,
        in_list: false,
        computed: false,
    };
    EntryInput { kind: "login".into(), title: title.into(), tags: vec![], fields: vec![password] }
}

fn router(name: &str) -> TypeInput {
    let pin = TemplateField {
        key: String::new(),
        label: "PIN".into(),
        secret: true,
        multiline: false,
        in_list: false,
        computed: false,
        value: String::new(),
    };
    TypeInput { name: name.into(), fields: vec![pin] }
}

/// "title: password; those of earlier versions", with a slash after the title if it is in the trash
fn view(s: &Store) -> Vec<String> {
    let password = |id: &str, version| s.value(id, "Password", version).unwrap().to_string();
    let show = |e: vault_core::Summary| {
        let earlier: Vec<String> =
            s.history(&e.id, false).unwrap().iter().map(|v| password(&e.id, v.version)).collect();
        let slash = if e.deleted { "/" } else { "" };
        format!("{}{slash}: {}; {}", e.title, password(&e.id, None), earlier.join(", "))
    };
    s.list().into_iter().map(show).collect()
}

fn id(s: &Store, title: &str) -> String {
    s.list().into_iter().find(|e| e.title == title).unwrap().id
}

fn types(s: &Store) -> Vec<String> {
    s.templates().into_iter().filter(|t| t.custom).map(|t| t.name).collect()
}

/// The backup with this content
fn backup(s: &Store, content: &[u8]) -> String {
    let same = |name: &String| fs::read(s.backups_dir().join(name)).unwrap() == content;
    s.backups().into_iter().map(|b| b.name).find(same).expect("there is one")
}

fn a_second() {
    std::thread::sleep(Duration::from_millis(1100));
}

const THEN: [&str; 6] =
    ["Edited: old; ", "Purged: p; ", "Restored/: r; ", "Same: s; ", "Trashed: t; ", "Twice/: w; "];

/// A vault with the entries of `THEN`, which are then changed in every way. Returns what the file was.
fn change_everything(w: &World, a: &mut Store) -> Vec<u8> {
    for e in ["Edited: old", "Purged: p", "Restored: r", "Same: s", "Trashed: t", "Twice: w"] {
        let (title, password) = e.split_once(": ").unwrap();
        a.add(&login(title, password)).unwrap();
    }
    a.delete(&id(a, "Restored")).unwrap();
    a.delete(&id(a, "Twice")).unwrap();
    for name in ["Deleted", "Changed"] {
        a.save_type(None, &router(name)).unwrap();
    }
    let then = w.file();
    a.update(&id(a, "Edited"), &login("Edited", "newer")).unwrap();
    a.update(&id(a, "Edited"), &login("Edited", "newest")).unwrap();
    for title in ["Purged", "Trashed"] {
        a.delete(&id(a, title)).unwrap();
    }
    for title in ["Purged", "Twice"] {
        a.purge(&id(a, title)).unwrap();
    }
    a.undelete(&id(a, "Restored")).unwrap();
    a.add(&login("Added", "a")).unwrap();
    let kind =
        |a: &Store, name: &str| a.templates().into_iter().find(|t| t.name == name).unwrap().kind;
    a.delete_type(&kind(a, "Deleted")).unwrap();
    a.save_type(Some(&kind(a, "Changed")), &router("Changed since")).unwrap();
    a.save_type(None, &router("New")).unwrap();
    then
}

#[test]
fn everything_becomes_what_it_was_on_every_computer() {
    let w = World::new();
    let mut a = w.open("a", PW);
    let key = a.new_recovery_key(PW).unwrap();
    let mut c = w.open("c", PW);
    let then = change_everything(&w, &mut a);
    let mut b = w.open("b", PW);
    let now = w.file();
    let before = view(&a);

    assert!(a.restore_backup(&backup(&a, &then), None).unwrap());
    let mut want = THEN.to_vec();
    want[0] = "Edited: old; newest, newer, old";
    want.insert(0, "Added/: a; ");
    w.settle(&mut [&mut a, &mut b, &mut c], &want);
    assert_eq!(types(&a), ["Changed since", "Deleted", "New"]);
    assert_eq!(types(&b), types(&a));
    assert_eq!((a.password(), w.gives(&key).as_deref()), (PW, Some(PW)));
    drop((b, c));
    for device in ["a", "b", "c"] {
        w.settle(&mut [&mut w.open(device, PW)], &want);
    }

    // Nor is it undone by a computer that still has the file from before.
    w.put(&now);
    w.settle(&mut [&mut a], &want);

    // And back again
    a.restore_backup(&backup(&a, &now), None).unwrap();
    let titles = |v: &[String]| -> Vec<String> {
        v.iter().map(|e| e.split(';').next().unwrap().to_string()).collect()
    };
    let all = titles(&view(&a));
    assert!(titles(&before).iter().all(|e| all.contains(e)), "{all:?}");
    assert!(all.contains(&"Purged/: p".into()), "not there then, so in the trash");
}

/// Without a save if nothing would change
#[test]
fn the_same_again_does_nothing() {
    let w = World::new();
    let mut a = w.open("a", PW);
    let then = change_everything(&w, &mut a);
    let name = backup(&a, &then);
    a.restore_backup(&name, None).unwrap();
    let file = w.file();
    a.restore_backup(&name, None).unwrap();
    assert!(w.file() == file);
}

/// Nor if an entry can't be where it was, because its group is in the trash
#[test]
fn the_same_again_after_a_group_went_to_the_trash() {
    let w = World::new();
    let mut a = w.open("a", PW);
    let id = a.add(&login("One", "1")).unwrap();
    let id = EntryId::from_uuid(uuid::Uuid::parse_str(&id).unwrap());
    let mut group = None;
    w.change(PW, |db| {
        let g = db.root_mut().add_group().id();
        db.entry_mut(id).unwrap().move_to(g).unwrap();
        group = Some(g);
    });
    a.sync().unwrap();
    let then = w.file();
    a.add(&login("Two", "2")).unwrap();
    a_second();
    w.change(PW, |db| {
        let bin = db.recycle_bin().unwrap().id();
        let mut g = db.group_mut(group.unwrap()).unwrap();
        g.move_to(bin).unwrap();
        g.times.location_changed = Some(keepass::db::Times::now());
    });
    let name = backup(&a, &then);
    a.restore_backup(&name, None).unwrap();
    assert_eq!(view(&a), ["One: 1; ", "Two/: 2; "]);
    let file = w.file();
    a.restore_backup(&name, None).unwrap();
    assert!(w.file() == file);
}

/// Another computer changed something that this one hasn't seen yet.
#[test]
fn what_others_were_doing_is_kept() {
    let w = World::new();
    let mut a = w.open("a", PW);
    a.add(&login("One", "1")).unwrap();
    a.add(&login("Two", "2")).unwrap();
    let then = w.file();
    a.update(&id(&a, "One"), &login("One", "bad")).unwrap();
    let before = w.file();
    let mut b = w.open("b", PW);
    a_second();
    b.update(&id(&b, "One"), &login("One", "from B")).unwrap();
    b.update(&id(&b, "Two"), &login("Two", "from B")).unwrap();
    b.add(&login("Three", "from B")).unwrap();
    w.put(&before);
    a_second();
    a.restore_backup(&backup(&a, &then), None).unwrap();
    w.settle(
        &mut [&mut b, &mut a],
        &["One: 1; from B, bad, 1", "Three: from B; ", "Two: from B; 2"],
    );
}

#[test]
fn the_vault_file_cant_be_reached() {
    let w = World::new();
    let mut a = w.open("a", PW);
    let then = change_everything(&w, &mut a);
    let away = w.dir.path().join("away");
    fs::rename(w.vault(), &away).unwrap();
    a.add(&login("Offline", "o")).unwrap();
    let before = view(&a);
    let last = fs::read(a.backups_dir().with_file_name("last.kdbx")).unwrap();
    a.restore_backup(&backup(&a, &then), None).unwrap();
    assert!(a.unsynced().is_some());
    assert_ne!(view(&a), before);
    backup(&a, &last);
    let want = view(&a);
    assert!(want.contains(&"Offline/: o; ".into()));
    fs::rename(away, w.vault()).unwrap();
    a.sync().unwrap();
    w.settle(&mut [&mut a], &want.iter().map(String::as_str).collect::<Vec<_>>());
}

/// The password and the recovery key of the backup are not the vault's any more, and stay that way.
#[test]
fn a_backup_from_before_the_password_was_changed() {
    let w = World::new();
    let mut a = w.open("a", PW);
    let old_key = a.new_recovery_key(PW).unwrap();
    let then = change_everything(&w, &mut a);
    a_second();
    let key = a.new_recovery_key(PW).unwrap();
    a.change_password(PW, NEW).unwrap();
    drop(a);
    let mut a = w.open("a", NEW);
    let mut b = w.open("b", NEW);
    let (name, file) = (backup(&a, &then), w.file());
    assert!(!a.restore_backup(&name, None).unwrap(), "asks for it");
    for wrong in [NEW, "a guess"] {
        let e = a.restore_backup(&name, Some(wrong));
        assert!(matches!(e, Err(StoreError::WrongPassword)));
    }
    assert!(w.file() == file);
    assert!(a.restore_backup(&name, Some(PW)).unwrap());
    let want: Vec<String> = view(&a);
    assert!(want.contains(&"Purged: p; ".into()));
    w.settle(&mut [&mut a, &mut b], &want.iter().map(String::as_str).collect::<Vec<_>>());
    assert_eq!((a.password(), b.password()), (NEW, NEW));
    assert_eq!((w.gives(&key).as_deref(), w.gives(&old_key)), (Some(NEW), None));

    // While the app still knows the password, there is no need to ask.
    let mut c = w.open("c", NEW);
    let before = w.file();
    c.change_password(NEW, PW).unwrap();
    assert!(c.restore_backup(&backup(&c, &before), None).unwrap());
    assert_eq!(c.password(), PW);
}

/// A conflict copy also becomes a backup. This one is from someone who only has the previous password.
#[test]
fn a_backup_gives_no_way_in() {
    let w = World::new();
    let mut a = w.open("a", PW);
    a.add(&login("One", "1")).unwrap();
    let before = w.file();
    let key = a.new_recovery_key(PW).unwrap();
    a.change_password(PW, NEW).unwrap();
    let ours = w.file();
    a_second();
    w.put(&before);
    let theirs = w.open("theirs", PW).new_recovery_key(PW).unwrap();
    let name = "2026-01-01_000000000.kdbx";
    fs::write(a.backups_dir().join(name), w.file()).unwrap();
    w.put(&ours);
    a.add(&login("Two", "2")).unwrap();
    assert!(a.restore_backup(name, Some(PW)).unwrap());
    assert_eq!(view(&a), ["One: 1; ", "Two/: 2; "]);
    assert_eq!((w.gives(&key).as_deref(), w.gives(&theirs)), (Some(NEW), None));
}

#[test]
fn backups_that_cant_be_used() {
    let w = World::new();
    let mut a = w.open("a", PW);
    a.add(&login("Mine", "m")).unwrap();
    let mine = w.file();
    for (title, bytes) in
        [("different vault", World::new().file()), ("can't be read", b"x".to_vec())]
    {
        w.put(&bytes);
        assert!(Store::open(&w.device("a"), &w.vault(), PW).is_err());
        drop(Store::repair(&w.device("a"), &w.vault(), PW).unwrap());
        let e = a.restore_backup(&backup(&a, &bytes), None).unwrap_err().to_string();
        assert!(e.contains(title), "{e}");
    }
    for name in ["", "../last.kdbx", "2026-01-01_000000000.kdbx"] {
        assert!(a.restore_backup(name, None).is_err());
    }
    assert!(w.file() == mine);
    assert_eq!(view(&a), ["Mine: m; "]);
}

/// Which only other KeePass apps make
#[test]
fn groups() {
    let w = World::new();
    let mut a = w.open("a", PW);
    for title in ["Moved", "Purged", "Trashed"] {
        a.add(&login(title, "x")).unwrap();
    }
    let ids = ["Moved", "Purged", "Trashed"]
        .map(|t| EntryId::from_uuid(uuid::Uuid::parse_str(&id(&a, t)).unwrap()));
    let mut group = None;
    w.change(PW, |db| {
        let g = db.root_mut().add_group().edit(|g| g.name = "Work".into()).id();
        for id in ids {
            db.entry_mut(id).unwrap().move_to(g).unwrap();
        }
        group = Some(g);
    });
    let group = group.unwrap();
    let then = w.file();
    a.sync().unwrap();
    a.add(&login("Added", "x")).unwrap();
    w.change(PW, |db| {
        let root = db.root().id();
        let mut e = db.entry_mut(ids[0]).unwrap();
        e.move_to(root).unwrap();
        e.times.location_changed = Some(keepass::db::Times::now());
    });
    a.sync().unwrap();
    a.delete(&id(&a, "Purged")).unwrap();
    a.purge(&id(&a, "Purged")).unwrap();
    a.delete(&id(&a, "Trashed")).unwrap();
    a.restore_backup(&backup(&a, &then), None).unwrap();
    w.settle(&mut [&mut a], &["Added/: x; ", "Moved: x; ", "Purged: x; ", "Trashed: x; "]);
    w.change(PW, |db| {
        for id in ids {
            assert_eq!(db.entry(id).unwrap().parent().id(), group);
        }
    });
}

#[test]
fn keepassxc_opens_the_result() {
    let w = World::new();
    let mut a = w.open("a", PW);
    let then = change_everything(&w, &mut a);
    a.restore_backup(&backup(&a, &then), None).unwrap();
    for (entry, password) in [("Edited", "old"), ("Purged", "p"), ("Recycle Bin/Added", "a")] {
        let command = Command::new("keepassxc-cli")
            .args(["show", "-q", "-s", "-a", "Password"])
            .args([w.vault().as_os_str(), entry.as_ref()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn();
        let Ok(mut c) = command else { return eprintln!("skipped: no keepassxc-cli") };
        writeln!(c.stdin.take().unwrap(), "{PW}").unwrap();
        let out = c.wait_with_output().unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), password, "{entry}");
    }
}

/// What the lock screen says to do when the vault file refuses a password that used to work
#[test]
fn a_backup_in_the_place_of_a_replaced_file() {
    let w = World::new();
    let mut a = w.open("a", PW);
    a.add(&login("One", "1")).unwrap();
    a.add(&login("Two", "2")).unwrap();
    let newest = a.backups_dir().join(&a.backups()[0].name);
    drop(a);
    let other = World::new();
    other.open("x", PW).change_password(PW, NEW).unwrap();
    w.put(&other.file());
    let e = Store::open(&w.device("a"), &w.vault(), PW).err().unwrap();
    assert_eq!(e.code(), "password_changed");
    fs::copy(newest, w.vault()).unwrap();
    let mut a = w.open("a", PW);
    w.settle(&mut [&mut a], &["One: 1; ", "Two: 2; "]);
}

/// It is the newest one then, whoever made the last change, and also if there is no file any more.
#[test]
fn the_lock_screen_s_advice_gets_the_owner_in() {
    for gone in [false, true] {
        let w = World::new();
        drop(w.open("a", PW));
        let mut b = w.open("b", PW);
        b.add(&login("From B", "b")).unwrap();
        drop(w.open("a", PW));
        let last = w.file();
        if gone {
            fs::remove_file(w.vault()).unwrap();
        } else {
            b.change_password(PW, NEW).unwrap();
        }
        for _ in 0..2 {
            let e = Store::open(&w.device("a"), &w.vault(), PW).err().unwrap();
            assert_eq!(e.code(), if gone { "missing" } else { "password_changed" });
        }
        let dir = vault_core::store::backups_dir(&w.device("a"), &w.vault());
        let all = fs::read_dir(dir).unwrap().map(|f| f.unwrap().path());
        assert!(fs::read(all.max().unwrap()).unwrap() == last);
        fs::write(w.vault(), last).unwrap();
        assert_eq!(view(&w.open("a", PW)), ["From B: b; "]);
    }
}
