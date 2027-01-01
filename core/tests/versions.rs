//! Merging must keep every version of an entry: which one is current, the earlier ones, their files,
//! and whether it is in the trash or was deleted for good.

use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

use keepass::{
    config::KdfConfig,
    db::{CustomDataItem, CustomDataValue, Entry, EntryId, GroupId, History, Times, Value},
    Database, DatabaseKey,
};
use tempfile::TempDir;
use vault_core::{EntryInput, FieldInput, Store, TypeInput};

const PW: &str = "correct horse battery";

/// The file is the one in the cloud. Putting back an earlier version of it imitates a computer that
/// hasn't received the latest one yet.
struct World {
    dir: TempDir,
}

impl World {
    /// With computer A, which has made the vault
    fn new() -> (Self, Store) {
        let w = World { dir: tempfile::tempdir().unwrap() };
        drop(Store::create(&w.device("new"), &w.vault(), PW).unwrap());
        // The tests save it hundreds of times.
        w.change(|db| db.config.kdf_config = KdfConfig::Aes { rounds: 1 });
        let a = w.open("a");
        (w, a)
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
    fn open(&self, device: &str) -> Store {
        Store::open(&self.device(device), &self.vault(), PW).unwrap()
    }
    fn db(&self) -> Database {
        Database::parse(&self.file(), DatabaseKey::new().with_password(PW)).unwrap()
    }
    /// Change the file in another app.
    fn change(&self, f: impl FnOnce(&mut Database)) {
        let mut db = self.db();
        f(&mut db);
        let mut out = Vec::new();
        db.save(&mut out, DatabaseKey::new().with_password(PW)).unwrap();
        self.put(&out);
    }
    fn backups(&self, s: &Store) -> usize {
        fs::read_dir(s.backups_dir()).unwrap().count()
    }
    /// All computers take in the last changes. After that nobody has anything more to write, and all
    /// have the same.
    fn settle(&self, stores: &mut [&mut Store]) {
        for _ in 0..2 {
            for s in stores.iter_mut() {
                s.sync().unwrap();
            }
        }
        let settled = self.file();
        for s in stores.iter_mut().rev() {
            s.sync().unwrap();
        }
        assert!(self.file() == settled, "computers must not keep rewriting the file");
        let fresh = self.open("fresh");
        assert!(self.file() == settled, "nor by unlocking");
        for s in stores {
            assert_eq!(view(s), view(&fresh));
        }
    }
}

fn login(title: &str, password: &str) -> EntryInput {
    let field = |key: &str, value: &str, secret| FieldInput {
        key: key.into(),
        label: key.into(),
        value: value.into(),
        secret,
        multiline: false,
        in_list: false,
        computed: false,
    };
    EntryInput {
        kind: "login".into(),
        title: title.into(),
        tags: vec!["work".into()],
        fields: vec![field("UserName", "me", false), field("Password", password, true)],
    }
}

/// The current password, then the earlier ones, newest first
fn passwords(s: &Store, id: &str) -> Vec<String> {
    let earlier = s.history(id, false).unwrap().into_iter().map(|v| v.version);
    std::iter::once(None)
        .chain(earlier)
        .map(|n| s.value(id, "Password", n).unwrap().to_string())
        .collect()
}

fn view(s: &Store) -> Vec<(String, bool, Vec<String>)> {
    s.list().into_iter().map(|e| (e.title, e.deleted, passwords(s, &e.id))).collect()
}

fn a_second() {
    std::thread::sleep(Duration::from_millis(1100));
}

fn entry_id(id: &str) -> EntryId {
    EntryId::from_uuid(uuid::Uuid::parse_str(id).unwrap())
}

/// Give an entry these earlier versions, the oldest first.
fn set_history(e: &mut Entry, versions: Vec<Entry>) {
    let mut h = History::default();
    versions.into_iter().rev().for_each(|v| h.add_entry(v));
    e.history = Some(h);
}

/// Give an entry earlier passwords from the past, the oldest first.
fn add_past(e: &mut Entry, passwords: &[String]) {
    let current = e.clone();
    let versions = passwords.iter().enumerate().map(|(n, password)| {
        let mut v = current.clone();
        v.set_protected("Password", password.as_str());
        let ago = chrono::Duration::hours((passwords.len() - n) as i64);
        v.times.last_modification = Some(Times::now() - ago);
        v
    });
    let versions = versions.collect();
    set_history(e, versions);
}

/// When KeePassXC changes one of our entries, the earlier version that it keeps doesn't say how the
/// entry was laid out here.
#[test]
fn an_earlier_version_from_another_app_is_still_our_entry() {
    let (w, mut a) = World::new();
    let field = |key: &str, label: &str, value: &str| FieldInput {
        key: key.into(),
        label: label.into(),
        value: value.into(),
        secret: false,
        multiline: false,
        in_list: false,
        computed: false,
    };
    let id = field("Key", "Key", "ordinary");
    let user = field("UserName", "Account", "me");
    let fields = vec![FieldInput { in_list: true, ..id }, user];
    let entry = EntryInput { kind: "api".into(), title: "X".into(), tags: vec![], fields };
    let x = a.add(&entry).unwrap();
    a_second();
    w.change(|db| {
        let mut e = db.entry_mut(entry_id(&x)).unwrap();
        e.edit_tracking(|e| {
            e.set_unprotected("UserName", "you");
            e.set_unprotected("API key", "nobody marked it");
        });
        let mut past = e.history.as_ref().unwrap().get_entries().clone();
        past.iter_mut().for_each(|v| v.custom_data.clear());
        set_history(&mut e, past);
    });
    a.sync().unwrap();
    let now = a.detail(&x, false).unwrap();
    assert!(!now.fields[0].secret && now.fields[2].secret, "only the one we don't know");
    let then = a.history(&x, false).unwrap().remove(0);
    let shown = |d: &vault_core::Detail| -> Vec<(String, Option<String>)> {
        d.fields.iter().map(|f| (f.label.clone(), f.value.clone())).collect()
    };
    let both = [("Key", "ordinary"), ("Account", "me")];
    let both = both.map(|(k, v)| (k.to_string(), Some(v.to_string())));
    assert_eq!((then.kind.as_str(), shown(&then)), ("api", both.to_vec()));
    a.restore_version(&x, then.version.unwrap()).unwrap();
    let back = a.detail(&x, false).unwrap();
    assert_eq!((back.kind.as_str(), shown(&back)), ("api", both.to_vec()));
    assert_eq!(a.list()[0].subtitle, "ordinary");
}

/// The version that lost one conflict is only on the computer that merged. If its file loses the next
/// one, the others have the same current version, but not the one that lost.
#[test]
fn a_version_that_lost_a_conflict_survives_the_next_one() {
    for as_copy in [false, true] {
        for locked in [false, true] {
            println!("conflict copy {as_copy}, locked {locked}");
            let (w, mut a) = World::new();
            let x = a.add(&login("X", "first")).unwrap();
            let mut b = w.open("b");
            let before = w.file();
            a.update(&x, &login("X", "typed on A")).unwrap();
            w.put(&before);
            a_second();
            b.update(&x, &login("X", "typed on B")).unwrap();
            a.sync().unwrap();
            let merged = w.file();
            let all = ["typed on B", "typed on A", "first"];
            assert_eq!(passwords(&a, &x), all);

            w.put(&before);
            b.add(&login("Y", "y")).unwrap();
            if as_copy {
                fs::write(w.copy(), &merged).unwrap();
                a = w.open("another");
            } else if locked {
                drop(a);
                a = w.open("a");
            }
            w.settle(&mut [&mut a, &mut b]);
            assert_eq!(passwords(&a, &x), all);
            assert!(!w.copy().exists());
        }
    }
}

/// The number of versions stays the same then, which must not look like nothing happened.
#[test]
fn a_version_that_lost_is_saved_when_all_places_are_taken() {
    let (w, mut a) = World::new();
    let x = a.add(&login("X", "v20")).unwrap();
    let past: Vec<String> = (0..20).map(|n| format!("v{n}")).collect();
    w.change(|db| add_past(&mut db.entry_mut(entry_id(&x)).unwrap(), &past));
    a.sync().unwrap();
    let mut b = w.open("b");
    let before = w.file();
    b.update(&x, &login("X", "typed on B")).unwrap();
    w.put(&before);
    a_second();
    a.update(&x, &login("X", "typed on A")).unwrap();
    b.sync().unwrap();
    drop(b);
    b = w.open("b");
    let all = passwords(&b, &x);
    assert_eq!(all[..3], ["typed on A", "typed on B", "v20"]);
    assert_eq!(all.len(), 21);
    assert_eq!(all[20], "v2", "the oldest ones make room");
    w.settle(&mut [&mut a, &mut b]);
}

/// An earlier version is the same one wherever the entry was at the time.
#[test]
fn moving_an_entry_does_not_repeat_its_versions() {
    let (w, mut a) = World::new();
    let x = a.add(&login("X", "v0")).unwrap();
    a.update(&x, &login("X", "v1")).unwrap();
    let mut all = vec!["v1".to_string(), "v0".to_string()];
    for round in 2..5 {
        a.delete(&x).unwrap();
        let mut b = w.open("b");
        b.undelete(&x).unwrap();
        a.sync().unwrap();
        a_second();
        a.update(&x, &login("X", &format!("v{round}"))).unwrap();
        all.insert(0, format!("v{round}"));
        w.settle(&mut [&mut b, &mut a]);
        assert_eq!(passwords(&b, &x), all);
    }
}

/// Another app may write every version of every entry a little differently, and leave its time as it was.
fn saved_elsewhere(save: impl Fn(&World)) {
    let (w, mut a) = World::new();
    let x = a.add(&login("X", "v0")).unwrap();
    a.update(&x, &login("X", "v1")).unwrap();
    let mut b = w.open("b");
    for _ in 0..2 {
        a_second();
        save(&w);
        let saved = w.file();
        a.sync().unwrap();
        b.sync().unwrap();
        assert!(w.file() == saved, "there is nothing to add to it");
        assert_eq!(passwords(&a, &x), ["v1", "v0"]);
        assert_eq!(passwords(&b, &x), ["v1", "v0"]);
        drop(b);
        b = w.open("b");
        assert_eq!(passwords(&b, &x), ["v1", "v0"]);
    }
    a.update(&x, &login("X", "v2")).unwrap();
    w.settle(&mut [&mut b, &mut a]);
    assert_eq!(passwords(&b, &x), ["v2", "v1", "v0"]);
}

#[test]
fn a_save_in_another_app_does_not_repeat_versions() {
    saved_elsewhere(|w| {
        w.change(|db| {
            db.foreach_entry_mut(|mut e| {
                let rewrite = |v: &mut Entry| {
                    v.set_unprotected("Notes", "");
                    let time = Some(CustomDataValue::String(format!("{}", Times::now())));
                    let item = CustomDataItem { value: time, last_modification_time: None };
                    v.custom_data.insert("_LAST_MODIFIED".into(), item);
                };
                let mut past = e.history.as_ref().unwrap().get_entries().clone();
                past.iter_mut().for_each(rewrite);
                set_history(&mut e, past);
                rewrite(&mut e);
            });
        });
    });
}

#[test]
fn a_save_in_keepassxc_does_not_repeat_versions() {
    if Command::new("keepassxc-cli").arg("--version").output().is_err() {
        eprintln!("skipped: keepassxc-cli is not installed");
        return;
    }
    let group = std::cell::Cell::new(0);
    saved_elsewhere(|w| {
        group.set(group.get() + 1);
        keepassxc(&["mkdir", "-q"], &w.vault(), &[&format!("Group {}", group.get())]);
    });
}

/// Repeats that are there from before make way for real versions, but aren't worth a save of their own:
/// every computer would do that, at about the same time.
#[test]
fn repeats_go_at_the_next_save() {
    let (w, mut a) = World::new();
    let x = a.add(&login("X", "v3")).unwrap();
    let past: Vec<String> = (0..3).map(|n| format!("v{n}")).collect();
    w.change(|db| {
        let mut e = db.entry_mut(entry_id(&x)).unwrap();
        add_past(&mut e, &past);
        let once = e.history.as_ref().unwrap().get_entries().clone();
        // The other computers list each version once more, and one lists the current version too.
        let twice = once.iter().flat_map(|v| [v.clone(), v.clone()]);
        let all = twice.chain([e.clone()]).collect();
        set_history(&mut e, all);
    });
    let before = w.file();
    a.sync().unwrap();
    let mut b = w.open("b");
    drop(w.open("b"));
    assert!(w.file() == before);
    let all = ["v3", "v2", "v1", "v0"];
    assert_eq!(passwords(&a, &x), all);
    assert_eq!(passwords(&b, &x), all);
    b.add(&login("Y", "y")).unwrap();
    assert_eq!(
        w.db().entry(entry_id(&x)).unwrap().history.as_ref().unwrap().get_entries().len(),
        3
    );
    w.settle(&mut [&mut a, &mut b]);
}

/// Times are in whole seconds, so two versions can have the same one.
#[test]
fn versions_from_the_same_second_are_all_kept() {
    let (w, mut a) = World::new();
    let x = a.add(&login("X", "first")).unwrap();
    let mut b = w.open("b");
    let mut c = w.open("c");
    let before = w.file();
    let files: Vec<Vec<u8>> = [&mut a, &mut b, &mut c]
        .into_iter()
        .zip(["on A", "on B", "on C"])
        .map(|(s, password)| {
            w.put(&before);
            s.update(&x, &login("X", password)).unwrap();
            w.file()
        })
        .collect();
    w.put(&files[1]);
    w.settle(&mut [&mut a, &mut b, &mut c]);
    let mut all = passwords(&a, &x);
    all.sort();
    assert_eq!(all, ["first", "on A", "on B", "on C"], "and each can be asked for");
}

/// The name and contents of the files of an entry, and of each earlier version, the oldest first
fn files(db: &Database, id: &str) -> Vec<Vec<(String, Vec<u8>)>> {
    let e = db.entry(entry_id(id)).unwrap();
    let versions = (0..).map_while(|n| e.historical(n)).chain(db.entry(entry_id(id)));
    versions
        .map(|v| {
            let mut files: Vec<_> = v
                .attachments_named()
                .map(|(name, f)| (name.to_string(), f.get().clone()))
                .collect();
            files.sort();
            files
        })
        .collect()
}

/// Entries that KeePassXC added files to
#[test]
fn files_of_every_version_are_kept() {
    let (w, mut a) = World::new();
    let x = a.add(&login("X", "first")).unwrap();
    a.add(&login("Y", "y")).unwrap();
    let attach = |password: &str, name: &str, content: &str| {
        w.change(|db| {
            let mut e = db.entry_mut(entry_id(&x)).unwrap();
            let mut e = e.track_changes();
            e.set_protected("Password", password);
            e.add_attachment(name, Value::unprotected(content.as_bytes().to_vec()));
        });
    };
    let file = |name: &str, content: &str| (name.to_string(), content.as_bytes().to_vec());
    a_second();
    attach("with a file", "key.txt", "one");
    a.sync().unwrap();
    let mut b = w.open("b");
    let before = w.file();
    a_second();
    attach("typed on A", "key.txt", "two");
    a.sync().unwrap();
    w.put(&before);
    a_second();
    attach("typed on B", "other.txt", "three");
    b.sync().unwrap();
    a.sync().unwrap();
    // The file from A's merge loses the next conflict.
    w.put(&before);
    b.add(&login("Z", "z")).unwrap();
    w.settle(&mut [&mut a, &mut b]);
    assert_eq!(passwords(&b, &x), ["typed on B", "typed on A", "with a file", "first"]);
    let all = [
        vec![],
        vec![file("key.txt", "one")],
        vec![file("key.txt", "two")],
        vec![file("key.txt", "one"), file("other.txt", "three")],
    ];
    assert_eq!(files(&w.db(), &x), all);
    assert_eq!(w.db().num_attachments(), 3);

    // They stay through a move, an edit here, and going back to an earlier version.
    a.delete(&x).unwrap();
    b.sync().unwrap();
    b.undelete(&x).unwrap();
    a_second();
    b.update(&x, &login("X", "typed here")).unwrap();
    w.settle(&mut [&mut a, &mut b]);
    let db = w.db();
    assert_eq!(files(&db, &x)[..4], all);
    assert_eq!(files(&db, &x)[4], all[3]);
}

#[test]
fn files_go_with_the_last_version_that_has_them() {
    let (w, mut a) = World::new();
    let x = a.add(&login("X", "v25")).unwrap();
    let past: Vec<String> = (0..25).map(|n| format!("v{n}")).collect();
    w.change(|db| {
        let id = entry_id(&x);
        let mut e = db.entry_mut(id).unwrap();
        e.add_attachment("old.txt", Value::unprotected(b"old".to_vec()));
        add_past(&mut e, &past);
        e.add_attachment("new.txt", Value::unprotected(b"new".to_vec()));
        let mut versions = e.history.as_ref().unwrap().get_entries().clone();
        let with_new = e.clone();
        for v in &mut versions[10..] {
            let old = std::mem::replace(v, with_new.clone());
            (v.fields, v.times) = (old.fields, old.times);
        }
        set_history(&mut e, versions);
        e.remove_attachment_by_name("old.txt");
    });
    a.sync().unwrap();
    a.add(&login("Y", "y")).unwrap();
    let db = w.db();
    let files = files(&db, &x);
    assert_eq!(files.len(), 21);
    assert_eq!(files[0].len(), 1, "v5 has only the old file");
    assert_eq!(files[5].len(), 2);
    assert_eq!(files[20], [("new.txt".to_string(), b"new".to_vec())]);
    assert_eq!(db.num_attachments(), 2);
    w.settle(&mut [&mut a]);
}

/// Someone deletes the Recycle Bin itself in KeePassXC, while another computer puts an entry in it.
fn bin_deleted_elsewhere(delete_bin: impl Fn(&World)) {
    for order in
        ["A's file arrives first", "B's file arrives first", "A was locked", "B was locked"]
    {
        println!("{order}");
        let (w, mut a) = World::new();
        let x = a.add(&login("X", "x")).unwrap();
        a.add(&login("Keep", "k")).unwrap();
        let mut b = w.open("b");
        let before = w.file();
        a_second();
        delete_bin(&w);
        a.sync().unwrap();
        let from_a = w.file();
        w.put(&before);
        a_second();
        b.delete(&x).unwrap();
        let from_b = w.file();
        match order {
            "A's file arrives first" => {
                w.put(&from_a);
                b.sync().unwrap();
            }
            "B's file arrives first" => {
                a.sync().unwrap();
            }
            "A was locked" => {
                drop(a);
                a = w.open("a");
            }
            _ => {
                drop(b);
                w.put(&from_a);
                b = w.open("b");
            }
        }
        w.settle(&mut [&mut a, &mut b]);
        let want = [("Keep".into(), false, vec!["k".into()]), ("X".into(), true, vec!["x".into()])];
        assert_eq!(view(&a), want);
        // With a file that lacks only the setting, too
        w.put(&from_b);
        w.change(|db| db.meta.recyclebin_uuid = Some(uuid::Uuid::nil()));
        a.sync().unwrap();
        drop(a);
        assert_eq!(view(&w.open("a")), want);
    }
}

#[test]
fn an_entry_stays_in_the_trash_if_the_bin_was_deleted() {
    bin_deleted_elsewhere(|w| {
        w.change(|db| {
            let bin = GroupId::from_uuid(db.meta.recyclebin_uuid.unwrap());
            db.group_mut(bin).unwrap().track_changes().remove().unwrap();
            db.meta.recyclebin_uuid = Some(uuid::Uuid::nil());
        });
    });
}

#[test]
fn an_entry_stays_in_the_trash_if_keepassxc_deleted_the_bin() {
    if Command::new("keepassxc-cli").arg("--version").output().is_err() {
        eprintln!("skipped: keepassxc-cli is not installed");
        return;
    }
    bin_deleted_elsewhere(|w| {
        keepassxc(&["rmdir", "-q"], &w.vault(), &["Recycle Bin"]);
    });
}

fn keepassxc(args: &[&str], vault: &Path, rest: &[&str]) -> String {
    use std::io::Write;
    let mut c = Command::new("keepassxc-cli")
        .args(args)
        .arg(vault)
        .args(rest)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(format!("{PW}\n").as_bytes()).unwrap();
    let out = c.wait_with_output().unwrap();
    assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

/// Two computers delete an entry for good at different times, and a third edits it in between. Each
/// of the three must not find another one's file out of date for ever.
#[test]
fn three_computers_agree_on_a_deleted_entry() {
    for first in 0..3 {
        let (w, mut a) = World::new();
        let x = a.add(&login("X", "x")).unwrap();
        let mut c = w.open("c");
        let trash = |w: &World| {
            w.change(|db| {
                let bin = db.recycle_bin().unwrap().id();
                db.entry_mut(entry_id(&x)).unwrap().move_to(bin).unwrap();
            })
        };
        let live = w.file();
        trash(&w);
        let mut b = w.open("b");
        a.sync().unwrap();
        let trashed = w.file();
        a_second();
        a.purge(&x).unwrap();
        let mut files = vec![w.file()];
        w.put(&live);
        a_second();
        c.update(&x, &login("X", "edited")).unwrap();
        files.push(w.file());
        w.put(&trashed);
        a_second();
        b.purge(&x).unwrap();
        files.push(w.file());
        w.put(&files[first]);
        w.settle(&mut [&mut c, &mut b, &mut a]);
        assert!(a.list().is_empty(), "deleting it was the last thing that was done");
    }
}

/// Two computers delete the same entry for good. Up to 0.3.0 the app keeps the time of the first, and
/// writes that back whenever it finds another.
#[test]
fn an_earlier_version_keeps_another_time_for_a_deletion() {
    for locked in [false, true] {
        let (w, mut a) = World::new();
        let x = a.add(&login("X", "x")).unwrap();
        a.delete(&x).unwrap();
        a.purge(&x).unwrap();
        let earlier = Some(Times::now() - chrono::Duration::hours(1));
        w.change(|db| db.deleted_objects.values_mut().for_each(|when| *when = earlier));
        let saved = w.file();
        if locked {
            drop(a);
            a = w.open("a");
        }
        w.settle(&mut [&mut a]);
        assert!(w.file() == saved, "computers must not keep correcting each other");
        a.add(&login("Y", "y")).unwrap();
        assert_eq!(view(&a), [("Y".to_string(), false, vec!["y".to_string()])]);
    }
}

/// A vault from another app has no Recycle Bin until something is deleted. Two computers may both be
/// the first to do that.
#[test]
fn entries_in_a_second_recycle_bin_are_in_the_trash_too() {
    for locked in [false, true] {
        let (w, mut a) = World::new();
        let x = a.add(&login("X", "x")).unwrap();
        let y = a.add(&login("Y", "y")).unwrap();
        w.change(|db| {
            let bin = db.recycle_bin().unwrap().id();
            db.group_mut(bin).unwrap().track_changes().remove().unwrap();
            db.meta.recyclebin_uuid = None;
            db.meta.recyclebin_changed = None;
        });
        drop(a);
        a = Store::open(&w.device("another"), &w.vault(), PW).unwrap();
        let mut b = w.open("b");
        let before = w.file();
        a.delete(&x).unwrap();
        w.put(&before);
        a_second();
        b.delete(&y).unwrap();
        if locked {
            drop(a);
            a = w.open("another");
        }
        w.settle(&mut [&mut a, &mut b]);
        assert!(a.list().iter().all(|e| e.deleted), "locked {locked}: {:?}", view(&a));
        a.undelete(&x).unwrap();
        b.sync().unwrap();
        b.purge(&y).unwrap();
        w.settle(&mut [&mut a, &mut b]);
        assert_eq!(view(&b), [("X".to_string(), false, vec!["x".to_string()])]);
    }
}

/// Another app can make any folder the Recycle Bin, and another one after that. What is in the first is
/// then no longer in the trash.
#[test]
fn choosing_another_recycle_bin_moves_nothing() {
    for locked in [false, true] {
        let (w, mut a) = World::new();
        a.add(&login("X", "x")).unwrap();
        let mut work = None;
        w.change(|db| {
            let x = db.iter_all_entries().next().unwrap().id();
            let folder = db.root_mut().add_group().id();
            db.group_mut(folder).unwrap().name = "Work".into();
            db.entry_mut(x).unwrap().move_to(folder).unwrap();
            work = Some(folder.uuid());
        });
        let choose = |bin, seconds| {
            w.change(|db| {
                db.meta.recyclebin_uuid = bin;
                let when = Times::now() + chrono::Duration::seconds(seconds);
                db.meta.recyclebin_changed = Some(when);
            });
        };
        let bin = w.db().meta.recyclebin_uuid;
        for (chosen, seconds, deleted) in [(work, 1, true), (bin, 2, false)] {
            a.sync().unwrap();
            choose(chosen, seconds);
            if locked {
                drop(a);
                a = w.open("a");
            }
            a.sync().unwrap();
            assert_eq!(a.list()[0].deleted, deleted, "locked {locked}");
        }
        w.settle(&mut [&mut a]);
    }
}

/// Deleting it was the last thing that was done, but on a computer that didn't have the change yet.
#[test]
fn a_change_to_an_entry_that_was_deleted_elsewhere_is_in_a_backup() {
    for locked in [false, true] {
        let (w, mut a) = World::new();
        let x = a.add(&login("X", "x")).unwrap();
        let mut b = w.open("b");
        let before = w.file();
        b.update(&x, &login("X", "typed on B")).unwrap();
        w.put(&before);
        a_second();
        a.delete(&x).unwrap();
        a.purge(&x).unwrap();
        if locked {
            drop(b);
            b = w.open("b");
        }
        w.settle(&mut [&mut b, &mut a]);
        assert!(b.list().is_empty());
        let has_it = fs::read_dir(b.backups_dir()).unwrap().any(|f| {
            w.put(&fs::read(f.unwrap().path()).unwrap());
            let db = w.db();
            db.entry(entry_id(&x)).is_some_and(|e| e.get_password() == Some("typed on B"))
        });
        assert!(has_it, "locked {locked}");
    }
}

/// The sync client brings a conflict copy back, or it can't be deleted.
#[test]
fn a_copy_that_does_not_go_away_is_backed_up_once() {
    let (w, mut a) = World::new();
    let mut b = w.open("b");
    let before = w.file();
    b.add(&login("From B", "b")).unwrap();
    let copy = w.file();
    w.put(&before);
    a.add(&login("From A", "a")).unwrap();
    fs::write(w.copy(), &copy).unwrap();
    a.sync().unwrap();
    let before = w.backups(&a);
    for _ in 0..3 {
        fs::write(w.copy(), &copy).unwrap();
        a.sync().unwrap();
        fs::write(w.copy(), &copy).unwrap();
        drop(a);
        a = w.open("a");
    }
    assert_eq!(w.backups(&a), before);
    let kept: HashSet<Vec<u8>> = fs::read_dir(a.backups_dir())
        .unwrap()
        .map(|f| fs::read(f.unwrap().path()).unwrap())
        .collect();
    assert!(kept.contains(&copy));
}

/// Which entries were edited on two computers is said once, by the one that finds out.
#[test]
fn an_entry_that_was_edited_on_two_computers_is_named() {
    for locked in [false, true] {
        for as_copy in [false, true] {
            for ours_is_later in [false, true] {
                println!("locked {locked}, copy {as_copy}, ours is later {ours_is_later}");
                let (w, mut a) = World::new();
                let x = a.add(&login("X", "first")).unwrap();
                let y = a.add(&login("Y", "first")).unwrap();
                let mut b = w.open("b");
                a_second();
                let before = w.file();
                let (first, second) =
                    if ours_is_later { (&mut b, &mut a) } else { (&mut a, &mut b) };
                first.update(&x, &login("X", "earlier")).unwrap();
                first.update(&y, &login("Y", "only there")).unwrap();
                let one = w.file();
                a_second();
                w.put(&before);
                second.update(&x, &login("X", "later")).unwrap();
                let two = w.file();
                let (ours, theirs) = if ours_is_later { (two, one) } else { (one, two) };
                w.put(if as_copy { &ours } else { &theirs });
                if as_copy {
                    fs::write(w.copy(), &theirs).unwrap();
                }
                if locked {
                    drop(a);
                    a = w.open("a");
                }
                a.sync().unwrap();
                assert_eq!(a.take_edited_twice(), [x.clone()]);
                assert_eq!(passwords(&a, &x), ["later", "earlier", "first"]);
                w.settle(&mut [&mut a, &mut b]);
                drop(a);
                a = w.open("a");
                a.sync().unwrap();
                assert!(a.take_edited_twice().is_empty(), "not again");
                assert!(b.take_edited_twice().is_empty(), "it was merged when this one got it");
            }
        }
    }
}

#[test]
fn several_entries_that_were_edited_on_two_computers() {
    let (w, mut a) = World::new();
    let ids: Vec<String> = ["X", "Y", "Z"].map(|t| a.add(&login(t, "first")).unwrap()).into();
    let mut b = w.open("b");
    let before = w.file();
    a_second();
    ids.iter().for_each(|id| a.update(id, &login("on A", "a")).unwrap());
    w.put(&before);
    a_second();
    ids.iter().for_each(|id| b.update(id, &login("on B", "b")).unwrap());
    a.sync().unwrap();
    let mut named = a.take_edited_twice();
    named.sort();
    let mut all = ids.clone();
    all.sort();
    assert_eq!(named, all);
}

/// It was open in the editor, with something typed, when the other computer's version came in.
#[test]
fn an_edit_that_began_before_a_change_elsewhere() {
    let (w, mut a) = World::new();
    let x = a.add(&login("X", "first")).unwrap();
    let mut b = w.open("b");
    let seen = |s: &Store, x: &str| s.detail(x, false).unwrap().modified;
    let began = seen(&a, &x);
    a_second();
    b.update(&x, &login("X", "from B")).unwrap();
    // It comes in by itself, or as part of the save.
    for synced in [true, false] {
        if synced {
            a.sync().unwrap();
        }
        a_second();
        a.update_since(&x, &login("X", "typed"), began).unwrap();
        assert_eq!(a.take_edited_twice(), [x.clone()]);
        assert_eq!(passwords(&a, &x)[..2], ["typed", "from B"]);
        b.sync().unwrap();
        a_second();
        b.update(&x, &login("X", "from B")).unwrap();
    }
    a.sync().unwrap();
    a.update_since(&x, &login("X", "from B"), began).unwrap();
    assert!(a.take_edited_twice().is_empty(), "it came to the same");
    let now = seen(&a, &x);
    a.update_since(&x, &login("X", "last"), now).unwrap();
    assert!(a.take_edited_twice().is_empty(), "it was the latest");
    w.settle(&mut [&mut a, &mut b]);
}

/// Meanwhile the other computer moved it to the trash, or deleted its type.
#[test]
fn an_edit_that_began_before_a_deletion_elsewhere() {
    let (w, mut a) = World::new();
    let fields = a.templates().into_iter().find(|t| t.kind == "login").unwrap().fields;
    a.save_type(None, &TypeInput { name: "Router".into(), fields }).unwrap();
    let kind = a.templates().into_iter().find(|t| t.custom).unwrap().kind;
    let input = |pw: &str| EntryInput { kind: kind.clone(), ..login("X", pw) };
    let x = a.add(&input("first")).unwrap();
    let began = a.detail(&x, false).unwrap().modified;
    let mut b = w.open("b");
    a_second();
    b.delete(&x).unwrap();
    b.delete_type(&kind).unwrap();
    a.sync().unwrap();
    a.update_since(&x, &input("typed"), began).unwrap();
    let new = a.add(&input("new")).unwrap();
    for (id, password) in [(&x, "typed"), (&new, "new")] {
        assert_eq!(passwords(&a, id)[0], password);
        assert!(!a.detail(id, false).unwrap().deleted, "{password}: not in the trash");
    }
    w.settle(&mut [&mut a, &mut b]);
}

#[test]
fn nothing_is_said_about_other_changes() {
    let (w, mut a) = World::new();
    let x = a.add(&login("X", "first")).unwrap();
    let mut b = w.open("b");

    // The file is an older one, and only this computer changed the entry.
    let before = w.file();
    a.update(&x, &login("X", "second")).unwrap();
    a_second();
    a.update(&x, &login("X", "third")).unwrap();
    w.put(&before);
    let quiet = |s: &mut Store, what| assert!(s.take_edited_twice().is_empty(), "{what}");
    a.sync().unwrap();
    b.sync().unwrap();
    assert_eq!(passwords(&b, &x), ["third", "second", "first"]);
    quiet(&mut a, "an older file");
    quiet(&mut b, "a newer file");
    // Another app changed it, and dropped our data from the earlier version.
    a_second();
    w.change(|db| {
        let mut e = db.entry_mut(entry_id(&x)).unwrap();
        e.edit_tracking(|e| e.set_protected("Password", "fourth"));
        let mut past = e.history.as_ref().unwrap().get_entries().clone();
        past.iter_mut().for_each(|v| v.custom_data.clear());
        set_history(&mut e, past);
    });
    w.settle(&mut [&mut a, &mut b]);
    quiet(&mut a, "another app");
    quiet(&mut b, "another app");
    // More changes than are kept
    let before = w.file();
    (0..22).for_each(|n| a.update(&x, &login("X", &format!("n{n}"))).unwrap());
    w.put(&before);
    w.settle(&mut [&mut a, &mut b]);
    quiet(&mut a, "many changes");
    quiet(&mut b, "many changes");

    // The same change on both
    let before = w.file();
    a.update(&x, &login("X", "same")).unwrap();
    w.put(&before);
    a_second();
    b.update(&x, &login("X", "same")).unwrap();
    w.settle(&mut [&mut a, &mut b]);
    quiet(&mut a, "the same change");
    quiet(&mut b, "the same change");
    // It is in the trash.
    let before = w.file();
    a.update(&x, &login("X", "on A")).unwrap();
    w.put(&before);
    a_second();
    b.update(&x, &login("X", "on B")).unwrap();
    b.delete(&x).unwrap();
    w.settle(&mut [&mut a, &mut b]);
    quiet(&mut a, "in the trash");
    quiet(&mut b, "in the trash");
    assert!(a.list()[0].deleted);
    // Going back to a backup
    a.undelete(&x).unwrap();
    a.update(&x, &login("X", "last")).unwrap();
    let backup = a.backups().remove(0).name;
    a.restore_backup(&backup, None).unwrap();
    w.settle(&mut [&mut a, &mut b]);
    quiet(&mut a, "a backup");
    quiet(&mut b, "a backup");
}

/// Someone is looking at the earlier versions while a sync adds or removes some.
#[test]
fn an_earlier_version_is_still_the_same_one_after_a_sync() {
    let (w, mut a) = World::new();
    let x = a.add(&login("X", "v0")).unwrap();
    for n in 1..4 {
        a_second();
        a.update(&x, &login("X", &format!("v{n}"))).unwrap();
    }
    let seen: Vec<_> = a.history(&x, false).unwrap().into_iter().map(|v| v.version).collect();
    let value = |s: &Store, n: usize| s.value(&x, "Password", seen[n]).map(|v| v.to_string());
    let all = ["v2", "v1", "v0"];
    assert_eq!([0, 1, 2].map(|n| value(&a, n).unwrap()), all);

    a_second();
    w.open("b").update(&x, &login("X", "on B")).unwrap();
    // Going back takes in what is new first.
    a.restore_version(&x, seen[1].unwrap()).unwrap();
    assert_eq!(passwords(&a, &x), ["v1", "on B", "v3", "v2", "v1", "v0"]);
    assert_eq!([0, 1, 2].map(|n| value(&a, n).unwrap()), all);

    a_second();
    w.change(|db| {
        let mut e = db.entry_mut(entry_id(&x)).unwrap();
        let mut past = e.history.as_ref().unwrap().get_entries().clone();
        past.reverse();
        past.retain(|v| v.get("Password") != Some("v1"));
        set_history(&mut e, past);
    });
    let mut c = w.open("c");
    let e = c.restore_version(&x, seen[1].unwrap()).unwrap_err();
    assert_eq!(e.to_string(), "That earlier version is no longer there.");
    assert!(value(&c, 1).is_err());
    assert_eq!([0, 2].map(|n| value(&c, n).unwrap()), ["v2", "v0"]);
}

/// The passwords of an entry in all backups that this computer has
fn in_backups(s: &Store, id: &str) -> HashSet<String> {
    let mut all = HashSet::new();
    for f in fs::read_dir(s.backups_dir()).into_iter().flatten() {
        let file = fs::read(f.unwrap().path()).unwrap();
        let db = Database::parse(&file, DatabaseKey::new().with_password(PW)).unwrap();
        let Some(e) = db.entry(entry_id(id)) else { continue };
        all.extend(e.get_password().map(str::to_string));
    }
    all
}

/// More newer versions come in than are kept, so the one that was here fits nowhere in the vault. No other
/// computer has seen it.
#[test]
fn a_version_that_is_pushed_out_is_in_a_backup() {
    for how in ["while open", "locked", "a copy, and the vault file can't be reached"] {
        println!("{how}");
        let (w, mut a) = World::new();
        let x = a.add(&login("X", "first")).unwrap();
        let before = w.file();
        a_second();
        a.update(&x, &login("X", "only on A")).unwrap();
        a_second();
        w.put(&before);
        let mut b = w.open("b");
        (0..22).for_each(|n| b.update(&x, &login("X", &format!("b{n}"))).unwrap());
        match how {
            "while open" => drop(a.sync().unwrap()),
            "locked" => {
                drop(a);
                a = w.open("a");
            }
            _ => {
                fs::rename(w.vault(), w.copy()).unwrap();
                a.sync().unwrap();
            }
        }
        assert_eq!(passwords(&a, &x)[0], "b21");
        assert!(!passwords(&a, &x).contains(&"only on A".into()));
        assert!(in_backups(&a, &x).contains("only on A"));
    }
}

/// Backups are thrown away after a while, so there must not be needless ones: only one for each time that this
/// computer writes the vault file, and for each conflict copy.
#[test]
fn an_ordinary_week_makes_no_extra_backups() {
    let (w, mut a) = World::new();
    let x = a.add(&login("X", "x")).unwrap();
    let mut b = w.open("b");
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut new = |s: &Store| {
        let all = fs::read_dir(s.backups_dir()).into_iter().flatten().map(|f| f.unwrap().path());
        all.filter(|f| seen.insert(f.clone())).count()
    };
    let _ = (new(&a), new(&b));
    for day in 0..7 {
        for n in 0..4 {
            a.update(&x, &login("X", &format!("a{day}.{n}"))).unwrap();
            b.sync().unwrap();
            assert_eq!((new(&a), new(&b)), (1, 0), "A saves");
            b.update(&x, &login("X", &format!("b{day}.{n}"))).unwrap();
            a.sync().unwrap();
            assert_eq!((new(&a), new(&b)), (0, 1), "B saves");
        }
        // Both are used without having heard of the other: sometimes Drive keeps the later file, sometimes both.
        let before = w.file();
        a.update(&x, &login("X", &format!("a{day}"))).unwrap();
        a.add(&login(&format!("From A {day}"), "a")).unwrap();
        let from_a = w.file();
        w.put(&before);
        b.update(&x, &login("X", &format!("b{day}"))).unwrap();
        assert_eq!((new(&a), new(&b)), (2, 1), "both save");
        let copy = day % 2 == 0;
        if copy {
            fs::write(w.copy(), &from_a).unwrap();
        }
        if day % 3 == 0 {
            drop(a);
            a = w.open("a");
        }
        w.settle(&mut [&mut a, &mut b]);
        assert_eq!((new(&a), new(&b)), (1 + usize::from(copy), 0), "A merges, day {day}");
    }
}
