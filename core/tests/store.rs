use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use tempfile::TempDir;
use vault_core::{EntryInput, FieldInput, Store, StoreError, TemplateField, TypeInput, VersionId};

const PW: &str = "correct horse battery";

/// One "cloud" file and two devices, each with its own private folder. A device's `path` is the
/// shared file unless a test copies files around to imitate an offline device.
struct World {
    dir: TempDir,
}

impl World {
    fn new() -> Self {
        World { dir: tempfile::tempdir().unwrap() }
    }
    fn device(&self, n: &str) -> PathBuf {
        let p = self.dir.path().join(n);
        fs::create_dir_all(&p).unwrap();
        p
    }
    fn vault(&self) -> PathBuf {
        self.dir.path().join("My vault.kdbx")
    }
    fn create(&self) -> Store {
        Store::create(&self.device("a"), &self.vault(), PW).unwrap()
    }
    fn open(&self, device: &str) -> Store {
        Store::open(&self.device(device), &self.vault(), PW).unwrap()
    }
}

fn field(key: &str, label: &str, value: &str, secret: bool) -> FieldInput {
    FieldInput {
        key: key.into(),
        label: label.into(),
        value: value.into(),
        secret,
        multiline: false,
        in_list: false,
        computed: false,
    }
}

fn sftp(title: &str, pw: &str) -> EntryInput {
    EntryInput {
        kind: "sftp".into(),
        title: title.into(),
        tags: vec!["work, client".into(), "Work".into()],
        fields: vec![
            field("URL", "Site", "sftp.example.com", false),
            field("UserName", "User", "deploy", false),
            field("Password", "Password", pw, true),
            field("Path", "Path", "/var/www", false),
        ],
    }
}

/// The earlier version at this place in the list
fn at(s: &Store, id: &str, n: usize) -> Option<VersionId> {
    s.history(id, false).unwrap()[n].version
}

fn a_second() {
    std::thread::sleep(std::time::Duration::from_millis(1100));
}

fn titles(s: &Store) -> Vec<String> {
    s.list().into_iter().filter(|e| !e.deleted).map(|e| e.title).collect()
}

fn password(s: &Store, title: &str) -> String {
    let id = id(s, title);
    s.value(&id, "Password", None).unwrap().to_string()
}

fn id(s: &Store, title: &str) -> String {
    s.list().into_iter().find(|e| e.title == title).unwrap().id
}

#[test]
fn entry_round_trip() {
    let w = World::new();
    let mut s = w.create();
    let id = s.add(&sftp("Acme", "s3cret")).unwrap();
    drop(s);

    let s = w.open("a");
    let d = s.detail(&id, false).unwrap();
    assert_eq!(d.kind, "sftp");
    assert_eq!(d.tags, ["work", "client"]);
    let labels: Vec<_> = d.fields.iter().map(|f| f.label.as_str()).collect();
    assert_eq!(labels, ["Site", "User", "Password", "Path"]);
    assert_eq!(d.fields[2].value, None, "secrets are left out unless asked for");
    assert!(d.fields[2].secret);
    assert_eq!(s.value(&id, "Password", None).unwrap().as_str(), "s3cret");

    let sum = &s.list()[0];
    assert_eq!(sum.subtitle, "", "nothing was chosen for the list");
    assert!(!serde_json::to_string(sum).unwrap().contains("s3cret"));
}

#[test]
fn chosen_fields_show_in_the_list() {
    let w = World::new();
    let mut s = w.create();
    let mut i = sftp("Acme", "s3cret");
    i.fields[1].in_list = true;
    i.fields[2].in_list = true; // a secret must never show, whatever is asked
    i.fields[3].in_list = true;
    let id = s.add(&i).unwrap();
    let s = w.open("a");
    assert_eq!(s.list()[0].subtitle, "deploy \u{b7} /var/www");
    let shown: Vec<bool> = s.detail(&id, false).unwrap().fields.iter().map(|f| f.in_list).collect();
    assert_eq!(shown, [false, true, false, true]);
}

#[test]
fn combined_fields() {
    let w = World::new();
    let mut s = w.create();
    let mut i = sftp("Acme", "s3cret");
    let command = |label: &str, value: &str| FieldInput {
        computed: true,
        in_list: true,
        ..field("", label, value, false)
    };
    i.fields.push(command("Command", "sftp {User}@{Site}:{Path}"));
    i.fields.push(command("With password", "{User}:{Password}"));
    let id = s.add(&i).unwrap();

    let mut s = w.open("a");
    let d = s.detail(&id, false).unwrap();
    assert_eq!(d.fields[4].value.as_deref(), Some("sftp deploy@sftp.example.com:/var/www"));
    assert_eq!(d.fields[4].template.as_deref(), Some("sftp {User}@{Site}:{Path}"));
    assert!(d.fields[5].secret && d.fields[5].value.is_none(), "uses a secret, so is one");
    assert_eq!(s.value(&id, "With password", None).unwrap().as_str(), "deploy:s3cret");
    let sum = &s.list()[0];
    assert_eq!(sum.subtitle, "sftp deploy@sftp.example.com:/var/www");
    assert!(!serde_json::to_string(sum).unwrap().contains("s3cret"));

    // It follows the fields it is made from, and old versions keep the old result.
    i.fields[1].value = "root".into();
    s.update(&id, &i).unwrap();
    assert_eq!(s.value(&id, "With password", None).unwrap().as_str(), "root:s3cret");
    assert_eq!(s.value(&id, "With password", at(&s, &id, 0)).unwrap().as_str(), "deploy:s3cret");

    i.fields[4].value = " ".into();
    assert!(s.update(&id, &i).is_err());
}

fn type_field(label: &str, secret: bool, in_list: bool) -> TemplateField {
    TemplateField {
        key: String::new(),
        label: label.into(),
        secret,
        multiline: false,
        in_list,
        computed: false,
        value: String::new(),
    }
}

#[test]
fn custom_types() {
    let w = World::new();
    let mut a = w.create();
    let mut b = w.open("b");
    let input = |name: &str, fields| TypeInput { name: name.into(), fields };
    let db = || vec![type_field("Server", false, true), type_field("password", true, true)];

    for (name, fields) in [
        ("", db()),
        ("sftp", db()),
        ("Other", db()),
        ("Database", vec![]),
        ("Database", vec![type_field(" ", false, false)]),
        ("Database", vec![type_field("Title", false, false)]),
        ("Database", vec![type_field("X", false, false), type_field("x", false, false)]),
    ] {
        assert!(a.save_type(None, &input(name, fields)).is_err(), "{name}");
    }

    a.save_type(None, &input("Database", db())).unwrap();
    assert!(a.save_type(None, &input("database", db())).is_err());
    assert!(b.sync().unwrap(), "the other device hears about it");
    let t = b.templates().into_iter().find(|t| t.custom).unwrap();
    assert_eq!(t.name, "Database");
    assert_eq!(t.fields[1].key, "Password", "uses the standard field");
    assert!(!t.fields[1].in_list, "secrets can't be listed");

    b.save_type(Some(&t.kind), &input("DB", db())).unwrap();
    a.sync().unwrap();
    assert!(a.templates().iter().any(|t| t.name == "DB"));
    a.delete_type(&t.kind).unwrap();
    b.sync().unwrap();
    assert!(!b.templates().iter().any(|t| t.custom), "deleting reaches the other device");
    assert!(b.save_type(Some(&t.kind), &input("DB", db())).is_err());
    assert!(b.delete_type("sftp").is_err());
    assert!(!w.open("a").templates().iter().any(|t| t.custom), "and it stays deleted");
}

#[test]
fn awkward_values_survive() {
    let w = World::new();
    let mut s = w.create();
    let nasty = "  <a>&amp;\"' ]]> \u{1}\u{0}\tüñí🔑\r\nline two\n\n ";
    let input = EntryInput {
        kind: "note".into(),
        title: " <b> & \u{7}title ".into(),
        tags: vec![],
        fields: vec![
            field("", "secret <&>", nasty, true),
            field("", "plain", nasty, false),
            field("", "empty", "", false),
            field("", "spaces", "   ", false),
            field("", "", "", false),
        ],
    };
    let id = s.add(&input).unwrap();
    let s = w.open("a");
    let d = s.detail(&id, true).unwrap();
    assert_eq!(d.title, "<b> & title");
    assert_eq!(d.fields.len(), 4);
    assert_eq!(d.fields[0].value.as_deref(), Some(nasty), "secrets are kept byte for byte");
    let plain = nasty.replace(['\u{1}', '\u{0}'], "").replace("\r\n", "\n");
    assert_eq!(d.fields[1].value.as_deref(), Some(plain.as_str()));
    assert_eq!(d.fields[3].value.as_deref(), Some(""));
}

#[test]
fn bad_input_is_refused() {
    let w = World::new();
    let mut s = w.create();
    let mut i = sftp("x", "y");
    i.fields.push(field("", "path", "dup", false));
    assert!(s.add(&i).is_err());
    let mut i = sftp("x", "y");
    i.fields.push(field("", "Title", "dup", false));
    assert!(s.add(&i).is_err());
    assert!(s.add(&sftp("  ", "y")).is_err());
    assert!(titles(&s).is_empty());
    assert!(matches!(Store::create(&w.device("a"), &w.vault(), PW), Err(StoreError::Invalid(_))));
}

#[test]
fn wrong_password_and_damage_are_told_apart() {
    let w = World::new();
    let mut s = w.create();
    s.add(&sftp("Acme", "1")).unwrap();
    let a = w.device("a");
    assert!(matches!(Store::open(&a, &w.vault(), "nope"), Err(StoreError::WrongPassword)));

    let good = fs::read(w.vault()).unwrap();
    for cut in [0, 5, 100, good.len() / 2, good.len() - 1] {
        fs::write(w.vault(), &good[..cut]).unwrap();
        assert!(
            matches!(Store::open(&a, &w.vault(), PW), Err(StoreError::Damaged(_))),
            "cut at {cut}"
        );
    }
    let s = Store::repair(&a, &w.vault(), PW).unwrap();
    assert_eq!(titles(&s), ["Acme"]);
    assert_eq!(titles(&w.open("b")), ["Acme"]);

    fs::remove_file(w.vault()).unwrap();
    assert!(matches!(Store::open(&a, &w.vault(), PW), Err(StoreError::Missing(_))));
}

#[test]
fn editing_keeps_history() {
    let w = World::new();
    let mut s = w.create();
    let id = s.add(&sftp("Acme", "v0")).unwrap();
    s.update(&id, &sftp("Acme", "v0")).unwrap();
    assert_eq!(s.detail(&id, false).unwrap().history, 0, "no change, no history");
    for n in 1..=4 {
        s.update(&id, &sftp("Acme", &format!("v{n}"))).unwrap();
    }
    let s2 = &mut w.open("a");
    let old: Vec<String> =
        (0..4).map(|n| s2.value(&id, "Password", at(s2, &id, n)).unwrap().to_string()).collect();
    assert_eq!(old, ["v3", "v2", "v1", "v0"]);
    s2.restore_version(&id, at(s2, &id, 3).unwrap()).unwrap();
    assert_eq!(password(s2, "Acme"), "v0");
    assert_eq!(s2.value(&id, "Password", at(s2, &id, 0)).unwrap().as_str(), "v4");
}

/// "That should have been secret": what was there before is no less so.
#[test]
fn a_field_that_was_made_secret_is_secret_in_earlier_versions() {
    let w = World::new();
    let mut s = w.create();
    let entry = |token: &str, secret, command: &str| {
        let combined = |label: &str, text: &str| FieldInput {
            computed: true,
            ..field("", label, text, false)
        };
        let fields = vec![
            field("", "Token", token, secret),
            combined("Curl", "curl -u {Token}"),
            combined("Login", command),
            field("", "Host", "h.example", false),
        ];
        EntryInput { kind: "api".into(), title: "X".into(), tags: vec![], fields }
    };
    let id = s.add(&entry("tok-1", false, "login tok-1")).unwrap();
    s.update(&id, &entry("tok-2", false, "login tok-2")).unwrap();
    s.update(&id, &entry("tok-3", true, "login {Token}")).unwrap();
    // It stays so for those from before if it isn't secret any more.
    s.update(&id, &entry("example", false, "login")).unwrap();
    let list = s.list();
    assert_eq!(list[0].text, ["example", "curl -u example", "login", "h.example"]);
    let earlier = s.history(&id, false).unwrap();
    assert_eq!(earlier.len(), 3);
    for (v, token) in earlier.iter().zip(["tok-3", "tok-2", "tok-1"]) {
        let sent = serde_json::to_string(v).unwrap();
        assert!(!sent.contains("tok-"), "{sent}");
        assert!(v.fields[..3].iter().all(|f| f.secret && !f.empty));
        assert_eq!(v.fields[3].value.as_deref(), Some("h.example"));
        for (key, want) in [("Token", ""), ("Curl", "curl -u "), ("Login", "login ")] {
            assert_eq!(*s.value(&id, key, v.version).unwrap(), format!("{want}{token}"));
        }
    }
    s.restore_version(&id, at(&s, &id, 2).unwrap()).unwrap();
    let now = s.detail(&id, false).unwrap();
    assert!(now.fields[0].secret, "nor does going back to it show it");
    assert_eq!(s.value(&id, "Token", None).unwrap().as_str(), "tok-1");
}

/// In one save it gets another name and is made secret.
#[test]
fn a_renamed_field_that_was_made_secret_is_secret_in_earlier_versions() {
    let w = World::new();
    let mut s = w.create();
    let entry = |fields| EntryInput { kind: "api".into(), title: "X".into(), tags: vec![], fields };
    let host = || field("Host", "Host", "h.example", false);
    let empty = |secret| field("Spare", "Spare", "", secret);
    let id = s.add(&entry(vec![field("", "Token", "tok-1", false), host(), empty(false)])).unwrap();
    let renamed = field("Token", "Bearer", "tok-1", true);
    s.update(&id, &entry(vec![renamed, host(), empty(true)])).unwrap();
    let earlier = s.history(&id, false).unwrap().remove(0);
    assert!(earlier.fields[0].secret && earlier.fields[0].value.is_none());
    assert_eq!(earlier.fields[1].value.as_deref(), Some("h.example"));
    assert_eq!(s.value(&id, "Token", at(&s, &id, 0)).unwrap().as_str(), "tok-1");
}

/// "admin" and "admin": that the password was once the same doesn't make the user name a secret.
#[test]
fn a_user_name_that_was_also_the_password_stays_ordinary() {
    let w = World::new();
    let mut s = w.create();
    let entry = |password: &str, url: &str| EntryInput {
        kind: "login".into(),
        title: "Router".into(),
        tags: vec![],
        fields: vec![
            field("UserName", "User name", "admin", false),
            field("Password", "Password", password, true),
            field("URL", "Website", url, false),
        ],
    };
    let id = s.add(&entry("admin", "http://router")).unwrap();
    s.update(&id, &entry("admin", "http://192.0.2.1")).unwrap();
    s.update(&id, &entry("better", "http://192.0.2.1")).unwrap();
    for v in s.history(&id, false).unwrap() {
        assert_eq!(v.fields[0].value.as_deref(), Some("admin"));
        assert!(v.fields[1].secret && v.fields[1].value.is_none());
    }
    s.restore_version(&id, at(&s, &id, 1).unwrap()).unwrap();
    let now = s.detail(&id, false).unwrap();
    assert_eq!(now.fields[0].value.as_deref(), Some("admin"), "nor does going back to it");
    assert_eq!(password(&s, "Router"), "admin");
    assert!(s.list()[0].text.contains(&"admin".to_string()), "it can still be found");
}

#[test]
fn changes_made_on_two_devices_at_once_are_merged() {
    let w = World::new();
    let mut a = w.create();
    a.add(&sftp("Shared", "original")).unwrap();
    let mut b = w.open("b");
    let base = fs::read(w.vault()).unwrap();

    a.add(&sftp("From A", "a")).unwrap();
    let shared = id(&a, "Shared");
    a.update(&shared, &sftp("Shared", "edited on A")).unwrap();

    // B was offline: its edits start from the old file...
    let from_a = fs::read(w.vault()).unwrap();
    fs::write(w.vault(), &base).unwrap();
    b.add(&sftp("From B", "b")).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(1100));
    b.update(&shared, &sftp("Shared", "edited on B")).unwrap();
    // ...and the sync client then keeps A's file, dropping B's.
    fs::write(w.vault(), &from_a).unwrap();

    assert!(b.sync().unwrap());
    assert_eq!(titles(&b), ["From A", "From B", "Shared"]);
    assert!(a.sync().unwrap());
    assert_eq!(titles(&a), ["From A", "From B", "Shared"]);
    let versions: Vec<String> = (0..2)
        .map(|n| a.value(&shared, "Password", at(&a, &shared, n)).unwrap().to_string())
        .collect();
    assert_eq!(
        (password(&a, "Shared").as_str(), versions[0].as_str()),
        ("edited on B", "edited on A")
    );
    assert_eq!(versions[1], "original");

    // Settled: neither device has anything more to write.
    let settled = fs::read(w.vault()).unwrap();
    assert!(!a.sync().unwrap());
    assert!(!b.sync().unwrap());
    drop((a, b));
    w.open("a");
    w.open("b");
    assert_eq!(fs::read(w.vault()).unwrap(), settled, "devices must not keep rewriting the file");
}

#[test]
fn a_change_the_sync_client_dropped_while_locked_comes_back() {
    let w = World::new();
    let mut a = w.create();
    let base = fs::read(w.vault()).unwrap();
    a.add(&sftp("Only on A", "x")).unwrap();
    drop(a);
    fs::write(w.vault(), &base).unwrap();
    assert_eq!(titles(&w.open("a")), ["Only on A"]);
    assert_eq!(titles(&w.open("b")), ["Only on A"]);
}

#[test]
fn conflict_copies_are_merged_and_tidied() {
    let w = World::new();
    let mut a = w.create();
    let base = fs::read(w.vault()).unwrap();
    a.add(&sftp("In the main file", "x")).unwrap();
    let main = fs::read(w.vault()).unwrap();
    fs::write(w.vault(), &base).unwrap();
    let mut c = w.open("c");
    c.add(&sftp("In the copy", "y")).unwrap();
    let copy = w.dir.path().join("My vault (1).kdbx");
    fs::rename(w.vault(), &copy).unwrap();
    fs::write(w.vault(), &main).unwrap();
    // Same naming pattern, but somebody else's file: leave it alone.
    let other = w.dir.path().join("My vault (2).kdbx");
    Store::create(&w.device("z"), &other, "another password").unwrap();

    assert!(a.sync().unwrap());
    assert_eq!(titles(&a), ["In the copy", "In the main file"]);
    assert!(!copy.exists());
    assert!(other.exists());
    assert_eq!(titles(&w.open("b")), ["In the copy", "In the main file"]);
}

#[test]
fn trash() {
    let w = World::new();
    let mut a = w.create();
    let x = a.add(&sftp("X", "1")).unwrap();
    let y = a.add(&sftp("Y", "1")).unwrap();
    assert!(a.purge(&x).is_err(), "only from the trash");
    let mut b = w.open("b");
    a.delete(&x).unwrap();
    a.delete(&y).unwrap();
    a.purge(&y).unwrap();
    b.sync().unwrap();
    assert!(titles(&b).is_empty());
    assert_eq!(b.list().len(), 1);
    b.undelete(&x).unwrap();
    a.sync().unwrap();
    assert_eq!(titles(&a), ["X"]);
    assert_eq!(a.list().len(), 1);
}

#[test]
fn editing_beats_an_earlier_delete_elsewhere() {
    let w = World::new();
    let mut a = w.create();
    let x = a.add(&sftp("X", "1")).unwrap();
    let mut b = w.open("b");
    let base = fs::read(w.vault()).unwrap();
    a.delete(&x).unwrap();
    let after_delete = fs::read(w.vault()).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(1100));
    fs::write(w.vault(), &base).unwrap();
    b.update(&x, &sftp("X", "2")).unwrap();
    fs::write(w.vault(), &after_delete).unwrap();
    b.sync().unwrap();
    a.sync().unwrap();
    assert_eq!(titles(&a), ["X"]);
    assert_eq!(password(&a, "X"), "2");
}

#[test]
fn saving_while_the_cloud_folder_is_gone() {
    let w = World::new();
    let mut a = w.create();
    let away = w.dir.path().join("away");
    fs::rename(w.vault(), &away).unwrap();
    a.add(&sftp("Offline", "x")).unwrap();
    assert!(a.unsynced().is_some());
    assert!(a.change_password(PW, "another password").is_err(), "this one must reach the file");
    assert_eq!(a.password(), PW);
    a.sync().unwrap();
    assert!(!w.vault().exists());
    fs::rename(&away, w.vault()).unwrap();
    a.sync().unwrap();
    assert!(a.unsynced().is_none());
    assert_eq!(titles(&w.open("b")), ["Offline"]);
}

#[test]
fn password_change_reaches_other_devices() {
    let w = World::new();
    let mut a = w.create();
    a.add(&sftp("X", "1")).unwrap();
    let mut b = w.open("b");
    assert!(matches!(a.change_password("wrong", "new password 1"), Err(StoreError::WrongPassword)));
    assert!(a.change_password(PW, "short").is_err());
    a.change_password(PW, "new password 1").unwrap();
    assert!(matches!(b.sync(), Err(StoreError::PasswordChanged)));
    assert!(matches!(b.add(&sftp("Y", "1")), Err(StoreError::PasswordChanged)));
    assert!(matches!(b.adopt_password("bad guess"), Err(StoreError::WrongPassword)));
    b.adopt_password("new password 1").unwrap();
    b.add(&sftp("Y", "1")).unwrap();
    a.sync().unwrap();
    assert_eq!(titles(&a), ["X", "Y"]);
    assert!(matches!(Store::open(&w.device("b"), &w.vault(), PW), Err(StoreError::WrongPassword)));
}

/// Otherwise someone at the unlocked window could choose a password: put a vault of their own there,
/// type its password, and put the file back.
#[test]
fn a_password_is_only_adopted_with_the_file_it_opens() {
    const THEIRS: &str = "someone else's password";
    let w = World::new();
    let mut a = w.create();
    let mine = fs::read(w.vault()).unwrap();
    let elsewhere = w.dir.path().join("elsewhere.kdbx");
    drop(Store::create(&w.device("z"), &elsewhere, THEIRS).unwrap());
    let theirs = fs::read(&elsewhere).unwrap();

    fs::write(w.vault(), &theirs).unwrap();
    assert!(matches!(a.sync(), Err(StoreError::PasswordChanged)));
    assert!(a.adopt_password(THEIRS).is_err(), "not this vault");
    assert_eq!(a.password(), PW);
    assert!(matches!(a.sync(), Err(StoreError::PasswordChanged)), "still asks");
    fs::write(w.vault(), &mine).unwrap();
    for typed in [THEIRS, PW] {
        assert!(a.adopt_password(typed).is_err(), "there is nothing to adopt any more");
        assert_eq!(a.password(), PW);
    }
    assert!(matches!(a.new_recovery_key(THEIRS), Err(StoreError::WrongPassword)));

    fs::remove_file(w.vault()).unwrap();
    assert!(a.adopt_password(THEIRS).is_err(), "nor a file");
    assert_eq!(a.password(), PW);
    fs::write(w.vault(), &mine).unwrap();
    a.add(&sftp("X", "1")).unwrap();
    assert_eq!(titles(&w.open("b")), ["X"]);
}

#[test]
fn a_new_password_that_cannot_be_adopted_now_can_be_later() {
    let w = World::new();
    let mut a = w.create();
    let mut b = w.open("b");
    a.change_password(PW, "new password 1").unwrap();
    a.add(&sftp("From A", "1")).unwrap();
    // B's own disk can't be written.
    let blocked = b.backups_dir().with_file_name("last.tmp");
    fs::create_dir_all(&blocked).unwrap();
    assert!(b.adopt_password("new password 1").is_err());
    assert_eq!(b.password(), PW);
    fs::remove_dir(&blocked).unwrap();
    assert!(b.add(&sftp("From B", "1")).is_err(), "or it would undo A's changes");
    b.adopt_password("new password 1").unwrap();
    b.add(&sftp("From B", "1")).unwrap();
    a.sync().unwrap();
    assert_eq!(titles(&a), ["From A", "From B"]);
}

#[test]
fn recovery_key() {
    let w = World::new();
    let mut a = w.create();
    assert!(Store::recover_password(&w.vault(), "").is_err());
    let first = a.new_recovery_key(PW).unwrap();
    let second = a.new_recovery_key(PW).unwrap();
    assert!(Store::recover_password(&w.vault(), &first).is_err(), "replaced");
    assert_eq!(Store::recover_password(&w.vault(), &second).unwrap().as_str(), PW);
    a.change_password(PW, "new password 1").unwrap();
    let pw = Store::recover_password(&w.vault(), &second.to_lowercase()).unwrap();
    assert_eq!(pw.as_str(), "new password 1");
    Store::recover(&w.device("b"), &w.vault(), &second, "new password 2", false).unwrap();
    assert_eq!(Store::recover_password(&w.vault(), &second).unwrap().as_str(), "new password 2");
}

#[test]
fn a_recovery_key_needs_the_master_password() {
    let w = World::new();
    let mut a = w.create();
    let refused = |a: &mut Store| {
        let before = fs::read(w.vault()).unwrap();
        for guess in ["", "wrong password", &PW.to_uppercase()] {
            assert!(matches!(a.new_recovery_key(guess), Err(StoreError::WrongPassword)));
        }
        assert_eq!(fs::read(w.vault()).unwrap(), before);
    };
    refused(&mut a);
    assert!(!a.recovery_enabled());
    let key = a.new_recovery_key(PW).unwrap();
    refused(&mut a);
    assert_eq!(Store::recover_password(&w.vault(), &key).unwrap().as_str(), PW, "still works");
    a.change_password(PW, "new password 1").unwrap();
    assert!(matches!(a.new_recovery_key(PW), Err(StoreError::WrongPassword)));
}

#[test]
fn a_vault_with_a_recovery_key_settles() {
    let w = World::new();
    let mut a = w.create();
    a.new_recovery_key(PW).unwrap();
    let saved = fs::read(w.vault()).unwrap();
    let mut b = w.open("b");
    assert_eq!(fs::read(w.vault()).unwrap(), saved, "unlocking must not rewrite the file");
    b.add(&sftp("X", "1")).unwrap();
    let saved = fs::read(w.vault()).unwrap();
    a.sync().unwrap();
    b.sync().unwrap();
    assert_eq!(fs::read(w.vault()).unwrap(), saved, "nor taking in the other's change");
}

// ---- against the real KeePassXC ----

fn keepassxc(args: &[&str], vault: &Path, rest: &[&str], stdin: &str) -> Option<String> {
    use std::io::Write;
    let mut c = Command::new("keepassxc-cli")
        .args(args)
        .arg(vault)
        .args(rest)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    c.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
    let out = c.wait_with_output().unwrap();
    assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    Some(String::from_utf8(out.stdout).unwrap())
}

#[test]
fn keepassxc_reads_and_edits_our_files() {
    if Command::new("keepassxc-cli").arg("--version").output().is_err() {
        eprintln!("skipped: keepassxc-cli is not installed");
        return;
    }
    let w = World::new();
    let mut a = w.create();
    let key = a.new_recovery_key(PW).unwrap();
    let nasty = "p<&>\"' ü🔑";
    let id = a.add(&sftp("Acme", nasty)).unwrap();
    let gone = a.add(&sftp("Gone", "x")).unwrap();
    a.delete(&gone).unwrap();
    a.update(&id, &sftp("Acme", &format!("{nasty}2"))).unwrap();

    let show = keepassxc(&["show", "-q", "-s", "--all"], &w.vault(), &["Acme"], &format!("{PW}\n"))
        .unwrap();
    for want in [format!("Password: {nasty}2"), "UserName: deploy".into(), "Path: /var/www".into()]
    {
        assert!(show.contains(&want), "{want:?} not in {show}");
    }
    let ls = keepassxc(&["ls", "-q", "-R", "-f"], &w.vault(), &[], &format!("{PW}\n")).unwrap();
    assert!(ls.contains("Recycle Bin/Gone"), "{ls}");

    let kind =
        TypeInput { name: "Database".into(), fields: vec![type_field("Server", false, true)] };
    a.save_type(None, &kind).unwrap();

    // Edit and add there, then carry on here.
    keepassxc(&["edit", "-q", "-u", "newuser"], &w.vault(), &["Acme"], &format!("{PW}\n")).unwrap();
    keepassxc(
        &["add", "-q", "-u", "bob", "--url", "example.org"],
        &w.vault(),
        &["Theirs"],
        &format!("{PW}\n"),
    )
    .unwrap();
    assert!(a.sync().unwrap());
    let d = a.detail(&id, true).unwrap();
    assert_eq!(d.kind, "sftp", "template and field order survive KeePassXC");
    assert_eq!(d.fields[0].label, "Site");
    assert_eq!(d.fields[1].value.as_deref(), Some("newuser"));
    assert!(w.open("fresh").templates().iter().any(|t| t.name == "Database"));
    assert_eq!(titles(&a), ["Acme", "Theirs"]);
    let theirs = a.list().into_iter().find(|e| e.title == "Theirs").unwrap();
    assert_eq!(theirs.subtitle, "bob");
    assert_eq!(Store::recover_password(&w.vault(), &key).unwrap().as_str(), PW);

    // A save made there from an older file doesn't bring the old recovery key back.
    let before = fs::read(w.vault()).unwrap();
    let new = a.new_recovery_key(PW).unwrap();
    fs::write(w.vault(), &before).unwrap();
    keepassxc(&["edit", "-q", "-u", "again"], &w.vault(), &["Acme"], &format!("{PW}\n")).unwrap();
    a.sync().unwrap();
    assert!(Store::recover_password(&w.vault(), &key).is_err());
    assert_eq!(Store::recover_password(&w.vault(), &new).unwrap().as_str(), PW);
}

/// It writes all standard fields of every entry, whichever one was changed.
#[test]
fn keepassxc_does_not_empty_a_combined_field() {
    let w = World::new();
    let mut a = w.create();
    let combined = |label: &str, text: &str| FieldInput {
        computed: true,
        in_list: true,
        ..field("", label, text, false)
    };
    let fields = vec![
        field("", "Host", "h.example", false),
        combined("URL", "https://{Host}/"),
        combined("Notes", "on {Host}"),
    ];
    let kind = "x".to_string();
    let id = a.add(&EntryInput { kind, title: "X".into(), tags: vec![], fields }).unwrap();
    a.add(&sftp("Other", "o")).unwrap();
    let view = |s: &Store| {
        let of = |f: vault_core::Field| (f.label, f.value, f.template);
        let fields = s.detail(&id, false).unwrap().fields;
        let subtitle = s.list().into_iter().find(|e| e.id == id).unwrap().subtitle;
        (fields.into_iter().map(of).collect::<Vec<_>>(), subtitle)
    };
    let before = view(&a);
    assert_eq!(before.1, "https://h.example/ \u{b7} on h.example");
    let edit = |args: &[&str], title| {
        keepassxc(&[&["edit", "-q"], args].concat(), &w.vault(), &[title], &format!("{PW}\n"))
    };
    if edit(&["-u", "you"], "Other").is_none() {
        eprintln!("skipped: keepassxc-cli is not installed");
        return;
    }
    assert!(a.sync().unwrap());
    assert_eq!(view(&a), before);
    edit(&["--url", "typed.example"], "X").unwrap();
    assert!(a.sync().unwrap());
    let (fields, _) = view(&a);
    let values: Vec<_> = fields.iter().map(|f| (f.0.as_str(), f.1.as_deref().unwrap())).collect();
    let want = [
        ("Host", "h.example"),
        ("URL (combined)", "https://h.example/"),
        ("Notes", "on h.example"),
        ("URL", "typed.example"),
    ];
    assert_eq!(values, want);
}

/// One computer still has the old key in memory when the other app saves the file with the new one.
#[test]
fn keepassxc_does_not_bring_back_a_replaced_recovery_key() {
    if Command::new("keepassxc-cli").arg("--version").output().is_err() {
        eprintln!("skipped: keepassxc-cli is not installed");
        return;
    }
    let new_password = "a brand new password";
    for change_password in [false, true] {
        let w = World::new();
        let mut a = w.create();
        let old = a.new_recovery_key(PW).unwrap();
        let mut b = w.open("b");
        a_second();
        let new = a.new_recovery_key(PW).unwrap();
        drop(a);
        a_second();
        let args: &[&str] =
            if change_password { &["db-edit", "-q", "-p"] } else { &["mkdir", "-q"] };
        let rest: &[&str] = if change_password { &[] } else { &["New group"] };
        let input = format!("{PW}\n{new_password}\n{new_password}\n");
        keepassxc(args, &w.vault(), rest, &input).unwrap();
        if change_password {
            b.adopt_password(new_password).unwrap();
        } else {
            b.sync().unwrap();
        }
        assert!(Store::recover_password(&w.vault(), &old).is_err());
        let gives = Store::recover_password(&w.vault(), &new).unwrap();
        assert_eq!(gives.as_str(), if change_password { new_password } else { PW });
    }
}

#[test]
fn large_vault_is_quick() {
    let w = World::new();
    let mut s = w.create();
    s.add_many_for_test(&(0..3000).map(|n| sftp(&format!("Entry {n}"), "pw")).collect::<Vec<_>>());
    let t = std::time::Instant::now();
    let s = w.open("a");
    let open = t.elapsed();
    let t = std::time::Instant::now();
    assert_eq!(s.list().len(), 3000);
    let list = t.elapsed();
    let mut s = s;
    let t = std::time::Instant::now();
    s.add(&sftp("one more", "x")).unwrap();
    println!("3000 entries: open {open:?}, list {list:?}, save {:?}", t.elapsed());
}
