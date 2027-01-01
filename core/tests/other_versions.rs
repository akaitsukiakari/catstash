//! Vaults that earlier versions of the app and KeePassXC wrote must open here with everything in them,
//! and still open in KeePassXC after that.
//!
//! The files in `vaults/` were written by the real programs. All that is in them is made up.

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use keepass::{Database, DatabaseKey};
use tempfile::TempDir;
use vault_core::{EntryInput, FieldInput, Store};

const PW: &str = "correct horse battery";

struct World {
    dir: TempDir,
}

impl World {
    fn new(file: &[u8]) -> Self {
        let w = World { dir: tempfile::tempdir().unwrap() };
        fs::write(w.vault(), file).unwrap();
        w
    }
    fn vault(&self) -> PathBuf {
        self.dir.path().join("Vault.kdbx")
    }
    fn open(&self, device: &str) -> Store {
        Store::open(&self.dir.path().join(device), &self.vault(), PW).unwrap()
    }
}

/// Every entry: its name, with "/" if it is in the trash, its fields, and its earlier passwords
fn view(s: &Store) -> Vec<String> {
    let password = |id: &str, v| s.value(id, "Password", v).unwrap().to_string();
    s.list()
        .into_iter()
        .map(|e| {
            let d = s.detail(&e.id, true).unwrap();
            let value = |f: vault_core::Field| f.value.filter(|v| !v.is_empty());
            let fields = d.fields.into_iter().filter_map(|f| Some((f.label.clone(), value(f)?)));
            let fields: Vec<String> = fields.map(|(label, v)| format!("{label}={v}")).collect();
            let earlier: Vec<String> = s
                .history(&e.id, false)
                .unwrap()
                .iter()
                .map(|v| password(&e.id, v.version))
                .collect();
            let trash = if e.deleted { "/" } else { "" };
            format!("{}{trash}: {}; {}", e.title, fields.join(", "), earlier.join(", "))
        })
        .collect()
}

fn id(s: &Store, title: &str) -> String {
    s.list().into_iter().find(|e| e.title == title).unwrap().id
}

/// Change one field the way the window does: everything it was shown goes back.
fn edit(s: &mut Store, title: &str, label: &str, value: &str) {
    let id = id(s, title);
    let d = s.detail(&id, true).unwrap();
    let fields = d.fields.into_iter().map(|f| FieldInput {
        computed: f.template.is_some(),
        value: if f.label == label { value.into() } else { f.template.or(f.value).unwrap() },
        key: f.key,
        label: f.label,
        secret: f.secret,
        multiline: f.multiline,
        in_list: f.in_list,
    });
    let input = EntryInput { kind: d.kind, title: d.title, tags: d.tags, fields: fields.collect() };
    s.update(&id, &input).unwrap();
}

/// `None` if it isn't installed
fn keepassxc(args: &[&str], vault: &Path, rest: &[&str]) -> Option<String> {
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
    c.stdin.take().unwrap().write_all(format!("{PW}\n").as_bytes()).unwrap();
    let out = c.wait_with_output().unwrap();
    assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    Some(String::from_utf8(out.stdout).unwrap())
}

#[test]
fn vaults_from_earlier_versions() {
    let vaults: [(&str, &[u8], &str); 3] = [
        (
            "0.1.0",
            include_bytes!("vaults/0.1.0.kdbx"),
            "AXBG-TMA9-V2WJ-3JRV-3HXG-BQM7-AZF3-7GYP-B90R",
        ),
        (
            "0.2.0",
            include_bytes!("vaults/0.2.0.kdbx"),
            "J5ZB-4AAM-BP0S-H64P-B6B8-T07B-VKAC-N755-5WA8",
        ),
        (
            "0.3.0",
            include_bytes!("vaults/0.3.0.kdbx"),
            "SEY4-64Z6-5B3W-9HS3-CTNN-V2AC-Y0SS-EY24-8XKX",
        ),
    ];
    for (version, file, key) in vaults {
        println!("{version}");
        let w = World::new(file);
        let gives = || Store::recover_password(&w.vault(), key).unwrap().to_string();
        // 0.2.0 still called this field "Site", 0.3.0 has combined fields to choose freely.
        let host = if version == "0.2.0" { "Site" } else { "Host" };
        let (command, curl) = match version {
            "0.3.0" => (
                "ssh -p 2222 root@10.0.0.5",
                ", Curl=curl -u id-123:api-secret https://api.example.com",
            ),
            _ => ("ssh root@10.0.0.5", ""),
        };
        let mut want = vec![
            format!("Acme SFTP: {host}=sftp.example.com, User=deploy, Password=sftp-secret, Path=/var/www, Notes=line one\nline two; "),
            format!("Box: IP=10.0.0.5, User=root, Password=ssh-secret, Port=2222, SSH command={command}; "),
            "Edited: Username=me, Password=v3; v2, v1, v0".to_string(),
            "Nasty: Content=  <a>&amp;\"' ]]> \tüñí🔑\nline two\n\n ; ".to_string(),
            format!("Service: Client ID=id-123, Client secret=api-secret, URL=https://api.example.com{curl}; "),
            "Trashed/: Password=t; ".to_string(),
        ];
        let has_type = |s: &Store| s.templates().iter().any(|t| t.custom && t.name == "Database");

        let mut a = w.open("a");
        assert_eq!(view(&a), want);
        assert_eq!(has_type(&a), version != "0.1.0");
        assert_eq!(gives(), PW);

        // Two computers change it at the same time.
        let mut b = w.open("b");
        let before = fs::read(w.vault()).unwrap();
        edit(&mut a, "Edited", "Password", "v4");
        fs::write(w.vault(), before).unwrap();
        let trashed = id(&b, "Trashed");
        b.undelete(&trashed).unwrap();
        a.sync().unwrap();
        b.sync().unwrap();
        want[2] = "Edited: Username=me, Password=v4; v3, v2, v1, v0".into();
        want[5] = "Trashed: Password=t; ".into();
        for s in [a, b, w.open("c")] {
            assert_eq!(view(&s), want);
            assert_eq!(has_type(&s), version != "0.1.0");
        }
        assert_eq!(gives(), PW);

        let show = ["show", "-q", "-s", "--all"];
        let Some(shown) = keepassxc(&show, &w.vault(), &["Edited"]) else { continue };
        assert!(shown.contains("Password: v4") && shown.contains("UserName: me"), "{shown}");
        keepassxc(&["edit", "-q", "-u", "you"], &w.vault(), &["Edited"]).unwrap();
        want[2] = "Edited: Username=you, Password=v4; v4, v3, v2, v1, v0".into();
        assert_eq!(view(&w.open("a")), want);
        assert_eq!(gives(), PW);
    }
}

/// 0.1.0 kept in another way which password the recovery key gives.
#[test]
fn a_vault_with_a_recovery_key_from_0_1_is_not_rewritten() {
    const NEW: &str = "a brand new password";
    let file = include_bytes!("vaults/0.1.0.kdbx");
    let key = "AXBG-TMA9-V2WJ-3JRV-3HXG-BQM7-AZF3-7GYP-B90R";
    let w = World::new(file);
    let mut a = w.open("a");
    let mut b = w.open("b");
    assert!(fs::read(w.vault()).unwrap() == file, "0.1.0 would write it again, too");
    edit(&mut a, "Edited", "Password", "v4");
    let saved = fs::read(w.vault()).unwrap();
    assert!(b.sync().unwrap());
    a.sync().unwrap();
    drop(w.open("a"));
    assert!(fs::read(w.vault()).unwrap() == saved);
    let gives = || Store::recover_password(&w.vault(), key).unwrap().to_string();
    assert_eq!(gives(), PW);
    a.change_password(PW, NEW).unwrap();
    assert_eq!(gives(), NEW);
}

/// The contents of `note.txt` in every version of an entry, the oldest first
fn notes(w: &World, title: &str) -> Vec<Option<String>> {
    let file = fs::read(w.vault()).unwrap();
    let db = Database::parse(&file, DatabaseKey::new().with_password(PW)).unwrap();
    let find = || db.iter_all_entries().find(|e| e.get_title() == Some(title));
    let e = find().unwrap();
    (0..)
        .map_while(|n| e.historical(n))
        .chain(find())
        .map(|v| {
            let note = v.attachment_by_name("note.txt")?;
            Some(String::from_utf8(note.get().clone()).unwrap())
        })
        .collect()
}

#[test]
fn a_vault_from_keepassxc() {
    let w = World::new(include_bytes!("vaults/keepassxc.kdbx"));
    let mut a = w.open("a");
    let want = [
        "Deep: Username=deeper, Password=deep-secret; deep-secret, deep-secret, deep-secret",
        "Mail: Username=me, Password=mail-2, URL=https://mail.example.com; mail-1",
        "Old/: Password=old-secret; ",
    ];
    assert_eq!(view(&a), want);
    let (one, two) = (Some("attached text\n".to_string()), Some("a newer text\n".to_string()));
    assert_eq!(notes(&w, "Deep"), [None, one.clone(), one.clone(), two.clone()]);

    let mut b = w.open("b");
    let before = fs::read(w.vault()).unwrap();
    edit(&mut a, "Deep", "Password", "typed on A");
    fs::write(w.vault(), before).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(1100));
    edit(&mut b, "Deep", "Password", "typed on B");
    let old = id(&b, "Old");
    b.undelete(&old).unwrap();
    a.sync().unwrap();
    b.sync().unwrap();
    let want = [
        "Deep: Username=deeper, Password=typed on B; typed on A, deep-secret, deep-secret, deep-secret, deep-secret",
        want[1],
        "Old: Password=old-secret; ",
    ];
    for s in [a, b, w.open("c")] {
        assert_eq!(view(&s), want);
    }
    assert_eq!(notes(&w, "Deep"), [None, one.clone(), one, two.clone(), two.clone(), two.clone()]);

    let show = ["show", "-q", "-s", "--all"];
    let Some(shown) = keepassxc(&show, &w.vault(), &["Work/Sub/Deep"]) else { return };
    assert!(
        shown.contains("Password: typed on B") && shown.contains("UserName: deeper"),
        "{shown}"
    );
    let export = ["attachment-export", "-q", "--stdout"];
    assert_eq!(keepassxc(&export, &w.vault(), &["Work/Sub/Deep", "note.txt"]), two);
}
