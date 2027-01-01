use std::{
    fs,
    io::{self, ErrorKind, Write},
    path::Path,
    thread::sleep,
    time::Duration,
};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// When the master password has to be typed, as opposed to using Windows Hello.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MasterEvery {
    /// Every time; Windows Hello is never offered
    Unlock,
    /// Once after each start of the app
    Launch,
    /// Once in this many days, even if the app is restarted
    Days(u32),
}

impl MasterEvery {
    /// The page doesn't offer more than a month. Anyone at an unlocked window can ask for more.
    pub fn is_allowed(self) -> bool {
        !matches!(self, MasterEvery::Days(32..))
    }
}

/// Windows Hello setup. Nothing in it is secret, but the master password is only sealed to a key that has
/// the right code: anyone who can write this file could put another one in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloSetup {
    /// What Windows Hello signs; the signature is the secret
    pub challenge: [u8; 32],
    /// The master password is sealed to this key
    pub public: [u8; 32],
    /// Made with the open vault, see [`crate::session`]. Up to 0.3.0 there was none.
    #[serde(default)]
    pub code: Option<[u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub vault_path: Option<String>,
    /// Lock after this many idle minutes; 0 means never
    pub lock_after_min: u32,
    /// Lock when Windows locks, another user is chosen, or the computer goes to sleep
    pub lock_with_windows: bool,
    pub master_every: MasterEvery,
    pub hello: Option<HelloSetup>,
    pub hotkey: Option<String>,
    /// 0 means never. Only changed with [`Settings::set_clear_clipboard`].
    pub clear_clipboard_sec: u32,
    /// That 0 was chosen. Up to 0.3.0 it was the default.
    never_clear_clipboard: bool,
    pub hide_after_copy: bool,
    /// See [`crate::update`]
    pub check_updates: bool,
    /// The file is there, but couldn't be read. So it is kept aside before it is replaced.
    #[serde(skip)]
    unread: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            vault_path: None,
            lock_after_min: 15,
            lock_with_windows: true,
            master_every: MasterEvery::Launch,
            hello: None,
            hotkey: None,
            clear_clipboard_sec: 60,
            never_clear_clipboard: false,
            hide_after_copy: false,
            check_updates: true,
            unread: false,
        }
    }
}

impl Settings {
    pub fn load(dir: &Path) -> Self {
        let mut s = match read(&dir.join("settings.json")) {
            Ok(values) => Settings::from_values(values),
            Err(e) => Settings { unread: e.kind() != ErrorKind::NotFound, ..Settings::default() },
        };
        if s.clear_clipboard_sec == 0 && !s.never_clear_clipboard {
            s.clear_clipboard_sec = Settings::default().clear_clipboard_sec;
        }
        if !s.master_every.is_allowed() {
            s.master_every = Settings::default().master_every;
        }
        s
    }

    /// Leaves out only what this version doesn't know, such as a new choice for one of them.
    fn from_values(values: Map<String, Value>) -> Self {
        let (mut s, mut known) = (Settings::default(), Map::new());
        for (name, value) in values {
            known.insert(name.clone(), value);
            match serde_json::from_value(Value::Object(known.clone())) {
                Ok(with_it) => s = with_it,
                Err(_) => drop(known.remove(&name)),
            }
        }
        s
    }

    pub fn set_clear_clipboard(&mut self, secs: u32) {
        self.clear_clipboard_sec = secs;
        self.never_clear_clipboard = secs == 0;
    }

    pub fn save(&mut self, dir: &Path) -> io::Result<()> {
        let file = dir.join("settings.json");
        if self.unread && file.exists() {
            fs::rename(&file, dir.join("settings.unreadable.json"))?;
        }
        self.unread = false;
        write_atomic(&file, &serde_json::to_vec_pretty(self)?)
    }
}

/// Tries for a second: another program, such as a virus scanner, may have the file open for a moment.
fn read(file: &Path) -> io::Result<Map<String, Value>> {
    let mut tries = 0;
    loop {
        match fs::read(file).and_then(|b| Ok(serde_json::from_slice(&b)?)) {
            Err(e) if e.kind() != ErrorKind::NotFound && tries < 10 => tries += 1,
            r => return r,
        }
        sleep(Duration::from_millis(100));
    }
}

pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    let mut f = fs::File::create(&tmp)?;
    f.write_all(bytes)?;
    // Or the new name can be on the disk before the content is, if the power fails.
    f.sync_all()?;
    drop(f);
    fs::rename(tmp, path)
}
