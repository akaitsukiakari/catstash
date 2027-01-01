//! Locked or unlocked, and when to change between them. No UI here, and the time is always passed
//! in, so all of the timeout rules can be tested.

use std::{
    fs,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use serde::{Deserialize, Serialize};
use vault_core::{
    seal::{seal_to, Keypair},
    Store, StoreError, Zeroizing,
};

use crate::{
    clock::Moment,
    settings::{write_atomic, HelloSetup, MasterEvery, Settings},
};

const HELLO_PURPOSE: &str = "vault windows hello v1";

/// The master password, sealed so that only Windows Hello can open it.
#[derive(Clone, Serialize, Deserialize)]
struct Sealed {
    password: Vec<u8>,
    /// When the master password was last typed
    typed_at: SystemTime,
    /// Without it, someone could put another date in the file.
    #[serde(default)]
    code: Option<[u8; 32]>,
}

impl Sealed {
    fn code(&self, store: &Store, settings: &Settings) -> [u8; 32] {
        let hello = settings.hello.as_ref().map(|h| (h.challenge, h.public));
        let all = (hello, settings.master_every, &self.password, self.typed_at);
        let message = serde_json::to_vec(&all).expect("this is plain data");
        store.code("windows hello password v1", &message)
    }
}

/// Without a code yet
pub fn hello_setup(challenge: [u8; 32], signature: &[u8]) -> HelloSetup {
    HelloSetup { challenge, public: Keypair::derive(HELLO_PURPOSE, signature).public(), code: None }
}

/// See [`HelloSetup`]
fn setup_code(store: &Store, h: &HelloSetup) -> [u8; 32] {
    store.code("windows hello setup v1", &[h.challenge, h.public].concat())
}

pub struct Session {
    pub dir: PathBuf,
    pub settings: Settings,
    pub unlocked: bool,
    /// How often it was locked, to notice that it happened in the meantime
    pub locks: u64,
    /// Changes to the vault that were asked for and haven't finished. Locking doesn't drop them.
    pub changes: usize,
    /// Entries that were edited on two computers, until the person has read that. Only their ids, so that
    /// nothing about them is here while it is locked.
    pub edited_twice: Vec<String>,
    sealed: Option<Sealed>,
    /// When the master password was last typed, as far as known
    typed_at: SystemTime,
    /// The setup for Windows Hello isn't known to be the owner's, so nothing was sealed for it. See
    /// [`Session::check_hello`].
    pub hello_unchecked: bool,
    last_activity: Moment,
}

impl Session {
    pub fn new(dir: PathBuf, now: Moment) -> Self {
        let settings = Settings::load(&dir);
        let mut s = Session {
            dir,
            settings,
            unlocked: false,
            locks: 0,
            changes: 0,
            edited_twice: Vec::new(),
            sealed: None,
            typed_at: SystemTime::UNIX_EPOCH,
            hello_unchecked: false,
            last_activity: now,
        };
        if matches!(s.settings.master_every, MasterEvery::Days(_)) {
            s.sealed = fs::read(s.sealed_file()).ok().and_then(|b| serde_json::from_slice(&b).ok());
            s.typed_at = s.sealed.as_ref().map_or(s.typed_at, |sealed| sealed.typed_at);
        }
        s
    }

    fn sealed_file(&self) -> PathBuf {
        self.dir.join("hello.json")
    }

    pub fn touch(&mut self, now: Moment) {
        self.last_activity = now;
    }

    pub fn vault_path(&self) -> Option<PathBuf> {
        self.settings.vault_path.as_ref().map(PathBuf::from)
    }

    /// `store` was unlocked with a typed password.
    pub fn unlocked_by_typing(&mut self, store: &Store, now: Moment) {
        self.unlocked = true;
        self.touch(now);
        self.arm(store, now.wall);
    }

    pub fn unlocked_by_hello(&mut self, now: Moment) {
        self.unlocked = true;
        self.touch(now);
    }

    /// Seal the current password for Windows Hello, if it is set up. `typed_at` is when the
    /// person last proved they know it.
    pub fn arm(&mut self, store: &Store, typed_at: SystemTime) {
        self.typed_at = typed_at;
        let wanted = self.settings.master_every != MasterEvery::Unlock;
        let hello = self.settings.hello.as_ref().filter(|_| wanted);
        let ours = hello.filter(|h| h.code == Some(setup_code(store, h)));
        self.hello_unchecked = hello.is_some() && ours.is_none();
        self.sealed = ours.map(|h| {
            let password = seal_to(&h.public, store.password());
            let mut sealed = Sealed { password, typed_at, code: None };
            sealed.code = Some(sealed.code(store, &self.settings));
            sealed
        });
        self.persist_sealed();
    }

    /// Set up Windows Hello with its signature over `challenge`.
    pub fn enable_hello(
        &mut self,
        store: &Store,
        challenge: [u8; 32],
        signature: &[u8],
        now: SystemTime,
    ) -> Result<(), StoreError> {
        let mut h = hello_setup(challenge, signature);
        h.code = Some(setup_code(store, &h));
        self.settings.hello = Some(h);
        let saved = self.save_settings();
        self.arm(store, now);
        saved
    }

    /// There was no valid code, as after an update. `signature` is what Windows Hello made of `challenge`, if
    /// it did. If that gives the key in the settings, they are the owner's, and get a code. If not, Windows
    /// Hello is turned off, and this returns false.
    pub fn check_hello(
        &mut self,
        store: &Store,
        challenge: [u8; 32],
        signature: Option<&[u8]>,
    ) -> Result<bool, StoreError> {
        let still = self.settings.hello.as_ref().filter(|h| h.challenge == challenge);
        let Some(h) = still.filter(|_| self.hello_unchecked) else { return Ok(true) };
        let right = |s: &&[u8]| hello_setup(challenge, s).public == h.public;
        if let Some(signature) = signature.filter(right) {
            self.enable_hello(store, challenge, signature, self.typed_at)?;
            return Ok(true);
        }
        self.disable_hello()?;
        Ok(false)
    }

    pub fn disable_hello(&mut self) -> Result<(), StoreError> {
        self.settings.hello = None;
        self.hello_unchecked = false;
        self.forget_hello();
        self.save_settings()
    }

    /// For after unlocking with Windows Hello: whether this app sealed the password that was used, on the date
    /// and for the days that are given. Before that there is no way to tell.
    pub fn sealed_here(&self, store: &Store) -> bool {
        let code = |s: &Sealed| s.code == Some(s.code(store, &self.settings));
        self.sealed.as_ref().is_some_and(code)
    }

    /// The "ask for the master password" setting changed. Doesn't restart the count of days.
    pub fn rearm(&mut self, store: &Store) {
        self.arm(store, self.typed_at);
    }

    /// Keep the sealed password on disk only if it has to survive a restart.
    fn persist_sealed(&self) {
        let keep = matches!(self.settings.master_every, MasterEvery::Days(_));
        match &self.sealed {
            Some(s) if keep => {
                let _ = serde_json::to_vec(s).map(|b| write_atomic(&self.sealed_file(), &b));
            }
            _ => {
                let _ = fs::remove_file(self.sealed_file());
            }
        }
    }

    pub fn forget_hello(&mut self) {
        self.sealed = None;
        self.persist_sealed();
    }

    /// Whether Windows Hello can be used for the next unlock.
    pub fn hello_ready(&self, now: Moment) -> bool {
        let (Some(_), Some(sealed)) = (&self.settings.hello, &self.sealed) else { return false };
        if sealed.code.is_none() {
            return false; // from before there was one
        }
        match self.settings.master_every {
            MasterEvery::Unlock => false,
            MasterEvery::Launch => true,
            // An error means the clock went backwards: ask for the password.
            MasterEvery::Days(d) => now
                .wall
                .duration_since(sealed.typed_at)
                .is_ok_and(|t| t < Duration::from_secs(u64::from(d) * 86_400)),
        }
    }

    /// Open the sealed password with the signature Windows Hello produced.
    pub fn password_from_hello(&self, signature: &[u8]) -> Option<Zeroizing<String>> {
        Keypair::derive(HELLO_PURPOSE, signature).open(&self.sealed.as_ref()?.password)
    }

    pub fn lock(&mut self) {
        self.unlocked = false;
        self.locks += 1;
    }

    /// Lock if it has been idle long enough. Time asleep counts.
    pub fn lock_if_idle(&mut self, now: Moment) -> bool {
        let limit = Duration::from_secs(u64::from(self.settings.lock_after_min) * 60);
        if self.unlocked && !limit.is_zero() && now.since(self.last_activity) >= limit {
            self.lock();
            return true;
        }
        false
    }

    pub fn save_settings(&mut self) -> Result<(), StoreError> {
        Ok(self.settings.save(&self.dir)?)
    }

    /// `store` was unlocked with a typed password, and is the one to use from now on. If it is another vault,
    /// Windows Hello is off for it, until the person turns it on: there is a box for that on the same screen.
    pub fn use_vault(&mut self, path: &Path, store: &Store, now: Moment) -> Result<(), StoreError> {
        self.settings.vault_path = Some(path.to_string_lossy().into_owned());
        self.arm(store, now.wall);
        if self.hello_unchecked {
            self.disable_hello()?;
        }
        self.save_settings()?;
        self.unlocked = true;
        self.touch(now);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PW: &str = "correct horse battery";

    struct T {
        dir: tempfile::TempDir,
    }
    impl T {
        fn new() -> Self {
            T { dir: tempfile::tempdir().unwrap() }
        }
        fn session(&self, now: Moment) -> Session {
            Session::new(self.dir.path().join("app"), now)
        }
        fn store(&self) -> Store {
            let (app, vault) = (self.dir.path().join("app"), self.dir.path().join("v.kdbx"));
            if vault.exists() {
                Store::open(&app, &vault, PW).unwrap()
            } else {
                Store::create(&app, &vault, PW).unwrap()
            }
        }
    }
    fn mins(n: u64) -> Duration {
        Duration::from_secs(n * 60)
    }

    #[test]
    fn hello_after_the_first_typed_unlock() {
        let (t, now) = (T::new(), Moment::now());
        let mut s = t.session(now);
        s.enable_hello(&t.store(), [1; 32], b"signature", now.wall).unwrap();
        let mut s = t.session(now);
        assert!(!s.hello_ready(now));
        s.unlocked_by_typing(&t.store(), now);
        s.lock();
        assert!(!s.unlocked);
        assert!(s.hello_ready(now + mins(100_000)));
        assert_eq!(s.password_from_hello(b"signature").unwrap().as_str(), PW);
        assert!(s.password_from_hello(b"other").is_none());

        assert!(!t.session(now).hello_ready(now), "a restart needs the password again");
        assert!(!s.sealed_file().exists());
    }

    #[test]
    fn days_survive_a_restart_and_run_out() {
        let (t, now) = (T::new(), Moment::now());
        let mut s = t.session(now);
        s.settings.master_every = MasterEvery::Days(7);
        s.enable_hello(&t.store(), [1; 32], b"signature", now.wall).unwrap();
        let on_disk = fs::read(s.sealed_file()).unwrap();
        assert!(!String::from_utf8_lossy(&on_disk).contains(PW));

        let mut s = t.session(now);
        assert!(s.hello_ready(now + mins(60 * 24 * 6)));
        s.unlocked_by_hello(now + mins(60 * 24 * 6));
        assert!(!s.hello_ready(now + mins(60 * 24 * 7)), "using Windows Hello doesn't extend it");
        assert!(!s.hello_ready(Moment { wall: now.wall - mins(5), ..now }));
    }

    /// Or changing the setting to and fro at the unlocked window would put off the master password.
    #[test]
    fn changing_the_setting_does_not_restart_the_days() {
        let (t, now) = (T::new(), Moment::now());
        let mut s = t.session(now);
        s.settings.master_every = MasterEvery::Days(7);
        s.enable_hello(&t.store(), [1; 32], b"signature", now.wall).unwrap();

        let mut s = t.session(now);
        let later = now + mins(60 * 24 * 6);
        s.unlocked_by_hello(later);
        for every in [MasterEvery::Unlock, MasterEvery::Launch, MasterEvery::Days(7)] {
            s.settings.master_every = every;
            s.rearm(&t.store());
        }
        assert!(s.hello_ready(later));
        assert!(!s.hello_ready(later + mins(60 * 24)));
        s.settings.master_every = MasterEvery::Unlock;
        s.rearm(&t.store());
        s.unlocked_by_typing(&t.store(), later);
        s.settings.master_every = MasterEvery::Days(7);
        s.rearm(&t.store());
        assert!(s.hello_ready(later + mins(60 * 24 * 6)), "typed in the meantime");
    }

    #[test]
    fn at_most_a_month_of_days() {
        for (every, ok) in [
            (MasterEvery::Unlock, true),
            (MasterEvery::Launch, true),
            (MasterEvery::Days(1), true),
            (MasterEvery::Days(31), true),
            (MasterEvery::Days(32), false),
            (MasterEvery::Days(u32::MAX), false),
        ] {
            assert_eq!(every.is_allowed(), ok, "{every:?}");
        }
    }

    #[test]
    fn every_unlock_never_offers_hello() {
        let (t, now) = (T::new(), Moment::now());
        let mut s = t.session(now);
        s.settings.master_every = MasterEvery::Unlock;
        s.enable_hello(&t.store(), [1; 32], b"signature", now.wall).unwrap();
        s.unlocked_by_typing(&t.store(), now);
        assert!(!s.hello_ready(now));
    }

    #[test]
    fn idle_lock() {
        let (t, now) = (T::new(), Moment::now());
        let mut s = t.session(now);
        assert!(!s.lock_if_idle(now + mins(60)), "already locked");
        s.unlocked_by_typing(&t.store(), now);
        assert!(!s.lock_if_idle(now + mins(14)));
        s.touch(now + mins(14));
        assert!(!s.lock_if_idle(now + mins(28)));
        assert!(s.lock_if_idle(now + mins(29)));
        s.settings.lock_after_min = 0;
        s.unlocked_by_typing(&t.store(), now);
        assert!(!s.lock_if_idle(now + mins(100_000)));
    }

    #[test]
    fn the_idle_lock_is_not_put_off_by_the_clock() {
        let (t, now) = (T::new(), Moment::now());
        let mut s = t.session(now);
        let store = t.store();
        s.unlocked_by_typing(&store, now);
        let back = Moment { wall: now.wall - mins(120), ..now };
        assert!(!s.lock_if_idle(back + mins(14)));
        assert!(s.lock_if_idle(back + mins(15)), "the clock was set back");
        s.unlocked_by_typing(&store, now);
        let asleep = Moment { steady: now.steady, ..now + mins(15) };
        assert!(s.lock_if_idle(asleep), "the other one stood still");
    }

    /// Up to 0.3.0 the default was never to clear it, and that was written to the file.
    #[test]
    fn copied_secrets_are_cleared_after_a_minute_unless_told_otherwise() {
        let t = T::new();
        let dir = t.dir.path().join("app");
        let file = dir.join("settings.json");
        assert_eq!(Settings::load(&dir).clear_clipboard_sec, 60, "a new install");
        fs::create_dir_all(&dir).unwrap();
        for (before, now) in [(0, 60), (15, 15), (300, 300)] {
            // As 0.3.0 wrote it
            let old = format!(
                r#"{{"vault_path":"v.kdbx","lock_after_min":15,"master_every":"launch","hello":null,
                "hotkey":null,"clear_clipboard_sec":{before},"hide_after_copy":false}}"#
            );
            fs::write(&file, old).unwrap();
            let s = Settings::load(&dir);
            assert_eq!((s.vault_path.as_deref(), s.clear_clipboard_sec), (Some("v.kdbx"), now));
        }
        for chosen in [0, 30, 0] {
            let mut s = Settings::load(&dir);
            s.set_clear_clipboard(chosen);
            s.save(&dir).unwrap();
            assert_eq!(Settings::load(&dir).clear_clipboard_sec, chosen, "it stays");
        }
    }

    /// Or the owner would have to choose the vault again after an update that knows more.
    #[test]
    fn one_unknown_setting_does_not_lose_the_others() {
        let t = T::new();
        let dir = t.dir.path().join("app");
        fs::create_dir_all(&dir).unwrap();
        let file = br#"{"hello":[],"hotkey":7,"lock_after_min":5,"from_the_future":1,
            "master_every":{"weeks":2},"vault_path":"v.kdbx"}"#;
        fs::write(dir.join("settings.json"), file).unwrap();
        let s = Settings::load(&dir);
        assert_eq!((s.vault_path.as_deref(), s.lock_after_min), (Some("v.kdbx"), 5));
        assert_eq!((s.master_every, s.hello, s.hotkey), (MasterEvery::Launch, None, None));
    }

    #[test]
    fn settings_that_can_not_be_read_are_kept() {
        let t = T::new();
        let dir = t.dir.path().join("app");
        let (file, kept) = (dir.join("settings.json"), dir.join("settings.unreadable.json"));
        fs::create_dir_all(&dir).unwrap();
        for bad in ["{ nonsense", "", "[]"] {
            fs::write(&file, bad).unwrap();
            let mut s = Settings::load(&dir);
            assert_eq!((s.vault_path.as_deref(), s.lock_after_min), (None, 15), "the defaults");
            assert_eq!(fs::read_to_string(&file).unwrap(), bad, "it may be readable next time");
            for minutes in [5, 6] {
                s.lock_after_min = minutes;
                s.save(&dir).unwrap();
                assert_eq!(Settings::load(&dir).lock_after_min, minutes);
                assert_eq!(fs::read_to_string(&kept).ok().as_deref(), Some(bad), "kept aside");
            }
        }
    }

    /// As when another program has the file open
    #[test]
    fn settings_that_can_not_be_read_for_a_moment() {
        let t = T::new();
        let dir = t.dir.path().join("app");
        let (file, good) = (dir.join("settings.json"), dir.join("good"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(&file, "").unwrap();
        fs::write(&good, r#"{"vault_path":"v.kdbx"}"#).unwrap();
        let later = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(250));
            fs::rename(good, file).unwrap();
        });
        assert_eq!(Settings::load(&dir).vault_path.as_deref(), Some("v.kdbx"));
        later.join().unwrap();
    }
}
