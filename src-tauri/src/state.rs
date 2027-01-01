//! What the app's threads share, and who waits for whom.
//!
//! Anything that uses the vault can take long: the file may be on a synced drive that doesn't
//! answer. So the store has a lock of its own, and the session is only ever held for a moment.
//! That way locking never has to wait. Whoever needs both takes the store first.

use std::{
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard, OnceLock, TryLockError},
    thread::Thread,
    time::{Duration, Instant, SystemTime},
};

use vault_core::{
    store::{survive, survive_with},
    Store, StoreError, Zeroizing,
};

use crate::{clipboard::Copier, clock::Moment, commands::Error, session::Session};

type Result<T> = std::result::Result<T, Error>;

pub struct App {
    session: Mutex<Session>,
    /// Only to be used while the session is unlocked. It can stay a little longer than that, when
    /// something is still using it or has yet to be saved.
    store: Mutex<Option<Store>>,
    copier: Copier,
    /// The thread that clears the clipboard
    clearer: OnceLock<Thread>,
    /// Why the last sync failed, if it did
    problem: Mutex<Option<Error>>,
}

impl App {
    pub fn new(session: Session) -> Self {
        App {
            session: Mutex::new(session),
            store: Mutex::default(),
            copier: Copier::default(),
            clearer: OnceLock::new(),
            problem: Mutex::default(),
        }
    }

    pub fn session(&self) -> MutexGuard<'_, Session> {
        // A panic in one command must not make the app unusable; state is only replaced whole.
        self.session.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn vault_path(&self) -> Result<PathBuf> {
        let path = self.session().vault_path();
        path.ok_or_else(|| Error::new("setup", "No vault has been chosen yet."))
    }

    /// Everything the app copies goes through here. A secret is kept out of the clipboard's history, and
    /// cleared after the time in the settings, or when the vault is locked.
    pub fn copy(&self, get: impl FnOnce() -> Result<(Zeroizing<String>, bool)>) -> Result<()> {
        // Before the text is there: if it locks meanwhile, that has cleared the clipboard already.
        let locks = {
            let s = self.session();
            if !s.unlocked {
                return Err(Error::locked());
            }
            s.locks
        };
        let (text, secret) = get()?;
        if self.session().locks != locks {
            return Err(Error::locked());
        }
        let copied = self.copier.copy(&text, secret, Moment::now(), locks);
        if self.session().locks != locks {
            self.clear_now();
        }
        copied.map_err(|e| Error::new("clipboard", format!("Couldn't copy: {e}")))
    }

    /// Clear a copied secret if it is time. Returns false if that has to be tried again. Can take long, if
    /// another program doesn't answer.
    pub fn clear_copied(&self) -> bool {
        let (after, locks) = {
            let s = self.session();
            (s.settings.clear_clipboard_sec, s.locks)
        };
        after == 0 || self.copier.clear(Duration::from_secs(after.into()), Moment::now(), locks)
    }

    /// Keep doing that on this thread, `every` so often and when [`App::clear_now`] says so.
    pub fn keep_clearing(&self, every: Duration) -> ! {
        let _ = self.clearer.set(std::thread::current());
        loop {
            for _ in 0..20 {
                if self.clear_copied() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            std::thread::park_timeout(every);
        }
    }

    /// After locking. Doesn't wait.
    pub fn clear_now(&self) {
        if let Some(t) = self.clearer.get() {
            t.unpark();
        }
    }

    /// After locking for the last time: wait until it is cleared, but not longer than `max`.
    pub fn wait_until_cleared(&self, max: Duration) {
        let end = Instant::now() + max;
        let never = self.session().settings.clear_clipboard_sec == 0;
        while !never && self.copier.has_secret() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    pub fn problem(&self) -> MutexGuard<'_, Option<Error>> {
        self.problem.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn try_store(&self) -> Option<MutexGuard<'_, Option<Store>>> {
        match self.store.try_lock() {
            Ok(s) => Some(s),
            Err(TryLockError::Poisoned(e)) => Some(e.into_inner()),
            Err(TryLockError::WouldBlock) => None,
        }
    }

    /// Wait for the store, and for changes that were asked for earlier, for as long as `wanted`.
    /// Commands that kept waiting after Lock would use up the threads that the lock screen needs.
    fn wait_for_store(
        &self,
        wanted: impl Fn(&Session) -> bool,
    ) -> Option<MutexGuard<'_, Option<Store>>> {
        loop {
            let store = self.try_store();
            let session = self.session();
            if !wanted(&session) {
                return None;
            }
            if store.is_some() && session.changes == 0 {
                return store;
            }
            drop((session, store));
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Use the unlocked vault. Not done if it is locked before its turn comes.
    pub fn with_store<T>(
        &self,
        f: impl FnOnce(&mut Store) -> std::result::Result<T, StoreError>,
    ) -> Result<T> {
        let mut slot = self.wait_for_store(|s| s.unlocked).ok_or_else(Error::locked)?;
        let store = slot.as_mut().ok_or_else(Error::locked)?;
        survive_with(Error::bug(), || Ok(f(store)?))
    }

    /// Change something the person asked for. That still happens if it is locked before its turn
    /// comes, or it would be lost.
    pub fn change<T>(
        &self,
        f: impl FnOnce(&mut Store) -> std::result::Result<T, StoreError>,
    ) -> Result<T> {
        {
            let mut session = self.session();
            if !session.unlocked {
                return Err(Error::locked());
            }
            session.changes += 1;
        }
        let mut slot = self.store.lock().unwrap_or_else(|e| e.into_inner());
        let result = match slot.as_mut() {
            Some(store) => survive_with(Error::bug(), || Ok(f(store)?)),
            None => Err(Error::locked()),
        };
        self.session().changes -= 1;
        result
    }

    /// Unlock with the store that `open` returns; it is given the app's folder. `then` updates the
    /// session. If Lock is pressed in the meantime, it stays locked.
    pub fn unlock(
        &self,
        open: impl FnOnce(&Path) -> Result<Store>,
        then: impl FnOnce(&mut Session, &Store) -> Result<()>,
    ) -> Result<()> {
        let locks = self.session().locks;
        let cancelled = || Error::new("cancelled", "The vault was locked.");
        let mut slot = self.wait_for_store(|s| s.locks == locks).ok_or_else(cancelled)?;
        let dir = self.session().dir.clone();
        let store = survive(|| open(&dir))?;
        let mut session = self.session();
        if session.locks != locks {
            return Err(cancelled());
        }
        then(&mut session, &store)?;
        *slot = Some(store);
        *self.problem() = None;
        Ok(())
    }

    /// `sign` asks Windows Hello.
    pub fn unlock_with_hello(&self, sign: impl FnOnce(&[u8; 32]) -> Result<Vec<u8>>) -> Result<()> {
        let not_ready = || Error::new("hello", "Use your master password this time.");
        let challenge = {
            let s = self.session();
            if !s.hello_ready(Moment::now()) {
                return Err(not_ready());
            }
            s.settings.hello.as_ref().ok_or_else(not_ready)?.challenge
        };
        // Not holding the session while the prompt is up.
        let signature = Zeroizing::new(sign(&challenge)?);
        let password = self.session().password_from_hello(&signature).ok_or_else(not_ready)?;
        self.unlock(
            |dir| match Store::open(dir, &self.vault_path()?, &password) {
                Err(StoreError::WrongPassword | StoreError::PasswordChanged) => {
                    self.session().forget_hello();
                    Err(StoreError::PasswordChanged.into())
                }
                r => Ok(r?),
            },
            |s, store| {
                if !s.sealed_here(store) {
                    s.forget_hello();
                    return Err(not_ready());
                }
                s.unlocked_by_hello(Moment::now());
                Ok(())
            },
        )
    }

    /// Make sure that the setup for Windows Hello is the owner's, with one prompt, if it isn't known. Returns
    /// false if it is turned off now. `sign` asks Windows Hello.
    pub fn check_hello(&self, sign: impl FnOnce(&[u8; 32]) -> Result<Vec<u8>>) -> Result<bool> {
        let challenge = {
            let s = self.session();
            s.settings
                .hello
                .as_ref()
                .filter(|_| s.unlocked && s.hello_unchecked)
                .map(|h| h.challenge)
        };
        let Some(challenge) = challenge else { return Ok(true) };
        // Not holding the session while the prompt is up.
        let signature = sign(&challenge).ok().map(Zeroizing::new);
        let signature = signature.as_ref().map(|s| s.as_slice());
        self.with_store(|store| self.session().check_hello(store, challenge, signature))
    }

    /// Unlock with the recovery key and set a new master password. If Lock is pressed in the
    /// meantime the password is still changed, and the error says so.
    pub fn recover(&self, key: &str, new: &str, restore: bool) -> Result<()> {
        let mut changed = false;
        let open = |dir: &Path| {
            let store = Store::recover(dir, &self.vault_path()?, key, new, restore)?;
            self.session().arm(&store, SystemTime::now());
            changed = true;
            Ok(store)
        };
        let done = self.unlock(open, |s, store| {
            s.unlocked_by_typing(store, Moment::now());
            Ok(())
        });
        done.map_err(|e| match changed {
            true => Error::new("password_set", "The master password was changed. Use the new one."),
            false => e,
        })
    }

    /// Not at the lock screen: there, anyone could make the owner have to type the master password.
    pub fn disable_hello(&self) -> Result<()> {
        let mut s = self.session();
        if !s.unlocked {
            return Err(Error::locked());
        }
        Ok(s.disable_hello()?)
    }

    pub fn lock(&self) {
        self.lock_if(|_| true);
    }

    /// Returns whether it was unlocked and isn't any more. `wanted` is asked and followed in one go, so that
    /// nobody can unlock in between.
    fn lock_if(&self, wanted: impl FnOnce(&Session) -> bool) -> bool {
        let unlocked = {
            let mut s = self.session();
            if !wanted(&s) {
                return false;
            }
            let unlocked = s.unlocked;
            s.lock(); // also if it is just being unlocked
            unlocked
        };
        self.clear_now();
        self.forget_if_locked();
        unlocked
    }

    /// The person leaves the computer: lock, unless the setting is off. Returns whether that shows.
    pub fn lock_if_away(&self) -> bool {
        self.lock_if(|s| s.settings.lock_with_windows)
    }

    /// The entries that were edited on two computers, until [`Session::edited_twice`] is emptied. One that
    /// is in the trash now isn't worth a notice.
    pub fn edited_twice(&self, store: &mut Store) -> Vec<(String, String)> {
        self.keep_edited_twice(store);
        let ids = self.session().edited_twice.clone();
        let entries = ids.iter().filter_map(|id| store.detail(id, false).ok());
        let mut named: Vec<_> = entries.filter(|e| !e.deleted).map(|e| (e.id, e.title)).collect();
        named.sort_by_cached_key(|(_, title)| title.to_lowercase());
        named
    }

    /// Locking drops the store, and maybe before anyone has seen it.
    fn keep_edited_twice(&self, store: &mut Store) {
        let ids = store.take_edited_twice();
        let known = &mut self.session().edited_twice;
        known.retain(|id| !ids.contains(id));
        known.extend(ids);
    }

    /// Drop a store that was still in use when the session was locked.
    pub fn forget_if_locked(&self) {
        if let Some(mut slot) = self.try_store() {
            let done = |s: &Session| !s.unlocked && s.changes == 0;
            if done(&self.session()) {
                if let Some(mut store) = slot.take() {
                    self.keep_edited_twice(&mut store);
                }
            }
        }
    }

    /// Wait for what is being saved, but not longer than `max`: the drive may not answer.
    pub fn finish(&self, max: Duration) {
        let end = Instant::now() + max;
        while Instant::now() < end {
            if self.try_store().is_some() && self.session().changes == 0 {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Returns whether there is something new to show.
    pub fn sync(&self) -> Result<bool> {
        let result = self.with_store(|store| {
            let seen = |s: &Store| (s.unsynced().map(str::to_owned), s.waiting());
            let before = seen(store);
            let changed = survive(|| store.sync())?;
            Ok(changed || before != seen(store))
        });
        // These have a screen of their own.
        let asks = |e: &&Error| matches!(e.code, "locked" | "password_changed");
        let problem = result.as_ref().err().filter(|e| !asks(e)).cloned();
        let before = std::mem::replace(&mut *self.problem(), problem);
        result.map(|changed| changed || before.is_some())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{mpsc, Arc};

    use super::*;
    use crate::{clipboard::tests::Fake, session::hello_setup, settings::MasterEvery};

    const PW: &str = "correct horse battery";

    struct T {
        dir: tempfile::TempDir,
        app: Arc<App>,
    }

    impl T {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let app = Arc::new(App::new(Session::new(dir.path().join("app"), Moment::now())));
            let path = dir.path().join("v.kdbx");
            let created = app.unlock(
                |d| Ok(Store::create(d, &path, PW)?),
                |s, store| Ok(s.use_vault(&path, store, Moment::now())?),
            );
            created.unwrap();
            T { dir, app }
        }
        fn vault(&self) -> PathBuf {
            self.dir.path().join("v.kdbx")
        }
        fn copy(&self, text: &str) -> Result<()> {
            self.app.copy(|| Ok((text.to_string().into(), true)))
        }
        fn unlock(&self, open: impl FnOnce(&Path) -> Result<Store>) -> Result<()> {
            self.app.unlock(open, |s, store| {
                s.unlocked_by_typing(store, Moment::now());
                Ok(())
            })
        }
        /// Run something that uses the store until the returned sender is dropped.
        fn stall(&self) -> (mpsc::Sender<()>, std::thread::JoinHandle<Result<()>>) {
            let (stop, stopped) = mpsc::channel::<()>();
            let (started, wait) = mpsc::channel();
            let app = self.app.clone();
            let thread = std::thread::spawn(move || {
                app.with_store(|_| {
                    started.send(()).unwrap();
                    let _ = stopped.recv();
                    Ok(())
                })
            });
            wait.recv().unwrap();
            (stop, thread)
        }
    }

    fn quick(what: &str, f: impl FnOnce()) {
        let start = Instant::now();
        f();
        assert!(start.elapsed() < Duration::from_millis(500), "{what}: {:?}", start.elapsed());
    }

    #[test]
    fn locking_does_not_wait_for_a_stalled_sync() {
        let t = T::new();
        let (stop, sync) = t.stall();
        // A command that is waiting its turn
        let app = t.app.clone();
        let list = std::thread::spawn(move || app.with_store(|s| Ok(s.list())));
        quick("touching", || t.app.session().touch(Moment::now()));
        quick("locking", || t.app.lock());
        quick("the waiting command", || {
            assert_eq!(list.join().unwrap().unwrap_err().code, "locked")
        });
        assert!(t.app.store.try_lock().is_err(), "still in use");
        drop(stop);
        sync.join().unwrap().unwrap();
        assert!(t.app.with_store(|_| Ok(())).is_err(), "not usable, even though it is still there");
        t.app.forget_if_locked();
        assert!(t.app.store.lock().unwrap().is_none());
    }

    #[test]
    fn a_change_that_is_waiting_when_it_locks_is_still_made() {
        let t = T::new();
        let (stop, sync) = t.stall();
        let app = t.app.clone();
        let entry = r#"{"kind":"note","title":"Typed during the stall","fields":[]}"#;
        let entry = serde_json::from_str(entry).unwrap();
        let save = std::thread::spawn(move || app.change(|s| s.add(&entry)));
        while t.app.session().changes == 0 {
            std::thread::yield_now();
        }
        quick("locking", || t.app.lock());
        drop(stop);
        // Unlocking again waits for it.
        t.unlock(|dir| Ok(Store::open(dir, &t.vault(), PW)?)).unwrap();
        assert_eq!(t.app.with_store(|s| Ok(s.list().len())).unwrap(), 1);
        sync.join().unwrap().unwrap();
        save.join().unwrap().unwrap();

        assert!(t.app.change::<()>(|_| panic!("made-up bug")).is_err());
        t.app.lock();
        assert!(t.app.store.lock().unwrap().is_none(), "nothing is left waiting");
        assert!(t.app.change(|_| Ok(())).is_err());
    }

    #[test]
    fn the_idle_lock_does_not_wait_for_a_stalled_sync() {
        let t = T::new();
        let (stop, sync) = t.stall();
        let later = Moment::now() + Duration::from_secs(16 * 60);
        quick("idle lock", || assert!(t.app.session().lock_if_idle(later)));
        drop(stop);
        sync.join().unwrap().unwrap();
    }

    /// With this instead of the computer's clipboard
    fn with_board(change: impl FnOnce(&mut Session)) -> (T, Fake) {
        let (mut t, board) = (T::new(), Fake::default());
        let app = Arc::get_mut(&mut t.app).unwrap();
        app.copier = Copier::new(board.clone());
        change(&mut app.session());
        let app = t.app.clone();
        std::thread::spawn(move || app.keep_clearing(Duration::from_secs(60)));
        while t.app.clearer.get().is_none() {
            std::thread::yield_now();
        }
        (t, board)
    }

    #[test]
    fn locking_clears_a_copied_secret_whatever_the_drive_does() {
        let (t, board) = with_board(|_| {});
        let (stop, sync) = t.stall();
        t.copy("secret").unwrap();
        quick("locking", || t.app.lock());
        quick("clearing", || t.app.wait_until_cleared(Duration::from_secs(60)));
        assert_eq!(board.text(), "");
        drop(stop);
        sync.join().unwrap().unwrap();
    }

    #[test]
    fn what_is_copied_while_it_locks_does_not_stay() {
        let (t, board) = with_board(|_| {});
        let copied = t.app.copy(|| {
            t.app.lock();
            t.app.wait_until_cleared(Duration::from_secs(60));
            Ok((String::from("secret").into(), true))
        });
        assert_eq!((copied.unwrap_err().code, board.text().as_str()), ("locked", ""));
    }

    #[test]
    fn nothing_is_copied_while_it_is_locked() {
        let (t, board) = with_board(|_| {});
        t.app.lock();
        assert_eq!((t.copy("secret").unwrap_err().code, board.text().as_str()), ("locked", ""));
    }

    #[test]
    fn quitting_waits_for_what_is_being_copied() {
        let (t, board) = with_board(|_| {});
        let being_copied = board.0.lock().unwrap();
        let app = t.app.clone();
        let copy =
            std::thread::spawn(move || app.copy(|| Ok((String::from("secret").into(), true))));
        std::thread::sleep(Duration::from_millis(100));
        t.app.lock();
        let start = Instant::now();
        t.app.wait_until_cleared(Duration::from_millis(200));
        assert!(start.elapsed() >= Duration::from_millis(200), "it isn't there yet");
        drop(being_copied);
        t.app.wait_until_cleared(Duration::from_secs(60));
        assert_eq!(board.text(), "");
        copy.join().unwrap().unwrap();
    }

    #[test]
    fn the_idle_lock_clears_it_too() {
        let (t, board) = with_board(|_| {});
        t.copy("secret").unwrap();
        assert!(t.app.clear_copied());
        assert_eq!(board.text(), "secret");
        assert!(t.app.session().lock_if_idle(Moment::now() + Duration::from_secs(16 * 60)));
        assert!(t.app.clear_copied());
        assert_eq!(board.text(), "");
    }

    #[test]
    fn quitting_does_not_wait_long_for_the_clipboard() {
        let (t, board) = with_board(|_| {});
        t.copy("secret").unwrap();
        board.hold(true);
        quick("locking", || t.app.lock());
        quick("giving up", || t.app.wait_until_cleared(Duration::from_millis(100)));
        assert_eq!(board.text(), "secret");
        board.hold(false);
        quick("trying again", || t.app.wait_until_cleared(Duration::from_secs(60)));
        assert_eq!(board.text(), "");
        quick("nothing to clear", || t.app.wait_until_cleared(Duration::from_secs(60)));
    }

    #[test]
    fn never_means_that_nothing_is_cleared() {
        let (t, board) = with_board(|s| s.settings.set_clear_clipboard(0));
        t.copy("secret").unwrap();
        t.app.lock();
        quick("quitting", || t.app.wait_until_cleared(Duration::from_secs(60)));
        assert!(t.app.clear_copied());
        assert_eq!(board.text(), "secret");
    }

    #[test]
    fn leaving_the_computer_locks() {
        let (t, board) = with_board(|_| {});
        let (stop, sync) = t.stall();
        t.copy("secret").unwrap();
        quick("locking", || assert!(t.app.lock_if_away()));
        assert!(!t.app.session().unlocked);
        t.app.wait_until_cleared(Duration::from_secs(60));
        assert_eq!(board.text(), "");
        assert!(!t.app.lock_if_away(), "nothing new to show");
        drop(stop);
        sync.join().unwrap().unwrap();

        let e = t.unlock(|dir| {
            let store = Store::open(dir, &t.vault(), PW)?;
            t.app.lock_if_away();
            Ok(store)
        });
        assert_eq!(e.unwrap_err().code, "cancelled", "while unlocking");

        t.unlock(|dir| Ok(Store::open(dir, &t.vault(), PW)?)).unwrap();
        t.app.session().settings.lock_with_windows = false;
        assert!(!t.app.lock_if_away());
        assert!(t.app.session().unlocked, "the setting is off");
    }

    #[test]
    fn locking_while_unlocking_stays_locked() {
        let t = T::new();
        t.app.lock();
        let vault = t.vault();
        let e = t.unlock(|dir| {
            let store = Store::open(dir, &vault, PW)?;
            quick("locking", || t.app.lock());
            Ok(store)
        });
        assert_eq!(e.unwrap_err().code, "cancelled");
        assert!(!t.app.session().unlocked);
        assert!(t.app.store.lock().unwrap().is_none());
        t.unlock(|dir| Ok(Store::open(dir, &vault, PW)?)).unwrap();
        t.app.with_store(|_| Ok(())).unwrap();
    }

    #[test]
    fn locking_while_the_recovery_key_is_used() {
        const NEW: &str = "a brand new password";
        let t = T::new();
        let key = t.app.with_store(|s| s.new_recovery_key(PW)).unwrap();
        t.enable_hello(MasterEvery::Launch);
        t.app.lock();
        let app = t.app.clone();
        let recover = std::thread::spawn(move || app.recover(&key, NEW, false));
        while t.app.try_store().is_some() {
            std::thread::yield_now();
        }
        t.app.lock();
        let e = recover.join().unwrap().unwrap_err();
        assert!(!t.app.session().unlocked);
        t.unlock(|dir| Ok(Store::open(dir, &t.vault(), NEW)?)).expect("it was changed");
        assert_eq!(e.code, "password_set", "and that is said");
        t.app.lock();
        let s = t.app.session();
        assert_eq!(s.password_from_hello(b"signature").unwrap().as_str(), NEW);
    }

    #[test]
    fn hello_is_only_turned_off_while_unlocked() {
        let t = T::new();
        t.enable_hello(MasterEvery::Launch);
        t.app.lock();
        assert_eq!(t.app.disable_hello().unwrap_err().code, "locked");
        assert!(t.app.session().hello_ready(Moment::now()));
        t.unlock(|dir| Ok(Store::open(dir, &t.vault(), PW)?)).unwrap();
        t.app.disable_hello().unwrap();
        assert!(t.app.session().settings.hello.is_none());
        assert!(!t.app.session().hello_ready(Moment::now()));
    }

    impl T {
        /// Turn Windows Hello on, as at the unlocked window. The signature stands in for a prompt.
        fn enable_hello(&self, every: MasterEvery) {
            let enable = |store: &mut Store| {
                let mut s = self.app.session();
                s.settings.master_every = every;
                s.enable_hello(store, [1; 32], b"signature", SystemTime::now())
            };
            self.app.with_store(enable).unwrap();
        }
        fn type_password(&self) {
            self.app.lock();
            self.unlock(|dir| Ok(Store::open(dir, &self.vault(), PW)?)).unwrap();
        }
        /// Quit and start again, after something was written in the app's folder
        fn restart(&mut self, file: &str, change: impl FnOnce(&mut serde_json::Value)) {
            self.app.lock();
            let file = self.dir.path().join("app").join(file);
            let mut json = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
            change(&mut json);
            std::fs::write(&file, serde_json::to_vec(&json).unwrap()).unwrap();
            let session = Session::new(self.dir.path().join("app"), Moment::now());
            self.app = Arc::new(App::new(session));
        }
        fn sealed_file(&self) -> PathBuf {
            self.dir.path().join("app/hello.json")
        }
        fn hello(&self) -> std::result::Result<(), &'static str> {
            self.app.unlock_with_hello(|_| Ok(b"signature".to_vec())).map_err(|e| e.code)
        }
    }

    /// Someone who can write in the app's folder, but doesn't know what is in the vault
    #[test]
    fn a_planted_key_for_hello_gets_nothing() {
        for every in [r#""launch""#, r#"{"days":30}"#] {
            for enabled in [true, false] {
                let mut t = T::new();
                if enabled {
                    t.enable_hello(MasterEvery::Launch);
                }
                let theirs = hello_setup([2; 32], b"theirs");
                t.restart("settings.json", |s| {
                    s["hello"]["challenge"] = serde_json::json!(theirs.challenge);
                    s["hello"]["public"] = serde_json::json!(theirs.public);
                    s["master_every"] = serde_json::from_str(every).unwrap();
                });
                t.type_password();
                assert!(
                    t.app.session().password_from_hello(b"theirs").is_none(),
                    "{every} {enabled}"
                );
                assert!(!t.sealed_file().exists(), "{every} {enabled}");
            }
        }
    }

    /// As 0.3.0 left it: with a setup for Windows Hello that has no code
    fn updated(every: MasterEvery) -> T {
        let mut t = T::new();
        t.enable_hello(every);
        if t.sealed_file().exists() {
            t.restart("hello.json", |s| drop(s.as_object_mut().unwrap().remove("code").unwrap()));
        }
        t.restart("settings.json", |s| {
            s["hello"].as_object_mut().unwrap().remove("code").unwrap();
        });
        t
    }

    #[test]
    fn hello_is_asked_once_after_an_update() {
        for every in [MasterEvery::Launch, MasterEvery::Days(7)] {
            let mut t = updated(every);
            assert_eq!(t.hello(), Err("hello"), "the first time, the password is typed");
            t.type_password();
            assert!(t.app.session().hello_unchecked);
            assert!(!t.app.session().hello_ready(Moment::now()) && !t.sealed_file().exists());
            let mut asked = Vec::new();
            let sign = |challenge: &[u8; 32]| {
                asked.push(*challenge);
                Ok(b"signature".to_vec())
            };
            assert!(t.app.check_hello(sign).unwrap());
            assert_eq!(asked, [[1; 32]]);
            t.app.lock();
            assert_eq!(t.hello(), Ok(()), "and then it is as before");

            t.restart("settings.json", |_| ());
            assert_eq!(t.hello().is_ok(), every != MasterEvery::Launch);
            t.type_password();
            assert!(t.app.check_hello(|_| panic!("not again")).unwrap());
            t.app.lock();
            assert_eq!(t.hello(), Ok(()));
        }
    }

    #[test]
    fn hello_is_turned_off_if_it_can_not_be_checked() {
        let cancelled = || Err(Error::new("cancelled", ""));
        for answer in [cancelled(), Ok(b"another key".to_vec())] {
            let mut t = updated(MasterEvery::Days(7));
            t.type_password();
            assert!(!t.app.check_hello(|_| answer).unwrap());
            t.app.with_store(|_| Ok(())).expect("still unlocked");
            for _ in 0..2 {
                assert!(t.app.session().settings.hello.is_none() && !t.sealed_file().exists());
                assert!(t.app.check_hello(|_| panic!("not again")).unwrap());
                t.restart("settings.json", |_| ());
                t.type_password();
            }
            t.enable_hello(MasterEvery::Launch);
            t.app.lock();
            assert_eq!(t.hello(), Ok(()), "it can be turned on again");
        }
    }

    #[test]
    fn locking_while_hello_is_checked_decides_nothing() {
        let t = updated(MasterEvery::Launch);
        t.type_password();
        let lock = |_: &[u8; 32]| {
            t.app.lock();
            Err(Error::new("cancelled", ""))
        };
        assert_eq!(t.app.check_hello(lock).unwrap_err().code, "locked");
        assert!(t.app.check_hello(|_| panic!("not on the lock screen")).unwrap());
        t.type_password();
        assert!(t.app.session().hello_unchecked);
        // It was turned on again in Settings while the prompt was up.
        let changed = |_: &[u8; 32]| {
            t.enable_hello(MasterEvery::Launch);
            Err(Error::new("cancelled", ""))
        };
        assert!(t.app.check_hello(changed).unwrap());
        t.app.lock();
        assert_eq!(t.hello(), Ok(()));
    }

    #[test]
    fn nothing_is_sealed_before_hello_was_checked() {
        const NEW: &str = "a brand new password";
        let nothing = |t: &T, when: &str| {
            assert!(t.app.session().hello_unchecked, "{when}");
            assert!(!t.app.session().hello_ready(Moment::now()), "{when}");
            assert!(!t.sealed_file().exists(), "{when}");
        };
        let t = updated(MasterEvery::Days(7));
        t.type_password();
        let key = t.app.with_store(|s| s.new_recovery_key(PW)).unwrap();
        t.app
            .change(|s| {
                s.change_password(PW, NEW)?;
                t.app.session().arm(s, SystemTime::now());
                Ok(())
            })
            .unwrap();
        nothing(&t, "changing the password");
        t.app.with_store(|s| Ok(t.app.session().rearm(s))).unwrap();
        nothing(&t, "changing the days");
        t.app.lock();
        t.app.recover(&key, PW, false).unwrap();
        nothing(&t, "the recovery key");
        assert!(t.app.check_hello(|_| Ok(b"signature".to_vec())).unwrap());
        t.app.lock();
        assert_eq!(t.hello(), Ok(()));
    }

    #[test]
    fn another_vault_starts_without_hello() {
        let t = T::new();
        t.enable_hello(MasterEvery::Launch);
        let pick = |path: &Path| {
            t.app.lock();
            t.app
                .unlock(
                    |dir| match path.exists() {
                        true => Ok(Store::open_picked(dir, path, PW)?),
                        false => Ok(Store::create(dir, path, PW)?),
                    },
                    |s, store| Ok(s.use_vault(path, store, Moment::now())?),
                )
                .unwrap();
        };
        pick(&t.vault());
        assert!(!t.app.session().hello_unchecked);
        assert!(t.app.session().hello_ready(Moment::now()), "the same one: as it was");
        pick(&t.dir.path().join("other.kdbx"));
        assert!(!t.app.session().hello_unchecked, "nothing to ask");
        assert!(t.app.session().settings.hello.is_none());
        t.enable_hello(MasterEvery::Launch);
        t.app.lock();
        assert_eq!(t.hello(), Ok(()));
    }

    #[test]
    fn the_days_for_hello_can_not_be_edited() {
        let long_ago = SystemTime::now() - Duration::from_secs(20 * 86_400);
        let new = |every| {
            let t = T::new();
            t.enable_hello(every);
            t.app.with_store(|s| Ok(t.app.session().arm(s, long_ago))).unwrap();
            t
        };
        let mut t = new(MasterEvery::Days(30));
        t.restart("settings.json", |_| ());
        assert_eq!(t.hello(), Ok(()), "nothing was changed");

        let mut t = new(MasterEvery::Days(7));
        t.restart("settings.json", |_| ());
        assert_eq!(t.hello(), Err("hello"), "it was too long ago");
        t.restart("hello.json", |s| s["typed_at"] = serde_json::json!(SystemTime::now()));
        assert_eq!(t.hello(), Err("hello"), "another date");

        let mut t = new(MasterEvery::Days(7));
        t.restart("settings.json", |s| s["master_every"] = serde_json::json!({ "days": 30 }));
        assert_eq!(t.hello(), Err("hello"), "more days");
        t.restart("settings.json", |s| s["master_every"] = serde_json::json!({ "days": 9999 }));
        assert!(t.app.session().settings.master_every.is_allowed());
        t.type_password();
        t.app.lock();
        assert!(t.app.session().hello_ready(Moment::now()), "typing it starts again");
    }

    #[test]
    fn a_failed_unlock_changes_nothing() {
        let t = T::new();
        t.app.lock();
        assert!(t.unlock(|dir| Ok(Store::open(dir, &t.vault(), "wrong password")?)).is_err());
        assert!(!t.app.session().unlocked);
        assert_eq!(t.unlock(|_| panic!("made-up bug")).unwrap_err().code, "damaged");
        assert!(!t.app.session().unlocked);
        t.unlock(|dir| Ok(Store::open(dir, &t.vault(), PW)?)).unwrap();
    }

    #[test]
    fn a_sync_problem_is_over_after_unlocking() {
        let t = T::new();
        let good = std::fs::read(t.vault()).unwrap();
        std::fs::write(t.vault(), "nonsense").unwrap();
        assert_eq!(t.app.sync().unwrap_err().code, "damaged");
        assert!(t.app.problem().is_some());
        t.app.lock();
        std::fs::write(t.vault(), good).unwrap();
        t.unlock(|dir| Ok(Store::open(dir, &t.vault(), PW)?)).unwrap();
        assert!(t.app.problem().is_none());
    }

    #[test]
    fn a_panic_is_an_error_and_not_the_end() {
        let t = T::new();
        let failed = |e: Error| assert_eq!(e.code, "bug", "nothing is wrong with the vault file");
        failed(t.app.with_store::<()>(|_| panic!("made-up bug")).unwrap_err());
        failed(t.app.change::<()>(|_| panic!("made-up bug")).unwrap_err());
        assert!(!t.app.sync().unwrap());
        t.app.lock();
        assert_eq!(t.app.sync().unwrap_err().code, "locked");
    }

    #[test]
    fn a_sync_problem_is_over_when_the_file_is_fine_again() {
        let t = T::new();
        let good = std::fs::read(t.vault()).unwrap();
        std::fs::write(t.vault(), &good[..good.len() / 2]).unwrap();
        assert_eq!(t.app.sync().unwrap_err().code, "damaged");
        assert_eq!(t.app.problem().as_ref().unwrap().code, "damaged");
        std::fs::write(t.vault(), good).unwrap();
        assert!(t.app.sync().unwrap(), "there is something new to show");
        assert!(t.app.problem().is_none());
        assert!(!t.app.sync().unwrap());
    }

    #[test]
    fn what_was_edited_on_two_computers_is_said_until_it_was_read() {
        let t = T::new();
        let entry = |title: &str| {
            let entry = format!(r#"{{"kind":"note","title":"{title}","fields":[]}}"#);
            serde_json::from_str::<vault_core::EntryInput>(&entry).unwrap()
        };
        let named = || t.app.with_store(|s| Ok(t.app.edited_twice(s))).unwrap();
        let [x, y] = ["X", "Y"].map(|n| t.app.change(|s| s.add(&entry(n))).unwrap());
        let before = std::fs::read(t.vault()).unwrap();
        for (id, title) in [(&x, "X here"), (&y, "Y here")] {
            t.app.change(|s| s.update(id, &entry(title))).unwrap();
        }
        std::fs::write(t.vault(), before).unwrap();
        let mut other = Store::open(&t.dir.path().join("other"), &t.vault(), PW).unwrap();
        std::thread::sleep(Duration::from_millis(1100));
        for (id, title) in [(&x, "X there"), (&y, "Y there")] {
            other.update(id, &entry(title)).unwrap();
        }
        assert!(t.app.sync().unwrap());

        // It locked before anyone saw that.
        t.app.lock();
        assert_eq!(t.app.session().edited_twice.len(), 2);
        t.unlock(|dir| Ok(Store::open(dir, &t.vault(), PW)?)).unwrap();
        t.app.sync().unwrap();
        let both = named();
        assert_eq!(both, [(x.clone(), "X there".to_string()), (y.clone(), "Y there".to_string())]);
        t.app.change(|s| s.delete(&y)).unwrap();
        assert_eq!(named(), both[..1], "not for what is in the trash");

        t.app.session().edited_twice.clear();
        t.app.lock();
        t.unlock(|dir| Ok(Store::open(dir, &t.vault(), PW)?)).unwrap();
        t.app.sync().unwrap();
        assert!(named().is_empty());
    }

    #[test]
    fn quitting_waits_for_what_is_being_saved() {
        let t = T::new();
        let (stop, sync) = t.stall();
        let app = t.app.clone();
        let entry = r#"{"kind":"note","title":"Saved just before","fields":[]}"#;
        let entry = serde_json::from_str(entry).unwrap();
        let save = std::thread::spawn(move || app.change(|s| s.add(&entry)));
        while t.app.session().changes == 0 {
            std::thread::yield_now();
        }
        t.app.lock();
        let start = Instant::now();
        t.app.finish(Duration::from_millis(300));
        assert!(start.elapsed() >= Duration::from_millis(300), "not done yet");
        quick("giving up on a drive that doesn't answer", || {
            t.app.finish(Duration::from_millis(100))
        });
        drop(stop);
        t.app.finish(Duration::from_secs(60));
        // What a new start of the app finds
        let store = Store::open(&t.dir.path().join("elsewhere"), &t.vault(), PW).unwrap();
        assert_eq!(store.list().len(), 1);
        quick("quitting with nothing to do", || t.app.finish(Duration::from_secs(60)));
        sync.join().unwrap().unwrap();
        save.join().unwrap().unwrap();
    }
}
