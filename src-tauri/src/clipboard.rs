//! Copying, done here rather than in the page so that a copied secret never enters the page. A secret is
//! cleared again after a while, if it is still what is on the clipboard.

use std::{
    sync::{Mutex, MutexGuard},
    time::Duration,
};

use arboard::Clipboard;
use sha2::{Digest, Sha256};
use vault_core::Zeroizing;

use crate::clock::Moment;

type Hash = [u8; 32];

fn hash(text: &str) -> Hash {
    Sha256::digest(text).into()
}

pub trait Board: Send {
    fn set(&mut self, text: &str, secret: bool) -> Result<(), String>;
    /// Clear it if this is the text that is on it. Returns false if another program is using the clipboard.
    fn clear_if(&mut self, is_it: &dyn Fn(&str) -> bool) -> bool;
}

/// The computer's clipboard. Kept open because on Linux the text is only available while its owner is.
#[derive(Default)]
struct Real(Option<Clipboard>);

impl Real {
    fn open(&mut self) -> Result<&mut Clipboard, arboard::Error> {
        if self.0.is_none() {
            self.0 = Some(Clipboard::new()?);
        }
        Ok(self.0.as_mut().expect("just set"))
    }
}

impl Board for Real {
    fn set(&mut self, text: &str, secret: bool) -> Result<(), String> {
        let set = self.open().map_err(|e| e.to_string())?.set();
        // Keep secrets out of Windows' clipboard history (Win+V) and its cloud sync.
        #[cfg(windows)]
        let set = if secret {
            use arboard::SetExtWindows;
            set.exclude_from_history().exclude_from_cloud().exclude_from_monitoring()
        } else {
            set
        };
        #[cfg(not(windows))]
        let _ = secret;
        set.text(text).map_err(|e| e.to_string())
    }

    fn clear_if(&mut self, is_it: &dyn Fn(&str) -> bool) -> bool {
        use arboard::Error as E;
        let Ok(board) = self.open() else { return false };
        #[cfg(windows)]
        // SAFETY: only returns a number
        let before = unsafe { GetClipboardSequenceNumber() };
        match board.get_text().map(Zeroizing::new) {
            Ok(text) if is_it(&text) => {}
            Ok(_) | Err(E::ContentNotAvailable | E::ConversionFailure) => return true,
            Err(_) => return false,
        }
        #[cfg(windows)]
        return empty_if_still(before);
        #[cfg(not(windows))]
        board.clear().is_ok()
    }
}

#[cfg(windows)]
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardSequenceNumber, OpenClipboard,
};

/// Not if anything was copied since `before`: someone may have done that a moment ago.
#[cfg(windows)]
fn empty_if_still(before: u32) -> bool {
    // SAFETY: plain Win32 calls. While it is open here, no other program can change it.
    unsafe {
        if OpenClipboard(None).is_err() {
            return false;
        }
        let done = GetClipboardSequenceNumber() == before && EmptyClipboard().is_ok();
        let _ = CloseClipboard();
        done
    }
}

/// A secret that was copied and may still be on the clipboard
#[derive(Clone, Copy, PartialEq)]
struct Copied {
    hash: Hash,
    at: Moment,
    /// How often the vault had been locked then
    locks: u64,
}

pub struct Copier {
    /// Using this can take long, if another program doesn't answer.
    board: Mutex<Box<dyn Board>>,
    copied: Mutex<Option<Copied>>,
}

impl Default for Copier {
    fn default() -> Self {
        Copier::new(Real::default())
    }
}

impl Copier {
    pub fn new(board: impl Board + 'static) -> Self {
        Copier { board: Mutex::new(Box::new(board)), copied: Mutex::default() }
    }

    fn copied(&self) -> MutexGuard<'_, Option<Copied>> {
        self.copied.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn board(&self) -> MutexGuard<'_, Box<dyn Board>> {
        self.board.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `locks` is how often the vault has been locked.
    pub fn copy(&self, text: &str, secret: bool, now: Moment, locks: u64) -> Result<(), String> {
        let mut board = self.board();
        if let Err(e) = board.set(text, secret) {
            // It can be there all the same, but not kept out of the history.
            board.clear_if(&|t| t == text);
            return Err(e);
        }
        *self.copied() = secret.then(|| Copied { hash: hash(text), at: now, locks });
        Ok(())
    }

    /// Whether a secret may still have to be cleared, or is just being copied
    pub fn has_secret(&self) -> bool {
        self.board.try_lock().is_err() || self.copied().is_some()
    }

    /// Clear a copied secret `after` some time, or if the vault was locked since. Returns false if that has
    /// to be tried again.
    pub fn clear(&self, after: Duration, now: Moment, locks: u64) -> bool {
        let Some(copied) = *self.copied() else { return true };
        if now.since(copied.at) < after && copied.locks == locks {
            return true;
        }
        let mut board = self.board();
        if *self.copied() != Some(copied) {
            return true; // something else was copied meanwhile
        }
        let done = board.clear_if(&|text| hash(text) == copied.hash);
        if done {
            *self.copied() = None;
        }
        done
    }
}

#[cfg(test)]
pub mod tests {
    use std::sync::Arc;

    use super::*;

    /// What is on it, and whether another program has it open
    #[derive(Clone, Default)]
    pub struct Fake(pub Arc<Mutex<(String, bool)>>);

    impl Board for Fake {
        fn set(&mut self, text: &str, _: bool) -> Result<(), String> {
            let mut board = self.0.lock().unwrap();
            if board.1 {
                return Err("in use".into());
            }
            board.0 = text.into();
            Ok(())
        }
        fn clear_if(&mut self, is_it: &dyn Fn(&str) -> bool) -> bool {
            let mut board = self.0.lock().unwrap();
            if !board.1 && is_it(&board.0) {
                board.0.clear();
            }
            !board.1
        }
    }

    impl Fake {
        pub fn text(&self) -> String {
            self.0.lock().unwrap().0.clone()
        }
        pub fn put(&self, text: &str) {
            self.0.lock().unwrap().0 = text.into();
        }
        pub fn hold(&self, busy: bool) {
            self.0.lock().unwrap().1 = busy;
        }
    }

    const MINUTE: Duration = Duration::from_secs(60);

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    fn new() -> (Fake, Copier, Moment) {
        let board = Fake::default();
        (board.clone(), Copier::new(board), Moment::now())
    }

    #[test]
    fn a_secret_is_cleared_when_its_time_is_up() {
        let (board, c, now) = new();
        c.copy("secret", true, now, 0).unwrap();
        assert!(c.clear(MINUTE, now + secs(59), 0));
        assert_eq!(board.text(), "secret");
        c.copy("secret", true, now + secs(59), 0).unwrap();
        c.clear(MINUTE, now + secs(118), 0);
        assert_eq!(board.text(), "secret", "copying it again starts the time again");
        c.clear(MINUTE, now + secs(119), 0);
        assert_eq!(board.text(), "");
        assert!(!c.has_secret());

        c.copy("secret", true, now, 0).unwrap();
        let back = Moment { wall: now.wall - secs(9999), ..now };
        c.clear(MINUTE, back + MINUTE, 0);
        assert_eq!(board.text(), "", "the clock was set back");
    }

    #[test]
    fn a_secret_is_cleared_when_the_vault_was_locked() {
        let (board, c, now) = new();
        c.copy("secret", true, now, 3).unwrap();
        c.clear(MINUTE, now, 4);
        assert_eq!(board.text(), "");
    }

    #[test]
    fn nothing_else_is_cleared() {
        let (board, c, now) = new();
        c.copy("secret", true, now, 0).unwrap();
        board.put("from another program");
        assert!(c.clear(MINUTE, now + MINUTE, 1));
        assert_eq!(board.text(), "from another program");
        board.put("secret");
        c.clear(MINUTE, now + MINUTE, 1);
        assert_eq!(board.text(), "secret", "from another program too, as far as is known here");

        c.copy("secret", true, now, 0).unwrap();
        c.copy("user name", false, now, 0).unwrap();
        c.clear(MINUTE, now + MINUTE, 1);
        assert_eq!(board.text(), "user name");
    }

    #[test]
    fn it_is_tried_again_while_another_program_uses_the_clipboard() {
        let (board, c, now) = new();
        c.copy("secret", true, now, 0).unwrap();
        board.hold(true);
        assert!(!c.clear(MINUTE, now + MINUTE, 0));
        assert!(c.copy("other", true, now, 0).is_err());
        assert!(!c.clear(MINUTE, now + MINUTE, 0), "the first one is still there");
        assert!(c.has_secret());
        board.hold(false);
        assert!(c.clear(MINUTE, now + MINUTE, 0));
        assert_eq!(board.text(), "");
    }
}
