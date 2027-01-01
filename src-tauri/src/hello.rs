//! Windows Hello.
//!
//! Windows keeps a private key (in the TPM where there is one) and signs with it only after the
//! person passes the Hello prompt. The signature over a fixed challenge is always the same, so it
//! works as a secret that only a successful prompt can produce. See [`crate::session`] for how it
//! is used.

#[derive(Debug)]
#[cfg_attr(not(windows), allow(dead_code))]
pub enum HelloError {
    Cancelled,
    Failed(String),
}

/// What is in front while the prompt is open
#[derive(Clone, Copy)]
#[cfg_attr(not(windows), allow(dead_code))]
enum Front {
    Prompt,
    /// This app, or nothing at all
    App,
    Other,
}

/// Decides when to bring the prompt to the front.
#[derive(Default)]
#[cfg_attr(not(windows), allow(dead_code))]
struct Pusher {
    looks: u32,
    in_front: u32,
}

#[cfg_attr(not(windows), allow(dead_code))]
impl Pusher {
    /// Called ten times a second from when the prompt is there
    fn should_push(&mut self, front: Front) -> bool {
        self.looks += 1;
        self.in_front = match front {
            Front::Prompt => self.in_front + 1,
            _ if self.in_front >= 5 => self.in_front, // the person saw it, and chose something else
            _ => 0, // Windows can still change its mind just after it opens
        };
        match front {
            _ if self.in_front > 0 => false,
            Front::Prompt => false,
            Front::App => true,
            Front::Other => self.looks <= 30, // after that, it is where the person is working
        }
    }
}

#[cfg(windows)]
mod imp {
    use std::{
        sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        },
        time::Duration,
    };

    use windows::{
        core::{h, w, HSTRING, PCWSTR},
        Security::{
            Credentials::{
                KeyCredential, KeyCredentialCreationOption, KeyCredentialManager,
                KeyCredentialStatus,
            },
            Cryptography::CryptographicBuffer,
        },
        Win32::{
            Foundation::HWND,
            System::Threading::{AttachThreadInput, GetCurrentProcessId, GetCurrentThreadId},
            UI::WindowsAndMessaging::{
                AllowSetForegroundWindow, BringWindowToTop, FindWindowExW, GetForegroundWindow,
                GetWindowThreadProcessId, IsWindowVisible, SetForegroundWindow, ASFW_ANY,
            },
        },
    };

    use super::{Front, HelloError, Pusher};

    /// Shared by every vault on this Windows account; each install signs its own challenge.
    /// The name is from before the app was called CatStash. With another one, Windows Hello has to be set up again.
    fn key_name() -> &'static HSTRING {
        h!("password-vault-hello")
    }

    impl From<windows::core::Error> for HelloError {
        fn from(e: windows::core::Error) -> Self {
            HelloError::Failed(e.message().to_string())
        }
    }

    pub fn available() -> bool {
        KeyCredentialManager::IsSupportedAsync().and_then(|o| o.get()).unwrap_or(false)
    }

    const LOOK_EVERY: Duration = Duration::from_millis(100);

    /// Brings the prompt to the front, until this is dropped. Windows itself opens it behind other windows at
    /// times, mostly for apps like this one and right after signing in.
    struct InFront(Arc<AtomicBool>);

    impl InFront {
        fn keep() -> Self {
            let done = Arc::new(AtomicBool::new(false));
            let stop = done.clone();
            std::thread::spawn(move || {
                let mut pusher = Pusher::default();
                while !stop.load(Ordering::Relaxed) {
                    if let Some(prompt) = find_prompt() {
                        if pusher.should_push(who_is_in_front(prompt)) {
                            push(prompt);
                        }
                    }
                    std::thread::sleep(LOOK_EVERY);
                }
            });
            InFront(done)
        }
    }

    impl Drop for InFront {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    fn find_prompt() -> Option<HWND> {
        let mut last = None;
        // SAFETY: plain Win32 calls with a constant class name and handles just returned
        unsafe {
            while let Ok(hwnd) =
                FindWindowExW(None, last, w!("Credential Dialog Xaml Host"), PCWSTR::null())
            {
                if IsWindowVisible(hwnd).as_bool() {
                    return Some(hwnd);
                }
                last = Some(hwnd);
            }
        }
        None
    }

    fn who_is_in_front(prompt: HWND) -> Front {
        // SAFETY: plain Win32 calls
        unsafe {
            let front = GetForegroundWindow();
            let mut process = 0;
            GetWindowThreadProcessId(front, Some(&mut process));
            match front {
                _ if front == prompt => Front::Prompt,
                _ if front.is_invalid() || process == GetCurrentProcessId() => Front::App,
                _ => Front::Other,
            }
        }
    }

    fn push(prompt: HWND) {
        // SAFETY: plain Win32 calls. A window that is gone by now only makes them fail.
        unsafe {
            let _ = SetForegroundWindow(prompt);
            let front = GetForegroundWindow();
            if front == prompt || front.is_invalid() {
                return;
            }
            // Windows listens only to the program that has the keyboard, so share its input for a moment.
            let (me, other) = (GetCurrentThreadId(), GetWindowThreadProcessId(front, None));
            if AttachThreadInput(me, other, true).as_bool() {
                let _ = BringWindowToTop(prompt);
                let _ = SetForegroundWindow(prompt);
                let _ = AttachThreadInput(me, other, false);
            }
        }
    }

    /// Show a prompt, in front
    fn prompt<T>(request: impl FnOnce() -> windows::core::Result<T>) -> windows::core::Result<T> {
        crate::away::wait_until_back();
        // SAFETY: a plain Win32 call. It lets the prompt, which is another program's, come to the front.
        let _ = unsafe { AllowSetForegroundWindow(ASFW_ANY) };
        let _in_front = InFront::keep();
        request()
    }

    fn check(status: KeyCredentialStatus) -> Result<(), HelloError> {
        match status {
            KeyCredentialStatus::Success => Ok(()),
            KeyCredentialStatus::UserCanceled | KeyCredentialStatus::UserPrefersPassword => {
                Err(HelloError::Cancelled)
            }
            KeyCredentialStatus::SecurityDeviceLocked => Err(HelloError::Failed(
                "Windows Hello is locked after too many attempts. Use your master password.".into(),
            )),
            KeyCredentialStatus::NotFound => Err(HelloError::Failed(
                "Windows Hello was reset. Use your master password, then turn it on again in Settings."
                    .into(),
            )),
            s => Err(HelloError::Failed(format!("Windows Hello failed (status {}).", s.0))),
        }
    }

    fn open() -> Result<KeyCredential, HelloError> {
        let r = KeyCredentialManager::OpenAsync(key_name())?.get()?;
        check(r.Status()?)?;
        Ok(r.Credential()?)
    }

    fn sign_with(key: &KeyCredential, challenge: &[u8]) -> Result<Vec<u8>, HelloError> {
        let data = CryptographicBuffer::CreateFromByteArray(challenge)?;
        let r = prompt(|| key.RequestSignAsync(&data)?.get())?;
        check(r.Status()?)?;
        let mut out = windows::core::Array::<u8>::new();
        CryptographicBuffer::CopyToByteArray(&r.Result()?, &mut out)?;
        if out.is_empty() {
            return Err(HelloError::Failed("Windows Hello returned nothing.".into()));
        }
        Ok(out.to_vec())
    }

    pub fn sign(challenge: &[u8]) -> Result<Vec<u8>, HelloError> {
        sign_with(&open()?, challenge)
    }

    /// Make the key if this Windows account doesn't have it yet, then sign.
    pub fn enroll(challenge: &[u8]) -> Result<Vec<u8>, HelloError> {
        let key = match open() {
            Ok(k) => k,
            Err(_) => {
                let replace = KeyCredentialCreationOption::ReplaceExisting;
                let r = prompt(|| {
                    KeyCredentialManager::RequestCreateAsync(key_name(), replace)?.get()
                })?;
                check(r.Status()?)?;
                r.Credential()?
            }
        };
        sign_with(&key, challenge)
    }
}

#[cfg(not(windows))]
mod imp {
    use super::HelloError;

    /// For trying the app on a development machine without Windows: `PV_FAKE_HELLO=1`.
    /// Debug builds only.
    pub fn available() -> bool {
        cfg!(debug_assertions) && std::env::var_os("PV_FAKE_HELLO").is_some()
    }
    pub fn sign(challenge: &[u8]) -> Result<Vec<u8>, HelloError> {
        if available() {
            Ok([b"fake", challenge].concat())
        } else {
            Err(HelloError::Failed("Windows Hello needs Windows.".into()))
        }
    }
    pub fn enroll(challenge: &[u8]) -> Result<Vec<u8>, HelloError> {
        sign(challenge)
    }
}

pub use imp::{available, enroll, sign};

#[cfg(test)]
mod tests {
    use super::{Front::*, *};

    fn pushes(looks: &[(Front, usize)]) -> Vec<usize> {
        let mut pusher = Pusher::default();
        let pushed = |&(front, times): &(Front, usize)| {
            (0..times).filter(|_| pusher.should_push(front)).count()
        };
        looks.iter().map(pushed).collect()
    }

    #[test]
    fn the_prompt_is_brought_to_the_front() {
        assert_eq!(pushes(&[(Prompt, 50)]), [0]);
        // For as long as it takes, as one try can come too early
        assert_eq!(pushes(&[(App, 100), (Prompt, 50)]), [100, 0]);
        assert_eq!(pushes(&[(Other, 3), (Prompt, 50)]), [3, 0]);
        // Windows put something else there again
        assert_eq!(pushes(&[(App, 2), (Prompt, 1), (App, 2), (Prompt, 9)]), [2, 0, 2, 0]);
    }

    #[test]
    fn but_not_over_what_the_person_chose() {
        // To type the master password after all
        assert_eq!(pushes(&[(Prompt, 5), (App, 50), (Other, 50), (App, 50)]), [0, 0, 0, 0]);
        // In another window; back in this one, it comes up
        assert_eq!(pushes(&[(Other, 100), (App, 1)]), [30, 1]);
    }
}
