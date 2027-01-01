//! Noticing that the person leaves the computer: Windows is locked, another user is chosen, or it goes to
//! sleep. Windows tells this to windows only, so this has a hidden one of its own.

use std::{
    sync::Mutex,
    time::{Duration, Instant},
};

/// A message to a window, and its first parameter. The values are from Windows.
type Message = (u32, usize);

const WM_POWERBROADCAST: u32 = 0x218;
const WM_WTSSESSION_CHANGE: u32 = 0x2B1;
const WTS_SESSION_LOCK: usize = 7;
const WTS_SESSION_UNLOCK: usize = 8;

/// Whether this message means that the person leaves
fn is_leaving(message: Message) -> bool {
    const PBT_APMSUSPEND: usize = 4;
    const WTS_CONSOLE_DISCONNECT: usize = 2; // another user is chosen
    const WTS_REMOTE_DISCONNECT: usize = 4;
    match message {
        (WM_POWERBROADCAST, what) => what == PBT_APMSUSPEND,
        (WM_WTSSESSION_CHANGE, what) => {
            matches!(what, WTS_CONSOLE_DISCONNECT | WTS_REMOTE_DISCONNECT | WTS_SESSION_LOCK)
        }
        _ => false,
    }
}

/// Whether Windows is locked, or when it was unlocked
#[derive(Clone, Copy, Debug, PartialEq)]
enum Screen {
    Locked,
    Unlocked(Instant),
}

static SCREEN: Mutex<Option<Screen>> = Mutex::new(None);

fn after(message: Message, screen: Option<Screen>, now: Instant) -> Option<Screen> {
    match message {
        (WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK) => Some(Screen::Locked),
        (WM_WTSSESSION_CHANGE, WTS_SESSION_UNLOCK) => Some(Screen::Unlocked(now)),
        _ => screen,
    }
}

fn note(message: Message) {
    let mut screen = SCREEN.lock().unwrap_or_else(|e| e.into_inner());
    *screen = after(message, *screen, Instant::now());
}

/// Just after signing in, Windows is still putting the windows back, and one that opens then can end up behind
/// them. The app can have the focus again before it hears that Windows is unlocked.
fn is_settling(screen: Option<Screen>, now: Instant) -> bool {
    const SETTLED: Duration = Duration::from_millis(700);
    match screen {
        Some(Screen::Locked) => true,
        Some(Screen::Unlocked(at)) => now.saturating_duration_since(at) < SETTLED,
        None => false,
    }
}

/// Wait until a window can be opened in front. Not long, and not at all unless Windows was just unlocked.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn wait_until_back() {
    let started = Instant::now();
    let screen = || *SCREEN.lock().unwrap_or_else(|e| e.into_inner());
    while is_settling(screen(), Instant::now()) && started.elapsed() < Duration::from_secs(2) {
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(windows)]
mod imp {
    use std::{
        panic::{catch_unwind, AssertUnwindSafe},
        sync::OnceLock,
    };

    use windows::{
        core::w,
        Win32::{
            Foundation::{HWND, LPARAM, LRESULT, WPARAM},
            System::{
                Power::RegisterSuspendResumeNotification,
                RemoteDesktop::{WTSRegisterSessionNotification, NOTIFY_FOR_THIS_SESSION},
            },
            UI::WindowsAndMessaging::{
                CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, KillTimer,
                SetTimer, SetWindowLongPtrW, DEVICE_NOTIFY_WINDOW_HANDLE, GWLP_WNDPROC, MSG,
                WM_CLOSE, WM_TIMER,
            },
        },
    };

    static ON_LEAVING: OnceLock<Box<dyn Fn() + Send + Sync>> = OnceLock::new();

    /// Ask to be told about locking. That can fail when Windows has only just started, so it is tried again.
    fn register(hwnd: HWND) {
        // SAFETY: plain Win32 calls with a window of this thread
        unsafe {
            if WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION).is_ok() {
                let _ = KillTimer(Some(hwnd), 1);
            }
        }
    }

    unsafe extern "system" fn on_message(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
        super::note((msg, w.0));
        match msg {
            WM_TIMER => register(hwnd),
            WM_CLOSE => return LRESULT(0), // from a program that closes all windows; the app stays
            _ if super::is_leaving((msg, w.0)) => {
                if let Some(f) = ON_LEAVING.get() {
                    let _ = catch_unwind(AssertUnwindSafe(f)); // Windows can't handle a panic
                }
            }
            _ => {}
        }
        // SAFETY: what Windows passed in
        unsafe { DefWindowProcW(hwnd, msg, w, l) }
    }

    pub fn watch(on_leaving: impl Fn() + Send + Sync + 'static) {
        let _ = ON_LEAVING.set(Box::new(on_leaving));
        std::thread::spawn(|| {
            let (none, no_style) = (w!(""), Default::default());
            // SAFETY: plain Win32 calls. The window is of a class that Windows has, handles its messages with
            // the function above, and is there until the app stops. Not a message-only window, because those
            // aren't told about sleep.
            unsafe {
                let class = w!("STATIC");
                let window = CreateWindowExW(
                    Default::default(),
                    class,
                    none,
                    no_style,
                    0,
                    0,
                    0,
                    0,
                    None,
                    None,
                    None,
                    None,
                );
                let Ok(hwnd) = window else { return };
                SetWindowLongPtrW(hwnd, GWLP_WNDPROC, on_message as *const () as isize);
                // Without this, computers with Modern Standby don't say that they go to sleep.
                let _ = RegisterSuspendResumeNotification(hwnd.into(), DEVICE_NOTIFY_WINDOW_HANDLE);
                SetTimer(Some(hwnd), 1, 5000, None);
                register(hwnd);
                let mut msg = MSG::default();
                while GetMessageW(&mut msg, None, 0, 0).0 > 0 {
                    DispatchMessageW(&msg);
                }
            }
        });
    }
}

#[cfg(not(windows))]
mod imp {
    /// For trying it on a development machine without Windows: a message, as two numbers, that is written to
    /// the file `PV_FAKE_AWAY` names. Debug builds only.
    pub fn watch(on_leaving: impl Fn() + Send + Sync + 'static) {
        let file = std::env::var_os("PV_FAKE_AWAY").filter(|_| cfg!(debug_assertions));
        let Some(file) = file else { return };
        std::thread::spawn(move || loop {
            std::thread::sleep(std::time::Duration::from_millis(50));
            let Ok(text) = std::fs::read_to_string(&file) else { continue };
            let numbers: Vec<usize> = text.split_whitespace().flat_map(str::parse).collect();
            let _ = std::fs::remove_file(&file);
            let [msg, what] = numbers[..] else { continue };
            super::note((msg as u32, what));
            if super::is_leaving((msg as u32, what)) {
                on_leaving();
            }
        });
    }
}

/// Call `on_leaving`, which must not take long, each time the person leaves the computer.
pub use imp::watch;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn which_messages_lock() {
        for (message, locks) in [
            ((WM_WTSSESSION_CHANGE, 1), false), // another user is gone
            ((WM_WTSSESSION_CHANGE, 2), true),  // another user is chosen
            ((WM_WTSSESSION_CHANGE, 3), false), // connected from another computer
            ((WM_WTSSESSION_CHANGE, 4), true),  // and disconnected
            ((WM_WTSSESSION_CHANGE, 5), false), // signed in
            ((WM_WTSSESSION_CHANGE, 7), true),  // locked
            ((WM_WTSSESSION_CHANGE, 8), false), // unlocked
            ((WM_POWERBROADCAST, 4), true),     // going to sleep
            ((WM_POWERBROADCAST, 7), false),    // waking up
            ((WM_POWERBROADCAST, 10), false),   // the battery
            ((WM_POWERBROADCAST, 18), false),   // waking up by itself
            ((0x10, 7), false),
            ((0x113, 4), false),
        ] {
            assert_eq!(is_leaving(message), locks, "{message:x?}");
        }
    }

    #[test]
    fn a_window_waits_until_windows_is_back() {
        let (start, ms) = (Instant::now(), Duration::from_millis);
        assert!(!is_settling(None, start)); // never locked: no wait
        let locked = after((WM_WTSSESSION_CHANGE, 7), None, start);
        assert!(is_settling(locked, start + ms(60_000)));
        assert!(is_settling(after((WM_POWERBROADCAST, 7), locked, start), start));
        let back = after((WM_WTSSESSION_CHANGE, 8), locked, start + ms(5000));
        assert!(is_settling(back, start + ms(5600)));
        assert!(!is_settling(back, start + ms(5700)));
    }

    #[cfg(windows)]
    #[test]
    fn the_values_are_those_of_windows() {
        use windows::Win32::UI::WindowsAndMessaging as w;
        assert_eq!(
            (WM_POWERBROADCAST, WM_WTSSESSION_CHANGE),
            (w::WM_POWERBROADCAST, w::WM_WTSSESSION_CHANGE)
        );
        assert!(is_leaving((WM_POWERBROADCAST, w::PBT_APMSUSPEND as usize)));
        assert_eq!(WTS_SESSION_UNLOCK, w::WTS_SESSION_UNLOCK as usize);
        for what in [w::WTS_CONSOLE_DISCONNECT, w::WTS_REMOTE_DISCONNECT, w::WTS_SESSION_LOCK] {
            assert!(is_leaving((WM_WTSSESSION_CHANGE, what as usize)));
        }
    }
}
