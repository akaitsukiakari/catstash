//! Once a day, asks GitHub for the number of the newest version. Nothing is downloaded, and nobody is told more than
//! a line in the sidebar. This is all that the app does with the network.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};

use crate::settings::write_atomic;

const LATEST: &str = "https://api.github.com/repos/akaitsukiakari/catstash/releases/latest";
/// What opens in the browser. Never an address from an answer.
pub const PAGE: &str = "https://github.com/akaitsukiakari/catstash/releases/latest";

const DAY: u64 = 24 * 60 * 60;
/// After a start, so that it doesn't get in the way, and the network is there
const FIRST: Duration = Duration::from_secs(if cfg!(debug_assertions) { 1 } else { 60 });
const LOOK: Duration = Duration::from_secs(10 * 60);
/// Without an answer, such as without a network
const RETRY: u64 = 60 * 60;

type Version = (u32, u32, u32);

/// Only digits: what is shown can't be a text that someone else wrote.
fn version(tag: &str) -> Option<Version> {
    let mut parts = tag
        .strip_prefix('v')
        .unwrap_or(tag)
        .split('.')
        .map(|p| p.bytes().all(|b| b.is_ascii_digit()).then(|| p.parse().ok()).flatten());
    let v = (parts.next()??, parts.next()??, parts.next()??);
    parts.next().is_none().then_some(v)
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
struct Seen {
    /// In seconds since 1970
    asked: u64,
    latest: Option<Version>,
}

impl Seen {
    /// Also if the clock was set back
    fn is_due(&self, now: u64) -> bool {
        now < self.asked || now - self.asked >= DAY
    }
}

pub struct Updates {
    file: PathBuf,
    seen: Mutex<Seen>,
}

impl Updates {
    pub fn new(dir: &Path) -> Self {
        let file = dir.join("update.json");
        let seen = fs::read(&file).ok().and_then(|b| serde_json::from_slice(&b).ok());
        Updates { file, seen: Mutex::new(seen.unwrap_or_default()) }
    }

    fn seen(&self) -> std::sync::MutexGuard<'_, Seen> {
        self.seen.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The newest version, if it is newer than this one
    pub fn newer_than(&self, current: &str) -> Option<String> {
        let (a, b, c) = self.seen().latest.filter(|l| version(current).is_some_and(|v| *l > v))?;
        Some(format!("{a}.{b}.{c}"))
    }

    /// Returns false without an answer. `ask` gives the version, or nothing if there is none to be had.
    fn check(&self, now: u64, ask: impl Fn() -> Option<Option<Version>>) -> bool {
        if !self.seen().is_due(now) {
            return true;
        }
        let Some(latest) = ask() else { return false };
        let mut seen = self.seen();
        seen.asked = now;
        seen.latest = latest.or(seen.latest);
        // If it can't be kept, it is asked again after the next start.
        let _ = serde_json::to_vec(&*seen).map(|b| write_atomic(&self.file, &b));
        true
    }

    pub fn watch(&self, is_on: impl Fn() -> bool) {
        std::thread::sleep(FIRST);
        let mut not_before = 0;
        loop {
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
            // Much later than it can be: the clock was set back.
            let waits = now < not_before && not_before - now <= RETRY;
            if is_on() && !waits && !self.check(now, ask) {
                not_before = now + RETRY;
            }
            std::thread::sleep(LOOK);
        }
    }
}

/// Nothing at all if GitHub couldn't be reached. Any answer from it will do for a day.
fn ask() -> Option<Option<Version>> {
    use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
    #[derive(Deserialize)]
    struct Release {
        tag_name: String,
    }
    // For trying it on a development machine. Debug builds only.
    let other = cfg!(debug_assertions).then(|| std::env::var("PV_UPDATE_URL").ok()).flatten();
    // Windows does the encryption and knows which certificates to trust.
    let tls = TlsConfig::builder()
        .provider(TlsProvider::NativeTls)
        .root_certs(RootCerts::PlatformVerifier)
        .build();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .tls_config(tls)
        .https_only(other.is_none())
        .timeout_global(Some(Duration::from_secs(30)))
        .user_agent("CatStash")
        .build()
        .into();
    match agent.get(other.as_deref().unwrap_or(LATEST)).call() {
        Ok(mut r) => {
            let text = r.body_mut().with_config().limit(1 << 20).read_to_string().ok()?;
            Some(serde_json::from_str::<Release>(&text).ok().and_then(|r| version(&r.tag_name)))
        }
        Err(ureq::Error::StatusCode(_)) => Some(None),
        Err(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_version_is_three_numbers() {
        assert_eq!(version("v1.20.3"), Some((1, 20, 3)));
        assert_eq!(version("0.5.0"), Some((0, 5, 0)));
        for no in
            ["", "v", "1.2", "1.2.3.4", "1.2.3-beta", "1..3", "+1.2.3", "1.2.99999999999", "<b>"]
        {
            assert_eq!(version(no), None, "{no}");
        }
    }

    #[test]
    fn it_asks_once_a_day_and_says_what_is_newer() {
        let dir = tempfile::tempdir().unwrap();
        let (u, now) = (Updates::new(dir.path()), 1_000_000);
        let never = || -> Option<Option<Version>> { panic!("asked") };
        assert_eq!(u.newer_than("0.5.0"), None);
        assert!(!u.check(now, || None));
        assert!(u.check(now, || Some(Some((0, 10, 0)))));
        assert!(u.check(now + DAY - 1, never));

        // After a restart too
        let u = Updates::new(dir.path());
        assert!(u.check(now + DAY - 1, never));
        assert_eq!(u.newer_than("0.9.0").as_deref(), Some("0.10.0"));
        assert_eq!(u.newer_than("0.10.0"), None);
        assert_eq!(u.newer_than("1.0.0"), None);

        // An answer without a version keeps the last one, and counts.
        assert!(u.check(now + DAY, || Some(None)));
        assert!(u.check(now + DAY + 1, never));
        assert_eq!(u.newer_than("0.9.0").as_deref(), Some("0.10.0"));

        // The clock was set back.
        assert!(u.check(5, || Some(Some((0, 11, 0)))));
        assert_eq!(u.newer_than("0.9.0").as_deref(), Some("0.11.0"));
    }
}
