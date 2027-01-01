//! What the page can ask for. Secrets only cross over when shown or edited.

use std::{path::PathBuf, time::SystemTime};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State};
use tauri_plugin_autostart::ManagerExt;
use tauri_plugin_dialog::DialogExt;
use vault_core::{
    seal::random_bytes,
    store::{backups_dir, EXTENSION},
    Backup, Detail, EntryInput, NaiveDateTime, Store, StoreError, Summary, Template, TypeInput,
    VersionId, Waiting, Zeroizing,
};

use crate::{
    clock::Moment,
    hello::{self, HelloError},
    session::Session,
    settings::MasterEvery,
    state::App,
    update::{self, Updates},
};

#[derive(Debug, Clone, Serialize)]
pub struct Error {
    pub code: &'static str,
    message: String,
}

impl Error {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Error { code, message: message.into() }
    }
    pub fn locked() -> Self {
        Error::new("locked", "The vault is locked.")
    }
    pub fn bug() -> Self {
        Error::new("bug", "Something went wrong in the app. Quit it and start it again, then check your last change.")
    }
}

impl From<StoreError> for Error {
    fn from(e: StoreError) -> Self {
        Error::new(e.code(), e.to_string())
    }
}

impl From<HelloError> for Error {
    fn from(e: HelloError) -> Self {
        match e {
            HelloError::Cancelled => Error::new("cancelled", "Windows Hello was cancelled."),
            HelloError::Failed(m) => Error::new("hello", m),
        }
    }
}

type Result<T> = std::result::Result<T, Error>;

#[derive(Serialize)]
pub struct Status {
    state: &'static str,
    name: String,
    version: String,
    /// A newer one
    update: Option<String>,
    vault_path: Option<String>,
    unsynced: Option<String>,
    /// Why the last sync failed
    problem: Option<Error>,
    recovery_enabled: bool,
    waiting: Option<Waiting>,
    /// Id and name of the entries that were edited on two computers
    edited_twice: Vec<(String, String)>,
    hello_available: bool,
    hello_enabled: bool,
    hello_ready: bool,
    /// See [`check_hello`]
    hello_unchecked: bool,
    settings: UiSettings,
}

#[derive(Serialize, Deserialize)]
pub struct UiSettings {
    lock_after_min: u32,
    lock_with_windows: bool,
    master_every: MasterEvery,
    hotkey: Option<String>,
    clear_clipboard_sec: u32,
    hide_after_copy: bool,
    check_updates: bool,
    autostart: bool,
}

#[tauri::command(async)]
pub fn status(app: AppHandle, state: State<'_, App>, updates: State<'_, Updates>) -> Status {
    let hello_available = hello::available();
    let autostart = app.autolaunch().is_enabled().unwrap_or(false);
    let store = state.with_store(|s| {
        let unsynced = s.unsynced().map(str::to_owned);
        Ok((unsynced, s.recovery_enabled(), s.waiting(), state.edited_twice(s)))
    });
    let open = store.is_ok();
    let (unsynced, recovery_enabled, waiting, edited_twice) = store.unwrap_or_default();
    let s = state.session();
    let info = app.package_info();
    let version = info.version.to_string();
    Status {
        state: match &s.settings.vault_path {
            _ if open => "open",
            Some(_) => "locked",
            None => "setup",
        },
        name: info.name.clone(),
        update: updates.newer_than(&version).filter(|_| s.settings.check_updates),
        version,
        vault_path: s.settings.vault_path.clone(),
        unsynced,
        problem: state.problem().clone().filter(|_| open),
        recovery_enabled,
        waiting,
        edited_twice,
        hello_available,
        hello_enabled: s.settings.hello.is_some(),
        hello_ready: hello_available && s.hello_ready(Moment::now()),
        hello_unchecked: open && hello_available && s.hello_unchecked,
        settings: UiSettings {
            lock_after_min: s.settings.lock_after_min,
            lock_with_windows: s.settings.lock_with_windows,
            master_every: s.settings.master_every,
            hotkey: s.settings.hotkey.clone(),
            clear_clipboard_sec: s.settings.clear_clipboard_sec,
            hide_after_copy: s.settings.hide_after_copy,
            check_updates: s.settings.check_updates,
            autostart,
        },
    }
}

// ---- opening ----

fn picked(p: Option<tauri_plugin_dialog::FilePath>) -> Option<String> {
    p.and_then(|p| p.into_path().ok()).map(|p| p.to_string_lossy().into_owned())
}

#[tauri::command(async)]
pub fn choose_new_vault(app: AppHandle) -> Option<String> {
    let mut path = PathBuf::from(picked(
        app.dialog()
            .file()
            .set_title("Where should the vault be kept?")
            .set_file_name(format!("Vault.{EXTENSION}"))
            .add_filter("KeePass vault", &[EXTENSION])
            .blocking_save_file(),
    )?);
    if !path.extension().is_some_and(|e| e.eq_ignore_ascii_case(EXTENSION)) {
        path.as_mut_os_string().push(format!(".{EXTENSION}"));
    }
    Some(path.to_string_lossy().into_owned())
}

#[tauri::command(async)]
pub fn choose_existing_vault(app: AppHandle) -> Option<String> {
    picked(
        app.dialog()
            .file()
            .set_title("Open a vault")
            .add_filter("KeePass vault", &[EXTENSION])
            .blocking_pick_file(),
    )
}

/// For [`App::unlock`]
fn typed(s: &mut Session, store: &Store) -> Result<()> {
    s.unlocked_by_typing(store, Moment::now());
    Ok(())
}

#[tauri::command(async)]
pub fn create_vault(state: State<'_, App>, path: PathBuf, password: String) -> Result<()> {
    let password = Zeroizing::new(password);
    state.unlock(
        |dir| Ok(Store::create(dir, &path, &password)?),
        |s, store| Ok(s.use_vault(&path, store, Moment::now())?),
    )
}

#[tauri::command(async)]
pub fn open_vault(state: State<'_, App>, path: PathBuf, password: String) -> Result<()> {
    let password = Zeroizing::new(password);
    state.unlock(
        |dir| Ok(Store::open_picked(dir, &path, &password)?),
        |s, store| Ok(s.use_vault(&path, store, Moment::now())?),
    )
}

#[tauri::command(async)]
pub fn unlock(state: State<'_, App>, password: String) -> Result<()> {
    let password = Zeroizing::new(password);
    state.unlock(|dir| Ok(Store::open(dir, &state.vault_path()?, &password)?), typed)
}

#[tauri::command(async)]
pub fn unlock_with_hello(state: State<'_, App>) -> Result<()> {
    state.unlock_with_hello(|challenge| Ok(hello::sign(challenge)?))
}

/// Unlocks and sets a new master password in one step.
#[tauri::command(async)]
pub fn unlock_with_recovery_key(
    state: State<'_, App>,
    key: String,
    new_password: String,
    restore: bool,
) -> Result<()> {
    let (key, new_password) = (Zeroizing::new(key), Zeroizing::new(new_password));
    state.recover(&key, &new_password, restore)
}

#[tauri::command(async)]
pub fn repair(state: State<'_, App>, password: String) -> Result<()> {
    let password = Zeroizing::new(password);
    state.unlock(|dir| Ok(Store::repair(dir, &state.vault_path()?, &password)?), typed)
}

#[derive(Serialize)]
pub struct Adopted {
    /// Whether the vault has this password now
    adopted: bool,
    /// The recovery key there was isn't the vault's any more.
    other_key: bool,
    /// What went wrong after that
    problem: Option<String>,
}

/// For the vault file after it was changed elsewhere
#[tauri::command(async)]
pub fn adopt_password(state: State<'_, App>, password: String) -> Result<Adopted> {
    let password = Zeroizing::new(password);
    state.with_store(|store| {
        let other_key = store.adopt_password(&password)?;
        let adopted = store.password() == password.as_str();
        if adopted {
            state.session().arm(store, SystemTime::now());
        }
        Ok(Adopted { adopted, other_key, problem: None })
    })
}

/// Merge what is waiting for this password.
#[tauri::command(async)]
pub fn bring_in(state: State<'_, App>, password: String) -> Result<Adopted> {
    let password = Zeroizing::new(password);
    state.with_store(|store| {
        let before = Zeroizing::new(store.password().to_string());
        let key = store.recovery_public();
        let result = store.bring_in(&password);
        let adopted = store.password() != before.as_str();
        if adopted {
            state.session().arm(store, SystemTime::now());
        }
        match result {
            Ok(other_key) => Ok(Adopted { adopted, other_key, problem: None }),
            // One of several files changed the password before this, and that must be said.
            Err(e) if adopted => {
                let other_key = key.is_some() && store.recovery_public() != key;
                Ok(Adopted { adopted, other_key, problem: Some(e.to_string()) })
            }
            Err(e) => Err(e),
        }
    })
}

#[tauri::command(async)]
pub fn leave_out(state: State<'_, App>) -> Result<()> {
    state.with_store(Store::leave_out)
}

/// The person has read that these were edited on two computers. There may be others since.
#[tauri::command(async)]
pub fn dismiss_edited_twice(state: State<'_, App>, ids: Vec<String>) {
    state.session().edited_twice.retain(|id| !ids.contains(id));
}

/// Not `async`, so that it works even if every other command is waiting for a slow drive.
#[tauri::command]
pub fn lock(app: AppHandle) {
    crate::lock(&app);
}

/// The person is using the app; restarts the idle timer.
#[tauri::command(async)]
pub fn touch(state: State<'_, App>) {
    state.session().touch(Moment::now());
}

#[tauri::command(async)]
pub fn hide(app: AppHandle) {
    crate::hide(&app);
}

/// Nothing that was revealed is on the screen any more.
#[tauri::command]
pub fn covered(app: AppHandle) {
    crate::hide_covered(&app);
}

// ---- entries ----

#[tauri::command(async)]
pub fn templates(state: State<'_, App>) -> Result<Vec<Template>> {
    state.with_store(|s| Ok(s.templates()))
}

#[tauri::command(async)]
pub fn save_type(state: State<'_, App>, kind: Option<String>, input: TypeInput) -> Result<()> {
    state.change(|s| s.save_type(kind.as_deref(), &input))
}

#[tauri::command(async)]
pub fn delete_type(state: State<'_, App>, kind: String) -> Result<()> {
    state.change(|s| s.delete_type(&kind))
}

#[tauri::command(async)]
pub fn list(state: State<'_, App>) -> Result<Vec<Summary>> {
    state.with_store(|s| Ok(s.list()))
}

#[tauri::command(async)]
pub fn detail(state: State<'_, App>, id: String, with_secrets: bool) -> Result<Detail> {
    state.with_store(|s| s.detail(&id, with_secrets))
}

#[tauri::command(async)]
pub fn history(state: State<'_, App>, id: String) -> Result<Vec<Detail>> {
    state.with_store(|s| s.history(&id, false))
}

#[tauri::command(async)]
pub fn reveal(
    state: State<'_, App>,
    id: String,
    key: String,
    version: Option<VersionId>,
) -> Result<String> {
    Ok(state.with_store(|s| s.value(&id, &key, version))?.to_string())
}

#[tauri::command(async)]
pub fn copy(app: AppHandle, id: String, key: String, version: Option<VersionId>) -> Result<()> {
    let state = app.state::<App>();
    state.copy(|| {
        state.with_store(|store| {
            let secret = store.detail(&id, false)?.fields.iter().any(|f| f.key == key && f.secret);
            // An old version may have had the field as a secret when it no longer is.
            Ok((store.value(&id, &key, version)?, secret || version.is_some()))
        })
    })?;
    if state.session().settings.hide_after_copy {
        crate::hide(&app);
    }
    Ok(())
}

/// For a secret that the page already has: the recovery key, or what was selected in one.
#[tauri::command(async)]
pub fn copy_text(state: State<'_, App>, text: String) -> Result<()> {
    state.copy(|| Ok((Zeroizing::new(text), true)))
}

/// `seen` is when the version that was edited is from.
#[tauri::command(async)]
pub fn save_entry(
    state: State<'_, App>,
    id: Option<String>,
    input: EntryInput,
    seen: Option<NaiveDateTime>,
) -> Result<String> {
    state.change(|store| match &id {
        Some(id) => store.update_since(id, &input, seen).map(|()| id.clone()),
        None => store.add(&input),
    })
}

#[tauri::command(async)]
pub fn delete_entry(state: State<'_, App>, id: String) -> Result<()> {
    state.change(|s| s.delete(&id))
}

#[tauri::command(async)]
pub fn undelete_entry(state: State<'_, App>, id: String) -> Result<()> {
    state.change(|s| s.undelete(&id))
}

#[tauri::command(async)]
pub fn purge_entry(state: State<'_, App>, id: String) -> Result<()> {
    state.change(|s| s.purge(&id))
}

#[tauri::command(async)]
pub fn restore_version(state: State<'_, App>, id: String, version: VersionId) -> Result<()> {
    state.change(|s| s.restore_version(&id, version))
}

// ---- settings ----

#[tauri::command(async)]
pub fn change_password(state: State<'_, App>, current: String, new: String) -> Result<()> {
    let (current, new) = (Zeroizing::new(current), Zeroizing::new(new));
    state.change(|store| {
        store.change_password(&current, &new)?;
        state.session().arm(store, SystemTime::now());
        Ok(())
    })
}

#[tauri::command(async)]
pub fn new_recovery_key(state: State<'_, App>, password: String) -> Result<String> {
    let password = Zeroizing::new(password);
    Ok(state.with_store(|s| s.new_recovery_key(&password))?.to_string())
}

/// Needs the master password: otherwise anyone at an unlocked window could add their own way in.
#[tauri::command(async)]
pub fn enable_hello(state: State<'_, App>, password: String) -> Result<()> {
    let password = Zeroizing::new(password);
    state.with_store(|store| match store.password() == password.as_str() {
        true => Ok(()),
        false => Err(StoreError::WrongPassword),
    })?;
    let challenge = random_bytes();
    let signature = Zeroizing::new(hello::enroll(&challenge)?);
    state.with_store(|store| {
        state.session().enable_hello(store, challenge, &signature, SystemTime::now())
    })
}

/// For after a typed unlock, if the status says so. Returns false if Windows Hello is turned off now.
#[tauri::command(async)]
pub fn check_hello(state: State<'_, App>) -> Result<bool> {
    state.check_hello(|challenge| Ok(hello::sign(challenge)?))
}

#[tauri::command(async)]
pub fn disable_hello(state: State<'_, App>) -> Result<()> {
    state.disable_hello()
}

#[tauri::command(async)]
pub fn set_settings(app: AppHandle, state: State<'_, App>, settings: UiSettings) -> Result<()> {
    let fail = |m: String| Error::new("settings", m);
    if !settings.master_every.is_allowed() {
        return Err(fail("The master password has to be asked for at least once a month.".into()));
    }
    let old_hotkey = {
        let s = state.session();
        if !s.unlocked {
            return Err(Error::locked());
        }
        s.settings.hotkey.clone()
    };
    crate::set_hotkey(&app, old_hotkey.as_deref(), settings.hotkey.as_deref()).map_err(fail)?;

    let auto = app.autolaunch();
    if auto.is_enabled().unwrap_or(false) != settings.autostart {
        if settings.autostart { auto.enable() } else { auto.disable() }
            .map_err(|e| fail(format!("Couldn't change starting with Windows: {e}")))?;
    }

    state.change(|store| {
        let mut s = state.session();
        let rearm = s.settings.master_every != settings.master_every;
        s.settings.lock_after_min = settings.lock_after_min;
        s.settings.lock_with_windows = settings.lock_with_windows;
        s.settings.master_every = settings.master_every;
        s.settings.hotkey = settings.hotkey;
        s.settings.set_clear_clipboard(settings.clear_clipboard_sec);
        s.settings.hide_after_copy = settings.hide_after_copy;
        s.settings.check_updates = settings.check_updates;
        s.save_settings()?;
        if rearm {
            s.rearm(store);
        }
        Ok(())
    })
}

#[tauri::command(async)]
pub fn backups(state: State<'_, App>) -> Result<Vec<Backup>> {
    state.with_store(|s| Ok(s.backups()))
}

/// Returns false if it needs the master password that the backup had.
#[tauri::command(async)]
pub fn restore_backup(
    state: State<'_, App>,
    name: String,
    password: Option<String>,
) -> Result<bool> {
    let password = password.map(Zeroizing::new);
    state.change(|s| s.restore_backup(&name, password.as_ref().map(|p| p.as_str())))
}

/// Also while it is locked, for someone who can't get in.
#[tauri::command(async)]
pub fn open_backups(state: State<'_, App>) -> Result<()> {
    let vault = state.vault_path()?;
    let dir = backups_dir(&state.session().dir, &vault);
    std::fs::create_dir_all(&dir)
        .and_then(|()| std::process::Command::new(opener()).arg(&dir).spawn())
        .map(|_| ())
        .map_err(|e| Error::new("io", e.to_string()))
}

/// In the browser
#[tauri::command(async)]
pub fn open_update() -> Result<()> {
    std::process::Command::new(opener())
        .arg(update::PAGE)
        .spawn()
        .map(|_| ())
        .map_err(|e| Error::new("io", e.to_string()))
}

/// With its full path: Windows looks for a program next to this one first, and what is there could be anything.
#[cfg(windows)]
fn opener() -> PathBuf {
    use windows::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
    let mut dir = [0u16; 260];
    // SAFETY: it is told how long the buffer is.
    let len = unsafe { GetSystemWindowsDirectoryW(Some(&mut dir)) } as usize;
    let dir = String::from_utf16_lossy(dir.get(..len).unwrap_or_default());
    PathBuf::from(dir).join("explorer.exe")
}

#[cfg(not(windows))]
fn opener() -> PathBuf {
    "xdg-open".into()
}
