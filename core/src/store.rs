//! The vault file: opening, saving, merging and backups.
//!
//! The vault normally lives in a folder that a sync client (Google Drive) copies between devices.
//! The client may at any time replace the file with a version from another device, and if two
//! devices save at about the same time it may keep only one version, or put the other in a
//! "vault (1).kdbx" file. So this keeps a private copy of the last state this device knew about,
//! and merges it, entry by entry, with whatever is on disk:
//!
//! 1. A save goes to the private copy first, then to the vault file. If the vault file can't be
//!    written, or only half of it is, nothing is lost and it is retried later, or when unlocking.
//! 2. When the vault file turns out to be different from what this device last saw, the two are
//!    merged. The newer version of an entry wins and the other one goes in the entry's history. If
//!    both were edited, the person is told.
//!    Of two recovery keys, the one made last is kept.
//! 3. Conflict copies are merged the same way and then moved to the backups folder.
//! 4. Of two master passwords, the one set last is kept, as described below. Earlier ones are only known
//!    until the vault is locked. What needs one after that waits until the person enters it.
//!
//! The vault file is overwritten in place rather than replaced by a rename, so that the sync
//! client sees a new version of the same file. If that stops half way, the file has the start of the new
//! content and the rest of the one before, which is in the backups.
//!
//! # Which master password stays
//!
//! Someone who knows an earlier master password can put a file under it in the synced folder, and it can say
//! that this password was set last. That must not bring it back. But the owner may really have changed it
//! back on another device, and must never be locked out. So the date in a file only counts for a password
//! that is new here:
//!
//! - Each device keeps, in `last.json`, the earliest date that it has seen for the master password it has. When
//!   another password takes its place there, a backup that is under the old one is noted with that date, for
//!   the last three. That is how an earlier password is recognised, and it keeps the noted date. If the date
//!   isn't known, it counts as the oldest.
//! - The exception is a file that has the first entry that was added here since. Nobody can know its random id
//!   without the newer password, so the password was really changed back.
//! - A vault file or conflict copy may be under another password than the one here. If that was used here since
//!   unlocking, and the file itself says that it is the earlier one, its changes are merged without asking.
//!   Otherwise the person has to enter it. If it is the earlier one, by the above, its changes are merged and
//!   the password here stays. If not, the vault goes on with the one that was entered.
//! - From a file under an earlier password only changes to entries are taken: see [`only_changes`]. When the
//!   vault goes on with another password, its date and the recovery key in the vault are left behind, too,
//!   unless that key was made here since unlocking.
//! - Unlocking works with any password that opens the vault file. If the last copy here has a later one, it is
//!   set aside, and the person is told so until they enter that, or choose to stay. After that, all earlier
//!   passwords count as older than the one they stay with.
//!
//! A device can't recognise an earlier password that it never had, that it had more than three passwords ago,
//! or that was replaced there by version 0.3.0 or older. Then the date in the file counts, if the person enters
//! that password.

use std::{
    borrow::Cow,
    collections::HashSet,
    fs::{self, OpenOptions},
    io::Write,
    panic::{catch_unwind, AssertUnwindSafe},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use chrono::{NaiveDateTime, Utc};
use keepass::{
    config::KdfConfig,
    db::{
        CustomDataItem, CustomDataValue, DatabaseOpenError, EntryId, EntryRef, GroupId, GroupRef,
        MemoryProtection, Times,
    },
    Database, DatabaseKey,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    backups::{self, Backup},
    header,
    model::{self, Detail, EntryInput, StoredType, Summary, Template, TypeInput, VersionId},
    outline::{vault_id, Outline},
    recovery::{self, RecoverError},
    seal,
    versions::{self, HISTORY_ITEMS},
};

pub const EXTENSION: &str = "kdbx";
pub const MIN_PASSWORD: usize = 8;

/// Custom types are kept one per item in the vault's custom data, because that is how it is merged.
/// The rest of the key is the type's id. [`TYPE_DELETED`] marks a deleted type, so that
/// merging with an older copy doesn't bring it back.
pub(crate) const TYPE_KEY: &str = "pm.type.";
/// Not an empty string or a plain word: the library would read those back as binary data.
pub(crate) const TYPE_DELETED: &str = "{}";

/// How many replaced master passwords are recognised after a restart. Trying one takes as long as unlocking.
const KEEP_REPLACED: usize = 3;

type Hash = [u8; 32];

#[derive(Debug, Clone, thiserror::Error)]
pub enum StoreError {
    #[error("That password is not correct.")]
    WrongPassword,
    /// The password opens what this device last had, but not the file as it is now.
    #[error("The vault file no longer opens with this master password. If you changed it on another computer, enter the new one.")]
    PasswordChanged,
    /// The same for the recovery key
    #[error(
        "This recovery key no longer fits the vault file. If you made a new one since, use that."
    )]
    KeyChanged,
    /// It is the file's own recovery key, but the password it gives doesn't open the file.
    #[error(
        "This recovery key gives an earlier master password, which no longer opens the vault file."
    )]
    KeyOutdated,
    #[error("The vault file was replaced by a different vault.")]
    OtherVault,
    #[error("The vault file is missing: {0}")]
    Missing(PathBuf),
    #[error("{}", damaged(.0))]
    Damaged(String),
    #[error("Can't use the vault file: {0}")]
    Io(Arc<std::io::Error>),
    #[error("{0}")]
    Invalid(String),
}

fn damaged(why: &str) -> String {
    match why {
        header::TOO_MUCH => "Opening the vault file would take far too much time or memory. If you chose that in another KeePass app, choose less there.".into(),
        _ => format!("The vault file is damaged or only partly synced ({why})."),
    }
}

impl From<std::io::Error> for StoreError {
    fn from(e: std::io::Error) -> Self {
        StoreError::Io(Arc::new(e))
    }
}

impl StoreError {
    /// A stable name for the UI to act on.
    pub fn code(&self) -> &'static str {
        match self {
            StoreError::WrongPassword => "wrong_password",
            StoreError::PasswordChanged => "password_changed",
            StoreError::KeyChanged => "key_changed",
            StoreError::KeyOutdated => "key_outdated",
            StoreError::OtherVault => "other_vault",
            StoreError::Missing(_) => "missing",
            StoreError::Damaged(_) => "damaged",
            StoreError::Io(_) => "io",
            StoreError::Invalid(_) => "invalid",
        }
    }
}

pub type Result<T> = std::result::Result<T, StoreError>;

pub struct Store {
    db: Database,
    password: Zeroizing<String>,
    path: PathBuf,
    local: LocalDir,
    /// Hash of the vault file's content that `db` includes
    known: Option<Hash>,
    /// Why the vault file is behind `db`, if it is
    unsynced: Option<String>,
    /// The last write to the vault file, if it failed: what was to go there, and what was there before
    failed: Option<[Vec<u8>; 2]>,
    /// Other master passwords that versions of the vault may be under, since unlocking
    previous: Vec<Zeroizing<String>>,
    /// The recovery key that was made here since unlocking
    made_key: Option<[u8; 32]>,
    /// Copies this device had of the vault, under another master password
    set_aside: Vec<SetAside>,
    /// Conflict copies under another master password
    locked_copies: Vec<PathBuf>,
    /// What was in those, to not try again
    refused_copies: HashSet<Hash>,
    /// Conflict copies that turned out not to be ours
    ignored: HashSet<Hash>,
    /// A vault file that couldn't be used, and why. Finding out can take a while, and it is asked
    /// for every few seconds.
    refused: Option<(Hash, StoreError)>,
    /// Entries that were found to be edited on two computers, until someone asks
    edited_twice: Vec<EntryId>,
    /// For tests
    cut_next_write: Option<usize>,
}

/// What can only be merged with a master password that isn't the current one
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Waiting {
    /// Changes made on this device before the master password was changed elsewhere
    Changes,
    /// The master password that was set last. The vault file is back under an older one.
    NewPassword,
    /// Conflict copies, by name. They may also be something else altogether.
    Copies(Vec<String>),
}

/// A file in this device's private folder that waits for its password
struct SetAside {
    path: PathBuf,
    outline: Outline,
}

/// This device's private folder for one vault.
struct LocalDir(PathBuf);

impl LocalDir {
    fn new(app_data: &Path, vault: &Path) -> Self {
        let id = Sha256::digest(vault.to_string_lossy().to_lowercase().as_bytes());
        LocalDir(app_data.join("vaults").join(hex(&id[..8])))
    }
    fn last(&self) -> PathBuf {
        self.0.join("last.kdbx")
    }
    /// A change that fails if it doesn't reach the vault file goes here first, and to the last copy after
    /// that. If the app stops in between, it can be finished or undone.
    fn pending(&self) -> PathBuf {
        self.0.join("pending.kdbx")
    }
    fn backups(&self) -> PathBuf {
        self.0.join("backups")
    }
    /// `db` is what is in `bytes`.
    fn write_last(&self, bytes: &[u8], db: &Database) -> std::io::Result<()> {
        write_whole(&self.last(), bytes)?;
        self.outline_last(bytes, db);
        Ok(())
    }
    fn pending_to_last(&self, bytes: &[u8], db: &Database) -> std::io::Result<()> {
        retry(|| fs::rename(self.pending(), self.last()))?;
        self.outline_last(bytes, db);
        Ok(())
    }
    fn outline_last(&self, bytes: &[u8], db: &Database) {
        // Without it, the worst is a needless question after a password change.
        let mut outline = Outline::of(db, hex(&hash(bytes)));
        if let Some(before) = read_outline(&self.last()) {
            outline.made_key = before.made_key;
            outline.replaced = before.replaced;
            outline.added = before.added;
            if !before.is_replaced {
                outline.password_changed = outline.password_changed.min(before.password_changed);
            }
        }
        let _ = write_outline(&self.last(), &outline);
    }
    /// The recovery key in the last copy was made here.
    fn note_made_key(&self, public: [u8; 32]) -> std::io::Result<()> {
        let Some(mut outline) = read_outline(&self.last()) else { return Ok(()) };
        outline.made_key = Some(hex(&public));
        write_outline(&self.last(), &outline)
    }
    /// The vault is about to go on under another password than the last copy has. Keep a backup that
    /// still tells what it was.
    fn note_replaced(&self) -> std::io::Result<()> {
        let name = self.back_up(&fs::read(self.last())?)?;
        let unknown = || Outline::unknown(String::new(), String::new());
        let mut outline = read_outline(&self.last()).unwrap_or_else(unknown);
        if outline.replaced.iter().all(|(n, _)| *n != name) {
            let set = outline.password_changed;
            // Going back and forth between two passwords must not push the others out.
            outline.replaced.retain(|(_, s)| s.is_none() || *s != set);
            outline.replaced.insert(0, (name, set));
            outline.replaced.truncate(KEEP_REPLACED);
        }
        outline.is_replaced = true;
        outline.added = None;
        write_outline(&self.last(), &outline)
    }
    /// `last` is in the last copy. Up to version 0.3.0 the app changes that without what is noted about it. If
    /// that is about another file, and another master password, it is about the one before. A save that stopped
    /// before it was noted leaves another file too, but the same password.
    fn note_older_app(&self, bytes: &[u8], last: &Database) -> std::io::Result<()> {
        let Some(mut outline) = read_outline(&self.last()) else { return Ok(()) };
        let set = last.meta.master_key_changed;
        if outline.file == hex(&hash(bytes)) || outline.password_changed == set {
            return Ok(());
        }
        outline.is_replaced = true;
        outline.added = None;
        write_outline(&self.last(), &outline)
    }
    /// The person says that no replaced master password is newer than the one here.
    fn note_latest(&self) -> std::io::Result<()> {
        let Some(mut outline) = read_outline(&self.last()) else { return Ok(()) };
        for (_, set) in &mut outline.replaced {
            *set = set.filter(|_| *set <= outline.password_changed);
        }
        write_outline(&self.last(), &outline)
    }
    /// The first entry that was added here since the master password was set
    fn note_added(&self, id: EntryId) {
        let Some(mut outline) = read_outline(&self.last()) else { return };
        if outline.added.is_none() {
            outline.added = Some(id.to_string());
            // Without it, the worst is that a password which is changed back elsewhere isn't taken over.
            let _ = write_outline(&self.last(), &outline);
        }
    }
    /// If `db` is under a master password that was replaced here: when that one was set, if that is known. None
    /// if it was really changed back: then the file has what was added here since.
    fn set_before(&self, db: &Database, password: &str) -> Option<Option<NaiveDateTime>> {
        let ours = read_outline(&self.last())?;
        let has = |id: String| {
            uuid::Uuid::parse_str(&id).is_ok_and(|id| {
                db.entry(EntryId::from_uuid(id)).is_some() || db.deleted_objects.contains_key(&id)
            })
        };
        if ours.added.is_some_and(has) {
            return None;
        }
        let had_it = |name: &str| {
            let Ok(backup) = fs::read(self.backups().join(name)) else { return false };
            is_sensible(&backup, db)
                && parse(&backup, password).is_ok_and(|b| b.root().id() == db.root().id())
        };
        ours.replaced.into_iter().find(|(name, _)| had_it(name)).map(|(_, set)| set)
    }
    /// What is in the vault file. If that can't be used, the lock screen sends people to the newest backup,
    /// so that has to be the last copy.
    fn vault_file(&self, path: &Path) -> Result<Vec<u8>> {
        read_vault(path).inspect_err(|_| self.back_up_last())
    }
    fn back_up_last(&self) {
        let _ = fs::read(self.last()).and_then(|last| self.back_up(&last));
    }
    /// The copy of the vault here that opens with this password. If there are two, the pending change was
    /// not completed, and the person may not know about it.
    fn good_copy(&self, password: &str) -> Result<(Vec<u8>, Database)> {
        let mut found = Err(no_copy());
        for bytes in [self.last(), self.pending()].iter().filter_map(|p| fs::read(p).ok()) {
            found = parse(&bytes, password).map(|db| (bytes, db));
            if found.is_ok() {
                break;
            }
        }
        found
    }
    /// Open the vault file. If a save was cut off early enough, it looks as if the password is wrong.
    fn parse_vault(&self, bytes: &[u8], password: &str) -> Result<Database> {
        parse(bytes, password).map_err(|e| match e {
            StoreError::WrongPassword if self.has_earlier_end(bytes) => cut_off(),
            e => e,
        })
    }
    /// Whether a save, on any device, was cut off: the rest is then from the file before, and this device
    /// may have had that too. The end of a file is a check value that no other file has.
    fn has_earlier_end(&self, file: &[u8]) -> bool {
        let end = &file[file.len().saturating_sub(64)..];
        let same_end = |f: Vec<u8>| f.len() == file.len() && f != file && f.ends_with(end);
        let backups = self.all_backups(|n| n == file.len() as u64).map(|(_, b)| b);
        backups.chain(fs::read(self.last()).ok()).any(same_end)
    }
    /// Whether it was a save on this device: then nothing in the file is from anywhere else, and writing
    /// over it loses nothing.
    fn was_cut_off_here(&self, file: &[u8]) -> bool {
        let new = [self.last(), self.pending()].map(|p| fs::read(p).unwrap_or_default());
        // One that is only too short may still be on its way.
        let short = |whole: &[u8]| whole.starts_with(file);
        !new.iter().any(|f| short(f))
            && self.all_backups(|_| true).any(|(_, old)| !short(&old) && is_mix(file, &new, &old))
    }
    /// What is in the last copy, which holds `bytes`
    fn last_outline(&self, bytes: &[u8]) -> Option<Outline> {
        read_outline(&self.last()).filter(|o| o.file == hex(&hash(bytes)))
    }
    fn waiting(&self) -> PathBuf {
        self.0.join("waiting")
    }
    /// Keep a file until its password is known. Backups are thrown away after a while.
    fn set_aside(&self, bytes: &[u8], outline: &Outline) -> std::io::Result<()> {
        let path = self.waiting().join(&outline.file).with_extension(EXTENSION);
        write_outline(&path, outline)?;
        write_whole(&path, bytes)
    }
    /// What was set aside from this vault
    fn all_set_aside(&self, vault: &str) -> Vec<SetAside> {
        let files = fs::read_dir(self.waiting()).into_iter().flatten().flatten().map(|f| f.path());
        files
            .filter(|p| p.extension().is_some_and(|e| e == EXTENSION))
            .map(|path| {
                let outline = read_outline(&path);
                let unknown = || Outline::unknown(vault.to_string(), String::new());
                SetAside { path, outline: outline.unwrap_or_else(unknown) }
            })
            .filter(|s| s.outline.vault == vault)
            .collect()
    }
    /// It doesn't have to wait any more: from now on it is a backup.
    fn finish(&self, s: &SetAside) -> std::io::Result<()> {
        self.back_up(&fs::read(&s.path)?)?;
        fs::remove_file(&s.path)?;
        let _ = fs::remove_file(s.path.with_extension("json"));
        Ok(())
    }
    /// Hashes of the conflict copies that the person doesn't want to hear about
    fn not_needed(&self) -> HashSet<String> {
        let list = fs::read_to_string(self.0.join("not-needed.txt")).unwrap_or_default();
        list.lines().map(str::to_string).collect()
    }
    fn add_not_needed(&self, copy: &[u8]) -> std::io::Result<()> {
        let mut list = self.not_needed();
        list.insert(hex(&hash(copy)));
        let list: Vec<String> = list.into_iter().collect();
        write_whole(&self.0.join("not-needed.txt"), list.join("\n").as_bytes())
    }
    /// Make a backup if any entry as it is here is about to go, because it was deleted for good elsewhere or
    /// more newer versions came in than are kept: it may have been changed here before that, unseen by the
    /// other device. `ours` is what is in the last copy, and `merged` is about to replace it.
    fn keep_what_goes(&self, ours: &Database, merged: &Database) -> std::io::Result<()> {
        let keeps = |e: EntryRef| merged.entry(e.id()).is_some_and(|now| versions::keeps(&now, &e));
        if ours.iter_all_entries().all(keeps) {
            return Ok(());
        }
        match fs::read(self.last()) {
            Ok(last) => self.back_up(&last).map(|_| ()),
            _ => Ok(()),
        }
    }
    /// Those of a wanted size, by name
    fn all_backups(&self, wanted: impl Fn(u64) -> bool) -> impl Iterator<Item = (String, Vec<u8>)> {
        let files = fs::read_dir(self.backups()).into_iter().flatten().flatten();
        files.filter(move |f| wanted(f.metadata().map_or(0, |m| m.len()))).filter_map(|f| {
            Some((f.file_name().to_string_lossy().into_owned(), fs::read(f.path()).ok()?))
        })
    }
    /// Returns the name. The same content is only kept once.
    fn back_up(&self, bytes: &[u8]) -> std::io::Result<String> {
        let mut same = self.all_backups(|n| n == bytes.len() as u64).filter(|(_, b)| b == bytes);
        if let Some((name, _)) = same.next() {
            return Ok(name);
        }
        let dir = self.backups();
        fs::create_dir_all(&dir)?;
        let stamp = Utc::now().format(backups::TIME);
        let mut name = format!("{stamp}.{EXTENSION}");
        let mut n = 1;
        while dir.join(&name).exists() {
            name = format!("{stamp}-{n}.{EXTENSION}");
            n += 1;
        }
        write_whole(&dir.join(&name), bytes)?;
        let noted = read_outline(&self.last()).map_or(Vec::new(), |o| o.replaced);
        let needed: Vec<String> = noted.into_iter().map(|(name, _)| name).collect();
        backups::prune(&dir, &needed)?;
        Ok(name)
    }
}

/// Whether each byte of `file` is what `old` or one of `new` has in that place.
fn is_mix(file: &[u8], new: &[Vec<u8>], old: &[u8]) -> bool {
    let known =
        |(i, b): (usize, &u8)| old.get(i) == Some(b) || new.iter().any(|f| f.get(i) == Some(b));
    let shortest = new.iter().map(Vec::len).filter(|n| *n > 0).fold(old.len(), usize::min);
    file.len() >= shortest && file.iter().enumerate().all(known)
}

fn cut_off() -> StoreError {
    StoreError::Damaged("a save was cut off".into())
}

fn write_whole(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    let mut f = fs::File::create(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    retry(|| fs::rename(&tmp, path))
}

/// The outline of a file is kept next to it.
fn read_outline(file: &Path) -> Option<Outline> {
    serde_json::from_slice(&fs::read(file.with_extension("json")).ok()?).ok()
}

fn write_outline(file: &Path, outline: &Outline) -> std::io::Result<()> {
    write_whole(&file.with_extension("json"), &serde_json::to_vec(outline)?)
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn hash(b: &[u8]) -> Hash {
    Sha256::digest(b).into()
}

fn key(password: &str) -> DatabaseKey {
    DatabaseKey::new().with_password(password)
}

/// The library panics on some malformed files. Make that an ordinary error.
pub fn survive<T, E: From<StoreError>>(
    f: impl FnOnce() -> std::result::Result<T, E>,
) -> std::result::Result<T, E> {
    survive_with(StoreError::Damaged("it can't be read".into()), f)
}

/// The same where a panic has nothing to do with the file.
pub fn survive_with<T, E>(
    panicked: impl Into<E>,
    f: impl FnOnce() -> std::result::Result<T, E>,
) -> std::result::Result<T, E> {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|_| Err(panicked.into()))
}

/// What new vaults get
fn default_kdf() -> KdfConfig {
    KdfConfig::Argon2id {
        iterations: 6,
        memory: 64 * 1024 * 1024,
        parallelism: 2,
        version: argon2::Version::Version13,
    }
}

fn work(kdf: &KdfConfig) -> u64 {
    match *kdf {
        KdfConfig::Aes { rounds } => header::work(0, 0, 0, rounds),
        KdfConfig::Argon2 { iterations, memory, parallelism, .. }
        | KdfConfig::Argon2id { iterations, memory, parallelism, .. } => {
            header::work(memory, iterations, parallelism.into(), 0)
        }
        _ => 0,
    }
}

/// Easier to guess passwords for than what new vaults get. Work that needs little memory can be done
/// many times at once on a graphics card.
fn is_weak(kdf: &KdfConfig) -> bool {
    let memory = |kdf: &KdfConfig| match *kdf {
        KdfConfig::Argon2 { memory, .. } | KdfConfig::Argon2id { memory, .. } => Some(memory),
        _ => None,
    };
    let default = default_kdf();
    work(kdf) < work(&default) || memory(kdf).is_some_and(|m| Some(m) < memory(&default))
}

/// Whether it doesn't take much longer to open than the vault does. A real version of it has the vault's
/// own settings, or those from before or after they were changed.
fn is_sensible(bytes: &[u8], vault: &Database) -> bool {
    let most = work(&vault.config.kdf_config).max(work(&default_kdf())).saturating_mul(4);
    header::check(bytes).is_ok_and(|work| work <= most)
}

fn parse(bytes: &[u8], password: &str) -> Result<Database> {
    use keepass::db::DatabaseOpenError as E;
    header::check(bytes).map_err(|e| StoreError::Damaged(e.into()))?;
    survive(|| match Database::parse(bytes, key(password)) {
        Ok(mut db) => {
            // Files from older apps are read fine but can only be written in the current format.
            if db.config.version != keepass::CURRENT_TARGET_DATABASE_VERSION {
                db.upgrade().map_err(|_| {
                    StoreError::Invalid(
                        "This KeePass file uses an older format. Save it as KDBX 4 first.".into(),
                    )
                })?;
            }
            // For what this changes there is no save until there is another reason for one: otherwise
            // every device would do that, at about the same time.
            versions::tidy(&mut db);
            Ok(db)
        }
        Err(e) if is_wrong_key(&e) => Err(StoreError::WrongPassword),
        Err(E::Io(e)) if e.kind() != std::io::ErrorKind::UnexpectedEof => Err(e.into()),
        Err(e) => Err(StoreError::Damaged(e.to_string())),
    })
}

fn is_wrong_key(e: &DatabaseOpenError) -> bool {
    // The key error type isn't exported by the library, so compare its message.
    matches!(e, DatabaseOpenError::Key(k) if k.to_string() == "Incorrect key")
}

fn read_vault(path: &Path) -> Result<Vec<u8>> {
    retry(|| fs::read(path)).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => StoreError::Missing(path.to_path_buf()),
        _ => e.into(),
    })
}

/// The sync client may hold the file open for a moment.
fn retry<T>(mut f: impl FnMut() -> std::io::Result<T>) -> std::io::Result<T> {
    let mut tries = 0;
    loop {
        match f() {
            Err(e) if tries < 5 && e.kind() != std::io::ErrorKind::NotFound => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(100 * tries));
            }
            r => return r,
        }
    }
}

/// Encrypt, then decrypt the result and compare, so that a bug in the file format code can never
/// replace a good vault file with a bad one.
fn serialize(db: &Database, password: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    db.save(&mut out, key(password))
        .map_err(|e| StoreError::Invalid(format!("Saving failed: {e}")))?;
    let back = Database::parse(&out, key(password))
        .map_err(|e| StoreError::Invalid(format!("Saving failed, and nothing was changed: {e}")))?;
    if !same_content(db, &back) {
        return Err(StoreError::Invalid(
            "Saving failed, and nothing was changed: the written data did not match.".into(),
        ));
    }
    Ok(out)
}

fn same_content(a: &Database, b: &Database) -> bool {
    a.root().id() == b.root().id()
        && a.num_entries() == b.num_entries()
        && a.iter_all_entries().all(|x| {
            b.entry(x.id()).is_some_and(|y| {
                x.fields == y.fields
                    && x.parent().id() == y.parent().id()
                    && x.custom_data == y.custom_data
                    && x.times.last_modification == y.times.last_modification
                    && versions::same_history(&x, &y)
            })
        })
        // Not when: up to 0.3.0 the app keeps another time, and would write that back for ever.
        && a.deleted_objects.len() == b.deleted_objects.len()
        && a.deleted_objects.keys().all(|id| b.deleted_objects.contains_key(id))
        && a.recycle_bin().map(|g| g.id()) == b.recycle_bin().map(|g| g.id())
        && recovery::same_custom_data(a, b)
        && a.meta.master_key_changed == b.meta.master_key_changed
        && a.config.public_custom_data == b.config.public_custom_data
}

pub(crate) struct Merged {
    /// It now differs from what it was.
    changed: bool,
    /// The entries that were edited on both sides
    edited_twice: Vec<EntryId>,
}

/// Merge `other` into `db`, for saving with `password`.
pub(crate) fn merge(db: &mut Database, other: &Database, password: &str) -> Result<Merged> {
    let before = db.clone();
    versions::merge(db, other)
        .map_err(|e| StoreError::Invalid(format!("Couldn't merge changes: {e}")))?;
    keep_last_deletion(db, &before, other);
    find_recycle_bin(db, &before, other);
    db.meta.master_key_changed = before.meta.master_key_changed.max(other.meta.master_key_changed);
    recovery::take_newer(db, &before, other);
    recovery::refresh(db, password);
    let edited_twice = versions::edited_twice(db, &before, other);
    Ok(Merged { changed: !same_content(&before, db), edited_twice })
}

/// Leave out what would be of lasting use to someone who has a password from before: they must not get the
/// new one by adding a recovery key, say that theirs is the last one, delete anything for good, or choose
/// what the trash is. If the recovery key or the deletion is real, the device where that was done still has
/// it, and brings it in.
pub(crate) fn only_changes(db: &mut Database) {
    recovery::forget(db);
    db.meta.master_key_changed = None;
    db.meta.recyclebin_uuid = None;
    db.meta.recyclebin_changed = None;
    db.deleted_objects.clear();
}

/// The library keeps the earliest time of something that was deleted for good on both sides. If a third
/// device changed it in between, that would beat one of them and be beaten by the other, for ever.
fn keep_last_deletion(db: &mut Database, ours: &Database, theirs: &Database) {
    for (id, when) in &mut db.deleted_objects {
        let [ours, theirs] = [ours, theirs].map(|db| db.deleted_objects.get(id).copied().flatten());
        *when = ours.max(theirs);
    }
}

/// KeePassXC lets the Recycle Bin itself be deleted. If it is back because another device put an entry in
/// it, it must be the Recycle Bin again, or that entry would be back among the others. The same goes for
/// what is in a second one, which there is if two devices each made the first.
fn find_recycle_bin(db: &mut Database, ours: &Database, theirs: &Database) {
    let bins = [ours, theirs].map(|db| db.recycle_bin().map(|g| g.id()));
    let mut bins = bins.into_iter().flatten().filter(|id| db.group(*id).is_some());
    let Some(bin) = db.recycle_bin().map(|g| g.id()).or_else(|| bins.clone().next()) else {
        return;
    };
    // Not if the bin was only changed to another group: then the first may be an ordinary one now.
    let chose = [ours, theirs].into_iter().find(|db| db.recycle_bin().map(|g| g.id()) == Some(bin));
    let other = bins
        .find(|id| *id != bin && chose.is_some_and(|db| db.group(*id).is_none()))
        .and_then(|id| db.group(id));
    let in_other: Vec<EntryId> = other.map_or(Vec::new(), |g| g.entry_ids().collect());
    db.meta.recyclebin_uuid = Some(bin.uuid());
    for id in in_other {
        if let Some(mut e) = db.entry_mut(id) {
            let _ = e.move_to(bin); // it only fails if there is no such group
        }
    }
}

/// A timestamp that is later than `previous` even if this device's clock is behind, or two
/// changes fall in the same second. Merging relies on this.
pub(crate) fn after(previous: Option<NaiveDateTime>) -> NaiveDateTime {
    let now = Times::now();
    match previous {
        Some(p) if p >= now => p.checked_add_signed(chrono::Duration::seconds(1)).unwrap_or(p),
        _ => now,
    }
}

fn check_new_password(p: &str) -> Result<()> {
    if p.chars().count() < MIN_PASSWORD {
        return Err(StoreError::Invalid(format!("Use at least {MIN_PASSWORD} characters.")));
    }
    Ok(())
}

/// The folder with this device's backups of a vault, which may be locked
pub fn backups_dir(app_data: &Path, vault: &Path) -> PathBuf {
    LocalDir::new(app_data, vault).backups()
}

impl Store {
    /// `bytes` is what is in the vault file.
    fn new(db: Database, password: &str, path: &Path, local: LocalDir, bytes: &[u8]) -> Self {
        Store {
            db,
            password: Zeroizing::new(password.to_string()),
            path: path.to_path_buf(),
            local,
            known: Some(hash(bytes)),
            unsynced: None,
            failed: None,
            previous: Vec::new(),
            made_key: None,
            set_aside: Vec::new(),
            locked_copies: Vec::new(),
            refused_copies: HashSet::new(),
            ignored: HashSet::new(),
            refused: None,
            edited_twice: Vec::new(),
            cut_next_write: None,
        }
    }

    /// Create a new, empty vault file. Fails if the file already exists.
    pub fn create(app_data: &Path, path: &Path, password: &str) -> Result<Self> {
        check_new_password(password)?;
        if path.exists() {
            return Err(StoreError::Invalid("There is already a file with that name.".into()));
        }
        let mut db = Database::new();
        db.config.kdf_config = default_kdf();
        db.root_mut().name =
            path.file_stem().map_or("Vault".into(), |s| s.to_string_lossy().into_owned());
        db.meta.database_name = Some(db.root().name.clone());
        db.meta.memory_protection = Some(MemoryProtection::default());
        db.meta.history_max_items = Some(HISTORY_ITEMS as isize);
        db.meta.master_key_changed = Some(Times::now());
        // Made now rather than on first use, so that two devices can't each make their own.
        make_recycle_bin(&mut db);

        let bytes = serialize(&db, password)?;
        let local = LocalDir::new(app_data, path);
        // Anything kept for an earlier vault at this path would not belong to this one.
        if let Ok(old) = fs::read(local.last()) {
            local.back_up(&old)?;
            fs::remove_file(local.last())?;
        }
        let _ = fs::remove_file(local.last().with_extension("json"));
        let _ = fs::remove_file(local.pending());
        let mut f = OpenOptions::new().write(true).create_new(true).open(path)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        local.write_last(&bytes, &db)?;
        Ok(Self::new(db, password, path, local, &bytes))
    }

    /// Open the vault and merge in anything this device saved that isn't in it. Refuses a different
    /// vault than the one this device had there.
    pub fn open(app_data: &Path, path: &Path, password: &str) -> Result<Self> {
        let bytes = LocalDir::new(app_data, path).vault_file(path)?;
        Self::open_file(app_data, path, &bytes, password, None, false)
    }

    /// The same for a file that the person has just picked, whichever vault it is.
    pub fn open_picked(app_data: &Path, path: &Path, password: &str) -> Result<Self> {
        Self::open_file(app_data, path, &read_vault(path)?, password, None, true)
    }

    /// `bytes` is what is in the file. `last_password` is for this device's copy, in case it has
    /// another one.
    fn open_file(
        app_data: &Path,
        path: &Path,
        bytes: &[u8],
        password: &str,
        last_password: Option<&str>,
        picked: bool,
    ) -> Result<Self> {
        let local = LocalDir::new(app_data, path);
        let last = fs::read(local.last()).ok();
        let changed_since = last.as_deref().filter(|l| *l != bytes);
        let opened = local.parse_vault(bytes, password);
        if matches!(opened, Err(StoreError::Damaged(_))) && local.was_cut_off_here(bytes) {
            let (good, _) = local.good_copy(password)?;
            put_back(&local, path, bytes, &good)?;
            return Self::open_file(app_data, path, &good, password, last_password, picked);
        }
        let mut db = opened.map_err(|e| match (e, changed_since) {
            // The password may have been changed elsewhere, or the file replaced. Nothing in the
            // file can be trusted to tell which, so this must not lead to restoring the copy.
            (StoreError::WrongPassword, Some(l)) if parse(l, password).is_ok() => {
                local.back_up_last();
                StoreError::PasswordChanged
            }
            (e, _) => e,
        })?;
        let (mut under_another, mut replaced) = (false, false);
        let ours = changed_since.and_then(|l| {
            let mut passwords = [Some(password), last_password].into_iter().flatten();
            passwords.find_map(|p| {
                let r = parse(l, p);
                under_another = matches!(r, Err(StoreError::WrongPassword));
                replaced |= under_another;
                r.ok()
            })
        });
        let same_vault = |o: &Database| o.root().id() == db.root().id();
        if !picked && ours.as_ref().is_some_and(|o| !same_vault(o)) {
            return Err(StoreError::OtherVault);
        }
        let ours = ours.filter(same_vault);
        let in_last = if changed_since.is_some() { ours.as_ref() } else { Some(&db) };
        if let (Some(bytes), Some(db)) = (&last, in_last) {
            local.note_older_app(bytes, db)?;
        }
        if let (true, Some(set)) = (replaced, local.set_before(&db, password)) {
            db.meta.master_key_changed = db.meta.master_key_changed.min(set);
        }

        let mut store = Self::new(db, password, path, local, bytes);
        let changed = match &ours {
            Some(ours) => {
                let merged = merge(&mut store.db, ours, password)?;
                store.local.keep_what_goes(ours, &store.db)?;
                store.edited_twice = merged.edited_twice;
                merged.changed
            }
            None => recovery::refresh(&mut store.db, password),
        };
        if let (Some(last), None) = (changed_since, ours) {
            let vault = vault_id(&store.db);
            let unknown = || (!picked).then(|| Outline::unknown(vault.clone(), hex(&hash(last))));
            let outline = store.local.last_outline(last).or_else(unknown);
            match outline.filter(|o| under_another && o.vault == vault && !o.is_in(&store.db)) {
                // From before or after a password change, with something that isn't in the vault
                Some(outline) => store.local.set_aside(last, &outline)?,
                None => drop(store.local.back_up(last)?),
            }
        }
        if replaced {
            store.local.note_replaced()?;
        }
        store.set_aside = store.local.all_set_aside(&vault_id(&store.db));
        if changed {
            let db = store.db.clone();
            store.commit(db, false)?;
        } else if last.as_deref() != Some(bytes) || store.local.last_outline(bytes).is_none() {
            store.local.write_last(bytes, &store.db)?;
        }
        let _ = fs::remove_file(store.local.pending());
        store.merge_conflict_copies(None)?;
        store.finish_what_is_in();
        Ok(store)
    }

    /// Replace a damaged or different vault file with the last good copy this device has.
    /// The file that was there is kept in the backups folder.
    pub fn repair(app_data: &Path, path: &Path, password: &str) -> Result<Self> {
        let local = LocalDir::new(app_data, path);
        let (last, ours) = local.good_copy(password)?;
        let ours = ours.root().id();
        match read_vault(path) {
            Ok(bytes) => {
                match local.parse_vault(&bytes, password) {
                    // It has finished syncing
                    Ok(db) if db.root().id() == ours => {
                        return Self::open(app_data, path, password);
                    }
                    // and has a newer password, which must not be undone.
                    Err(StoreError::WrongPassword) => return Err(StoreError::PasswordChanged),
                    _ => {}
                }
                put_back(&local, path, &bytes, &last)?;
            }
            Err(StoreError::Missing(_)) => write_in_place(path, &last, true)?,
            Err(e) => return Err(e),
        }
        Self::open(app_data, path, password)
    }

    /// Open the vault with its recovery key and set a new master password. With `restore`, a damaged
    /// or different vault file is first replaced, as in [`Store::repair`].
    pub fn recover(
        app_data: &Path,
        path: &Path,
        text: &str,
        new: &str,
        restore: bool,
    ) -> Result<Self> {
        check_new_password(new)?;
        let local = LocalDir::new(app_data, path);
        // Everything below is about these bytes. Read again, it could be another file.
        let bytes = local.vault_file(path)?;
        let last = fs::read(local.last()).ok();
        let last_password = last.as_deref().and_then(|l| recovery::recover(l, text).ok());
        let from_file = recovery::recover(&bytes, text);
        let fits = from_file.is_ok();
        let password = match (from_file, &last_password) {
            (Ok(p), _) => Ok(p),
            (Err(e @ RecoverError::Mistyped), _) => return Err(StoreError::Invalid(e.to_string())),
            // The file may be from before the key was made. If the same password opens it, merging
            // finds out which key is newer.
            (Err(_), Some(p)) => Ok(p.clone()),
            // A damaged file has no key to be found in it either. That shows without a password.
            (Err(e), None) => Err(match parse(&bytes, "") {
                Err(damaged @ StoreError::Damaged(_)) => damaged,
                _ => StoreError::Invalid(e.to_string()),
            }),
        };
        let last_password = last_password.as_ref().map(|p| p.as_str());
        let opened = password
            .and_then(|p| Self::open_file(app_data, path, &bytes, &p, last_password, false));
        let mut store = opened.or_else(|e| match e {
            StoreError::OtherVault | StoreError::Damaged(_) if restore => {
                let last = last.as_ref().ok_or_else(no_copy)?;
                let password = last_password
                    .ok_or_else(|| StoreError::Invalid(RecoverError::WrongKey.to_string()))?;
                parse(last, password)?;
                put_back(&local, path, &bytes, last)?;
                Self::open_file(app_data, path, last, password, None, false)
            }
            // As with a password that used to work: it may have been replaced elsewhere.
            StoreError::WrongPassword | StoreError::PasswordChanged if !fits => {
                Err(StoreError::KeyChanged)
            }
            StoreError::WrongPassword | StoreError::PasswordChanged => Err(StoreError::KeyOutdated),
            e => Err(e),
        })?;
        // The new password is about to be sealed to the key that is in there.
        if !recovery::belongs_to(&store.db, text) {
            return Err(StoreError::KeyChanged);
        }
        store.put_password(new)?;
        Ok(store)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn password(&self) -> &str {
        &self.password
    }

    pub fn backups_dir(&self) -> PathBuf {
        self.local.backups()
    }

    /// A code for `message` that can only be made and checked with this vault open. It stays the same whatever
    /// is saved, by any app, and on every computer. The secret is the random id of the outermost group:
    /// that is only in the encrypted part, and must never be written anywhere else.
    pub fn code(&self, purpose: &str, message: &[u8]) -> [u8; 32] {
        seal::code(purpose, self.db.root().id().uuid().as_bytes(), message)
    }

    /// Why the latest changes are only on this device, if they are.
    pub fn unsynced(&self) -> Option<&str> {
        self.unsynced.as_deref()
    }

    /// What needs another master password before it can be merged, the most important first
    pub fn waiting(&self) -> Option<Waiting> {
        if self.set_aside.iter().any(|s| self.is_newer(s)) {
            return Some(Waiting::NewPassword);
        }
        if !self.set_aside.is_empty() {
            return Some(Waiting::Changes);
        }
        let mut names: Vec<String> = self.locked_copies.iter().map(|p| file_name(p)).collect();
        names.sort();
        (!names.is_empty()).then_some(Waiting::Copies(names))
    }

    /// The entries that were edited on two computers, of which only the later version was kept, since
    /// this was last asked. Not those in the trash.
    pub fn take_edited_twice(&mut self) -> Vec<String> {
        let trash = trash(&self.db);
        let ids = std::mem::take(&mut self.edited_twice);
        ids.iter().filter(|id| !trash.contains(id)).map(|id| id.to_string()).collect()
    }

    // ---- reading ----

    pub fn list(&self) -> Vec<Summary> {
        let trash = trash(&self.db);
        let mut v: Vec<Summary> = self
            .db
            .iter_all_entries()
            .map(|e| model::summary(&e, trash.contains(&e.id())))
            .collect();
        v.sort_by_cached_key(|s| (s.title.to_lowercase(), s.id.clone()));
        v
    }

    fn id(&self, id: &str) -> Result<EntryId> {
        uuid::Uuid::parse_str(id)
            .ok()
            .map(EntryId::from_uuid)
            .filter(|id| self.db.entry(*id).is_some())
            .ok_or_else(|| StoreError::Invalid("That entry no longer exists.".into()))
    }

    pub fn detail(&self, id: &str, with_secrets: bool) -> Result<Detail> {
        let id = self.id(id)?;
        let e = self.db.entry(id).expect("checked by id()");
        Ok(model::detail(&e, trash(&self.db).contains(&id), with_secrets))
    }

    /// Earlier versions of an entry, newest first.
    pub fn history(&self, id: &str, with_secrets: bool) -> Result<Vec<Detail>> {
        let e = self.db.entry(self.id(id)?).expect("checked by id()");
        Ok(model::history(&e, with_secrets).into_iter().map(|(_, d)| d).collect())
    }

    /// The value of one field, now or in an earlier version
    pub fn value(
        &self,
        id: &str,
        key: &str,
        version: Option<VersionId>,
    ) -> Result<Zeroizing<String>> {
        let gone = || StoreError::Invalid("That field no longer exists.".into());
        let detail = match version {
            None => self.detail(id, true)?,
            Some(v) => {
                let all = self.history(id, true)?;
                all.into_iter().find(|d| d.version == Some(v)).ok_or_else(version_gone)?
            }
        };
        let f = detail.fields.into_iter().find(|f| f.key == key).ok_or_else(gone)?;
        Ok(Zeroizing::new(f.value.unwrap_or_default()))
    }

    // ---- types of entry ----

    /// The built-in types, then custom ones by name.
    pub fn templates(&self) -> Vec<Template> {
        let mut custom: Vec<Template> = self
            .db
            .meta
            .custom_data
            .iter()
            .filter_map(|(k, item)| {
                let kind = k.strip_prefix(TYPE_KEY)?;
                let Some(CustomDataValue::String(json)) = &item.value else { return None };
                let stored: StoredType = serde_json::from_str(json).ok()?;
                Some(stored.template(kind.to_string()))
            })
            .collect();
        custom.sort_by_cached_key(|t| (t.name.to_lowercase(), t.kind.clone()));
        let mut all = model::built_in_templates();
        all.extend(custom);
        all
    }

    /// Add a type, or change the custom type `kind`. Existing entries keep their own fields.
    pub fn save_type(&mut self, kind: Option<&str>, input: &TypeInput) -> Result<()> {
        self.pull(None)?;
        let templates = self.templates();
        if let Some(k) = kind {
            if !templates.iter().any(|t| t.custom && t.kind == k) {
                return Err(StoreError::Invalid("That type no longer exists.".into()));
            }
        }
        let others: Vec<String> = templates
            .into_iter()
            .filter(|t| Some(t.kind.as_str()) != kind)
            .map(|t| t.name)
            .collect();
        let stored = StoredType::new(input, &others).map_err(StoreError::Invalid)?;
        let json = serde_json::to_string(&stored).expect("a type is plain data");
        let kind = kind.map_or_else(|| uuid::Uuid::new_v4().to_string(), str::to_string);
        self.set_type(&kind, json)
    }

    /// Entries of this type stay as they are.
    pub fn delete_type(&mut self, kind: &str) -> Result<()> {
        if !self.templates().iter().any(|t| t.custom && t.kind == kind) {
            return Err(StoreError::Invalid("That type no longer exists.".into()));
        }
        self.set_type(kind, TYPE_DELETED.to_string())
    }

    fn set_type(&mut self, kind: &str, json: String) -> Result<()> {
        self.edit(|db| {
            let key = format!("{TYPE_KEY}{kind}");
            let previous = db.meta.custom_data.get(&key).and_then(|i| i.last_modification_time);
            let item = CustomDataItem {
                value: Some(CustomDataValue::String(json)),
                last_modification_time: Some(after(previous)),
            };
            db.meta.custom_data.insert(key, item);
            Ok(())
        })
    }

    // ---- changing ----

    pub fn add(&mut self, input: &EntryInput) -> Result<String> {
        let id = EntryId::new();
        self.edit(|db| {
            let mut root = db.root_mut();
            let mut e = root.add_entry_with_id(id).expect("the id is new");
            model::apply(&mut e, input).map_err(StoreError::Invalid)
        })?;
        self.local.note_added(id);
        Ok(id.to_string())
    }

    /// Add several entries in one save.
    #[doc(hidden)]
    pub fn add_many_for_test(&mut self, inputs: &[EntryInput]) {
        self.edit(|db| {
            for i in inputs {
                let mut root = db.root_mut();
                model::apply(&mut root.add_entry(), i).map_err(StoreError::Invalid)?;
            }
            Ok(())
        })
        .unwrap();
    }

    /// Let the next write to the vault file fail after that many bytes.
    #[doc(hidden)]
    pub fn cut_next_write_for_test(&mut self, after: usize) {
        self.cut_next_write = Some(after);
    }

    pub fn update(&mut self, id: &str, input: &EntryInput) -> Result<()> {
        self.update_since(id, input, None)
    }

    /// The same, if `seen` is when the version that was edited is from. If there is another one now, that becomes
    /// an earlier version like any other, but then the person is told.
    pub fn update_since(
        &mut self,
        id: &str,
        input: &EntryInput,
        seen: Option<NaiveDateTime>,
    ) -> Result<()> {
        let id = self.id(id)?;
        let mut over_another = false;
        self.edit(|db| {
            let in_trash = trash(db).contains(&id);
            let mut e = db.entry_mut(id).ok_or_else(entry_gone)?;
            let before = e.as_ref().clone();
            // Try it on a copy so that saving without changing anything adds no history.
            let mut copy = before.clone();
            model::apply(&mut copy, input).map_err(StoreError::Invalid)?;
            if copy == before {
                return Ok(());
            }
            let mut e = e.track_changes();
            model::apply(&mut e, input).map_err(StoreError::Invalid)?;
            touch(&mut e.times);
            over_another = seen.is_some() && seen != before.times.last_modification;
            if in_trash {
                let root = db.root().id();
                move_entry(db, id, root)?; // it was put there meanwhile
            }
            Ok(())
        })?;
        if over_another && !self.edited_twice.contains(&id) {
            self.edited_twice.push(id);
        }
        Ok(())
    }

    pub fn restore_version(&mut self, id: &str, version: VersionId) -> Result<()> {
        let id = self.id(id)?;
        self.edit(|db| {
            let mut e = db.entry_mut(id).ok_or_else(entry_gone)?;
            let mut all = model::history(&e, false).into_iter();
            let (old, _) =
                all.find(|(_, d)| d.version == Some(version)).ok_or_else(version_gone)?;
            let mut e = e.track_changes();
            e.fields = old.fields;
            e.tags = old.tags;
            e.custom_data = old.custom_data;
            touch(&mut e.times);
            Ok(())
        })
    }

    /// Move to the trash.
    pub fn delete(&mut self, id: &str) -> Result<()> {
        let id = self.id(id)?;
        self.edit(|db| {
            let bin = recycle_bin(db);
            move_entry(db, id, bin)
        })
    }

    /// Move back out of the trash.
    pub fn undelete(&mut self, id: &str) -> Result<()> {
        let id = self.id(id)?;
        self.edit(|db| {
            let root = db.root().id();
            move_entry(db, id, root)
        })
    }

    /// Delete for good. Only works on entries that are in the trash.
    pub fn purge(&mut self, id: &str) -> Result<()> {
        let id = self.id(id)?;
        if !trash(&self.db).contains(&id) {
            return Err(StoreError::Invalid("Move the entry to the trash first.".into()));
        }
        self.edit(|db| {
            let e = db.entry_mut(id).ok_or_else(entry_gone)?;
            let when = after(e.times.last_modification.max(e.times.location_changed));
            e.remove();
            db.deleted_objects.insert(id.uuid(), Some(when));
            Ok(())
        })
    }

    /// The backups that this device has, newest first
    pub fn backups(&self) -> Vec<Backup> {
        backups::list(&self.local.backups())
    }

    /// Make the entries what they were in a backup, on every device. How they are now becomes a backup
    /// too. Returns false if the backup needs the password that it had, as `typed`.
    pub fn restore_backup(&mut self, name: &str, typed: Option<&str>) -> Result<bool> {
        let cant =
            |why: &str| StoreError::Invalid(format!("This backup {why}. Choose another one."));
        let known = self.backups().into_iter().find(|b| b.name == name);
        let path = self.local.backups().join(known.ok_or_else(|| cant("is no longer there"))?.name);
        let backup = match self.open_version(&fs::read(path)?, typed) {
            Ok((db, _)) => db,
            Err(StoreError::PasswordChanged) if typed.is_none() => return Ok(false),
            Err(StoreError::PasswordChanged) => return Err(StoreError::WrongPassword),
            Err(StoreError::OtherVault) => return Err(cant("is of a different vault")),
            Err(StoreError::Damaged(_)) => return Err(cant("can't be read")),
            Err(e) => return Err(e),
        };
        // The vault file may not have the latest changes yet.
        self.local.back_up(&fs::read(self.local.last())?)?;
        let password = self.password.clone();
        self.edit(|db| backups::go_back(db, &backup, &password))?;
        Ok(true)
    }

    fn edit(&mut self, f: impl FnOnce(&mut Database) -> Result<()>) -> Result<()> {
        self.pull(None)?;
        let mut db = self.db.clone();
        f(&mut db)?;
        if db == self.db {
            return Ok(());
        }
        self.commit(db, false)
    }

    pub fn change_password(&mut self, current: &str, new: &str) -> Result<()> {
        if current != self.password.as_str() {
            return Err(StoreError::WrongPassword);
        }
        check_new_password(new)?;
        self.pull(None)?;
        self.put_password(new)
    }

    fn put_password(&mut self, new: &str) -> Result<()> {
        let mut db = self.db.clone();
        db.meta.master_key_changed = Some(after(db.meta.master_key_changed));
        // One from another app may be easy to guess passwords for. This writes it all anew anyway.
        if is_weak(&db.config.kdf_config) {
            db.config.kdf_config = default_kdf();
        }
        recovery::refresh(&mut db, new);
        self.commit_with(db, new, true)
    }

    pub fn recovery_enabled(&self) -> bool {
        recovery::is_enabled(&self.db)
    }

    /// The public half of the recovery key, which tells one from another
    pub fn recovery_public(&self) -> Option<[u8; 32]> {
        recovery::public(&self.db)
    }

    /// Make a new recovery key. Any earlier one stops working for the vault file, but still gives
    /// the master password that older copies of it had. Needs the master password: otherwise anyone
    /// at an unlocked window could add their own way in.
    pub fn new_recovery_key(&mut self, current: &str) -> Result<Zeroizing<String>> {
        if current != self.password.as_str() {
            return Err(StoreError::WrongPassword);
        }
        self.pull(None)?;
        let mut db = self.db.clone();
        let text = recovery::enable(&mut db, &self.password);
        self.commit(db, true)?;
        self.made_key = recovery::public(&self.db);
        if let Some(public) = self.made_key {
            // Without it, the worst is that this key has to be made again after a password change.
            let _ = self.local.note_made_key(public);
        }
        Ok(text)
    }

    /// Get the master password of a locked vault from its recovery key.
    #[doc(hidden)] // for tests
    pub fn recover_password(path: &Path, text: &str) -> Result<Zeroizing<String>> {
        recovery::recover(&read_vault(path)?, text).map_err(|e| StoreError::Invalid(e.to_string()))
    }

    // ---- syncing ----

    /// Take in changes from other devices, and retry an earlier save that didn't reach the vault
    /// file. Cheap when nothing has changed. Returns whether the entries may have changed.
    pub fn sync(&mut self) -> Result<bool> {
        let mut changed = self.pull(None)?;
        if self.unsynced.is_some() && self.path.exists() {
            self.save_again()?;
        }
        changed |= self.merge_conflict_copies(None)?;
        if changed {
            self.finish_what_is_in();
        }
        Ok(changed)
    }

    /// The last copy has what is here. Writing it as it is lets the next start of the app recognise a
    /// half-written file, however often this fails.
    fn save_again(&mut self) -> Result<()> {
        let last = fs::read(self.local.last()).ok();
        let Some(last) = last.filter(|l| self.local.last_outline(l).is_some()) else {
            let db = self.db.clone();
            return self.commit(db, false);
        };
        match self.write_vault(&last) {
            Ok(()) => drop(fs::remove_file(self.local.pending())),
            Err(e) => self.unsynced = Some(e.to_string()),
        }
        Ok(())
    }

    /// Continue after the vault file turned out to be under another password. If that one was set
    /// before the one here, or replaced here, the one here stays. It only counts together with the file
    /// that it opens: otherwise anyone at an unlocked window could put in one of their own.
    /// Returns whether the recovery key there was here isn't the vault's any more.
    pub fn adopt_password(&mut self, password: &str) -> Result<bool> {
        let key = recovery::public(&self.db);
        match self.pull(Some(password)) {
            Ok(true) => {
                self.remember(password);
                self.finish_what_is_in();
                Ok(key.is_some() && key != recovery::public(&self.db))
            }
            Ok(false) => Err(StoreError::Invalid(
                "The vault file can't be read now, or is back as it was. Try again in a moment, or choose Cancel and unlock again."
                    .into(),
            )),
            Err(StoreError::PasswordChanged) => Err(StoreError::WrongPassword),
            Err(e) => Err(e),
        }
    }

    /// Merge what is [`Waiting`] and opens with this password. If the password was set after the one
    /// here, and by this device, the vault continues with it. Returns whether the recovery key there was
    /// here isn't the vault's any more.
    pub fn bring_in(&mut self, password: &str) -> Result<bool> {
        self.pull(None)?;
        let key = recovery::public(&self.db);
        let waiting = |s: &Self| s.set_aside.len() + s.locked_copies.len();
        let before = waiting(self);
        if before == 0 {
            return Err(StoreError::Invalid("Nothing is waiting for a password any more.".into()));
        }
        let mut damaged = 0;
        for i in (0..self.set_aside.len()).rev() {
            let bytes = fs::read(&self.set_aside[i].path)?;
            match self.open_version(&bytes, Some(password)) {
                Ok((mut other, _)) => {
                    // This device may have taken it over from someone who only had that password.
                    if self.is_newer(&self.set_aside[i]) {
                        self.go_over_to(other, password)?;
                    } else {
                        other.meta.master_key_changed = None;
                        let public = recovery::public(&other).map(|k| hex(&k));
                        if self.set_aside[i].outline.made_key != public {
                            recovery::forget(&mut other);
                        }
                        self.take_in(&other)?;
                    }
                }
                // No password will do.
                Err(StoreError::Damaged(_)) => damaged += 1,
                Err(StoreError::PasswordChanged) => continue,
                Err(e) => return Err(e),
            }
            self.local.finish(&self.set_aside[i])?;
            self.set_aside.remove(i);
        }
        self.merge_conflict_copies(Some(password))?;
        if waiting(self) + damaged == before {
            return Err(match damaged {
                0 => StoreError::WrongPassword,
                _ => StoreError::Invalid(
                    "These changes can't be read. They are in the backups folder now.".into(),
                ),
            });
        }
        self.remember(password);
        self.finish_what_is_in();
        Ok(key.is_some() && key != recovery::public(&self.db))
    }

    /// Don't merge what is [`Waiting`]. This device's own copies go to the backups folder. Conflict
    /// copies stay where they are, because they may be something else.
    pub fn leave_out(&mut self) -> Result<()> {
        if self.set_aside.is_empty() {
            for path in std::mem::take(&mut self.locked_copies) {
                let copy = fs::read(path)?;
                self.local.add_not_needed(&copy)?;
                self.ignored.insert(hash(&copy));
            }
        }
        if self.waiting() == Some(Waiting::NewPassword) {
            self.local.note_latest()?;
        }
        while let Some(s) = self.set_aside.last() {
            self.local.finish(s)?;
            self.set_aside.pop();
        }
        Ok(())
    }

    /// What was set aside may have come in through another device.
    fn finish_what_is_in(&mut self) {
        let (db, local, set) = (&self.db, &self.local, self.password_set());
        // A newer password isn't in there, whatever the vault says about when its own was set.
        let is_in = |s: &SetAside| s.outline.password_changed <= set && s.outline.is_in(db);
        self.set_aside.retain(|s| !is_in(s) || local.finish(s).is_err());
    }

    /// To be done before anything is written with it
    fn before_password(&self, new: &str) -> Result<()> {
        if self.password.as_str() != new {
            self.local.note_replaced()?;
        }
        Ok(())
    }

    fn set_password(&mut self, new: &str) {
        if self.password.as_str() != new {
            let old = std::mem::replace(&mut self.password, Zeroizing::new(new.to_string()));
            self.remember(&old);
        }
    }

    /// A password that other versions of the vault may be under
    fn remember(&mut self, password: &str) {
        if self.password.as_str() != password && self.previous.iter().all(|p| **p != password) {
            self.previous.push(Zeroizing::new(password.to_string()));
        }
        self.refused = None;
        self.refused_copies.clear();
        self.ignored.clear();
    }

    /// Take in the vault file if it has changed. `typed` is what the person says its password is.
    fn pull(&mut self, typed: Option<&str>) -> Result<bool> {
        let bytes = match read_vault(&self.path) {
            Ok(b) => b,
            // Not reachable now. Changes are kept on this device until it is.
            Err(StoreError::Missing(_) | StoreError::Io(_)) => return Ok(false),
            Err(e) => return Err(e),
        };
        let h = hash(&bytes);
        if self.known == Some(h) || self.is_half_written(&bytes) {
            return Ok(false);
        }
        if let (Some((of, why)), None) = (&self.refused, typed) {
            if *of == h {
                return Err(why.clone());
            }
        }
        let (mut db, theirs, older) = self.parse_changed(&bytes, typed).map_err(|e| {
            let e = match e {
                StoreError::OtherVault => StoreError::Invalid(
                    "The vault file was replaced by a different vault. Until that is solved, changes can't be saved. Lock and unlock to see what you can do."
                        .into(),
                ),
                e => e,
            };
            if typed.is_none() {
                self.refused = Some((h, e.clone()));
            }
            e
        })?;
        let password = if older { self.password.clone() } else { theirs.clone() };
        let (merged, ours_missing) = if older {
            // Into the one here, so that its settings stay, such as a strong key derivation.
            let theirs = std::mem::replace(&mut db, self.db.clone());
            (merge(&mut db, &theirs, &password)?, true)
        } else {
            let merged = merge(&mut db, &self.going_on_with(&password), &password)?;
            let changed = merged.changed;
            (merged, changed)
        };
        self.local.keep_what_goes(&self.db, &db)?;
        let before = self.known.replace(h);
        self.failed = None;
        let taken = if ours_missing || password != theirs {
            self.commit_with(db, &password, false)
        } else {
            let noted = self.before_password(&password);
            noted.and_then(|()| Ok(self.local.write_last(&bytes, &db)?)).map(|()| {
                self.db = db;
                self.unsynced = None;
                self.set_password(&password);
            })
        };
        // If it wasn't taken in, the next save must not overwrite it.
        taken.inspect_err(|_| self.known = before)?;
        self.edited_twice.extend(merged.edited_twice);
        Ok(true)
    }

    /// The vault file or a conflict copy, the password it is under, and whether that is from before the one here.
    fn parse_changed(
        &self,
        bytes: &[u8],
        typed: Option<&str>,
    ) -> Result<(Database, Zeroizing<String>, bool)> {
        let (mut db, password) = self.open_version(bytes, typed)?;
        let ours = self.password_set();
        let mut older = db.meta.master_key_changed < ours;
        if password != self.password {
            if typed.is_none() && !older {
                return Err(StoreError::PasswordChanged);
            }
            older = older || self.local.set_before(&db, &password).is_some_and(|t| t <= ours);
            if older {
                only_changes(&mut db);
            }
        }
        Ok((db, password, older))
    }

    /// When the master password here was set, as far as this device knows. What the vault says since then may be
    /// from someone else who has it.
    fn password_set(&self) -> Option<NaiveDateTime> {
        let ours = read_outline(&self.local.last());
        ours.map_or(self.db.meta.master_key_changed, |o| o.password_changed)
    }

    /// Whether its master password was set after the one here
    fn is_newer(&self, s: &SetAside) -> bool {
        s.outline.password_changed > self.password_set()
    }

    /// Open another version of this vault, with the password that was typed for it, or else with
    /// those used here since unlocking. Returns which one it was.
    fn open_version(
        &self,
        bytes: &[u8],
        typed: Option<&str>,
    ) -> Result<(Database, Zeroizing<String>)> {
        let passwords = match typed {
            Some(p) => vec![Zeroizing::new(p.to_string())],
            None => {
                std::iter::once(&self.password).chain(self.previous.iter().rev()).cloned().collect()
            }
        };
        for password in passwords {
            let db = match parse(bytes, &password) {
                Err(StoreError::WrongPassword) => continue,
                r => r?,
            };
            if db.root().id() != self.db.root().id() {
                return Err(StoreError::OtherVault);
            }
            return Ok((db, password));
        }
        Err(if self.local.has_earlier_end(bytes) { cut_off() } else { StoreError::PasswordChanged })
    }

    /// What is here, to go on with under `password`. If that is a new one, someone who had the previous one may
    /// have put in when that was set, and the recovery key, unless it was made here just now.
    fn going_on_with(&self, password: &str) -> Cow<'_, Database> {
        let mut db = Cow::Borrowed(&self.db);
        if self.password.as_str() != password {
            db.to_mut().meta.master_key_changed = self.password_set();
            if self.made_key != recovery::public(&db) {
                recovery::forget(db.to_mut());
            }
        }
        db
    }

    /// Merge another version into the one here.
    fn take_in(&mut self, other: &Database) -> Result<bool> {
        let mut db = self.db.clone();
        let merged = merge(&mut db, other, &self.password)?;
        if merged.changed {
            self.local.keep_what_goes(&self.db, &db)?;
            self.commit(db, false)?;
            self.edited_twice.extend(merged.edited_twice);
        }
        Ok(merged.changed)
    }

    /// Go on with a version that has a newer password, and merge the one here into it.
    fn go_over_to(&mut self, mut db: Database, password: &str) -> Result<()> {
        let merged = merge(&mut db, &self.going_on_with(password), password)?;
        self.local.keep_what_goes(&self.db, &db)?;
        self.commit_with(db, password, false)?;
        self.edited_twice.extend(merged.edited_twice);
        Ok(())
    }

    /// Save `db` with a password that may be a new one.
    fn commit_with(&mut self, db: Database, password: &str, must_sync: bool) -> Result<()> {
        self.before_password(password)?;
        let old = self.password.clone();
        self.set_password(password);
        self.commit(db, must_sync).inspect_err(|_| self.password = old)
    }

    /// Save `db` and make it current. With `must_sync`, fail unless it reaches the vault file.
    fn commit(&mut self, mut db: Database, must_sync: bool) -> Result<()> {
        versions::tidy(&mut db);
        recovery::keep_time(&mut db);
        let bytes = serialize(&db, &self.password)?;
        if must_sync {
            write_whole(&self.local.pending(), &bytes)?;
            if let Err(e) = self.write_vault(&bytes) {
                if self.failed.is_some() {
                    // The next sync puts back what was there, if it is needed.
                    self.unsynced = Some(e.to_string());
                } else {
                    let _ = fs::remove_file(self.local.pending());
                }
                return Err(e);
            }
            self.local.pending_to_last(&bytes, &db)?;
        } else {
            self.local.write_last(&bytes, &db)?;
            match self.write_vault(&bytes) {
                Ok(()) => drop(fs::remove_file(self.local.pending())),
                Err(e) => self.unsynced = Some(e.to_string()),
            }
        }
        self.db = db;
        Ok(())
    }

    fn write_vault(&mut self, bytes: &[u8]) -> Result<()> {
        let old = read_vault(&self.path)?;
        // Trying again must not fill the backups.
        if !self.is_half_written(&old) {
            // Something was synced since the last look; the next sync merges it.
            if self.known != Some(hash(&old)) {
                return Err(StoreError::Invalid(
                    "Another computer just changed the vault file.".into(),
                ));
            }
            self.local.back_up(&old)?;
        }
        let same = old == bytes;
        self.failed = Some([bytes.to_vec(), old]);
        if let Some(n) = self.cut_next_write.take() {
            let mut f = OpenOptions::new().write(true).open(&self.path)?;
            f.write_all(&bytes[..n.min(bytes.len())])?;
            return Err(StoreError::Invalid("cut off for a test".into()));
        }
        if !same {
            write_in_place(&self.path, bytes, false)?;
        }
        self.failed = None;
        self.known = Some(hash(bytes));
        self.unsynced = None;
        Ok(())
    }

    /// Whether this is what a failed write left behind, or never began to replace. Something that was
    /// synced since must be merged.
    fn is_half_written(&self, file: &[u8]) -> bool {
        self.failed.as_ref().is_some_and(|[new, old]| is_mix(file, std::slice::from_ref(new), old))
    }

    /// `typed` is a password that the person entered for the ones that are waiting.
    fn merge_conflict_copies(&mut self, typed: Option<&str>) -> Result<bool> {
        let (mut any, mut locked, mut unusable) = (false, Vec::new(), None);
        let mut gone = if typed.is_some() { self.locked_copies.clone() } else { Vec::new() };
        for path in conflict_copies(&self.path) {
            let Ok(bytes) = fs::read(&path) else { continue };
            gone.retain(|p| *p != path);
            let h = hash(&bytes);
            if self.ignored.contains(&h) || typed.is_some() && !self.locked_copies.contains(&path) {
                continue;
            }
            if typed.is_none() && self.refused_copies.contains(&h) {
                locked.push(path);
                continue;
            }
            let sensible = is_sensible(&bytes, &self.db);
            let opened = match sensible.then(|| self.parse_changed(&bytes, typed)) {
                Some(Ok(opened)) => Some(opened),
                Some(Err(StoreError::PasswordChanged)) => None,
                e => {
                    if typed.is_some() {
                        self.local.add_not_needed(&bytes)?;
                        let other = matches!(e, Some(Err(StoreError::OtherVault)));
                        let what = if other { "is a different vault" } else { "can't be read" };
                        unusable =
                            Some(format!("“{}” {what}. It was left there.", file_name(&path)));
                    }
                    self.ignored.insert(h);
                    continue;
                }
            };
            let Some((other, password, older)) = opened else {
                if self.local.not_needed().contains(&hex(&h)) {
                    self.ignored.insert(h);
                } else {
                    self.refused_copies.insert(h);
                    locked.push(path);
                }
                continue;
            };
            if password != self.password && !older {
                self.go_over_to(other, &password)?;
                any = true;
            } else {
                any |= self.take_in(&other)?;
            }
            // Only tidy the copy away once its content is safely in the vault file.
            if self.unsynced.is_none() {
                self.local.back_up(&bytes)?;
                if fs::remove_file(&path).is_err() {
                    self.ignored.insert(h);
                }
            }
        }
        self.locked_copies = locked;
        if let Some(path) = gone.first() {
            let name = file_name(path);
            unusable = Some(format!("“{name}” is no longer there, or can't be read now."));
        }
        unusable.map_or(Ok(any), |why| Err(StoreError::Invalid(why)))
    }
}

fn file_name(path: &Path) -> String {
    path.file_name().map_or(String::new(), |n| n.to_string_lossy().into_owned())
}

/// Put this device's copy in place of `bad`, unless another file was synced in the meantime.
fn put_back(local: &LocalDir, path: &Path, bad: &[u8], last: &[u8]) -> Result<()> {
    if read_vault(path)? != bad {
        return Err(StoreError::Invalid(
            "The vault file just changed. Try to unlock again.".into(),
        ));
    }
    local.back_up(bad)?;
    write_in_place(path, last, true)
}

fn no_copy() -> StoreError {
    StoreError::Invalid("This computer has no earlier copy of the vault.".into())
}

fn version_gone() -> StoreError {
    StoreError::Invalid("That earlier version is no longer there.".into())
}

fn entry_gone() -> StoreError {
    StoreError::Invalid("That entry no longer exists.".into())
}

/// An edit also counts as "it belongs where it is now", so that editing an entry on one device
/// after another device moved it to the trash brings it back.
fn touch(t: &mut Times) {
    t.last_modification = Some(after(t.last_modification));
    t.location_changed = Some(after(t.location_changed));
}

pub(crate) fn move_entry(db: &mut Database, id: EntryId, to: GroupId) -> Result<()> {
    let mut e = db.entry_mut(id).ok_or_else(entry_gone)?;
    if e.as_ref().parent().id() == to {
        return Ok(());
    }
    e.move_to(to).map_err(|e| StoreError::Invalid(e.to_string()))?;
    e.times.location_changed = Some(after(e.times.location_changed));
    Ok(())
}

/// The entries that are in it
pub(crate) fn trash(db: &Database) -> HashSet<EntryId> {
    fn walk(g: GroupRef<'_>, out: &mut HashSet<EntryId>) {
        out.extend(g.entry_ids());
        g.groups().for_each(|g| walk(g, out));
    }
    let mut out = HashSet::new();
    if let Some(bin) = db.recycle_bin() {
        walk(bin, &mut out);
    }
    out
}

pub(crate) fn recycle_bin(db: &mut Database) -> GroupId {
    db.recycle_bin().map(|b| b.id()).unwrap_or_else(|| make_recycle_bin(db))
}

fn make_recycle_bin(db: &mut Database) -> GroupId {
    let id = db
        .root_mut()
        .add_group()
        .edit(|g| {
            g.name = "Recycle Bin".into();
            g.enable_searching = Some(false);
            g.enable_autotype = Some(false);
        })
        .id();
    db.meta.recyclebin_enabled = Some(true);
    db.meta.recyclebin_uuid = Some(id.uuid());
    db.meta.recyclebin_changed = Some(Times::now());
    id
}

fn write_in_place(path: &Path, bytes: &[u8], create: bool) -> Result<()> {
    retry(|| {
        let mut f = OpenOptions::new().write(true).create(create).truncate(false).open(path)?;
        f.write_all(bytes)?;
        f.set_len(bytes.len() as u64)?;
        f.sync_all()
    })?;
    if fs::read(path)? != bytes {
        return Err(StoreError::Invalid("The vault file didn't save correctly.".into()));
    }
    Ok(())
}

/// Files a sync client may have made from `path`: "vault (1).kdbx", or anything starting with
/// the vault's name and containing "conflict".
fn conflict_copies(path: &Path) -> Vec<PathBuf> {
    let (Some(dir), Some(stem)) = (path.parent(), path.file_stem().and_then(|s| s.to_str())) else {
        return Vec::new();
    };
    let Ok(files) = fs::read_dir(dir) else { return Vec::new() };
    files
        .flatten()
        .map(|f| f.path())
        .filter(|p| {
            p != path
                && p.extension().is_some_and(|e| e.eq_ignore_ascii_case(EXTENSION))
                && p.file_stem()
                    .and_then(|s| s.to_str())
                    .and_then(|s| s.strip_prefix(stem))
                    .is_some_and(is_conflict_suffix)
        })
        .collect()
}

fn is_conflict_suffix(s: &str) -> bool {
    let numbered = s
        .trim_start()
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()));
    numbered || s.to_lowercase().contains("conflict")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conflict_names() {
        for yes in [" (1)", "(12)", " (conflicted copy 2026-12-26)", " [Conflict]"] {
            assert!(is_conflict_suffix(yes), "{yes}");
        }
        for no in ["", " ()", " work", " (work)", "2"] {
            assert!(!is_conflict_suffix(no), "{no}");
        }
    }

    #[test]
    fn a_time_after_any_other() {
        let far = Times::now() + chrono::Duration::days(4000);
        assert!(after(Some(far)) > far);
        after(Some(NaiveDateTime::MAX));
    }
}
