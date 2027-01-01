//! Everything about the vault that does not depend on a UI or an operating system.
//!
//! * [`model`]: entries, templates and how they map onto KeePass fields
//! * [`seal`]: encrypting the master password to a key held elsewhere (recovery key, Windows Hello)
//! * [`recovery`]: the printable recovery key and where it is kept in the vault file
//! * `backups`: the backups folder, and going back to one of them
//! * `outline`: what a copy of the vault has in it, for when it can't be read any more
//! * `versions`: the earlier versions of entries
//! * [`store`]: reading, writing, merging and backing up the vault file

mod backups;
mod header;
pub mod model;
mod outline;
pub mod recovery;
pub mod seal;
pub mod store;
mod versions;

pub use backups::Backup;
pub use chrono::NaiveDateTime;
pub use model::{
    Detail, EntryInput, Field, FieldInput, Summary, Template, TemplateField, TypeInput, VersionId,
};
pub use store::{Store, StoreError, Waiting};
pub use zeroize::Zeroizing;
