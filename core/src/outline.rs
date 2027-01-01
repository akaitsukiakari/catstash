//! What a vault contains, without the contents: which entries there are, and when they were changed.
//!
//! This device keeps one next to its own copy of the vault. If the master password is changed on
//! another device, that copy can't be read any more, but this still tells whether it has anything
//! that the vault doesn't.

use std::collections::BTreeMap;

use chrono::NaiveDateTime;
use keepass::{
    db::{EntryId, Times},
    Database,
};
use serde::{Deserialize, Serialize};

use crate::{seal::code, store::hex, versions::HISTORY_ITEMS};

type Time = Option<NaiveDateTime>;

#[derive(Serialize, Deserialize)]
pub(crate) struct Outline {
    /// The hash of the file that this is about
    pub file: String,
    pub vault: String,
    /// When the master password was set. In this device's own list it is the earliest time that the vault had
    /// for it: someone who has that password can put a later one in the file.
    pub password_changed: Time,
    /// When each entry was last changed and moved
    entries: BTreeMap<String, (Time, Time)>,
    deleted: BTreeMap<String, Time>,
    /// Custom types and the recovery key
    items: BTreeMap<String, Time>,
    /// The public half of the last recovery key that was made on this device
    #[serde(default)]
    pub made_key: Option<String>,
    /// Backups that are under a master password which was then replaced here, and its `password_changed`
    #[serde(default)]
    pub replaced: Vec<(String, Time)>,
    /// This file is one of those: what comes after it is under another master password.
    #[serde(default)]
    pub is_replaced: bool,
    /// The first entry that was added on this device since the master password was set
    #[serde(default)]
    pub added: Option<String>,
    /// False if nothing is known about the contents
    complete: bool,
}

impl Outline {
    pub fn of(db: &Database, file: String) -> Self {
        let entry = |t: &Times| (t.last_modification, t.location_changed);
        let ours = |key: &str| key.starts_with("pm.");
        let items = db.meta.custom_data.iter().filter(|(k, _)| ours(k));
        Outline {
            password_changed: db.meta.master_key_changed,
            entries: db.iter_all_entries().map(|e| (e.id().to_string(), entry(&e.times))).collect(),
            deleted: db.deleted_objects.iter().map(|(id, t)| (id.to_string(), *t)).collect(),
            items: items.map(|(k, i)| (k.clone(), i.last_modification_time)).collect(),
            complete: true,
            ..Self::unknown(vault_id(db), file)
        }
    }

    pub fn unknown(vault: String, file: String) -> Self {
        Outline {
            file,
            vault,
            password_changed: None,
            entries: BTreeMap::new(),
            deleted: BTreeMap::new(),
            items: BTreeMap::new(),
            made_key: None,
            replaced: Vec::new(),
            is_replaced: false,
            added: None,
            complete: false,
        }
    }

    /// Whether merging the file into `db` would add nothing.
    pub fn is_in(&self, db: &Database) -> bool {
        let uuid = |id: &str| uuid::Uuid::parse_str(id).unwrap_or_default();
        let entry = |id: &str| db.entry(EntryId::from_uuid(uuid(id)));
        let has = |(id, &(changed, moved)): (&String, &(Time, Time))| {
            let Some(e) = entry(id) else {
                // The library compares a deletion with this, too.
                let last = changed.or(moved);
                return db.deleted_objects.get(&uuid(id)).is_some_and(|when| *when >= last);
            };
            let earlier = e.history.as_ref().map_or(&[][..], |h| h.get_entries());
            let mut times = earlier.iter().map(|e| e.times.last_modification);
            e.times.location_changed >= moved
                && (e.times.last_modification == changed
                    || times.clone().any(|t| t == changed)
                    // Only the last versions are kept.
                    || earlier.len() >= HISTORY_ITEMS && times.all(|t| t > changed))
        };
        self.complete
            && self.password_changed <= db.meta.master_key_changed
            && self.entries.iter().all(has)
            && self.deleted.iter().all(|(id, when)| {
                entry(id)
                    .is_none_or(|e| e.times.last_modification.or(e.times.location_changed) > *when)
            })
            && self.items.iter().all(|(key, when)| {
                // KeePassXC leaves out the time.
                let has = |t: Time| t.is_none() || t >= *when;
                db.meta.custom_data.get(key).is_some_and(|i| has(i.last_modification_time))
            })
    }
}

/// Tells vaults apart, without giving away the id that [`Store::code`](crate::Store::code) relies on.
pub(crate) fn vault_id(db: &Database) -> String {
    hex(&code("vault id v1", db.root().id().uuid().as_bytes(), b""))
}
