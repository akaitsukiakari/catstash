//! The backups folder: which ones to keep, and making the vault's entries what they were in one.

use std::{collections::HashSet, fs, path::Path};

use chrono::NaiveDateTime;
use keepass::{
    db::{CustomDataItem, CustomDataValue, EntryId, EntryRef},
    Database,
};
use serde::Serialize;

use crate::{
    store::{self, after, move_entry, Result, TYPE_DELETED, TYPE_KEY},
    versions,
};

const KEEP_RECENT: usize = 20;
const KEEP_DAILY: usize = 30;
/// Their names are the time, in UTC.
pub(crate) const TIME: &str = "%Y-%m-%d_%H%M%S%3f";

#[derive(Debug, Clone, Serialize)]
pub struct Backup {
    pub name: String,
    /// Of the save that this was made before
    pub time: NaiveDateTime,
}

/// The backups in this folder, newest first
pub(crate) fn list(dir: &Path) -> Vec<Backup> {
    let files = fs::read_dir(dir).into_iter().flatten().flatten();
    let mut all: Vec<Backup> = files
        .filter_map(|f| {
            let name = f.file_name().into_string().ok()?;
            let time = name.strip_suffix(".kdbx")?.get(..20)?;
            let time = NaiveDateTime::parse_from_str(time, TIME).ok()?;
            Some(Backup { name, time })
        })
        .collect();
    all.sort_by(|a, b| b.name.cmp(&a.name));
    all
}

/// Keep the newest backups, plus the last one of each day for the most recent days, and those in `needed`.
pub(crate) fn prune(dir: &Path, needed: &[String]) -> std::io::Result<()> {
    let mut days = HashSet::new();
    for (i, backup) in list(dir).iter().enumerate() {
        let first_of_day = days.insert(backup.time.date());
        let keep = i < KEEP_RECENT || first_of_day && days.len() <= KEEP_DAILY;
        if !keep && !needed.contains(&backup.name) {
            fs::remove_file(dir.join(&backup.name))?;
        }
    }
    Ok(())
}

/// Make the entries in `db` what they were in `backup`, as changes made now: then they win everywhere from
/// what other devices have. What an entry was until now becomes an earlier version of it. Entries that
/// were added since go to the trash.
///
/// Types that were deleted since come back. All others stay as they are, because they have no earlier
/// versions to find the present one in. The password and the recovery key stay too.
pub(crate) fn go_back(db: &mut Database, backup: &Database, password: &str) -> Result<()> {
    let before = db.clone();
    let mut then = backup.clone();
    store::only_changes(&mut then);
    let ids = |db: &Database| -> Vec<EntryId> { db.iter_all_entries().map(|e| e.id()).collect() };
    for id in ids(backup) {
        let Some(mut old) = then.entry_mut(id) else { continue };
        let Some(now) = db.entry(id) else {
            let purged = db.deleted_objects.get(&id.uuid()).copied().flatten();
            old.times.last_modification = Some(after(purged.max(old.times.last_modification)));
            continue;
        };
        let same = versions::same_content(&now, &old.as_ref());
        let moved = now.parent().id() != old.as_ref().parent().id();
        if same && !moved {
            old.remove();
            continue;
        }
        let latest = now.times.last_modification.max(old.times.last_modification);
        old.times.last_modification =
            if same { now.times.last_modification } else { Some(after(latest)) };
        if moved {
            let latest = now.times.location_changed.max(old.times.location_changed);
            old.times.location_changed = Some(after(latest));
        }
    }
    let deleted = |i: &CustomDataItem| matches!(&i.value, Some(CustomDataValue::String(s)) if s == TYPE_DELETED);
    then.meta.custom_data.retain(|key, old| {
        let now = db.meta.custom_data.get(key);
        old.last_modification_time = Some(after(now.and_then(|i| i.last_modification_time)));
        key.starts_with(TYPE_KEY) && !deleted(old) && now.is_none_or(deleted)
    });
    store::merge(db, &then, password)?;

    let (in_trash, was_in_trash) = (store::trash(db), store::trash(backup));
    for id in ids(db) {
        let to_trash = backup.entry(id).is_none() || was_in_trash.contains(&id);
        if to_trash != in_trash.contains(&id) {
            let to = if to_trash { store::recycle_bin(db) } else { db.root().id() };
            move_entry(db, id, to)?;
        }
    }
    // Only times may be left of it, if an entry's group is in the trash.
    let same = |now: EntryRef| {
        before.entry(now.id()).is_some_and(|e| {
            versions::same_content(&e, &now) && e.parent().id() == now.parent().id()
        })
    };
    let same_types = db.meta.custom_data == before.meta.custom_data;
    if same_types && db.num_entries() == before.num_entries() && db.iter_all_entries().all(same) {
        *db = before;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pruning() {
        let d = tempfile::tempdir().unwrap();
        for day in 1..=28 {
            for m in [11, 12] {
                for h in [8, 9] {
                    let name = format!("2026-{m}-{day:02}_{h:02}0000000.kdbx");
                    fs::write(d.path().join(name), b"x").unwrap();
                }
            }
        }
        fs::write(d.path().join("Mine.kdbx"), b"x").unwrap();
        let needed = "2026-11-01_080000000.kdbx";
        prune(d.path(), &[needed.into()]).unwrap();
        fs::remove_file(d.path().join(needed)).expect("it is kept");
        assert!(d.path().join("Mine.kdbx").exists());
        let left = list(d.path());
        // 20 newest cover 10 days; the other 20 days keep one each
        assert_eq!(left.len(), 40);
        assert_eq!(left[39].name, "2026-11-27_090000000.kdbx");
        assert_eq!(left[0].time.to_string(), "2026-12-28 09:00:00");
    }

    #[test]
    fn names() {
        let d = tempfile::tempdir().unwrap();
        for name in ["2026-12-31_235959123.kdbx", "2026-12-31_235959123-1.kdbx", "2026.kdbx", "é"]
        {
            fs::write(d.path().join(name), b"abc").unwrap();
        }
        let found: Vec<_> = list(d.path()).into_iter().map(|b| b.name).collect();
        // Two of the same moment are in no particular order.
        assert_eq!(found.len(), 2);
    }
}
