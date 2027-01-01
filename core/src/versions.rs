//! The earlier versions of entries: merging them, and keeping only as many as there is room for.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
};

use chrono::NaiveDateTime;
use keepass::{
    db::merge::MergeError,
    db::{CustomDataValue, Entry, EntryId, EntryMut, EntryRef, History},
    Database,
};
use sha2::{Digest, Sha256};

/// How many are kept
pub(crate) const HISTORY_ITEMS: usize = 20;

/// KeePassXC adds this to everything it saves.
const KEEPASSXC_TIME: &str = "_LAST_MODIFIED";

/// What tells one version of an entry from another, the time first. Left out is what differs without
/// anyone having changed the entry: where it was at the time, which the library knows for some earlier
/// versions and not for others, and what KeePassXC adds to every version of every entry when it saves.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Version<'a> {
    changed: Option<NaiveDateTime>,
    fields: BTreeMap<&'a str, (bool, &'a str)>,
    tags: BTreeSet<&'a str>,
    files: BTreeMap<&'a str, [u8; 32]>,
    data: BTreeMap<&'a str, Option<&'a [u8]>>,
}

impl Version<'_> {
    /// Whether `other` makes this one unnecessary. When KeePassXC changes an entry, the earlier version
    /// that it keeps is without the data.
    fn repeats(&self, other: &Self) -> bool {
        self.changed == other.changed
            && self.fields == other.fields
            && self.tags == other.tags
            && self.files == other.files
            && (self.data == other.data || self.data.is_empty())
    }
}

fn version<'a>(e: &'a EntryRef) -> Version<'a> {
    let fields = e.fields.iter().filter(|(_, v)| !v.get().is_empty());
    let data = e.custom_data.iter().filter(|(k, _)| *k != KEEPASSXC_TIME);
    let bytes = |v: &'a CustomDataValue| match v {
        CustomDataValue::String(s) => s.as_bytes(),
        CustomDataValue::Binary(b) => b,
    };
    Version {
        changed: e.times.last_modification,
        fields: fields.map(|(k, v)| (k.as_str(), (v.is_protected(), v.as_str()))).collect(),
        tags: e.tags.iter().map(String::as_str).collect(),
        files: e.attachments_named().map(|(k, f)| (k, Sha256::digest(f.get()).into())).collect(),
        data: data.map(|(k, i)| (k.as_str(), i.value.as_ref().map(bytes))).collect(),
    }
}

fn same_files(a: &EntryRef, b: &EntryRef) -> bool {
    a.attachments().count() == b.attachments().count()
        && a.attachments_named()
            .all(|(name, f)| b.attachment_by_name(name).is_some_and(|other| f.get() == other.get()))
}

fn same_version(a: &EntryRef, b: &EntryRef) -> bool {
    // Nearly always they are simply the same, which is much quicker to see.
    let same = || a.fields == b.fields && a.tags == b.tags && a.custom_data == b.custom_data;
    a.times.last_modification == b.times.last_modification
        && (same() && same_files(a, b) || version(a) == version(b))
}

/// Whether nothing would change if one took the place of the other, whenever they are from.
pub fn same_content(a: &EntryRef, b: &EntryRef) -> bool {
    Version { changed: None, ..version(a) } == Version { changed: None, ..version(b) }
}

fn earlier(e: &EntryRef) -> usize {
    e.history.as_ref().map_or(0, |h| h.get_entries().len())
}

/// Whether two entries have the same earlier versions, in the same order.
pub fn same_history(a: &EntryRef, b: &EntryRef) -> bool {
    let same = |n| {
        let (a, b) = (a.historical(n), b.historical(n));
        a.zip(b).is_some_and(|(a, b)| same_version(&a, &b))
    };
    earlier(a) == earlier(b) && (0..earlier(a)).all(same)
}

/// Put every entry's earlier versions in KeePass order (oldest first), without repeats, and limit how
/// many there are. The result is the same on every device.
pub fn tidy(db: &mut Database) {
    let ids: Vec<EntryId> = db.iter_all_entries().map(|e| e.id()).collect();
    let mut changed = false;
    for id in ids {
        let Some(keep) = db.entry(id).and_then(|e| to_keep(&e)) else { continue };
        let Some(mut e) = db.entry_mut(id) else { continue };
        let old = e.history.take().unwrap_or_default();
        set_history(&mut e, keep.into_iter().map(|n| old.get_entries()[n].clone()).collect());
        changed = true;
    }
    if changed {
        // The library keeps track of files by the position of the versions that have them.
        db.remove_unused_attachments();
    }
}

/// Which earlier versions to keep, by position, the oldest first. `None` if they are fine as they are.
fn to_keep(e: &EntryRef) -> Option<Vec<usize>> {
    let time = |e: &Entry| e.times.last_modification;
    let all = e.history.as_ref()?.get_entries();
    let in_order = all.windows(2).all(|w| time(&w[0]) < time(&w[1]));
    if all.len() <= HISTORY_ITEMS && in_order && all.iter().all(|v| time(v) != time(e)) {
        return None;
    }
    let all: Vec<EntryRef> = (0..all.len()).filter_map(|n| e.historical(n)).collect();
    let mut all: Vec<(Version, usize)> = all.iter().map(version).zip(0..).collect();
    let current = version(e);
    all.retain(|(v, _)| !v.repeats(&current));
    all.sort_by(|a, b| b.cmp(a));
    all.dedup_by(|a, b| a.0.repeats(&b.0));
    all.truncate(HISTORY_ITEMS);
    Some(all.into_iter().rev().map(|(_, n)| n).collect())
}

fn set_history(e: &mut EntryMut, oldest_first: Vec<Entry>) {
    let mut h = History::default();
    oldest_first.into_iter().rev().for_each(|v| h.add_entry(v)); // add_entry puts it first
    e.history = Some(h);
}

/// Merge `other` into `db`, with all earlier versions of each entry.
///
/// The library passes over an entry that has the same current version on both sides, even if one of
/// them has earlier versions that the other doesn't. So make theirs look older for a moment. The
/// library then also files it as an earlier version, which [`tidy`] sees is the current one.
pub fn merge(db: &mut Database, other: &Database) -> Result<(), MergeError> {
    let mut other = Cow::Borrowed(other);
    let passed_over: Vec<EntryId> = other
        .iter_all_entries()
        .filter(|theirs| {
            db.entry(theirs.id()).is_some_and(|ours| {
                ours.times.last_modification == theirs.times.last_modification
                    && !same_history(&ours, theirs)
            })
        })
        .map(|e| e.id())
        .collect();
    for id in &passed_over {
        if let Some(mut e) = other.to_mut().entry_mut(*id) {
            e.times.last_modification = Some(NaiveDateTime::MIN);
        }
    }
    db.merge(&other)?;
    for id in passed_over {
        let Some(mut e) = db.entry_mut(id) else { continue };
        let changed = e.times.last_modification;
        let mut all = e.history.take().map_or(Vec::new(), |h| h.get_entries().clone());
        for v in &mut all {
            if v.times.last_modification == Some(NaiveDateTime::MIN) {
                v.times.last_modification = changed;
            }
        }
        set_history(&mut e, all);
    }
    tidy(db);
    Ok(())
}

/// The entries in `merged` that were edited in both of the versions it was made from. The later one was
/// kept, and the other is among the earlier versions now.
pub fn edited_twice(merged: &Database, ours: &Database, theirs: &Database) -> Vec<EntryId> {
    let all = merged.iter_all_entries().filter(|now| {
        let (Some(a), Some(b)) = (ours.entry(now.id()), theirs.entry(now.id())) else {
            return false;
        };
        if same_version(&a, &b) {
            return false;
        }
        let (kept, other) = if same_version(&a, now) { (a, b) } else { (b, a) };
        !same_content(&other, now) && !has_earlier(&kept, &other) && has_earlier(now, &other)
    });
    all.map(|e| e.id()).collect()
}

/// Whether `v` is this version of `e` or an earlier one
pub fn keeps(e: &EntryRef, v: &EntryRef) -> bool {
    same_version(e, v) || has_earlier(e, v)
}

/// Whether `v` is an earlier version of `e`
fn has_earlier(e: &EntryRef, v: &EntryRef) -> bool {
    let v = version(v);
    let is_it = |old: Version| old.repeats(&v) || v.repeats(&old);
    (0..earlier(e)).filter_map(|n| e.historical(n)).any(|old| is_it(version(&old)))
}
