//! Entries as the app sees them, and how they map onto KeePass entries.
//!
//! Values go in ordinary KeePass fields, so any KeePass app can read them. KeePass does not keep
//! the order of custom fields or know about templates, so those go in the entry's custom data
//! under [`LAYOUT_KEY`], which other KeePass apps ignore but preserve. A later version of the app may
//! add keys to that, which are kept, but must not change what these mean.

use std::collections::HashSet;

use chrono::NaiveDateTime;
use keepass::db::{fields, CustomDataItem, CustomDataValue, Entry, Value};
use serde::{Deserialize, Serialize};
use serde_json::Map;

const LAYOUT_KEY: &str = "pm.layout";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
struct LayoutField {
    /// KeePass field name
    k: String,
    /// label, if it differs from the default one
    #[serde(default, skip_serializing_if = "Option::is_none")]
    l: Option<String>,
    /// shown as a multi-line box
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    m: bool,
    /// shown under the entry's name in the list. `None` if it was never chosen, which is so for
    /// entries from before version 0.2, and for fields from other apps that were left as they were.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    s: Option<bool>,
    /// for a combined field: its text, with other fields' labels in braces. Such a field has no
    /// KeePass field of its own; its value is always worked out from the others.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    t: Option<String>,
    /// It is from another app, and nobody has said here whether it is a secret.
    #[serde(skip)]
    foreign: bool,
    /// from a later version
    #[serde(flatten)]
    other: Map<String, serde_json::Value>,
}

impl LayoutField {
    fn label(&self) -> &str {
        self.l.as_deref().unwrap_or_else(|| default_label(&self.k))
    }
}

/// Layouts written since combined fields exist have this version or later.
const LAYOUT_VERSION: u32 = 3;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
struct Layout {
    #[serde(default)]
    v: u32,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    fields: Vec<LayoutField>,
    /// from a later version
    #[serde(flatten)]
    other: Map<String, serde_json::Value>,
}

/// One entry in the list. Never contains the value of a secret field.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Summary {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub subtitle: String,
    pub tags: Vec<String>,
    /// Non-secret values, for search
    pub text: Vec<String>,
    pub deleted: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Field {
    pub key: String,
    pub label: String,
    /// `None` for a secret field, unless secrets were asked for
    pub value: Option<String>,
    pub empty: bool,
    pub secret: bool,
    pub multiline: bool,
    /// Shown under the entry's name in the list
    pub in_list: bool,
    /// For a combined field, the text it is made from; `value` is then the finished text
    pub template: Option<String>,
    /// For a combined field, the labels of the fields it uses that are still empty. While there
    /// are any, the field is `empty`.
    pub missing: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Detail {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub tags: Vec<String>,
    pub fields: Vec<Field>,
    pub created: Option<NaiveDateTime>,
    pub modified: Option<NaiveDateTime>,
    pub deleted: bool,
    /// Number of earlier versions
    pub history: usize,
    /// Which one this is, if it is an earlier version
    pub version: Option<VersionId>,
}

/// An earlier version of an entry. Not by its place in the list, because a sync can change that while
/// someone is looking at it.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct VersionId {
    modified: Option<NaiveDateTime>,
    /// Which of those from the same second
    nth: usize,
}

#[derive(Clone, Deserialize)]
pub struct FieldInput {
    /// The KeePass field name for an existing field or a template's field; empty for a new one
    #[serde(default)]
    pub key: String,
    pub label: String,
    pub value: String,
    pub secret: bool,
    #[serde(default)]
    pub multiline: bool,
    #[serde(default)]
    pub in_list: bool,
    /// `value` is the text of a combined field
    #[serde(default)]
    pub computed: bool,
}

#[derive(Clone, Deserialize)]
pub struct EntryInput {
    pub kind: String,
    pub title: String,
    #[serde(default)]
    pub tags: Vec<String>,
    pub fields: Vec<FieldInput>,
}

/// A type of entry: the fields a new entry of that type starts with.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Template {
    pub kind: String,
    pub name: String,
    pub fields: Vec<TemplateField>,
    /// Defined by the person rather than built in
    pub custom: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TemplateField {
    #[serde(default)]
    pub key: String,
    pub label: String,
    pub secret: bool,
    pub multiline: bool,
    pub in_list: bool,
    /// A combined field, whose text is in `value`
    #[serde(default)]
    pub computed: bool,
    #[serde(default)]
    pub value: String,
}

const SSH_COMMAND: &str = "SSH command";

pub fn built_in_templates() -> Vec<Template> {
    fn f(key: &str, label: &str) -> TemplateField {
        TemplateField {
            key: key.into(),
            label: label.into(),
            secret: false,
            multiline: false,
            in_list: false,
            computed: false,
            value: String::new(),
        }
    }
    fn combined(label: &str, value: &str) -> TemplateField {
        TemplateField { computed: true, value: value.into(), ..f(label, label) }
    }
    fn listed(key: &str, label: &str) -> TemplateField {
        TemplateField { in_list: true, ..f(key, label) }
    }
    fn secret(key: &str, label: &str) -> TemplateField {
        TemplateField { secret: true, ..f(key, label) }
    }
    fn notes() -> TemplateField {
        TemplateField { multiline: true, ..f(fields::NOTES, "Notes") }
    }
    fn t(kind: &str, name: &str, fields: Vec<TemplateField>) -> Template {
        Template { kind: kind.into(), name: name.into(), fields, custom: false }
    }
    use fields::{PASSWORD, URL, USERNAME};
    vec![
        t(
            "api",
            "API",
            vec![
                listed("Client ID", "Client ID"),
                secret("Client secret", "Client secret"),
                f(URL, "URL"),
                notes(),
            ],
        ),
        t(
            "sftp",
            "SFTP",
            vec![
                listed(URL, "Host"),
                f(USERNAME, "User"),
                secret(PASSWORD, "Password"),
                f("Path", "Path"),
                notes(),
            ],
        ),
        t(
            "ssh",
            "SSH",
            vec![
                listed(URL, "IP"),
                f(USERNAME, "User"),
                secret(PASSWORD, "Password"),
                combined(SSH_COMMAND, "ssh {User}@{IP}"),
                notes(),
            ],
        ),
        t(
            "login",
            "Login",
            vec![
                listed(USERNAME, "Username"),
                secret(PASSWORD, "Password"),
                f(URL, "URL"),
                notes(),
            ],
        ),
        t(
            "note",
            "Secure note",
            vec![TemplateField { multiline: true, ..secret("Content", "Content") }],
        ),
    ]
}

#[derive(Clone, Deserialize)]
pub struct TypeInput {
    pub name: String,
    pub fields: Vec<TemplateField>,
}

/// How a custom type is kept in the vault.
#[derive(Serialize, Deserialize)]
pub(crate) struct StoredType {
    name: String,
    fields: Vec<TemplateField>,
}

impl StoredType {
    /// `others` are the names already taken.
    pub(crate) fn new(input: &TypeInput, others: &[String]) -> Result<Self, String> {
        let name = xml_safe(input.name.trim());
        if name.is_empty() {
            return Err("Give the type a name.".into());
        }
        // "Other" is what entries of an unknown type are listed under.
        if name.eq_ignore_ascii_case("other")
            || others.iter().any(|o| o.to_lowercase() == name.to_lowercase())
        {
            return Err(format!("There is already a type named \"{name}\"."));
        }
        let mut fields: Vec<TemplateField> = Vec::new();
        for f in &input.fields {
            let label = xml_safe(f.label.trim());
            if label.is_empty() {
                return Err("Every field needs a name.".into());
            }
            if label.eq_ignore_ascii_case(fields::TITLE) {
                return Err("\"Title\" can't be used. Every entry already has a name.".into());
            }
            if fields.iter().any(|x| x.label.to_lowercase() == label.to_lowercase()) {
                return Err(format!("There are two fields named \"{label}\"."));
            }
            let value = if f.computed { xml_safe(&f.value) } else { String::new() };
            if f.computed && value.is_empty() {
                return Err(format!("\"{label}\" needs some text to combine."));
            }
            // Use KeePass's own field where there is one, so other KeePass apps recognise it.
            let key = [fields::USERNAME, fields::PASSWORD, fields::URL, fields::NOTES]
                .into_iter()
                .filter(|_| !f.computed)
                .find(|k| k.eq_ignore_ascii_case(&label))
                .unwrap_or(&label)
                .to_string();
            let in_list = f.in_list && !f.secret;
            let secret = f.secret && !f.computed;
            fields.push(TemplateField { key, label, in_list, value, secret, ..f.clone() });
        }
        if fields.is_empty() {
            return Err("Add at least one field.".into());
        }
        Ok(StoredType { name, fields })
    }

    pub(crate) fn template(self, kind: String) -> Template {
        Template { kind, name: self.name, fields: self.fields, custom: true }
    }
}

fn default_label(key: &str) -> &str {
    if key == fields::USERNAME {
        "Username"
    } else {
        key
    }
}

fn stored_layout(e: &Entry) -> Layout {
    match e.custom_data.get(LAYOUT_KEY).and_then(|i| i.value.as_ref()) {
        Some(CustomDataValue::String(s)) => serde_json::from_str(s).unwrap_or_default(),
        _ => Layout::default(),
    }
}

fn layout_of(e: &Entry) -> Layout {
    let mut layout = stored_layout(e);
    // Another KeePass app may have added or removed fields since the layout was written.
    let mut seen = HashSet::new();
    let filled_in = |name: &str| {
        let name = name.to_lowercase();
        e.fields.iter().any(|(k, v)| k.to_lowercase() == name && !v.get().is_empty())
    };
    let left_as_it_was = layout.v >= LAYOUT_VERSION;
    layout.fields.retain_mut(|f| {
        f.foreign = left_as_it_was && f.s.is_none();
        // One with the name of a combined field: show both. An empty one says nothing.
        if f.t.is_some() && filled_in(&f.k) {
            f.k = format!("{} (combined)", f.label());
            f.l = None;
        }
        f.k != fields::TITLE
            && (f.t.is_some() || e.fields.contains_key(&f.k))
            && seen.insert(f.k.clone())
    });
    let mut rest: Vec<&String> =
        e.fields.keys().filter(|k| *k != fields::TITLE && !seen.contains(*k)).collect();
    let rank = |k: &str| {
        [fields::USERNAME, fields::PASSWORD, fields::URL]
            .iter()
            .position(|s| *s == k)
            .unwrap_or(if k == fields::NOTES { 4 } else { 3 })
    };
    rest.sort_by_key(|k| (rank(k), k.to_lowercase()));
    for k in rest {
        // Other KeePass apps write every standard field even when it is empty.
        if e.get(k).unwrap_or("").is_empty() && fields::KNOWN_FIELDS.contains(&k.as_str()) {
            continue;
        }
        let m = k == fields::NOTES || e.get(k).is_some_and(|v| v.contains('\n'));
        layout.fields.push(LayoutField { k: k.clone(), m, foreign: true, ..Default::default() });
    }
    if layout.fields.iter().all(|f| f.s.is_none()) {
        // From before this could be chosen: show the first ordinary value, as was done then. If it is from
        // another app, it could be a secret which nobody marked as one.
        let known =
            |f: &LayoutField| !f.foreign || [fields::USERNAME, fields::URL].contains(&f.k.as_str());
        let first = layout.fields.iter().position(|f| {
            !f.m && known(f) && !is_secret(e, f) && !e.get(&f.k).unwrap_or("").is_empty()
        });
        if let Some(i) = first {
            layout.fields[i].s = Some(true);
        }
        // The SFTP type's "Site" field was renamed.
        if layout.kind == "sftp" {
            for f in &mut layout.fields {
                if f.k == fields::URL && f.l.as_deref() == Some("Site") {
                    f.l = Some("Host".into());
                }
            }
        }
    }
    let has_command = layout.fields.iter().any(|f| f.k == SSH_COMMAND);
    if layout.v < LAYOUT_VERSION && layout.kind == "ssh" && !has_command {
        add_ssh_command(&mut layout);
    }
    layout
}

/// SSH entries from before combined fields existed get the command that new ones start with.
fn add_ssh_command(layout: &mut Layout) {
    let label = |k: &str| layout.fields.iter().find(|f| f.k == k).map(|f| f.label().to_string());
    let (Some(user), Some(host)) = (label(fields::USERNAME), label(fields::URL)) else { return };
    let command = LayoutField {
        k: SSH_COMMAND.into(),
        t: Some(format!("ssh {{{user}}}@{{{host}}}")),
        ..Default::default()
    };
    let notes = layout.fields.iter().position(|f| f.k == fields::NOTES);
    layout.fields.insert(notes.unwrap_or(layout.fields.len()), command);
}

/// The value of a field as shown, whichever kind it is.
struct Shown {
    text: String,
    secret: bool,
    missing: Vec<String>,
}

fn shown(e: &Entry, layout: &Layout, f: &LayoutField) -> Shown {
    match &f.t {
        Some(t) => combine(e, layout, t),
        None => Shown {
            text: e.get(&f.k).unwrap_or("").to_string(),
            secret: is_secret(e, f),
            missing: Vec::new(),
        },
    }
}

/// The most characters that the values in a combined field can add up to. Far more than any command,
/// but naming one long field ten thousand times would otherwise use up all memory.
const MAX_FILLED_IN: usize = 64_000;

/// Fill in a combined field. `{Label}` becomes that field's value; braces around anything that
/// isn't the label of an ordinary field are left as they are, since commands can contain them.
/// Using a secret field makes the result secret.
fn combine(e: &Entry, layout: &Layout, template: &str) -> Shown {
    let mut out = Shown { text: String::new(), secret: false, missing: Vec::new() };
    let mut rest = template;
    let mut room = Some(MAX_FILLED_IN);
    while let Some(open) = rest.find('{') {
        out.text.push_str(&rest[..open]);
        rest = &rest[open..];
        // Up to the next brace of either kind, so that a long row of them doesn't take for ever.
        let close = rest[1..].find(['{', '}']).map(|i| i + 1);
        let field = close.filter(|&i| rest[i..].starts_with('}')).and_then(|close| {
            let name = rest[1..close].trim().to_lowercase();
            let f =
                layout.fields.iter().find(|f| f.t.is_none() && f.label().to_lowercase() == name);
            f.map(|f| (f, close))
        });
        match field {
            Some((f, close)) => {
                let value = e.get(&f.k).unwrap_or("");
                if value.is_empty() && !out.missing.iter().any(|m| m == f.label()) {
                    out.missing.push(f.label().to_string());
                }
                out.secret |= is_secret(e, f);
                room = room.and_then(|r| r.checked_sub(value.chars().count()));
                if room.is_some() {
                    out.text.push_str(value);
                }
                rest = &rest[close + 1..];
            }
            None => {
                out.text.push('{');
                rest = &rest[1..];
            }
        }
    }
    out.text.push_str(rest);
    if !out.missing.is_empty() || room.is_none() {
        out.text.clear(); // half a command is worse than none
    }
    out
}

fn is_secret(e: &Entry, f: &LayoutField) -> bool {
    // A password is a secret even if some other app stored it unprotected.
    f.k == fields::PASSWORD
        || e.fields.get(&f.k).is_some_and(|v| v.is_protected())
        || f.foreign && sounds_secret(&f.k)
}

/// Other KeePass apps only protect a field that was added if the person asks for it.
fn sounds_secret(name: &str) -> bool {
    let name = name.to_lowercase();
    let rest = name.replace("passport", "");
    if ["secret", "token", "pass"].iter().any(|s| rest.contains(s)) {
        return true;
    }
    // Not "keyboard" or "shipping"
    let ends = |with: &[&str]| {
        let mut words = name.split(|c: char| !c.is_alphabetic());
        words.any(|word| with.iter().any(|s| word.ends_with(s)))
    };
    ends(&["pin", "pins", "pincode"])
        || ends(&["key", "keys", "keyfile"]) && !name.contains("public")
}

fn clean_tags(e: &Entry) -> Vec<String> {
    e.tags.iter().filter(|t| !t.is_empty()).cloned().collect()
}

pub(crate) fn summary(e: &Entry, deleted: bool) -> Summary {
    let layout = layout_of(e);
    let mut text = Vec::new();
    let mut subtitle: Vec<String> = Vec::new();
    for f in &layout.fields {
        let Shown { text: v, secret, .. } = shown(e, &layout, f);
        if v.is_empty() || secret {
            continue;
        }
        if f.s == Some(true) {
            subtitle.extend(v.lines().map(str::trim).find(|l| !l.is_empty()).map(str::to_string));
        }
        text.push(v);
    }
    Summary {
        id: e.id().to_string(),
        kind: layout.kind,
        title: e.get_title().unwrap_or("").to_string(),
        subtitle: subtitle.join(" \u{b7} "),
        tags: clean_tags(e),
        text,
        deleted,
    }
}

pub(crate) fn detail(e: &Entry, deleted: bool, with_secrets: bool) -> Detail {
    let layout = layout_of(e);
    let fields = layout
        .fields
        .iter()
        .map(|f| {
            let Shown { text, secret, missing } = shown(e, &layout, f);
            Field {
                key: f.k.clone(),
                label: f.label().to_string(),
                empty: text.is_empty(),
                value: (!secret || with_secrets).then_some(text),
                secret,
                multiline: f.m,
                in_list: f.s == Some(true) && !secret,
                template: f.t.clone(),
                missing,
            }
        })
        .collect();
    Detail {
        id: e.id().to_string(),
        kind: layout.kind,
        title: e.get_title().unwrap_or("").to_string(),
        tags: clean_tags(e),
        fields,
        created: e.times.creation,
        modified: e.times.last_modification,
        deleted,
        history: e.history.as_ref().map_or(0, |h| h.get_entries().len()),
        version: None,
    }
}

/// The earlier versions of an entry, the newest first. A field that is secret now, or was in a later
/// version, is so in these too: what was in it before someone thought of that may still be in use. The
/// same goes for a field with another name and the same value, unless a later version shows that value: the
/// user name can be "admin" and the password too. This is about showing them: going back to a version also
/// brings back a combined field with the secret typed in its text.
pub(crate) fn history(e: &Entry, with_secrets: bool) -> Vec<(Entry, Detail)> {
    let mut versions = e.history.as_ref().map_or(Vec::new(), |h| h.get_entries().clone());
    versions.sort_by_key(|v| std::cmp::Reverse(v.times.last_modification));
    let secrets = |d: &Detail| -> Vec<(String, String)> {
        let secrets = d.fields.iter().filter(|f| f.secret);
        secrets.map(|f| (f.key.to_lowercase(), f.value.clone().unwrap_or_default())).collect()
    };
    let ordinary = |d: &Detail| -> Vec<String> {
        d.fields.iter().filter(|f| !f.secret).filter_map(|f| f.value.clone()).collect()
    };
    let now = detail(e, false, true);
    let (mut names, mut values): (HashSet<String>, HashSet<String>) =
        secrets(&now).into_iter().unzip();
    let mut shown: HashSet<String> = ordinary(&now).into_iter().collect();
    let mut out: Vec<(Entry, Detail)> = Vec::new();
    for mut v in versions {
        // When KeePassXC changes an entry, the earlier version that it keeps is without the layout.
        if let Some(layout) = e.custom_data.get(LAYOUT_KEY) {
            v.custom_data.entry(LAYOUT_KEY.into()).or_insert_with(|| layout.clone());
        }
        let is_secret = |key: &str| names.contains(&key.to_lowercase());
        for (k, value) in &mut v.fields {
            let v = value.get();
            if is_secret(k) || !v.is_empty() && values.contains(v) && !shown.contains(v) {
                *value = Value::protected(value.get().clone());
            }
        }
        let mut d = detail(&v, false, true);
        // It may have been a combined field, with the secret in its text.
        for f in d.fields.iter_mut().filter(|f| !f.secret && is_secret(&f.key)) {
            f.secret = true;
            f.template = None;
        }
        for (name, value) in secrets(&d) {
            names.insert(name);
            values.insert(value);
        }
        shown.extend(ordinary(&d));
        for f in d.fields.iter_mut().filter(|f| f.secret && !with_secrets) {
            f.value = None;
        }
        let modified = v.times.last_modification;
        let nth = out.iter().filter(|(v, _)| v.times.last_modification == modified).count();
        d.version = Some(VersionId { modified, nth });
        out.push((v, d));
    }
    out
}

/// Remove characters that XML 1.0 cannot represent. One of these in an unprotected field would
/// make the whole file unreadable. Line endings are normalised because XML does that on reading.
/// The file format can't hold a value that is only whitespace, so that becomes an empty one.
fn xml_safe(s: &str) -> String {
    if s.trim().is_empty() {
        return String::new();
    }
    s.replace("\r\n", "\n")
        .replace('\r', "\n")
        .chars()
        .filter(|&c| {
            matches!(c, '\t' | '\n' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..)
        })
        .collect()
}

/// Check the input and write it to the entry. The entry is unchanged if this returns an error.
pub(crate) fn apply(e: &mut Entry, input: &EntryInput) -> Result<(), String> {
    let title = xml_safe(input.title.trim());
    if title.is_empty() {
        return Err("Give the entry a name.".into());
    }
    let before = layout_of(e);
    let mut layout = Layout {
        v: before.v.max(LAYOUT_VERSION),
        kind: xml_safe(&input.kind),
        fields: Vec::new(),
        other: before.other,
    };
    let mut values: Vec<(String, Value<String>)> = Vec::new();
    let mut seen = HashSet::new();
    for f in &input.fields {
        let label = xml_safe(f.label.trim());
        if label.is_empty() {
            if f.value.is_empty() {
                continue;
            }
            return Err("Every field with a value needs a name.".into());
        }
        // A standard field keeps its KeePass name whatever its label is. A custom field is
        // stored under its label so that other KeePass apps show the same name.
        let standard =
            !f.computed && f.key != fields::TITLE && fields::KNOWN_FIELDS.contains(&f.key.as_str());
        let key = if standard { f.key.clone() } else { label.clone() };
        if key.eq_ignore_ascii_case(fields::TITLE) {
            return Err(format!("\"{label}\" is already used for the entry's name."));
        }
        if !seen.insert(key.to_lowercase()) {
            return Err(format!("There are two fields named \"{label}\"."));
        }
        let l = (label != default_label(&key)).then_some(label);
        let earlier = before.fields.iter().find(|x| x.k == f.key);
        let other = earlier.map_or(Map::new(), |x| x.other.clone());
        if f.computed {
            let t = xml_safe(&f.value);
            if t.is_empty() {
                return Err(format!("\"{}\" needs some text to combine.", l.unwrap_or(key)));
            }
            let s = Some(f.in_list);
            layout.fields.push(LayoutField {
                k: key,
                l,
                m: f.multiline,
                s,
                t: Some(t),
                other,
                ..Default::default()
            });
            continue;
        }
        // The form has "Secret" ticked if it only sounds like one. That isn't a choice, unless something
        // was done with the field.
        let left_as_it_was = f.secret
            && key != fields::PASSWORD
            && earlier.is_some_and(|x| x.foreign && x.k == key)
            && e.fields.get(&key) == Some(&Value::unprotected(f.value.clone()));
        let value = if f.secret && !left_as_it_was {
            Value::protected(f.value.clone())
        } else {
            Value::unprotected(xml_safe(&f.value))
        };
        values.push((key.clone(), value));
        layout.fields.push(LayoutField {
            k: key,
            l,
            m: f.multiline,
            s: (!left_as_it_was).then_some(f.in_list && !f.secret),
            other,
            ..Default::default()
        });
    }
    // A later version may also have other kinds of field that this one can't show.
    let unknown = |f: &LayoutField| {
        !f.other.is_empty()
            && f.t.is_none()
            && !e.fields.contains_key(&f.k)
            && !seen.contains(&f.k.to_lowercase())
    };
    layout.fields.extend(stored_layout(e).fields.into_iter().filter(unknown));

    e.fields.clear();
    e.set_unprotected(fields::TITLE, title);
    for (k, v) in values {
        e.set(k, v);
    }
    let mut tags: Vec<String> = Vec::new();
    for t in input.tags.iter().flat_map(|t| t.split([',', ';', '\t'])) {
        let t = xml_safe(t).trim().replace('\n', " ");
        if !t.is_empty() && !tags.iter().any(|x| x.eq_ignore_ascii_case(&t)) {
            tags.push(t);
        }
    }
    e.tags = tags;
    e.custom_data.insert(
        LAYOUT_KEY.into(),
        CustomDataItem {
            value: Some(CustomDataValue::String(
                serde_json::to_string(&layout).expect("layout is plain data"),
            )),
            last_modification_time: None,
        },
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(layout: &str) -> Entry {
        let mut db = keepass::Database::new();
        let mut root = db.root_mut();
        let mut e = root.add_entry();
        e.set_unprotected(fields::URL, "h.example");
        e.set_unprotected(fields::USERNAME, "me");
        e.custom_data.insert(
            LAYOUT_KEY.into(),
            CustomDataItem {
                value: Some(CustomDataValue::String(layout.into())),
                last_modification_time: None,
            },
        );
        e.as_ref().clone()
    }

    #[test]
    fn entries_from_version_0_1() {
        let e = entry(r#"{"kind":"sftp","fields":[{"k":"URL","l":"Site"},{"k":"UserName"}]}"#);
        assert_eq!(summary(&e, false).subtitle, "h.example");
        let d = detail(&e, false, false);
        assert_eq!(d.fields[0].label, "Host");
        assert_eq!(d.fields.iter().map(|f| f.in_list).collect::<Vec<_>>(), [true, false]);
    }

    #[test]
    fn a_deliberate_choice_is_kept() {
        let e = entry(
            r#"{"kind":"sftp","fields":[{"k":"URL","l":"Site","s":false},{"k":"UserName","s":false}]}"#,
        );
        assert_eq!(summary(&e, false).subtitle, "");
        assert_eq!(detail(&e, false, false).fields[0].label, "Site");
    }

    /// What the window sends back when an entry is saved as it was shown
    fn unchanged(e: &Entry) -> EntryInput {
        let d = detail(e, false, true);
        let fields = d.fields.into_iter().map(|f| FieldInput {
            computed: f.template.is_some(),
            value: f.template.or(f.value).unwrap(),
            key: f.key,
            label: f.label,
            secret: f.secret,
            multiline: f.multiline,
            in_list: f.in_list,
        });
        EntryInput { kind: d.kind, title: "t".into(), tags: d.tags, fields: fields.collect() }
    }

    /// Label, value and text of a combined field
    fn shown_in(e: &Entry) -> Vec<(String, Option<String>, Option<String>)> {
        let fields = detail(e, false, false).fields;
        fields.into_iter().map(|f| (f.label, f.value, f.template)).collect()
    }

    #[test]
    fn what_a_newer_version_stored_survives_an_edit() {
        let mut e = entry(
            r#"{"v":9,"kind":"x","future":{"a":[1]},"fields":[
                {"k":"URL","l":"Host","s":true,"x":"on URL"},
                {"k":"UserName","s":false,"x":"on UserName"},
                {"k":"Port","s":false,"x":"on Port"},
                {"k":"C","s":false,"t":"{Host}","x":"on C"},
                {"k":"New kind","s":false,"q":"{Host}"},
                {"k":"Gone","s":false}]}"#,
        );
        e.set_unprotected("Port", "22");
        let mut input = unchanged(&e);
        assert_eq!(input.fields.len(), 4);
        input.fields[2].label = "SSH port".into();
        input.fields[2].value = "2222".into();
        input.fields.remove(1);
        apply(&mut e, &input).unwrap();
        let Some(CustomDataValue::String(after)) = &e.custom_data[LAYOUT_KEY].value else {
            panic!()
        };
        let want = serde_json::json!({"v": 9, "kind": "x", "future": {"a": [1]}, "fields": [
            {"k": "URL", "l": "Host", "s": true, "x": "on URL"},
            {"k": "SSH port", "s": false, "x": "on Port"},
            {"k": "C", "s": false, "t": "{Host}", "x": "on C"},
            {"k": "New kind", "s": false, "q": "{Host}"}]});
        assert_eq!(serde_json::from_str::<serde_json::Value>(after).unwrap(), want);
        assert_eq!(e.get("SSH port"), Some("2222"));

        // This version can have a field with the same name.
        input.fields.push(FieldInput { key: String::new(), ..input.fields[1].clone() });
        input.fields[3].label = "New kind".into();
        apply(&mut e, &input).unwrap();
        assert_eq!(shown_in(&e).len(), 4);
        assert_eq!(layout_of(&e).fields.len(), 4);
    }

    /// Other KeePass apps write the standard fields of every entry, empty or not.
    #[test]
    fn a_combined_field_with_the_name_of_a_standard_one() {
        use fields::{NOTES, PASSWORD, URL, USERNAME};
        let same = [URL, USERNAME, PASSWORD, NOTES].map(|k| (k, k));
        // The name is what the window shows for it, in any case.
        for (combined, name) in [&same[..], &[("Username", USERNAME), ("url", URL)]].concat() {
            let mut e = entry(
                &r#"{"v":3,"kind":"x","fields":[{"k":"Host","s":false},{"k":"NAME","s":true,"t":"to {Host}"}]}"#
                    .replace("NAME", combined),
            );
            e.fields.clear();
            e.set_unprotected("Host", "h.example");
            let label = default_label(combined).to_string();
            let host = ("Host".to_string(), Some("h.example".to_string()), None);
            let made = |label: &str| {
                (label.to_string(), Some("to h.example".to_string()), Some("to {Host}".to_string()))
            };
            let before = [host.clone(), made(&label)];
            assert_eq!(shown_in(&e), before);
            for (k, _) in same {
                e.set_unprotected(k, "");
            }
            assert_eq!(shown_in(&e), before);
            assert_eq!(summary(&e, false).subtitle, "to h.example");

            e.set_unprotected(name, "typed there");
            let typed = (name != PASSWORD).then(|| "typed there".to_string());
            let both = [
                host,
                made(&format!("{label} (combined)")),
                (default_label(name).to_string(), typed, None),
            ];
            assert_eq!(shown_in(&e), both);
            let input = unchanged(&e);
            apply(&mut e, &input).unwrap();
            assert_eq!(shown_in(&e), both, "saving it here keeps both");
            assert_eq!(e.get(name), Some("typed there"));
        }
    }

    #[test]
    fn entries_from_other_apps() {
        let mut e = entry("");
        e.custom_data.clear();
        e.fields.clear();
        let ordinary = [
            "Account",
            "Keyboard",
            "Passport number",
            "Public key",
            "Shipping",
            "ssh public keyfile",
        ];
        for name in ordinary {
            e.set_unprotected(name, format!("about {name}"));
        }
        let secret = [
            "API token",
            "API keys",
            "Card PIN",
            "pin2",
            "SecretId",
            "ssh_key",
            "Passphrase",
            "Card PINs",
            "Keyfile",
            "Passport PIN",
            "Pincode",
            "Public Wi-Fi password",
        ];
        for name in secret {
            e.set_unprotected(name, format!("value of {name}"));
        }
        let before = e.clone();
        let s = summary(&e, false);
        assert_eq!(s.subtitle, "", "it could be anything");
        assert_eq!(s.text, ordinary.map(|n| format!("about {n}")), "but it can be found");
        for f in detail(&e, false, false).fields {
            assert_eq!(f.secret, secret.contains(&f.key.as_str()), "{}", f.key);
            assert_eq!(f.value.is_none(), f.secret);
        }
        let shown = detail(&e, false, true).fields;
        assert!(shown.iter().any(|f| f.value.as_deref() == Some("value of API token")));
        assert!(e == before);

        e.set_unprotected(fields::URL, "u.example");
        assert_eq!(summary(&e, false).subtitle, "u.example");
        e.set_unprotected(fields::USERNAME, "me");
        assert_eq!(summary(&e, false).subtitle, "me");

        // The form has "Secret" ticked for them. Leaving it so is not a choice yet.
        let input = unchanged(&e);
        for _ in 0..2 {
            apply(&mut e, &input).unwrap();
            for f in detail(&e, false, false).fields {
                assert_eq!(f.secret, secret.contains(&f.key.as_str()), "{}", f.key);
                assert!(!e.fields[&f.key].is_protected(), "{}", f.key);
            }
        }
        let mut input = unchanged(&e);
        for f in &mut input.fields {
            match f.key.as_str() {
                "API token" => f.secret = false,
                "Card PIN" => f.value = "1234".into(),
                "ssh_key" => f.label = "Server".into(),
                _ => {}
            }
        }
        apply(&mut e, &input).unwrap();
        let is_secret = |name: &str| {
            let fields = detail(&e, false, false).fields;
            fields.iter().any(|f| f.key == name && f.secret)
        };
        assert!(!is_secret("API token") && is_secret("Card PIN") && is_secret("Server"));
        assert!(e.fields["Card PIN"].is_protected() && e.fields["Server"].is_protected());
    }

    #[test]
    fn tags_are_trimmed() {
        let mut e = entry("{}");
        let tags = vec!["\u{1} work \u{1}, \u{0}".into(), "Work".into()];
        let input = EntryInput { kind: "x".into(), title: "t".into(), tags, fields: Vec::new() };
        apply(&mut e, &input).unwrap();
        assert_eq!(e.tags, ["work"]);
    }

    #[test]
    fn combining() {
        let mut e = entry(
            r#"{"v":3,"kind":"x","fields":[{"k":"URL","l":"Host"},{"k":"UserName","l":"User"},{"k":"Password"},{"k":"Port"},{"k":"C","t":"{Host}"}]}"#,
        );
        e.set_protected(fields::PASSWORD, "p{Host}w");
        e.set_unprotected("Port", "");
        let made = |template: &str| combine(&e, &layout_of(&e), template);
        let ok = made("ssh {User}@{ host } {} {nope} {C} {{User}} {");
        assert_eq!(ok.text, "ssh me@h.example {} {nope} {C} {me} {");
        assert!(!ok.secret && ok.missing.is_empty());
        let s = made("sshpass -p {Password} ssh {Host}");
        assert_eq!(s.text, "sshpass -p p{Host}w ssh h.example", "values aren't filled in again");
        assert!(s.secret);
        let m = made("ssh -p {Port} {Port} {Host}");
        assert_eq!((m.text.as_str(), m.missing), ("", vec!["Port".to_string()]));
        assert_eq!(made("🔑{User}🔑").text, "🔑me🔑");
    }

    #[test]
    fn older_ssh_entries_get_a_command() {
        let old = r#"{"kind":"ssh","fields":[{"k":"URL","l":"Server"},{"k":"UserName","l":"User"},{"k":"Notes","m":true}]}"#;
        let mut e = entry(old);
        e.set_unprotected(fields::NOTES, "n");
        let d = detail(&e, false, false);
        let labels: Vec<_> = d.fields.iter().map(|f| f.label.as_str()).collect();
        assert_eq!(labels, ["Server", "User", "SSH command", "Notes"]);
        assert_eq!(d.fields[2].value.as_deref(), Some("ssh me@h.example"));
        // Once saved by this version, removing the field sticks.
        let e = entry(&old.replacen('{', r#"{"v":3,"#, 1));
        assert!(detail(&e, false, false).fields.iter().all(|f| f.template.is_none()));
    }
}
