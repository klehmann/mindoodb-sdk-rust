//! Which fields the summary of a database keeps (reference: `summary/types.ts`).
use super::extract::is_below;
use crate::ids;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Changes when the same document gives other fields.
const EXTRACTION: u32 = 2;

fn is_default<T: Default + PartialEq>(v: &T) -> bool {
    *v == T::default()
}
fn yes() -> bool {
    true
}
fn is_yes(v: &bool) -> bool {
    *v
}
const MAX_VALUE_BYTES: usize = 1024;
fn max() -> usize {
    MAX_VALUE_BYTES
}
fn is_max(v: &usize) -> bool {
    *v == MAX_VALUE_BYTES
}

/// In code, or for everyone in the document `dbsetup` (`Db::set_summary_setup`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SummaryConfig {
    /// Texts, numbers, booleans, dates and lists of them, if they are at the top of the
    /// document and their names do not start with `_`.
    #[serde(default = "yes", skip_serializing_if = "is_yes")]
    pub auto_include: bool,
    /// Longer ones are only kept if `include` names them.
    #[serde(default = "max", skip_serializing_if = "is_max")]
    pub max_value_bytes: usize,
    /// Also these, whatever is in them. `address.city` for one inside of another.
    #[serde(default, skip_serializing_if = "is_default")]
    pub include: Vec<String>,
    /// Never these and what is in them.
    #[serde(default, skip_serializing_if = "is_default")]
    pub exclude: Vec<String>,
    /// Name, size, type and date of each attachment.
    #[serde(default = "yes", skip_serializing_if = "is_yes")]
    pub include_attachments: bool,
    /// Who can read a sealed document.
    #[serde(default = "yes", skip_serializing_if = "is_yes")]
    pub include_recipients: bool,
    /// Only documents whose ids have one of these; none means all.
    #[serde(default, skip_serializing_if = "is_default")]
    pub id_prefixes: Vec<String>,
    /// Fields to find and sort rows by quickly. `type` and `_lastModified` always are.
    #[serde(default, skip_serializing_if = "is_default")]
    pub indexes: Vec<Vec<String>>,
}
impl Default for SummaryConfig {
    fn default() -> Self {
        Self {
            auto_include: true,
            max_value_bytes: MAX_VALUE_BYTES,
            include: vec![],
            exclude: vec![],
            include_attachments: true,
            include_recipients: true,
            id_prefixes: vec![],
            indexes: vec![],
        }
    }
}
impl SummaryConfig {
    /// Only which documents there are, and when they changed.
    pub(crate) fn ids_only(id_prefixes: Vec<String>) -> Self {
        Self { auto_include: false, include_attachments: false, include_recipients: false, id_prefixes, ..Self::default() }
    }
    /// Anyone can write the setup document: what makes no sense in it is left out.
    /// None if it is no configuration at all.
    pub fn from_json(v: &Value) -> Option<Self> {
        let v = v.as_object()?;
        let flag = |k: &str| v.get(k).and_then(Value::as_bool).unwrap_or(true);
        let texts =
            |v: &Value| -> Option<Vec<String>> { Some(v.as_array()?.iter().filter_map(|s| s.as_str().map(String::from)).collect()) };
        let list = |k: &str| v.get(k).and_then(texts).unwrap_or_default();
        let index = |i: &Value| i.as_str().map(|s| vec![s.to_string()]).or_else(|| texts(i));
        Some(Self {
            auto_include: flag("autoInclude"),
            max_value_bytes: v.get("maxValueBytes").and_then(Value::as_f64).map_or(MAX_VALUE_BYTES, |n| n.max(0.0) as usize),
            include: list("include"),
            exclude: list("exclude"),
            include_attachments: flag("includeAttachments"),
            include_recipients: flag("includeRecipients"),
            id_prefixes: list("idPrefixes"),
            indexes: v.get("indexes").and_then(Value::as_array).map(|l| l.iter().filter_map(index).collect()).unwrap_or_default(),
        })
    }
    /// The way it is applied: every index once, those that are always there first.
    pub fn resolved(mut self) -> Self {
        self.id_prefixes = prefixes(&self.id_prefixes);
        self.id_prefixes.sort();
        let given = std::mem::take(&mut self.indexes);
        for mut i in [vec!["type".to_string()], vec!["_lastModified".into()]].into_iter().chain(given) {
            i.retain(|f| is_indexable(f));
            if !i.is_empty() && !self.indexes.contains(&i) {
                self.indexes.push(i);
            }
        }
        self
    }
    /// The same as long as documents give the same fields.
    pub fn fingerprint(&self) -> String {
        let sorted = |l: &[String]| {
            let mut l = l.to_vec();
            l.sort();
            l
        };
        json!([
            EXTRACTION,
            self.auto_include,
            self.max_value_bytes,
            sorted(&self.include),
            sorted(&self.exclude),
            self.include_attachments,
            self.include_recipients,
            prefixes(&sorted(&self.id_prefixes)),
        ])
        .to_string()
    }
    pub fn has_doc(&self, id: &str) -> bool {
        self.id_prefixes.is_empty() || self.id_prefixes.iter().any(|p| ids::has_prefix(id, p))
    }
    /// Whether all documents with these prefixes are in it. None means all documents.
    pub fn has_all(&self, wanted: &[String]) -> bool {
        self.id_prefixes.is_empty() || (!wanted.is_empty() && wanted.iter().all(|p| self.has_doc(p)))
    }
    pub(crate) fn excludes(&self, path: &str) -> bool {
        self.exclude.iter().any(|e| is_below(path, e))
    }
    /// Whether a value at this path would be in the summary, as far as names tell.
    pub fn covers(&self, path: &str) -> bool {
        if self.excludes(path) {
            return false;
        }
        let top = path.split('.').next().unwrap_or(path);
        self.include.iter().any(|i| is_below(path, i))
            || match top {
                "_attachments" => self.include_attachments,
                "_encryptFor" => self.include_recipients,
                _ => path == "_lastModified" || (self.auto_include && path == top && is_automatic(top)),
            }
    }
    /// The fields rows can be sorted by in SQL.
    pub fn sort_fields(&self) -> Vec<&str> {
        let mut out: Vec<&str> = self.indexes.iter().flatten().map(String::as_str).filter(|f| *f != "_lastModified").collect();
        out.sort();
        out.dedup();
        out
    }
}
/// Encrypted fields hold nothing one could look for.
pub(super) fn is_automatic(name: &str) -> bool {
    !name.starts_with('_') && !name.ends_with("_encrypted") && !name.ends_with("_encrypted_key")
}
/// Without underscores at the end. An empty one stands for all documents.
pub(crate) fn prefixes(given: &[String]) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    for p in given {
        let p = p.trim_end_matches('_');
        if p.is_empty() {
            return vec![];
        }
        if !out.iter().any(|o| o == p) {
            out.push(p.into());
        }
    }
    out
}
/// Whether SQL may name the field. Names come from queries and from a synced document,
/// and they become part of statements.
pub fn is_indexable(field: &str) -> bool {
    // What every JavaScript object has. The other implementation keeps out of its way.
    const OF_OBJECTS: [&str; 12] = [
        "constructor",
        "hasOwnProperty",
        "isPrototypeOf",
        "propertyIsEnumerable",
        "toLocaleString",
        "toString",
        "valueOf",
        "__proto__",
        "__defineGetter__",
        "__defineSetter__",
        "__lookupGetter__",
        "__lookupSetter__",
    ];
    !field.is_empty() && !field.contains(|c: char| ['.', '"', '\'', '\\'].contains(&c) || c < ' ') && !OF_OBJECTS.contains(&field)
}
