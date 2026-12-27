//! What is searched (reference: `indexing/fulltext/types.ts`, `extraction/types.ts`).
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

/// Raise it when the index of the same documents becomes another one.
const FORMAT: u32 = 1;
pub const MAX_FIELD_BYTES: usize = 256 * 1024;

fn is_default<T: Default + PartialEq>(v: &T) -> bool {
    *v == T::default()
}
fn no_language() -> String {
    "und".into()
}
fn is_no_language(l: &str) -> bool {
    l == "und"
}
fn max() -> usize {
    MAX_FIELD_BYTES
}
fn is_max(n: &usize) -> bool {
    *n == MAX_FIELD_BYTES
}

/// In code, or for everyone in the document `dbsetup` (`Db::set_text_setup`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TextConfig {
    #[serde(default, skip_serializing_if = "is_default")]
    pub enabled: bool,
    /// Only these fields; `meta.abstract` for one inside of another. `htmlBody|textBody`
    /// is the first of them that has text. None means all at the top of a document whose
    /// names do not start with `_`.
    #[serde(default, skip_serializing_if = "is_default")]
    pub include: Vec<String>,
    /// Fields that may be HTML. Only the text someone sees is searched.
    #[serde(default, skip_serializing_if = "is_default")]
    pub html: Vec<String>,
    /// Fields with a vector each, for `Near` in a query. Without words, `enabled` is not needed.
    #[serde(default, skip_serializing_if = "is_default")]
    pub vectors: Vec<String>,
    /// Reads files with the extractors of this device. Text that is stored with a file
    /// is always searched.
    #[serde(default, skip_serializing_if = "is_default")]
    pub attachments: bool,
    /// The other implementation finds words by it.
    #[serde(default = "no_language", skip_serializing_if = "is_no_language")]
    pub language: String,
    /// Of each field, and of all files of a document together. In UTF-16 units; 0: all.
    #[serde(default = "max", skip_serializing_if = "is_max")]
    pub max_field_bytes: usize,
    /// No index is kept for a database with more documents. 0: always.
    #[serde(default, skip_serializing_if = "is_default")]
    pub max_memory_documents: usize,
}
impl Default for TextConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            include: vec![],
            html: vec![],
            vectors: vec![],
            attachments: false,
            language: no_language(),
            max_field_bytes: MAX_FIELD_BYTES,
            max_memory_documents: 0,
        }
    }
}
fn texts(v: &Map<String, Value>, key: &str, max: usize) -> Vec<String> {
    let all = v.get(key).and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str);
    all.filter(|s| s.encode_utf16().count() <= max).map(String::from).collect()
}
fn flag(v: &Map<String, Value>, key: &str) -> bool {
    v.get(key).and_then(Value::as_bool).unwrap_or(false)
}
impl TextConfig {
    pub fn on() -> Self {
        Self { enabled: true, ..Self::default() }
    }
    pub fn including(self, fields: &[&str]) -> Self {
        Self { include: fields.iter().map(|f| f.to_string()).collect(), ..self }
    }
    pub fn html(self, fields: &[&str]) -> Self {
        Self { html: fields.iter().map(|f| f.to_string()).collect(), ..self }
    }
    pub fn vectors(self, fields: &[&str]) -> Self {
        Self { vectors: fields.iter().map(|f| f.to_string()).collect(), ..self }
    }
    pub(super) fn wants_any(&self) -> bool {
        self.enabled || !self.vectors.is_empty()
    }
    /// Anyone can write the setup document: what makes no sense in it is left out.
    /// None if it is no configuration at all.
    pub fn from_json(v: &Value) -> Option<Self> {
        let v = v.as_object()?;
        let number = |k: &str| v.get(k).and_then(Value::as_f64).map(|n| n.max(0.0) as usize);
        let language = v.get("language").and_then(Value::as_str).filter(|l| !l.is_empty() && l.len() <= 35);
        Some(Self {
            enabled: flag(v, "enabled"),
            include: texts(v, "include", usize::MAX),
            html: texts(v, "html", usize::MAX),
            vectors: texts(v, "vectors", usize::MAX),
            attachments: flag(v, "attachments"),
            language: language.map_or_else(no_language, String::from),
            max_field_bytes: number("maxFieldBytes").unwrap_or(MAX_FIELD_BYTES),
            max_memory_documents: number("maxMemoryDocuments").unwrap_or(0),
        })
    }
    /// The same as long as documents give the same index.
    pub fn fingerprint(&self) -> String {
        let sorted = |l: &[String]| {
            let mut l = l.to_vec();
            l.sort();
            l
        };
        let mut print = json!({
            "format": FORMAT,
            "enabled": self.enabled,
            "include": sorted(&self.include),
            "html": sorted(&self.html),
            "attachments": self.attachments,
            "language": self.language,
            "max": self.max_field_bytes,
        });
        if !self.vectors.is_empty() {
            print["vectors"] = json!(sorted(&self.vectors));
        }
        print.to_string()
    }
}

/// How apps read text from files, for instance from pictures. Not used here: whoever
/// does it stores the result with `Editor::set_extracted_text`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtractionConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "is_default")]
    pub languages: Vec<String>,
    /// Only files of these types. One that ends with `/` stands for all that begin so.
    #[serde(default, skip_serializing_if = "is_default")]
    pub mime_types: Vec<String>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub max_chars_per_attachment: Option<u64>,
}
impl ExtractionConfig {
    /// See `TextConfig::from_json`.
    pub fn from_json(v: &Value) -> Option<Self> {
        let v = v.as_object()?;
        let some = |k: &str, max: usize| {
            let mut l = texts(v, k, max);
            l.retain(|s| !s.is_empty());
            l
        };
        Some(Self {
            enabled: flag(v, "enabled"),
            languages: some("languages", 35),
            mime_types: some("mimeTypes", 255),
            max_chars_per_attachment: v.get("maxCharsPerAttachment").and_then(Value::as_f64).filter(|n| *n > 0.0).map(|n| n as u64),
        })
    }
}
