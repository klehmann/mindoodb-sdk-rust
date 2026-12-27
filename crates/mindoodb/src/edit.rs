use crate::{Object, Value};
use serde::{Deserialize, Serialize};
use serde_json::json;

/// Where a value is: the name of a field, or `json!(["rows", 0, "name"])` for one inside of others.
#[derive(Clone, Debug, PartialEq)]
pub struct Place(pub(crate) Value);
impl From<&str> for Place {
    fn from(name: &str) -> Self {
        Self(name.into())
    }
}
impl From<&String> for Place {
    fn from(name: &String) -> Self {
        Self(name.as_str().into())
    }
}
impl From<Value> for Place {
    fn from(path: Value) -> Self {
        Self(path)
    }
}

/// A run of text, or with the kind `block` the beginning of a paragraph, heading, list item and so on, as Automerge
/// has them.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Span {
    #[serde(rename = "type")]
    pub kind: String,
    pub value: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub marks: Option<Object>,
}
impl Span {
    pub fn text(text: &str) -> Self {
        Self { kind: "text".into(), value: text.into(), marks: None }
    }
    /// `Span::text("great").mark("bold", true)`
    pub fn mark(mut self, name: &str, value: impl Into<Value>) -> Self {
        self.marks.get_or_insert_default().insert(name.into(), value.into());
        self
    }
    pub fn block(value: Value) -> Self {
        Self { kind: "block".into(), value, marks: None }
    }
}
/// A text with its formatting, for an editor.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct EditableText {
    /// Without the formatting.
    pub text: String,
    pub spans: Vec<Span>,
    pub(crate) version: String,
}

/// What [`Database::edit`](crate::Database::edit) does to a document, one step after the other. Places in texts count
/// UTF-16 units, as everywhere in MindooDB: a letter is one, an emoji mostly two.
#[derive(Default)]
pub struct Edits {
    pub(crate) steps: Vec<Value>,
    pub(crate) failed: Option<serde_json::Error>,
}
impl Edits {
    fn step(&mut self, what: &str, field: Place, more: Value) -> &mut Self {
        let mut step = json!({ "do": what, "field": field.0 });
        if let (Value::Object(step), Value::Object(more)) = (&mut step, more) {
            step.extend(more);
        }
        self.steps.push(step);
        self
    }
    /// What is no JSON is told by `Database::edit`, before anything is written.
    fn json(&mut self, value: impl Serialize) -> Value {
        serde_json::to_value(value).unwrap_or_else(|e| {
            self.failed.get_or_insert(e);
            Value::Null
        })
    }
    fn list<T: Serialize>(&mut self, values: impl IntoIterator<Item = T>) -> Value {
        values.into_iter().map(|v| self.json(v)).collect()
    }
    pub fn set(&mut self, field: impl Into<Place>, value: impl Serialize) -> &mut Self {
        let value = self.json(value);
        self.step("set", field.into(), json!({ "value": value }))
    }
    pub fn remove(&mut self, field: impl Into<Place>) -> &mut Self {
        self.step("remove", field.into(), Value::Null)
    }
    /// Counts up, or down with a negative amount. Makes the counter if there is none.
    pub fn add(&mut self, field: impl Into<Place>, amount: i64) -> &mut Self {
        self.step("add", field.into(), json!({ "amount": amount }))
    }
    /// At the end of a list. Makes the list if there is none.
    pub fn append<T: Serialize>(&mut self, field: impl Into<Place>, values: impl IntoIterator<Item = T>) -> &mut Self {
        let values = self.list(values);
        self.step("insert", field.into(), json!({ "values": values }))
    }
    pub fn insert<T: Serialize>(&mut self, field: impl Into<Place>, index: usize, values: impl IntoIterator<Item = T>) -> &mut Self {
        let values = self.list(values);
        self.step("insert", field.into(), json!({ "at": index, "values": values }))
    }
    pub fn remove_items(&mut self, field: impl Into<Place>, index: usize, count: usize) -> &mut Self {
        self.step("take", field.into(), json!({ "at": index, "count": count }))
    }
    /// The text reads like this afterwards. Only what differs is stored, so it merges with what others write.
    pub fn write(&mut self, field: impl Into<Place>, text: &str) -> &mut Self {
        self.step("write", field.into(), json!({ "text": text }))
    }
    pub fn write_spans(&mut self, field: impl Into<Place>, spans: &[Span]) -> &mut Self {
        self.step("writeSpans", field.into(), json!({ "spans": spans }))
    }
    /// For an editor that knows what was typed where.
    pub fn replace_text(&mut self, field: impl Into<Place>, index: usize, count: usize, text: &str) -> &mut Self {
        self.step("splice", field.into(), json!({ "at": index, "delete": count, "insert": text }))
    }
    /// `json!({ "bold": true })`; null takes a mark away.
    pub fn format(&mut self, field: impl Into<Place>, index: usize, count: usize, marks: Value) -> &mut Self {
        self.step("format", field.into(), json!({ "at": index, "length": count, "marks": marks }))
    }
}
