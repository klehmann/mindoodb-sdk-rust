//! Changes inside of documents: single values, counters, lists and texts.
use super::directory::Writing;
use super::App;
use crate::db::{Changed, Db};
use crate::edit::{
    self, DocumentUpdate, Draft, IncrementAt, JsonPatch, ListDelete, ListInsert, MarkAt, Path, RichSpan, RichTextPatch, Seg, SetAt,
    TextSpliceAt, UnsetAt,
};
use crate::files::{Extraction, ExtractionStatus};
use crate::Identity;
use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::io::Read;

/// `"title"` or `["rows", 0, "name"]`
#[derive(Deserialize)]
#[serde(untagged)]
enum Field {
    Name(String),
    Path(Path),
}
impl From<Field> for Path {
    fn from(f: Field) -> Self {
        match f {
            Field::Name(s) => Path(vec![Seg::Key(s)]),
            Field::Path(p) => p,
        }
    }
}

/// One step of a change. Positions in texts count UTF-16 units, those behind the end
/// mean the end.
#[derive(Deserialize)]
#[serde(tag = "do", rename_all = "camelCase", rename_all_fields = "camelCase", deny_unknown_fields)]
enum Step {
    Set {
        field: Field,
        value: Value,
    },
    Remove {
        field: Field,
    },
    /// To a counter.
    Add {
        field: Field,
        amount: Value,
    },
    /// Into a list, which it makes if there is none. Without `at` behind the end.
    Insert {
        field: Field,
        at: Option<usize>,
        values: Vec<Value>,
    },
    /// Out of a list.
    Take {
        field: Field,
        at: usize,
        count: usize,
    },
    /// Makes a text read like this and touches only what differs.
    Write {
        field: Field,
        text: String,
    },
    /// The same with formatting.
    WriteSpans {
        field: Field,
        spans: Vec<RichSpan>,
    },
    Splice {
        field: Field,
        at: usize,
        delete: usize,
        insert: String,
    },
    Format {
        field: Field,
        at: usize,
        length: usize,
        marks: Map<String, Value>,
    },
}
impl Step {
    fn run(self, d: &mut Draft) -> Result<()> {
        let mut p = JsonPatch::default();
        match self {
            Self::Set { field, value } => p.set.push(SetAt { path: field.into(), value }),
            Self::Remove { field } => p.unset.push(UnsetAt { path: field.into() }),
            Self::Add { field, amount } => p.counter_increment.push(IncrementAt { path: field.into(), delta: amount }),
            Self::Insert { field, at, values } => {
                p.list_insert.push(ListInsert { path: field.into(), index: at.unwrap_or(usize::MAX), values });
            }
            Self::Take { field, at, count } => p.list_delete.push(ListDelete { path: field.into(), index: at, delete_count: count }),
            Self::Write { field, text } => {
                let path = field.into();
                // Makes what leads to it.
                d.apply(&JsonPatch { text_splice: vec![splice(&path, 0, 0, String::new())], ..Default::default() }.into())?;
                return d.update_text(path, &text);
            }
            Self::WriteSpans { field, spans } => {
                return d.apply(&RichTextPatch { path: field.into(), spans: Some(spans), ..Default::default() }.into());
            }
            Self::Splice { field, at, delete, insert } => p.text_splice.push(splice(&field.into(), at, delete, insert)),
            Self::Format { field, at, length, marks } => p.text_mark.push(MarkAt { path: field.into(), index: at, length, marks }),
        }
        d.apply(&DocumentUpdate::from(p))
    }
}
fn splice(path: &Path, index: usize, delete_count: usize, insert: String) -> TextSpliceAt {
    TextSpliceAt { path: path.clone(), index, delete_count, insert: Some(insert) }
}

/// What to do with the files of a document. `size` bytes of what comes with the change belong to it.
#[derive(Deserialize)]
#[serde(tag = "do", rename_all = "camelCase", rename_all_fields = "camelCase", deny_unknown_fields)]
enum FileStep {
    Add { id: String, name: String, mime_type: String, size: u64, key_id: Option<String> },
    Append { id: String, size: u64 },
    Remove { id: String },
    Text { id: String, result: Extracted },
}
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Extracted {
    text: Option<String>,
    status: Option<ExtractionStatus>,
    engine: Option<String>,
    extracted_at: Option<i64>,
}
impl FileStep {
    fn run(self, d: &mut Draft, data: &mut impl Read) -> Result<()> {
        match self {
            Self::Add { id, name, mime_type, size, key_id } => {
                let file = d.add_attachment_as(id, &name, &mime_type, data.take(size), key_id.as_deref())?;
                ensure!(file.size == size, "the content of {name} is not complete");
                Ok(())
            }
            Self::Append { id, size } => d.append_to_attachment(&id, data.take(size)),
            Self::Remove { id } => d.remove_attachment(&id),
            Self::Text { id, result: r } => {
                d.set_extracted_text(&id, Extraction { text: r.text, status: r.status, engine: r.engine, at: r.extracted_at })
            }
        }
    }
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Whole {
    #[serde(default)]
    steps: Vec<Step>,
    #[serde(default)]
    files: Vec<FileStep>,
}

/// Steps for many documents, by id. Every document is one change.
pub(super) fn change_by_steps(db: &Db, who: &Identity, changes: Value) -> Result<Changed> {
    let changes: Vec<(String, Vec<Step>)> = serde_json::from_value(changes).context("the steps are not valid")?;
    let (ids, mut steps): (Vec<String>, Vec<Vec<Step>>) = changes.into_iter().unzip();
    let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
    db.change_all_with(who, &ids, usize::MAX, |i, d| std::mem::take(&mut steps[i]).into_iter().try_for_each(|s| s.run(d)))
}

impl App {
    /// Fields and files as one change: all or nothing. `data` has the content of the files, one after
    /// the other. `how`: see `Writing`.
    pub fn write_doc(&self, db: &str, id: &str, change: &str, how: &str, mut data: impl Read) -> Result<()> {
        let change: Whole = serde_json::from_str(change).context("the change is not valid")?;
        let how: Writing = serde_json::from_str(how).context("the options are not valid")?;
        let (db, who) = (how.to(self.db(db)?)?, how.signer(&self.tenant)?);
        db.edit_with(who.as_ref().unwrap_or(&self.tenant.who), &mut db.get(id)?, |d| {
            change.steps.into_iter().try_for_each(|s| s.run(d))?;
            change.files.into_iter().try_for_each(|f| f.run(d, &mut data))
        })
    }
    /// Several steps, one after the other, as one change: all or nothing. `since` is the
    /// `version` of a text that somebody had on the screen. The steps are then made to the
    /// document as it was, and merged with what others did meanwhile.
    pub fn edit_doc(&self, db: &str, id: &str, steps: &str, since: Option<&str>) -> Result<()> {
        let steps: Vec<Step> = serde_json::from_str(steps).context("the steps are not valid")?;
        if steps.is_empty() {
            return Ok(());
        }
        let since = since.map(|s| edit::heads(&s.split(',').map(String::from).collect::<Vec<_>>())).transpose()?;
        let db = self.db(db)?;
        db.edit_since(&mut db.get(id)?, since.as_deref(), |d| steps.into_iter().try_for_each(|s| s.run(d)))
    }
    /// A text for an editor: `{ "text": .., "spans": [..], "version": .. }`. None if there is
    /// no such document; a field that is missing reads as an empty text.
    pub fn text(&self, db: &str, id: &str, field: &str) -> Result<Option<String>> {
        let field: Path = serde_json::from_str::<Field>(field).context("the field is not valid")?.into();
        let Some(mut doc) = self.db(db)?.find(id)? else { return Ok(None) };
        let version = doc.heads().join(",");
        let is_empty = doc.get(&field)?.is_none_or(|v| v.is_null());
        let spans = if is_empty { vec![] } else { doc.spans(&field)? };
        let text = if is_empty { Value::from("") } else { doc.get(&field)?.unwrap_or_default() };
        Ok(Some(json!({ "text": text, "spans": spans, "version": version }).to_string()))
    }
}
