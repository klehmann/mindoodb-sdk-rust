use crate::{Database, Result, Timestamp, Value};
use mindoodb_core::app::App;
use serde::Deserialize;
use std::sync::Arc;

/// Changes that stay on this device until somebody has looked at them. Its databases show the live documents with
/// those changes, and work like any other one.
///
/// ```no_run
/// # fn f(team: &mindoodb::Tenant, id: &str) -> mindoodb::Result<()> {
/// # use mindoodb::json;
/// let draft = team.create_draft(Some("New prices"))?;
/// draft.database("products").update(id, &json!({ "price": 12 }))?;
/// for db in draft.changes(None)? { println!("{} {}", db.name, db.changed); }
/// draft.commit()?;      // or discard()
/// # Ok(()) }
/// ```
#[derive(Clone)]
pub struct Draft {
    pub(crate) core: Arc<App>,
    pub(crate) info: Info,
}
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Info {
    pub id: String,
    pub label: Option<String>,
    pub created_at: i64,
}
#[derive(Deserialize)]
struct Committed {
    finished: bool,
}
impl Draft {
    pub fn id(&self) -> &str {
        &self.info.id
    }
    pub fn label(&self) -> Option<&str> {
        self.info.label.as_deref()
    }
    pub fn created(&self) -> Timestamp {
        Timestamp(self.info.created_at)
    }
    pub fn database(&self, name: &str) -> Database {
        Database::new(self.core.clone(), format!("draft:{}/{name}", self.info.id))
    }
    /// What it changed, by database, or only in this one.
    pub fn changes(&self, database: Option<&str>) -> Result<Vec<DraftChanges>> {
        Ok(serde_json::from_str(&self.core.draft_changes(&self.info.id, database)?)?)
    }
    /// The fields of a document that differ from the live one.
    pub fn difference(&self, database: &str, document: &str) -> Result<DraftDifference> {
        Ok(serde_json::from_str(&self.core.draft_diff(&self.info.id, database, document)?)?)
    }
    fn move_in(&self, database: Option<&str>, documents: Option<&[&str]>) -> Result<bool> {
        Ok(serde_json::from_str::<Committed>(&self.core.commit_draft(&self.info.id, database, documents)?)?.finished)
    }
    /// Moves all changes into the live databases, and ends the draft. The next sync sends them.
    pub fn commit(&self) -> Result<()> {
        self.move_in(None, None).map(|_| ())
    }
    /// Only those of a database. Returns whether nothing is left, and with that the draft has ended.
    pub fn commit_database(&self, database: &str) -> Result<bool> {
        self.move_in(Some(database), None)
    }
    /// Only those of some documents.
    pub fn commit_documents(&self, database: &str, documents: &[&str]) -> Result<bool> {
        self.move_in(Some(database), Some(documents))
    }
    /// Drops all changes, and ends the draft.
    pub fn discard(&self) -> Result<()> {
        Ok(self.core.discard_draft(&self.info.id, None, None::<&[&str]>)?)
    }
    pub fn discard_database(&self, database: &str) -> Result<()> {
        Ok(self.core.discard_draft(&self.info.id, Some(database), None::<&[&str]>)?)
    }
    pub fn discard_documents(&self, database: &str, documents: &[&str]) -> Result<()> {
        Ok(self.core.discard_draft(&self.info.id, Some(database), Some(documents))?)
    }
}
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct DraftDocument {
    #[serde(rename = "docId")]
    pub id: String,
    /// `created`, `changed` or `deleted`.
    pub kind: String,
}
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct DraftChanges {
    #[serde(rename = "dbId")]
    pub name: String,
    pub docs: Vec<DraftDocument>,
    pub created: usize,
    pub changed: usize,
    pub deleted: usize,
}
/// None where there is no such field.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct DraftField {
    pub field: String,
    pub before: Option<Value>,
    pub after: Option<Value>,
}
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct DraftDifference {
    /// `created`, `changed`, `deleted` or `unchanged`.
    pub kind: String,
    pub fields: Vec<DraftField>,
}
