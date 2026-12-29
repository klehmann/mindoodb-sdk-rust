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
/// draft.commit(None, None)?;      // or discard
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
    /// Moves the changes into the live databases: all of them, those of a database, or those of some of its documents. The
    /// next sync sends them. Returns whether nothing is left, and with that the draft has ended.
    pub fn commit(&self, database: Option<&str>, documents: Option<&[&str]>) -> Result<bool> {
        Ok(serde_json::from_str::<Committed>(&self.core.commit_draft(&self.info.id, database, documents)?)?.finished)
    }
    /// Drops the changes, also only some. Without a database the draft ends.
    pub fn discard(&self, database: Option<&str>, documents: Option<&[&str]>) -> Result<()> {
        Ok(self.core.discard_draft(&self.info.id, database, documents)?)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DraftKind {
    Created,
    Changed,
    Deleted,
    Unchanged,
}
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct DraftDocument {
    #[serde(rename = "docId")]
    pub id: String,
    pub kind: DraftKind,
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
    pub kind: DraftKind,
    pub fields: Vec<DraftField>,
}
