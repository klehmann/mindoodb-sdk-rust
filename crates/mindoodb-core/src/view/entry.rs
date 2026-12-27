//! A line of a view (reference: `ViewEntry.ts`).
use super::rows::as_number;
use crate::expr::{to_text, Counts};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// The origin of categories.
pub const VIEW: &str = "virtualview";

/// Names a document or a category within a view.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct EntryId {
    pub origin: String,
    pub id: String,
}
impl EntryId {
    pub fn new(origin: &str, id: &str) -> Self {
        Self { origin: origin.into(), id: id.into() }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub origin: String,
    /// Of the document. A category keeps its id as long as it is in the view.
    pub id: String,
    pub is_category: bool,
    /// How many categories are around it.
    pub level: usize,
    /// One number for each level, from 1. Shown as `2.1.4`.
    pub position: Vec<usize>,
    /// The values of the categories around it, and its own.
    pub path: Vec<Value>,
    /// Of a category.
    pub value: Value,
    /// By column. A category has its own value and the totals.
    pub values: Map<String, Value>,
    /// Sums of all documents below, by the name of the column.
    pub totals: BTreeMap<String, f64>,
    pub counts: Counts,
    pub key_id: Option<String>,
    pub(crate) key: String,
    pub(crate) sort: String,
    /// Not in the view any more.
    pub(crate) gone: bool,
}
impl Entry {
    pub fn entry_id(&self) -> EntryId {
        EntryId::new(&self.origin, &self.id)
    }
    pub fn is_document(&self) -> bool {
        !self.is_category
    }
    /// Among the entries next to it, from 1.
    pub fn index(&self) -> usize {
        self.position.last().copied().unwrap_or(0)
    }
    pub fn place(&self) -> String {
        join(&self.position)
    }
    /// None on the first level.
    pub fn parent_place(&self) -> Option<String> {
        let (_, parents) = self.position.split_last()?;
        (!parents.is_empty()).then(|| join(parents))
    }
    pub fn text(&self, column: &str) -> Option<String> {
        self.values.get(column).filter(|v| !v.is_null()).map(|v| to_text(Some(v)).into_owned())
    }
    pub fn number(&self, column: &str) -> Option<f64> {
        as_number(self.values.get(column))
    }
    /// One value counts as a list.
    pub fn texts(&self, column: &str) -> Option<Vec<String>> {
        match self.values.get(column).filter(|v| !v.is_null())? {
            Value::Array(l) => Some(l.iter().map(|v| to_text(Some(v)).into_owned()).collect()),
            v => Some(vec![to_text(Some(v)).into_owned()]),
        }
    }
    /// The sum of a column, whatever case its name is in.
    pub fn total(&self, column: &str) -> Option<f64> {
        let name = column.to_lowercase();
        self.totals.iter().find(|(k, _)| k.to_lowercase() == name).map(|(_, v)| *v)
    }
    pub fn children(&self) -> usize {
        (self.counts.child_categories + self.counts.child_documents) as usize
    }
    pub fn descendants(&self) -> usize {
        (self.counts.descendant_categories + self.counts.descendant_documents) as usize
    }
    /// Where a merged list goes on after this document.
    pub fn cursor(&self) -> &str {
        &self.sort
    }
}
pub(crate) fn join(position: &[usize]) -> String {
    position.iter().map(usize::to_string).collect::<Vec<_>>().join(".")
}
/// None unless there are only numbers.
pub(crate) fn split(place: &str) -> Option<Vec<usize>> {
    place.split('.').map(|p| p.parse().ok()).collect()
}
