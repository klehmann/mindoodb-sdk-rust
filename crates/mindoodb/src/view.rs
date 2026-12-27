use crate::{Object, Value};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

/// A row of a view, for [`ViewPage::toggled`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EntryId {
    pub origin: String,
    pub id: String,
}
impl EntryId {
    pub fn new(origin: impl Into<String>, id: impl Into<String>) -> Self {
        Self { origin: origin.into(), id: id.into() }
    }
}

/// Which rows of a view: `ViewPage { all_open: true, ..Default::default() }`.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ViewPage {
    /// The categories somebody opened, or with `all_open` those they closed.
    pub toggled: HashSet<EntryId>,
    pub all_open: bool,
    /// Also open are the categories of so many levels.
    pub open_levels: usize,
    /// Only what is below this category, such as `Spain\Madrid`. No rows if there is none.
    pub category: Option<String>,
    /// Of what is directly below `category`, or at the top, only those with this value: that of a category, or of a
    /// document in the first sorted column. Texts compare without case and accents, dates are texts such as
    /// `2026-01-31T00:00:00.000Z`.
    pub key: Option<Value>,
    /// The same with all values from `from` to `to`.
    pub from: Option<Value>,
    pub to: Option<Value>,
    /// The same with all that start so.
    pub starts_with: Option<String>,
    /// Only these documents and the categories they are in, whose totals stay those of all.
    pub ids: Option<Vec<String>>,
    /// [`ViewRows::next`] of the page before.
    pub after: Option<String>,
    /// 50 if nothing else is said, 1,000 at most.
    pub count: usize,
}
impl Default for ViewPage {
    fn default() -> Self {
        Self {
            toggled: HashSet::new(),
            all_open: false,
            open_levels: 0,
            category: None,
            key: None,
            from: None,
            to: None,
            starts_with: None,
            ids: None,
            after: None,
            count: 50,
        }
    }
}

/// A category or a document.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ViewRow {
    /// The database of a document, unless the design has another name for it.
    pub origin: String,
    /// Of the document, or of the category.
    pub id: String,
    pub is_category: bool,
    pub is_open: bool,
    pub level: usize,
    /// Such as `2.1.4`
    pub place: String,
    /// Of a category. Null for documents without one.
    #[serde(default)]
    pub value: Value,
    pub values: Object,
    #[serde(default)]
    pub totals: HashMap<String, f64>,
    pub children: usize,
    pub descendants: usize,
    /// How many rows are on its level, with itself.
    pub siblings: usize,
    /// The values of the categories around it, and its own.
    pub path: Vec<Value>,
    /// From a [`ViewNavigator`](crate::ViewNavigator).
    pub is_selected: Option<bool>,
    /// From a [`MergedList`](crate::MergedList), for its `go_to_cursor`.
    pub cursor: Option<String>,
}
impl ViewRow {
    pub fn entry(&self) -> EntryId {
        EntryId::new(&self.origin, &self.id)
    }
}
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct ViewRows {
    pub rows: Vec<ViewRow>,
    /// Where the next page starts.
    pub next: Option<String>,
}
