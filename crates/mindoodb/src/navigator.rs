use crate::{EntryId, Error, Result, Value, ViewRow, ViewRows};
use mindoodb_core::app::Walk;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashSet;

/// What is open or selected: all rows, or none, but for these exceptions.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RowMarks {
    pub all: bool,
    pub others: HashSet<EntryId>,
}
impl RowMarks {
    pub fn has(&self, entry: &EntryId) -> bool {
        self.all != self.others.contains(entry)
    }
}
/// How many documents are different after an update.
#[derive(Clone, Copy, Debug, PartialEq, Deserialize)]
pub struct ViewUpdate {
    pub added: usize,
    pub removed: usize,
}
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Only {
    Categories,
    Documents,
}
/// What a navigator sees; all of the view if nothing is said.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Navigate {
    /// Only what is below it, such as `Spain\Madrid`; it may also come later.
    pub category: Option<String>,
    pub only: Option<Only>,
    /// Only these documents and the categories they are in.
    pub ids: Option<Vec<String>>,
}
/// Which of the rows directly below a category.
#[derive(Clone, Debug, PartialEq)]
pub enum Children {
    /// Those with this value.
    Key(Value),
    /// From one value to another, with both. None is an open end.
    Between(Option<Value>, Option<Value>),
    /// Texts that start so.
    Starting(String),
}

fn answer<T: DeserializeOwned>(walk: &Walk, request: Value) -> Result<T> {
    Ok(serde_json::from_str(&walk.ask(&request.to_string())?)?)
}
fn step(walk: &Walk, op: &str) -> Result<Option<ViewRow>> {
    answer(walk, json!({ "op": op }))
}
fn tell(walk: &Walk, request: Value) -> Result<()> {
    walk.ask(&request.to_string())?;
    Ok(())
}
fn below(row: Option<&ViewRow>) -> Value {
    row.map_or(Value::Null, |r| json!({ "origin": r.origin, "path": r.path }))
}
macro_rules! steps {
    ($($(#[$doc:meta])* $name:ident = $op:literal),* $(,)?) => {
        $($(#[$doc])* pub fn $name(&self) -> Result<Option<ViewRow>> { step(&self.0, $op) })*
    };
}

/// Goes through a view step by step, up and down, and remembers where it is, which categories are open and what is
/// selected. Make one with [`Database::navigate`](crate::Database::navigate).
///
/// Steps go to rows that are open, as somebody sees them on the screen. They return the row it is at then, or None if
/// there is none: in that case it stays where it was.
pub struct ViewNavigator(pub(crate) Walk);
impl ViewNavigator {
    /// Brings the rows up to date. Until then everything stays as it was, unless somebody else looks at the same view. It
    /// stays at its row, also if others came before it.
    pub fn update(&self) -> Result<ViewUpdate> {
        answer(&self.0, json!({ "op": "update" }))
    }

    // ---- steps

    steps! {
        /// The row it is at. None at the beginning, before the first step.
        current = "current",
        first = "first",
        last = "last",
        next = "next",
        previous = "prev",
        /// On the same level, also if the category is open.
        next_sibling = "nextSibling",
        previous_sibling = "prevSibling",
        parent = "parent",
        /// Also if the category is closed.
        first_child = "firstChild",
        last_child = "lastChild",
        next_selected = "nextSelected",
        previous_selected = "prevSelected",
    }
    /// To a [`ViewRow::place`] such as `2.1.4`, also below closed categories.
    pub fn go_to(&self, place: &str) -> Result<Option<ViewRow>> {
        answer(&self.0, json!({ "op": "goTo", "place": place }))
    }

    // ---- rows, without going there

    pub fn row_at(&self, place: &str) -> Result<Option<ViewRow>> {
        answer(&self.0, json!({ "op": "at", "place": place }))
    }
    /// By the values on the way to it, such as `&["Spain", "Madrid"]`, or `&[2026, 1]`.
    pub fn category(&self, path: &[impl Serialize]) -> Result<Option<ViewRow>> {
        answer(&self.0, json!({ "op": "findCategory", "path": serde_json::to_value(path)? }))
    }
    /// What all rows together are: its `totals` and `descendants` are those of the view.
    pub fn root(&self) -> Result<ViewRow> {
        answer(&self.0, json!({ "op": "root" }))
    }
    /// What is directly below a category, or at the top, whether it is open or not. All at once: for very many use
    /// [`read`](Self::read).
    pub fn children(&self, of: Option<&ViewRow>) -> Result<Vec<ViewRow>> {
        answer(&self.0, json!({ "op": "children", "of": below(of) }))
    }
    /// Some of the categories directly below one, or at the top.
    pub fn categories(&self, of: Option<&ViewRow>, which: &Children) -> Result<Vec<ViewRow>> {
        self.some(of, true, which)
    }
    /// The same for documents, by the first sorted column.
    pub fn documents(&self, of: Option<&ViewRow>, which: &Children) -> Result<Vec<ViewRow>> {
        self.some(of, false, which)
    }
    fn some(&self, of: Option<&ViewRow>, categories: bool, which: &Children) -> Result<Vec<ViewRow>> {
        let (of, between) = (below(of), "childrenBetween");
        answer(
            &self.0,
            match which {
                Children::Key(k) if k.is_null() => return Err(Error::new("null is no key")),
                Children::Key(k) => json!({ "op": between, "of": of, "categories": categories, "from": k, "to": k }),
                Children::Between(from, to) => json!({ "op": between, "of": of, "categories": categories, "from": from, "to": to }),
                Children::Starting(text) => json!({ "op": "childrenStarting", "of": of, "categories": categories, "text": text }),
            },
        )
    }
    /// Everywhere a document is in the view.
    pub fn rows_of(&self, document: &EntryId) -> Result<Vec<ViewRow>> {
        answer(&self.0, json!({ "op": "places", "document": document }))
    }

    // ---- many rows

    /// Goes on by so many rows, 1,000 at most, and returns them. Fewer: that was the end.
    pub fn read(&self, count: usize) -> Result<Vec<ViewRow>> {
        self.page(count, false, false, false)
    }
    pub fn read_backwards(&self, count: usize) -> Result<Vec<ViewRow>> {
        self.page(count, true, false, false)
    }
    fn page(&self, count: usize, backwards: bool, selected_only: bool, with_current: bool) -> Result<Vec<ViewRow>> {
        answer(
            &self.0,
            json!({ "op": "read", "count": count, "backwards": backwards, "selectedOnly": selected_only, "withCurrent": with_current }),
        )
    }
    /// All open rows from the first one down. It moves along, a page ahead.
    pub fn rows(&self) -> impl Iterator<Item = Result<ViewRow>> + '_ {
        self.all(false, false)
    }
    /// From the last one up.
    pub fn rows_backwards(&self) -> impl Iterator<Item = Result<ViewRow>> + '_ {
        self.all(true, false)
    }
    /// Only those that are selected.
    pub fn selected_rows(&self) -> impl Iterator<Item = Result<ViewRow>> + '_ {
        self.all(false, true)
    }
    fn all(&self, backwards: bool, selected_only: bool) -> impl Iterator<Item = Result<ViewRow>> + '_ {
        const PAGE: usize = 200;
        let (mut is_first, mut is_over) = (true, false);
        let pages = std::iter::from_fn(move || {
            if is_over {
                return None;
            }
            let page = (|| {
                if is_first && if backwards { self.last() } else { self.first() }?.is_none() {
                    return Ok(vec![]);
                }
                self.page(PAGE, backwards, selected_only, is_first)
            })();
            is_first = false;
            is_over = page.as_ref().map_or(true, |p: &Vec<_>| p.len() < PAGE);
            Some(page)
        });
        pages.flat_map(|page| match page {
            Ok(rows) => rows.into_iter().map(Ok).collect(),
            Err(e) => vec![Err(e)],
        })
    }

    // ---- ids

    /// These documents in the order of the view, each once. Those that are not in it are left out.
    pub fn sorted(&self, documents: &[EntryId]) -> Result<Vec<EntryId>> {
        answer(&self.0, json!({ "op": "sorted", "documents": documents }))
    }
    /// Of all documents that the view has from there.
    pub fn document_ids(&self, origin: &str) -> Result<Vec<String>> {
        answer(&self.0, json!({ "op": "docIds", "origin": origin }))
    }
    pub fn origins(&self) -> Result<Vec<String>> {
        answer(&self.0, json!({ "op": "origins" }))
    }

    // ---- open categories

    pub fn expand(&self, entries: &[EntryId]) -> Result<()> {
        tell(&self.0, json!({ "op": "expand", "entries": entries, "on": true }))
    }
    pub fn collapse(&self, entries: &[EntryId]) -> Result<()> {
        tell(&self.0, json!({ "op": "expand", "entries": entries, "on": false }))
    }
    pub fn expand_all(&self) -> Result<()> {
        tell(&self.0, json!({ "op": "expandAll", "on": true }))
    }
    pub fn collapse_all(&self) -> Result<()> {
        tell(&self.0, json!({ "op": "expandAll", "on": false }))
    }
    /// So many levels are open, whatever else is closed. 0 is none.
    pub fn expand_levels(&self, levels: usize) -> Result<()> {
        tell(&self.0, json!({ "op": "expandToLevel", "level": levels }))
    }
    pub fn expansion(&self) -> Result<RowMarks> {
        answer(&self.0, json!({ "op": "expansion" }))
    }
    pub fn set_expansion(&self, marks: &RowMarks) -> Result<()> {
        tell(&self.0, json!({ "op": "setExpansion", "marks": marks }))
    }

    // ---- selected rows

    pub fn select(&self, entries: &[EntryId]) -> Result<()> {
        tell(&self.0, json!({ "op": "select", "entries": entries, "on": true }))
    }
    /// Also the categories the documents are in.
    pub fn select_with_categories(&self, entries: &[EntryId]) -> Result<()> {
        tell(&self.0, json!({ "op": "select", "entries": entries, "on": true, "withCategories": true }))
    }
    pub fn deselect(&self, entries: &[EntryId]) -> Result<()> {
        tell(&self.0, json!({ "op": "select", "entries": entries, "on": false }))
    }
    pub fn select_all(&self) -> Result<()> {
        tell(&self.0, json!({ "op": "selectAll", "on": true }))
    }
    pub fn deselect_all(&self) -> Result<()> {
        tell(&self.0, json!({ "op": "selectAll", "on": false }))
    }
    pub fn selection(&self) -> Result<RowMarks> {
        answer(&self.0, json!({ "op": "selection" }))
    }
    pub fn set_selection(&self, marks: &RowMarks) -> Result<()> {
        tell(&self.0, json!({ "op": "setSelection", "marks": marks }))
    }
}

/// The documents of several categories of a view as one sorted list. A document that is in more than one comes once.
/// Make one with [`Database::merge`](crate::Database::merge).
pub struct MergedList(pub(crate) Walk);
impl MergedList {
    pub fn update(&self) -> Result<ViewUpdate> {
        answer(&self.0, json!({ "op": "update" }))
    }
    steps! { current = "current", first = "first", last = "last", next = "next", previous = "prev" }
    /// To a place of the view, if it is in one of the categories.
    pub fn go_to(&self, place: &str) -> Result<Option<ViewRow>> {
        answer(&self.0, json!({ "op": "goTo", "place": place }))
    }
    /// To the [`ViewRow::cursor`] of a row, or the next one if that is gone.
    pub fn go_to_cursor(&self, cursor: &str) -> Result<Option<ViewRow>> {
        answer(&self.0, json!({ "op": "goToCursor", "cursor": cursor }))
    }
    pub fn row_at(&self, place: &str) -> Result<Option<ViewRow>> {
        answer(&self.0, json!({ "op": "at", "place": place }))
    }
    /// A page, wherever the list is. `after` is [`ViewRows::next`] of the one before.
    pub fn page(&self, after: Option<&str>, count: usize) -> Result<ViewRows> {
        answer(&self.0, json!({ "op": "page", "after": after, "count": count }))
    }
    pub fn page_backwards(&self, after: Option<&str>, count: usize) -> Result<ViewRows> {
        answer(&self.0, json!({ "op": "page", "after": after, "count": count, "backwards": true }))
    }
    /// The categories that are there.
    pub fn categories(&self) -> Result<Vec<ViewRow>> {
        answer(&self.0, json!({ "op": "roots" }))
    }
    /// Has to go through the list.
    pub fn count(&self) -> Result<usize> {
        answer(&self.0, json!({ "op": "count" }))
    }
    /// Quick, but counts documents that are in several categories several times.
    pub fn count_at_most(&self) -> Result<usize> {
        answer(&self.0, json!({ "op": "count", "atMost": true }))
    }
}
