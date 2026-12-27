//! Goes through a view step by step and remembers where it is, what is open and what is
//! selected. One call of the bindings, with JSON, stands for all methods of `view::Navigator` and
//! `view::Merged`.
use super::show::{open_view, row, Row};
use super::App;
use crate::lock::Mutex;
use crate::tenant::Tenant;
use crate::view::{Entry, EntryId, Marks, Merged, Navigator, Read, View, VIEW};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::{Arc, Weak};

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
struct Options {
    /// Only what is below this category. As long as there is none, there is nothing.
    category: Option<Category>,
    /// Then the next one around it that is there, or everything.
    nearest: bool,
    /// Rows say more about what is below them, and which key a document has.
    detail: bool,
    /// Without the others.
    only: Option<Only>,
    /// Only these documents and the categories they are in.
    ids: Option<Vec<String>>,
    /// The documents of these categories as one sorted list. A path has a value for each level.
    merge: Option<Vec<Vec<Value>>>,
}
#[derive(Deserialize)]
#[serde(untagged)]
enum Category {
    /// Such as `Spain\\Madrid`.
    Text(String),
    Path(Vec<Value>),
}
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase")]
enum Only {
    Categories,
    Documents,
}
/// A row somebody got.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Of {
    origin: String,
    path: Vec<Value>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Marked {
    all: bool,
    others: Vec<EntryId>,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "camelCase", rename_all_fields = "camelCase")]
enum Op {
    /// Tells how many documents are different now.
    Update,
    // These answer with the row it is at afterwards, or null if there is none: then it stays.
    First,
    Last,
    Next,
    Prev,
    NextSibling,
    PrevSibling,
    Parent,
    FirstChild,
    LastChild,
    NextSelected,
    PrevSelected,
    GoTo {
        place: String,
    },
    /// In a merged list: to the document of a cursor, or the next one if it is gone.
    GoToCursor {
        cursor: String,
    },
    // One row or null, and it stays where it is.
    Current,
    At {
        place: String,
    },
    FindCategory {
        path: Vec<Value>,
    },
    /// What all rows together are.
    Root,
    // Rows.
    Read {
        count: usize,
        #[serde(default)]
        backwards: bool,
        #[serde(default)]
        selected_only: bool,
        #[serde(default)]
        with_current: bool,
    },
    Children {
        of: Option<Of>,
    },
    ChildrenBetween {
        of: Option<Of>,
        categories: bool,
        /// Null is an open end.
        from: Option<Value>,
        to: Option<Value>,
    },
    ChildrenStarting {
        of: Option<Of>,
        categories: bool,
        text: String,
    },
    /// Everywhere a document is.
    Places {
        document: EntryId,
    },
    /// In a merged list: `{ "rows", "next" }`
    Page {
        #[serde(default)]
        backwards: bool,
        after: Option<String>,
        count: usize,
    },
    /// In a merged list: its categories.
    Roots,
    // Ids.
    Sorted {
        documents: Vec<EntryId>,
    },
    DocIds {
        origin: String,
    },
    Origins,
    /// In a merged list. `at_most` is quick but has documents of several categories several times.
    Count {
        #[serde(default)]
        at_most: bool,
    },
    // Marks.
    Select {
        entries: Vec<EntryId>,
        on: bool,
        #[serde(default)]
        with_categories: bool,
    },
    SelectAll {
        on: bool,
    },
    Selection,
    SetSelection {
        marks: Marked,
    },
    Expand {
        entries: Vec<EntryId>,
        on: bool,
    },
    ExpandAll {
        on: bool,
    },
    ExpandToLevel {
        level: usize,
    },
    Expansion,
    SetExpansion {
        marks: Marked,
    },
}

/// The bindings keep it for as long as somebody looks at the view.
pub struct Walk {
    /// It does not keep the tenant open.
    tenant: Weak<Tenant>,
    db: String,
    design: String,
    options: Options,
    state: Mutex<State>,
}
struct State {
    nav: Navigator,
    /// What is above the rows. None: the category is not there.
    base: Option<Vec<Value>>,
    merged: Option<Merged>,
    allowed: Arc<Mutex<HashSet<EntryId>>>,
    origins: Vec<String>,
    root: Arc<Entry>,
    detail: bool,
}

impl App {
    /// See `Op` for what it understands. `options` is `{}` or has `category`, `only`, `ids` or
    /// `merge`.
    pub fn walk(&self, db: &str, design: &str, options: &str) -> Result<Walk> {
        let options: Options = serde_json::from_str(options).context("the options are not valid")?;
        let state = open_view(&self.tenant, db, design, |view, _| State::new(view, &options, Arc::default()))?;
        Ok(Walk { tenant: Arc::downgrade(&self.tenant), db: db.into(), design: design.into(), options, state: Mutex::new(state) })
    }
}
impl State {
    fn new(view: &View, options: &Options, allowed: Arc<Mutex<HashSet<EntryId>>>) -> Result<Self> {
        let mut nav = view.nav();
        if let Some(ids) = &options.ids {
            let ids: Vec<_> = view.origins().iter().flat_map(|o| ids.iter().map(|id| EntryId::new(o, id))).collect();
            *allowed.lock().unwrap() = nav.only(&ids)?.iter().map(|e| e.entry_id()).collect();
        }
        let mut base = Some(vec![]);
        if let Some(c) = &options.category {
            let mut found = match c {
                Category::Text(t) => nav.find_category(t)?,
                Category::Path(p) => nav.find_category_at(p)?,
            };
            if let (None, true, Category::Text(t)) = (&found, options.nearest, c) {
                let around = t.rmatch_indices('\\').map(|(at, _)| &t[..at]);
                for t in around {
                    found = nav.find_category(t)?;
                    if found.is_some() {
                        break;
                    }
                }
            }
            if found.is_some() || !options.nearest {
                base = found.as_ref().map(|e| e.path.clone());
            }
            nav = found.map_or_else(|| view.nav(), |e| view.nav().from_entry(&e));
        }
        nav = match options.only {
            None => nav,
            Some(Only::Categories) => nav.categories_only(),
            Some(Only::Documents) => nav.documents_only(),
        };
        let mut merged = options.merge.as_ref().map(|paths| view.merged(paths.clone()));
        if options.ids.is_some() {
            let check = |allowed: Arc<Mutex<HashSet<EntryId>>>| move |e: &Entry| allowed.lock().unwrap().contains(&e.entry_id());
            nav = nav.with_check(check(allowed.clone()));
            merged = merged.map(|m| m.with_check(check(allowed.clone())));
        }
        let origins = view.origins().into_iter().map(Into::into).collect();
        Ok(Self { nav, base, merged, allowed, origins, root: view.root()?, detail: options.detail })
    }
    /// After an update of the view. It stays where it is.
    fn follow(&mut self, view: &View, options: &Options) -> Result<()> {
        let mut new = Self::new(view, options, self.allowed.clone())?;
        if self.nav.is_of(view) && self.base == new.base {
            self.root = new.root;
            return Ok(());
        }
        // The rows were made again, or the category is there now.
        new.nav.take_marks(&mut self.nav);
        if let Some(at) = self.nav.place_below_top().filter(|_| self.base == new.base) {
            new.nav.go_to(&at)?;
        }
        if let (Some(new), Some(at)) = (&mut new.merged, self.merged.as_ref().and_then(Merged::current)) {
            new.go_to_cursor(at.cursor())?;
        }
        *self = new;
        Ok(())
    }
    fn row<'e>(&self, e: &'e Entry) -> Row<'e> {
        let mut r = row(e, self.nav.is_expanded(e));
        r.is_selected = Some(self.nav.is_selected(&e.entry_id()));
        if self.detail {
            r.child_categories = Some(e.counts.child_categories as usize);
            r.descendant_categories = Some(e.counts.descendant_categories as usize);
            r.key_id = e.key_id.as_deref();
        }
        r.cursor = self.merged.as_ref().map(|_| e.cursor());
        r
    }
    fn one(&self, e: Option<Arc<Entry>>) -> Result<Value> {
        Ok(serde_json::to_value(e.as_deref().map(|e| self.row(e)))?)
    }
    fn rows(&self, all: &[Arc<Entry>]) -> Result<Value> {
        Ok(serde_json::to_value(all.iter().map(|e| self.row(e)).collect::<Vec<_>>())?)
    }
    /// None at the top. Fails for a document, which has nothing below it.
    fn below(&mut self, of: Option<Of>) -> Result<Option<Below>> {
        let (Some(of), Some(base)) = (of, &self.base) else { return Ok(self.base.is_some().then_some(None)) };
        let Some(path) = of.path.strip_prefix(base.as_slice()).filter(|_| of.origin == VIEW) else { return Ok(None) };
        if path.is_empty() {
            return Ok(Some(None));
        }
        Ok(self.nav.find_category_at(path)?.map(Some))
    }
}
/// The top, or a category.
type Below = Option<Arc<Entry>>;

impl Walk {
    pub fn ask(&self, request: &str) -> Result<String> {
        let op: Op = serde_json::from_str(request).context("the request is not valid")?;
        let tenant = self.tenant.upgrade().context("the tenant is closed")?;
        let mut state = self.state.lock().unwrap();
        if let Op::Update = op {
            let stats = open_view(&tenant, &self.db, &self.design, |view, stats| {
                state.follow(view, &self.options)?;
                Ok(stats)
            })?;
            return Ok(json!({ "added": stats.added, "removed": stats.removed }).to_string());
        }
        let done = if state.merged.is_some() { state.in_list(op) } else { state.in_view(op) };
        done.map(|v| v.to_string())
    }
}
impl State {
    fn in_view(&mut self, op: Op) -> Result<Value> {
        let nothing = self.base.is_none();
        let moved = match op {
            Op::First | Op::Last | Op::Next | Op::Prev | Op::NextSibling | Op::PrevSibling if nothing => false,
            Op::Parent | Op::FirstChild | Op::LastChild | Op::NextSelected | Op::PrevSelected | Op::GoTo { .. } if nothing => false,
            Op::First => self.nav.first()?,
            Op::Last => self.nav.last()?,
            Op::Next => self.nav.or_stay(Navigator::next)?,
            Op::Prev => self.nav.prev()?,
            Op::NextSibling => self.nav.next_sibling()?,
            Op::PrevSibling => self.nav.prev_sibling()?,
            Op::Parent => self.nav.parent()?,
            Op::FirstChild => self.nav.first_child()?,
            Op::LastChild => self.nav.last_child()?,
            Op::NextSelected => self.nav.or_stay(Navigator::next_selected)?,
            Op::PrevSelected => self.nav.or_stay(Navigator::prev_selected)?,
            Op::GoTo { place } => match self.nav.below_top(&place)? {
                Some(place) => self.nav.or_stay(|nav| nav.go_to(&place))?,
                None => false,
            },
            op => return self.look(op),
        };
        let e = if moved { self.nav.current()? } else { None };
        self.one(e)
    }
    fn look(&mut self, op: Op) -> Result<Value> {
        let nothing = self.base.is_none();
        Ok(match op {
            Op::Current | Op::At { .. } | Op::FindCategory { .. } if nothing => Value::Null,
            Op::Read { .. } if nothing => json!([]),
            Op::Current => {
                let e = self.nav.current()?;
                self.one(e)?
            }
            Op::At { place } => {
                let e = match self.nav.below_top(&place)? {
                    Some(place) => self.nav.at(&place)?,
                    None => None,
                };
                self.one(e)?
            }
            Op::FindCategory { path } => {
                let e = self.nav.find_category_at(&path)?;
                self.one(e)?
            }
            Op::Root => self.one(Some(self.root.clone()))?,
            Op::Read { count, backwards, selected_only, with_current } => {
                let (count, mut rows) = (count.min(MOST), vec![]);
                self.nav.or_stay(|nav| {
                    rows = nav.read(Read { count, backwards, selected_only, with_current })?;
                    Ok(rows.len() == count)
                })?;
                // At the end it is at the last row that there was.
                if let Some(last) = rows.last().filter(|_| rows.len() < count) {
                    if let Some(at) = self.nav.below_top(&last.place())? {
                        self.nav.go_to(&at)?;
                    }
                }
                self.rows(&rows)?
            }
            Op::Children { of } => {
                let rows = self.below(of)?.map_or(Ok(vec![]), |of| self.nav.children(of.as_deref()))?;
                self.rows(&rows)?
            }
            Op::ChildrenBetween { of, categories, from, to } => {
                let of = self.below(of)?;
                let rows = of.map_or(Ok(vec![]), |of| self.nav.children_within(of.as_deref(), categories, from.as_ref(), to.as_ref()))?;
                self.rows(&rows)?
            }
            Op::ChildrenStarting { of, categories, text } => {
                let of = self.below(of)?;
                let rows = of.map_or(Ok(vec![]), |of| self.nav.children_starting(of.as_deref(), categories, &text))?;
                self.rows(&rows)?
            }
            Op::Places { document } => {
                let rows = self.nav.places(&document)?;
                self.rows(&rows)?
            }
            Op::Sorted { documents } => serde_json::to_value(self.nav.sorted(&documents)?)?,
            Op::DocIds { origin } => self.nav.doc_ids(&origin)?.into(),
            Op::Origins => self.origins.clone().into(),
            Op::Select { entries, on, with_categories } => {
                for id in &entries {
                    match (on, with_categories) {
                        (true, true) => self.nav.select_with_categories(id),
                        (true, false) => self.nav.select(id),
                        (false, _) => self.nav.deselect(id),
                    }
                }
                Value::Null
            }
            Op::SelectAll { on } => {
                self.nav.set_selection(Marks { all: on, ..Marks::default() });
                Value::Null
            }
            Op::Selection => marked(self.nav.selection()?)?,
            Op::SetSelection { marks } => {
                self.nav.set_selection(marks.into());
                Value::Null
            }
            Op::Expand { entries, on } => {
                entries.iter().for_each(|id| if on { self.nav.expand(id) } else { self.nav.collapse(id) });
                Value::Null
            }
            Op::ExpandAll { on } => {
                self.nav.set_expansion(Marks { all: on, ..Marks::default() });
                Value::Null
            }
            Op::ExpandToLevel { level } => {
                self.nav.expand_to_level(level);
                Value::Null
            }
            Op::Expansion => marked(self.nav.expansion())?,
            Op::SetExpansion { marks } => {
                self.nav.set_expansion(marks.into());
                Value::Null
            }
            _ => bail!("only a merged list can do this"),
        })
    }
    fn in_list(&mut self, op: Op) -> Result<Value> {
        let list = self.merged.as_mut().expect("a merged list");
        let moved = match op {
            Op::First => list.first()?,
            Op::Last => list.last()?,
            Op::Next => list.next()?,
            Op::Prev => list.prev()?,
            Op::GoTo { place } => list.go_to(&place)?,
            Op::GoToCursor { cursor } => list.go_to_cursor(&cursor)?,
            Op::Current => list.current().is_some(),
            Op::At { place } => {
                let e = list.at(&place)?;
                return self.one(e);
            }
            Op::Roots => {
                let rows = list.roots()?;
                return self.rows(&rows);
            }
            Op::Count { at_most } => return Ok(if at_most { list.count_at_most()? } else { list.count()? }.into()),
            Op::Page { backwards, after, count } => {
                let page = list.page(!backwards, after.as_deref(), count.min(MOST))?;
                return Ok(json!({ "rows": self.rows(&page.entries)?, "next": page.next }));
            }
            Op::Select { .. } | Op::SelectAll { .. } | Op::Selection | Op::SetSelection { .. } | Op::Origins => return self.look(op),
            _ => bail!("a merged list cannot do this"),
        };
        let e = if moved { list.current().cloned() } else { None };
        self.one(e)
    }
}
/// Rows at once.
const MOST: usize = 1000;

fn marked(m: &Marks) -> Result<Value> {
    let mut others: Vec<_> = m.others.iter().cloned().collect();
    others.sort();
    Ok(serde_json::to_value(Marked { all: m.all, others })?)
}
impl From<Marked> for Marks {
    fn from(m: Marked) -> Self {
        Self { all: m.all, others: m.others.into_iter().collect() }
    }
}
