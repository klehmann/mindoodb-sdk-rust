//! Views: documents of one or more databases below categories, sorted and with totals
//! (reference: `src/core/indexing/virtualviews`, `docs/virtualview.md`). A view follows
//! its databases and reads only what changed. The rows are in SQLite, so even a large
//! view needs little memory for those who look at a page.
//!
//! ```ignore
//! let mut view = View::of([Column::category("city"), Column::sorted("name", Order::Ascending)]).from(&db).build()?;
//! view.update()?;
//! let mut nav = view.nav();
//! nav.expand_all();
//! for entry in nav.forward() { .. }
//! ```
mod column;
mod entry;
mod index;
mod merged;
mod nav;
mod rows;
mod source;
mod stored;

pub use column::{Column, Content, Order, TotalMode, ValueFn};
pub(crate) use entry::split;
pub use entry::{Entry, EntryId, VIEW};
pub use index::{Added, Change, Stats, Views};
pub use merged::{Merged, Page};
pub use nav::{Entries, Marks, Navigator, Read};
pub use source::{DataSource, ViewSource, Which};

use crate::db::Db;
use crate::filing::Filing;
use crate::fulltext::TextSearch;
use crate::query::fail;
use crate::summary::{Position, SummaryConfig, UpdateOptions};
use crate::watch::Watch;
use anyhow::{bail, ensure, Result};
use index::Index;
use rows::Layout;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use source::{Common, Source, State};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

/// How a view is made. `build` checks it.
#[derive(Clone)]
pub struct ViewBuilder<'a> {
    columns: Vec<Column>,
    categories_first: bool,
    sources: Vec<ViewSource<'a>>,
    filing: Vec<(String, Filing<'a>)>,
    stored: Option<Stored>,
    summary_only: bool,
}
#[derive(Clone)]
struct Stored {
    views: Views,
    id: String,
    version: String,
    copy: Option<String>,
}
impl<'a> ViewBuilder<'a> {
    /// In a category, other categories come before documents.
    pub fn categories_first(self) -> Self {
        Self { categories_first: true, ..self }
    }
    pub fn from(mut self, source: impl Into<ViewSource<'a>>) -> Self {
        self.sources.push(source.into());
        self
    }
    /// Expressions can ask for the folders of a document by this name. The database of
    /// the folders may be another one than those of the documents.
    pub fn with_filing(mut self, name: &str, filing: Filing<'a>) -> Self {
        self.filing.push((name.into(), filing));
        self
    }
    /// Keeps the rows for the next time. If the view is made in another way then, or
    /// `version` is another one, it starts again; code in columns and filters does
    /// not show that it changed.
    pub fn stored(self, views: &Views, id: &str, version: &str) -> Self {
        Self { stored: Some(Stored { views: views.clone(), id: id.into(), version: version.into(), copy: None }), ..self }
    }
    /// The stored view as a draft shows it. It begins with the rows of the live one, so
    /// only what the draft changed is read.
    pub fn for_draft(mut self, draft: &str) -> Self {
        if let Some(s) = &mut self.stored {
            s.copy = Some(s.id.clone());
            s.id = Views::draft_id(&s.id, draft);
        }
        self
    }
    /// Fails if a source cannot be answered from its summary, in place of reading
    /// documents (reference: `queryView`).
    pub fn summary_only(self) -> Self {
        Self { summary_only: true, ..self }
    }
    pub fn build(self) -> Result<View<'a>> {
        let mut sources = vec![];
        for s in self.sources {
            let s = Source::new(s)?;
            if sources.iter().any(|o: &Source| o.origin == s.origin) {
                let origin = &s.origin;
                if self.summary_only {
                    return fail(format!(
                        "Duplicate view source origin \"{origin}\" — pass distinct 'origin' values when combining the same database twice."
                    ));
                }
                bail!("Data provider with origin '{origin}' already added");
            }
            sources.push(s);
        }
        let mut names = BTreeSet::new();
        for (name, _) in &self.filing {
            ensure!(!name.is_empty(), "withFilingStore: name must be a non-empty string.");
            ensure!(names.insert(name.clone()), "Filing store \"{name}\" is already registered on this view.");
        }
        let expressions = self.columns.iter().filter_map(|c| match &c.content {
            Content::Expr(e) => Some(e),
            _ => None,
        });
        for name in expressions.chain(sources.iter().filter_map(|s| s.filter.as_ref())).flat_map(|e| e.needs().filing) {
            ensure!(
                names.contains(&name),
                "The view uses folders(\"{name}\") / inFolder(\"{name}\"), but no filing store \"{name}\" was registered — \
                 add .withFilingStore(\"{name}\", {{ db, store }})."
            );
        }
        check_scores(&sources, &self.columns)?;
        if self.summary_only {
            ensure_summary(&sources, &self.columns)?;
        }
        let collation = sources.first().map(|s| s.db.tenant().collation()).unwrap_or_default();
        let layout = Layout::new(&self.columns, self.categories_first, collation)?;
        let index = match &self.stored {
            None => Index::open(&own_views(&sources)?, "view", layout)?,
            Some(s) => Index::open(&s.views, &s.id, layout)?,
        };
        let version = self.stored.as_ref().map_or("", |s| &s.version);
        let design: Vec<Value> = sources.iter().map(|s| json!([s.origin, s.db.tenant().id(), s.db.id(), s.design()])).collect();
        let made = json!([version, self.columns, self.categories_first, collation.name(), design]).to_string();
        let made = crate::crypto::sha256_hex(made.as_bytes());
        let mut state = read_state(&index)?;
        if let Some(from) = self.stored.as_ref().and_then(|s| s.copy.as_ref()).filter(|_| state.made != made) {
            index.clear()?;
            index.copy_from(from)?;
            state = read_state(&index)?;
        }
        if state.made != made {
            index.clear()?;
            state = ViewState { made, ..ViewState::default() };
            index.set_state(&serde_json::to_string(&state)?)?;
        }
        Ok(View {
            columns: self.columns,
            categories_first: self.categories_first,
            losses: index.views.losses()?,
            index: Arc::new(index),
            sources,
            filing: self.filing,
            summary_only: self.summary_only,
            state,
            watch: None,
        })
    }
}
/// For one that is not stored. Beside the first database that may be on disk.
fn own_views(sources: &[Source]) -> Result<Views> {
    // What must not touch the disk must not be in a view there, either.
    let dirs: Option<Vec<_>> = sources.iter().map(|s| s.db.loose_dir()).collect();
    Views::loose(dirs.and_then(|d| d.into_iter().next()).as_deref())
}
fn read_state(index: &Index) -> Result<ViewState> {
    let state = index.state()?;
    Ok(serde_json::from_str(&state).unwrap_or_default())
}
fn check_scores(sources: &[Source], columns: &[Column]) -> Result<()> {
    match sources.iter().find_map(|s| Some((s, s.missing_score(columns)?))) {
        Some((s, field)) => fail(format!(
            "Expression references \"{field}\", but source \"{}\" has no 'text' clause — \
             text scores only exist for full-text pre-filtered views.",
            s.origin
        )),
        None => Ok(()),
    }
}
fn ensure_summary(sources: &[Source], columns: &[Column]) -> Result<()> {
    if sources.is_empty() {
        return fail("An ephemeral view needs at least one source database.");
    }
    for s in sources {
        let c = s.db.summary()?.current_config()?;
        if let Some(why) = s.data_source(columns, &c).reasons.first() {
            return fail(format!("View source \"{}\" cannot be answered from its summary: {why}.", s.origin));
        }
    }
    Ok(())
}

/// Kept with the rows.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct ViewState {
    /// How the view was made.
    made: String,
    sources: BTreeMap<String, State>,
    filing: BTreeMap<String, Position>,
}

pub struct View<'a> {
    columns: Vec<Column>,
    categories_first: bool,
    index: Arc<Index>,
    /// See `Views::losses`.
    losses: u64,
    sources: Vec<Source<'a>>,
    filing: Vec<(String, Filing<'a>)>,
    summary_only: bool,
    state: ViewState,
    watch: Option<Watch>,
}
impl<'a> View<'a> {
    pub fn of(columns: impl Into<Vec<Column>>) -> ViewBuilder<'a> {
        ViewBuilder { columns: columns.into(), categories_first: false, sources: vec![], filing: vec![], stored: None, summary_only: false }
    }
    pub fn columns(&self) -> &[Column] {
        &self.columns
    }

    // ---- filling

    pub fn update(&mut self) -> Result<Stats> {
        Ok(self.update_with(&UpdateOptions::default())?.0)
    }
    /// Returns what changed, and whether the view is complete now. If `progress` stopped
    /// it, the next update goes on from there.
    pub fn update_with(&mut self, o: &UpdateOptions) -> Result<(Stats, bool)> {
        self.follow(None, o)
    }
    /// Only from one of the sources.
    pub fn update_origin(&mut self, origin: &str) -> Result<Stats> {
        Ok(self.follow(Some(origin), &UpdateOptions::default())?.0)
    }
    fn follow(&mut self, only: Option<&str>, o: &UpdateOptions) -> Result<(Stats, bool)> {
        self.is_lost()?;
        let done = self.run(only, o);
        if done.is_err() && self.is_lost()? {
            return self.run(only, o);
        }
        done
    }
    /// Whether the rows were lost since the last time. Then it begins again.
    fn is_lost(&mut self) -> Result<bool> {
        let losses = self.index.views.losses()?;
        let lost = std::mem::replace(&mut self.losses, losses) != losses;
        if lost {
            self.clear()?;
        }
        Ok(lost)
    }
    fn run(&mut self, only: Option<&str>, o: &UpdateOptions) -> Result<(Stats, bool)> {
        for (name, f) in &self.filing {
            f.update()?;
            let changed = f.changed_since(self.state.filing.get(name))?;
            for s in &self.sources {
                self.state.sources.entry(s.origin.clone()).or_default().refile(&changed, &s.db.origin());
            }
            self.state.filing.extend(f.position().map(|p| (name.clone(), p)));
        }
        let mut stats = Stats::default();
        for s in self.sources.iter_mut().filter(|s| only.is_none_or(|o| o == s.origin)) {
            let mut state = self.state.sources.remove(&s.origin).unwrap_or_default();
            let (rest, origin) = (&self.state, s.origin.clone());
            let save = |state: &State| {
                let mut all = rest.clone();
                all.sources.insert(origin.clone(), state.clone());
                serde_json::to_string(&all).expect("a state")
            };
            let common = Common { index: &self.index, columns: &self.columns, filing: &self.filing };
            let done = s.update(&common, &mut state, o, &mut stats, &save);
            self.state.sources.insert(origin, state);
            if !done? {
                return Ok((stats, false));
            }
        }
        Ok((stats, true))
    }
    /// Puts documents into the view, or takes them out, that no database is followed for.
    pub fn apply(&mut self, change: &Change) -> Result<Stats> {
        self.index.apply(change, None)
    }
    /// Waits until something changes, brings the view up to date and tells how much is
    /// different. None if nothing is for so long.
    pub fn next(&mut self, timeout: Duration) -> Result<Option<Stats>> {
        if self.watch.is_none() {
            self.watch_with(Watch::new());
        }
        let until = crate::now_ms().saturating_add(i64::try_from(timeout.as_millis()).unwrap_or(i64::MAX));
        while let Some(w) = &self.watch {
            let left = until.saturating_sub(crate::now_ms()).max(0);
            if !w.wait(Duration::from_millis(left as u64)) {
                break;
            }
            let stats = self.update()?;
            if stats != Stats::default() {
                return Ok(Some(stats));
            }
        }
        Ok(None)
    }
    /// With a watch that can also wake someone. See `Watch::with_waker`.
    pub fn watch_with(&mut self, watch: Watch) {
        self.sources.iter().for_each(|s| watch.add(&s.db));
        self.filing.iter().for_each(|(_, f)| watch.add(f.db()));
        self.watch = Some(watch);
    }
    /// The same documents in other columns. Navigators go on with the old ones.
    pub fn resort(&mut self, columns: impl Into<Vec<Column>>) -> Result<()> {
        let columns = columns.into();
        check_scores(&self.sources, &columns)?;
        if self.summary_only {
            ensure_summary(&self.sources, &columns)?;
        }
        let layout = Layout::new(&columns, self.categories_first, self.index.layout.collation)?;
        self.index = Arc::new(Index::open(&own_views(&self.sources)?, "view", layout)?);
        self.losses = self.index.views.losses()?;
        self.columns = columns;
        self.state = ViewState::default();
        self.update().map(|_| ())
    }
    /// Only documents with these words from now on, in all sources. None: all documents.
    /// Navigators go on with the old ones.
    pub fn search(&mut self, text: Option<TextSearch>) -> Result<()> {
        let old: Vec<_> = self.sources.iter_mut().map(|s| std::mem::replace(&mut s.text, text.clone())).collect();
        let done = self.resort(self.columns.clone());
        if done.is_err() {
            self.sources.iter_mut().zip(old).for_each(|(s, text)| s.text = text);
        }
        done
    }
    /// Takes documents out that are encrypted with this key. Returns how many there were.
    pub fn remove_key(&mut self, origin: &str, key_id: &str) -> Result<usize> {
        let mut c = Change::of(origin);
        let all = self.index.doc_keys(origin)?;
        c.removed = all.into_iter().filter(|(_, key)| key.as_deref() == Some(key_id)).map(|(id, _)| id).collect();
        Ok(self.index.apply(&c, None)?.removed)
    }
    /// Takes everything out. The next update starts again.
    pub fn clear(&mut self) -> Result<()> {
        self.state = ViewState { made: std::mem::take(&mut self.state.made), ..ViewState::default() };
        self.index.clear()?;
        self.index.set_state(&serde_json::to_string(&self.state)?)
    }

    // ---- reading

    pub fn nav(&self) -> Navigator {
        Navigator::new(self.index.clone())
    }
    /// The documents of several categories as one sorted list. Each path has one value
    /// for each category on the way.
    pub fn merged(&self, paths: Vec<Vec<Value>>) -> Merged {
        Merged::new(self.nav(), paths)
    }
    /// What all documents are below: its counts and totals are those of the view.
    pub fn root(&self) -> Result<Arc<Entry>> {
        self.nav().root_entry()
    }
    /// Everywhere a document is.
    pub fn entries_of(&self, id: &EntryId) -> Result<Vec<Arc<Entry>>> {
        self.nav().places(id)
    }
    /// The documents of an origin, by id.
    pub fn doc_ids(&self, origin: &str) -> Result<Vec<String>> {
        Ok(self.index.doc_keys(origin)?.into_iter().map(|(id, _)| id).collect())
    }
    pub fn origins(&self) -> Vec<&str> {
        self.sources.iter().map(|s| s.origin.as_str()).collect()
    }
    /// None for an origin that is not in the view.
    pub fn data_source(&self, origin: &str) -> Result<Option<DataSource>> {
        let Some(s) = self.sources.iter().find(|s| s.origin == origin) else { return Ok(None) };
        let c: SummaryConfig = s.db.summary()?.config()?;
        Ok(Some(s.data_source(&self.columns, &c)))
    }
    /// How often rows were read so far, to see that a page does not cost more than it must.
    #[doc(hidden)]
    pub fn reads(&self) -> usize {
        self.index.reads.load(std::sync::atomic::Ordering::Relaxed)
    }
}
impl<'a> Db<'a> {
    /// A view of this database that is not kept (reference: `queryView`).
    pub fn view(&self, columns: impl Into<Vec<Column>>) -> Result<View<'a>> {
        let mut v = View::of(columns).from(self).summary_only().build()?;
        v.update()?;
        Ok(v)
    }
}
