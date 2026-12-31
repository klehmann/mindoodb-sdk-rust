//! What an app shows: categorized views, search, earlier states of documents and files.
use super::App;
use crate::db::Db;
use crate::edit::DocumentUpdate;
use crate::filing::FilingOptions;
use crate::fulltext::{TextConfig, TextSearch};
use crate::history::Event;
use crate::query::{Aggregate, Filter};
use crate::summary::SummaryConfig;
use crate::tenant::Tenant;
use crate::view::{split, Column, Entry, EntryId, Marks, Navigator, Read, Stats, View, ViewSource};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// As `MindooQueryViewDefinition` of the TypeScript variant, and which databases it shows.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Design {
    columns: Vec<Column>,
    // For each source without its own.
    filter: Option<Value>,
    text: Option<Value>,
    id_prefix: Option<Value>,
    categorization_style: Option<String>,
    #[serde(default)]
    sources: Vec<Source>,
    /// Folders that `folders` and `inFolder` in expressions ask for by `name`.
    #[serde(default)]
    filing: Vec<Folders>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Folders {
    name: String,
    store: String,
    db: String,
    /// As in `Source`.
    tenant: Option<String>,
    decryption_key_id: Option<String>,
}
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Source {
    db: String,
    /// The id of another tenant that is open in this process.
    tenant: Option<String>,
    origin: Option<String>,
    filter: Option<Value>,
    text: Option<Value>,
    id_prefix: Option<Value>,
}

/// Which rows of a view.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
struct Page {
    /// Categories that are open, or with `allOpen` those that are closed.
    toggled: Vec<EntryId>,
    all_open: bool,
    /// Also open: categories up to this level.
    open_levels: usize,
    /// Only what is below this category, such as `Spain\\Madrid`. Nothing if there is none.
    category: Option<String>,
    /// Of the categories and documents directly below `category`, or at the top, only those with
    /// this value: that of a category, or of a document in the first sorted column. What is
    /// below them comes, too, if they are open.
    key: Option<Value>,
    /// The same with every value from this one ..
    from: Option<Value>,
    /// .. to this one, or one that starts with it.
    to: Option<Value>,
    starts_with: Option<String>,
    /// Only these documents, and the categories they are in.
    ids: Option<Vec<String>>,
    /// The `place` of the row before the first one.
    after: Option<String>,
    count: usize,
}
impl Default for Page {
    fn default() -> Self {
        Self {
            toggled: vec![],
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
const NOTHING: &str = r#"{"rows":[],"next":null}"#;
impl Page {
    fn show(self, view: &View) -> Result<String> {
        let count = self.count.clamp(1, 1000);
        let Some((mut rows, nav)) = self.read(view, count + 1)? else { return Ok(NOTHING.into()) };
        let more = rows.len() > count;
        rows.truncate(count);
        let next = rows.last().filter(|_| more).map(|e| e.place());
        let shown: Vec<_> = rows.iter().map(|e| row(e, nav.is_expanded(e))).collect();
        Ok(json!({ "rows": shown, "next": next }).to_string())
    }
    /// So many rows, and who knows which of them are open. None if there is no such category.
    fn read(self, view: &View, count: usize) -> Result<Option<(Vec<Arc<Entry>>, Navigator)>> {
        let mut nav = view.nav();
        let mut base = vec![];
        if let Some(c) = &self.category {
            let Some(e) = nav.find_category(c)? else { return Ok(None) };
            nav = view.nav().from_entry(&e);
            base = e.position.clone();
        }
        nav.expand_to_level(self.open_levels);
        nav.set_expansion(Marks { all: self.all_open, others: self.toggled.into_iter().collect() });

        let given = [self.key.is_some(), self.from.is_some() || self.to.is_some(), self.starts_with.is_some()];
        ensure!(given.iter().filter(|g| **g).count() < 2, "only one of key, from and to, or startsWith");
        let (from, to) = match (self.key, self.starts_with) {
            (Some(key), _) => (Some(key.clone()), Some(key)),
            (_, Some(s)) => (Some(s.clone().into()), Some(format!("{s}\u{ffff}").into())),
            _ => (self.from, self.to),
        };
        let ranges = nav.between(from.as_ref(), to.as_ref())?;
        let depth = base.len();
        let after = match &self.after {
            None => None,
            // A place of another page is behind nothing here.
            Some(a) => match split(a).filter(|a| a.len() > depth && a.starts_with(&base)) {
                None => return Ok(Some((vec![], nav))),
                a => a,
            },
        };

        if let Some(ids) = self.ids {
            let ids: Vec<_> = view.origins().iter().flat_map(|o| ids.iter().map(|id| EntryId::new(o, id))).collect();
            let mut open = BTreeSet::from([base.clone()]);
            let mut rows = vec![];
            for e in nav.only(&ids)? {
                let Some(at) = e.position.get(depth).filter(|_| e.position.starts_with(&base)) else { continue };
                if !ranges.iter().any(|r| r.contains(at)) || !open.contains(&e.position[..e.position.len() - 1]) {
                    continue;
                }
                if e.is_category && nav.is_expanded(&e) {
                    open.insert(e.position.clone());
                }
                if after.as_ref().is_none_or(|a| e.position > *a) {
                    rows.push(e);
                    if rows.len() == count {
                        break;
                    }
                }
            }
            return Ok(Some((rows, nav)));
        }

        let mut rows = vec![];
        for r in ranges.into_iter().filter(|r| !r.is_empty()) {
            let below = after.as_ref().filter(|a| a[depth] >= r.start);
            if below.is_some_and(|a| a[depth] >= r.end) {
                continue;
            }
            let start = below.map_or_else(|| vec![r.start], |a| a[depth..].to_vec());
            let start: Vec<_> = start.iter().map(usize::to_string).collect();
            // The rows changed since: from the beginning.
            if !nav.go_to(&start.join("."))? {
                break;
            }
            let read = Read { with_current: below.is_none(), ..Read::next(count - rows.len()) };
            rows.extend(nav.read(read)?.into_iter().take_while(|e| r.contains(&e.position[depth])));
            if rows.len() == count {
                break;
            }
        }
        Ok(Some((rows, nav)))
    }
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Row<'e> {
    origin: &'e str,
    id: &'e str,
    is_category: bool,
    is_open: bool,
    level: usize,
    place: String,
    #[serde(skip_serializing_if = "Value::is_null")]
    value: &'e Value,
    values: &'e Map<String, Value>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    totals: &'e BTreeMap<String, f64>,
    children: usize,
    descendants: usize,
    siblings: u64,
    /// The values of the categories around it, and its own.
    path: &'e [Value],
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_selected: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<&'e str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub child_categories: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub descendant_categories: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<&'e str>,
}

/// A change of a document.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Change {
    /// For `doc_after` and `restore_doc`.
    id: String,
    kind: String,
    at: i64,
    /// Empty if nobody here knows the device.
    by: String,
    deleted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    attribution: Option<crate::attribution::Attribution>,
}

impl Source {
    /// Those of drafts are never those of another tenant.
    fn is_elsewhere(&self, here: &str) -> bool {
        self.tenant.as_ref().is_some_and(|t| t != here)
    }
}
/// Those a view with this design shows, with the tenant if it is another one.
pub(super) fn databases(here: &str, db: &str, design: &str) -> BTreeSet<(Option<String>, String)> {
    let db = &*super::draft::unmarked(db);
    let Ok(Design { mut sources, filing, .. }) = serde_json::from_str(design) else { return [(None, db.into())].into() };
    if sources.is_empty() {
        sources.push(Source { db: db.into(), ..Default::default() });
    }
    sources.extend(filing.into_iter().map(|f| Source { db: f.db, tenant: f.tenant, ..Default::default() }));
    let one = |s: Source| if s.is_elsewhere(here) { (s.tenant, s.db) } else { (None, super::draft::beside(db, &s.db)) };
    sources.into_iter().map(one).collect()
}
#[derive(Deserialize)]
struct OneUpdate {
    id: String,
    update: DocumentUpdate,
}

impl App {
    /// A page of a view: documents below categories, sorted and with totals. The rows stay on
    /// this device, so the next call with this design only reads what changed. Those of designs
    /// that nobody asks for any more go by themselves. A source can be in another tenant that is
    /// open here; its rows are kept with the key of this one. Returns `{ "rows": [..], "next": place or null }`.
    pub fn view(&self, db: &str, design: &str, page: &str) -> Result<String> {
        let page: Page = serde_json::from_str(page).context("the page is not valid")?;
        open_view(&self.tenant, db, design, |view, _| page.show(view))
    }
    /// Totals by groups, as `aggregate` of the TypeScript variant.
    pub fn aggregate(&self, db: &str, query: &str) -> Result<String> {
        let query = Aggregate::from_json(&serde_json::from_str(query).context("the query is no JSON")?)?;
        Ok(serde_json::to_string(&self.db(db)?.aggregate(&query)?)?)
    }

    /// Fields inside of others that queries can ask for on this device, and indexes for fast
    /// ones: `{ "include": ["address.city"], "indexes": [["lat", "lng"]] }`. They come on top
    /// of what the database says for everyone. The app says so at each start.
    pub fn set_fields(&self, db: &str, config: &str) -> Result<()> {
        let config: Value = serde_json::from_str(config).context("the configuration is not valid")?;
        let more = SummaryConfig::from_json(&config).context("the configuration is not valid")?;
        let db = self.db(db)?;
        let mut all = db.summary_setup()?.unwrap_or_default();
        all.include.extend(more.include);
        all.indexes.extend(more.indexes);
        db.summary_with(all).map(|_| ())
    }

    // ---- words

    /// Which fields can be searched on this device, before searching: `{}` stands for all. The
    /// app says so at each start.
    pub fn set_search(&self, db: &str, config: &str) -> Result<()> {
        let config: TextConfig = serde_json::from_str(config).context("the configuration is not valid")?;
        // Someone who only names vectors does not want all words.
        let words = config.enabled || !config.include.is_empty() || config.vectors.is_empty();
        self.db(db)?.fulltext_with(TextConfig { enabled: words, ..config }).map(|_| ())
    }
    /// The best documents first, as `[{ "docId", "score", .. }]`. `query` and `view` can search,
    /// too, with `text`.
    pub fn search(&self, db: &str, words: &str, limit: usize) -> Result<String> {
        let found = self.db(db)?.fulltext()?.search(&TextSearch::of(words), Some(limit))?;
        Ok(serde_json::to_string(&found.hits)?)
    }
    /// Files whose words could be found if somebody read them, as `[{ "docId", "attachmentId", "fileName",
    /// "mimeType", "size" }]`, if the configuration has `"attachments": true`. `after` is the last
    /// file of the page before, or empty. The app reads what it can, such as a PDF, before it
    /// searches, and says so with `take_file_text`.
    pub fn unread_files(&self, db: &str, after: &str, limit: usize) -> Result<String> {
        Ok(serde_json::to_string(&self.db(db)?.fulltext()?.unread_files(after, limit)?)?)
    }
    /// What it read, or None if there is nothing to read. Only for searching on this device.
    pub fn take_file_text(&self, db: &str, file: &str, text: Option<&str>) -> Result<()> {
        self.db(db)?.fulltext()?.take_file_text(file, text)
    }

    // ---- documents

    /// More than `update_doc` can: inside of fields, parts of texts and lists. In the format of
    /// the TypeScript variant's `applyDocumentUpdate`.
    pub fn change_doc(&self, db: &str, id: &str, update: &str) -> Result<()> {
        let update: DocumentUpdate = serde_json::from_str(update).context("the update is not valid")?;
        let db = self.db(db)?;
        db.update(&mut db.get(id)?, update)
    }
    /// `change_doc` for many documents, with few writes: `[{ "id": .., "update": { .. } }]`. Returns
    /// `{ "changed": [ids], "skipped": [ids] }`; skipped are those that are missing, deleted or encrypted with a key
    /// that is not here. They are written in parts, in this order. Of a part where one fails nothing is written.
    pub fn change_docs(&self, db: &str, updates: &str) -> Result<String> {
        let updates: Vec<OneUpdate> = serde_json::from_str(updates).context("the updates are not valid")?;
        let updates: Vec<(&str, DocumentUpdate)> = updates.iter().map(|u| (u.id.as_str(), u.update.clone())).collect();
        Ok(serde_json::to_string(&self.db(db)?.update_all(&updates)?)?)
    }
    pub fn undelete_doc(&self, db: &str, id: &str) -> Result<()> {
        self.db(db)?.undelete(id)
    }
    /// For many documents: a JSON list of their ids. Returns the same as `change_docs`; skipped are also those that are
    /// not deleted.
    pub fn undelete_docs(&self, db: &str, ids: &str) -> Result<String> {
        let ids: Vec<&str> = serde_json::from_str(ids).context("the ids are not valid")?;
        Ok(serde_json::to_string(&self.db(db)?.undelete_all(&ids)?)?)
    }
    /// `limit` changes of a document from the one numbered `from` on, the oldest first.
    /// Returns `{ "changes": [..], "next": number or null }`.
    pub fn history(&self, db: &str, id: &str, from: usize, limit: usize) -> Result<String> {
        let page = self.db(db)?.history_page(id, from, limit, true)?;
        let mut names = Names::of(&self.tenant);
        let mut changes = vec![];
        for Event { entry, deleted, attribution } in page.events {
            changes.push(Change {
                by: names.get(&entry.created_by_public_key)?,
                id: entry.id,
                kind: entry.entry_type,
                at: entry.created_at,
                deleted,
                attribution,
            });
        }
        Ok(json!({ "changes": changes, "next": page.next }).to_string())
    }
    /// The document as it was after one of its changes.
    pub fn doc_after(&self, db: &str, id: &str, change: &str) -> Result<Option<String>> {
        Ok(self.db(db)?.get_at_heads(id, &[change])?.map(|d| d.to_json()).transpose()?.map(|v| v.to_string()))
    }
    /// Makes the document read as it did after a change. What came in between stays in its
    /// history.
    pub fn restore_doc(&self, db: &str, id: &str, change: &str) -> Result<()> {
        self.db(db)?.restore(id, change).map(|_| ())
    }
}
/// Of the people behind devices. Empty if nobody here knows the device.
pub(super) struct Names<'t> {
    tenant: &'t Tenant,
    known: BTreeMap<String, String>,
}
impl<'t> Names<'t> {
    pub fn of(tenant: &'t Tenant) -> Self {
        Self { tenant, known: BTreeMap::new() }
    }
    pub fn get(&mut self, key: &str) -> Result<String> {
        if let Some(name) = self.known.get(key) {
            return Ok(name.clone());
        }
        let name = self.tenant.holder(key)?.map(|h| h.username).unwrap_or_default();
        self.known.insert(key.into(), name.clone());
        Ok(name)
    }
}
/// A database of a view of `db`, which may belong to a draft.
fn shown<'a>(here: &'a Tenant, db: &str, elsewhere: Option<&'a Arc<Tenant>>, name: &str) -> Result<Db<'a>> {
    match elsewhere {
        Some(t) => t.open_db(name),
        None => super::draft::database(here, &super::draft::beside(db, name)),
    }
}
/// A view that is up to date. Its rows stay on this device.
pub(super) fn open_view<T>(here: &Tenant, db: &str, design: &str, f: impl FnOnce(&View, Stats) -> Result<T>) -> Result<T> {
    // Whoever reads it sees the same.
    let db = &*super::draft::unmarked(db);
    let mut made: Value = serde_json::from_str(design).context("the view is not valid")?;
    let design: Design = serde_json::from_value(made.clone()).context("the view is not valid")?;
    let mut view = View::of(design.columns);
    view = match design.categorization_style.as_deref() {
        None | Some("document_then_category") => view,
        Some("category_then_document") => view.categories_first(),
        Some(s) => bail!("invalid categorizationStyle \"{s}\""),
    };
    let mut sources = design.sources;
    if sources.is_empty() {
        sources.push(Source { db: db.into(), ..Default::default() });
    }
    let elsewhere = |tenant: &Option<String>| tenant.as_deref().filter(|t| *t != here.id()).map(super::others::find).transpose();
    let tenants = sources.iter().map(|s| elsewhere(&s.tenant)).collect::<Result<Vec<_>>>()?;
    let of_folders = design.filing.iter().map(|f| elsewhere(&f.tenant)).collect::<Result<Vec<_>>>()?;
    for (f, tenant) in design.filing.iter().zip(&of_folders) {
        let options = f.decryption_key_id.as_ref().map(|k| FilingOptions { key_id: k.clone(), ..Default::default() });
        view = view.with_filing(&f.name, shown(here, db, tenant.as_ref(), &f.db)?.filing_with(&f.store, options.unwrap_or_default())?);
    }
    for (s, tenant) in sources.into_iter().zip(&tenants) {
        let from = shown(here, db, tenant.as_ref(), &s.db)?;
        let mut source = ViewSource::from(&from);
        source.origin = Some(s.origin.unwrap_or_else(|| if tenant.is_some() { from.origin() } else { s.db }));
        if let Some(f) = s.filter.or(design.filter.clone()) {
            source = source.filter(Filter::from_json(&f)?);
        }
        source.text = s.text.or(design.text.clone()).map(|t| TextSearch::from_json(&t)).transpose()?;
        source.id_prefixes = match s.id_prefix.or(design.id_prefix.clone()) {
            None => vec![],
            Some(Value::String(p)) => vec![p],
            Some(p) => serde_json::from_value(p).context("invalid idPrefix")?,
        };
        view = view.from(source);
    }
    made.sort_all_objects();
    let views = here.views()?;
    let mut view = view.stored(&views, &views.automatic(&json!([db, made]).to_string())?, "2").build()?;
    let stats = view.update()?;
    f(&view, stats)
}
pub(super) fn row(e: &Entry, is_open: bool) -> Row<'_> {
    Row {
        origin: &e.origin,
        id: &e.id,
        is_category: e.is_category,
        is_open: e.is_category && is_open,
        level: e.level,
        place: e.place(),
        value: &e.value,
        values: &e.values,
        totals: &e.totals,
        children: e.children(),
        descendants: e.descendants(),
        siblings: e.counts.siblings,
        path: &e.path,
        is_selected: None,
        cursor: None,
        child_categories: None,
        descendant_categories: None,
        key_id: None,
    }
}
