//! The rows of views in SQLite (reference: `sql/SqlViewIndex.ts`): documents and the
//! categories above them, each under a key that sorts like the view. A category knows how
//! many entries are below it and their totals, so reading a page touches only the page.
use super::rows::{Layout, ViewRow};
use crate::crypto::sha256_hex;
use crate::lock::Mutex;
use crate::sqlite;
use anyhow::{Context as _, Result};
use rusqlite::{params, params_from_iter, Connection, OptionalExtension};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

/// Raise it when the tables change: older files are thrown away.
const VERSION: i64 = 2;
/// Begins the id of a view that has it from its design.
const AUTOMATIC: &str = "auto:";
/// So many of them stay at most, and none for longer than this without use.
const AUTOMATIC_MOST: usize = 50;
const AUTOMATIC_AGE: i64 = 30 * 86_400_000;
const SCHEMA: &str = "
CREATE TABLE view (n INTEGER PRIMARY KEY, id TEXT NOT NULL UNIQUE, state TEXT NOT NULL, used INTEGER NOT NULL DEFAULT 0);
CREATE TABLE row (
  view INTEGER NOT NULL, cat TEXT NOT NULL, sort TEXT NOT NULL, origin TEXT NOT NULL, doc TEXT NOT NULL,
  key_id TEXT, cols TEXT NOT NULL, PRIMARY KEY (view, cat, sort)) WITHOUT ROWID;
-- SQLite prefers the primary key, even for a single document.
CREATE INDEX row_doc ON row(view, origin, doc);
CREATE TABLE cat (
  view INTEGER NOT NULL, key TEXT NOT NULL, parent TEXT, id TEXT NOT NULL, value TEXT NOT NULL, col TEXT NOT NULL,
  indent INTEGER NOT NULL, cats INTEGER NOT NULL, docs INTEGER NOT NULL, all_cats INTEGER NOT NULL,
  all_docs INTEGER NOT NULL, totals TEXT NOT NULL, PRIMARY KEY (view, key)) WITHOUT ROWID;
CREATE INDEX cat_parent ON cat(view, parent, key);
CREATE INDEX cat_id ON cat(view, id);
";

struct Tables {
    db: Mutex<Db>,
    /// How often each view changed, by its number, and what it is called.
    open: Mutex<HashMap<i64, (String, Arc<AtomicU64>)>>,
    /// How often all rows were lost.
    losses: AtomicU64,
    /// The file turned out to be broken.
    damaged: AtomicBool,
    /// None if it is gone when it is closed.
    place: Option<(std::path::PathBuf, sqlite::Key)>,
}
struct Db {
    db: Connection,
    _loose: Option<sqlite::LooseFile>,
    file: Option<sqlite::CacheFile>,
}
impl Db {
    fn new(sqlite::Loose { db, file: _loose }: sqlite::Loose) -> Result<Self> {
        let made = Self::made(&db)?;
        db.set_prepared_statement_cache_capacity(64);
        if !made {
            let tx = db.unchecked_transaction()?;
            tx.execute_batch(SCHEMA)?;
            tx.pragma_update(None, "user_version", VERSION)?;
            tx.commit()?;
        }
        Ok(Self { db, _loose, file: None })
    }
    /// Whether the tables are there. Fails for those of another version.
    fn made(db: &Connection) -> Result<bool> {
        let version: i64 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        anyhow::ensure!([0, VERSION].contains(&version), "views of another version");
        Ok(version == VERSION)
    }
    fn open(path: &std::path::Path, key: &sqlite::Key) -> Result<Self> {
        match sqlite::CacheFile::open(path, key)? {
            Some((file, db)) => Ok(Self { file: Some(file), ..Self::new(sqlite::Loose { db, file: None })? }),
            None => Self::new(sqlite::CacheFile::copy(path, key)?),
        }
    }
    /// One that cannot be read is made again. If that is not possible, nothing is kept.
    fn open_or_new(path: &std::path::Path, key: &sqlite::Key) -> Result<Self> {
        sqlite::CacheFile::open_or_new(path, || Self::open(path, key)).or_else(|_| Self::new(sqlite::Loose::new(path.parent())?))
    }
}
/// A place for the rows of views, by the id of each. Its views and their navigators share it.
#[derive(Clone)]
pub struct Views(Arc<Tables>);
impl Views {
    pub fn in_memory() -> Result<Self> {
        Self::loose(None)
    }
    /// For as long as it is open, see `Loose`.
    pub(crate) fn loose(dir: Option<&std::path::Path>) -> Result<Self> {
        Ok(Self(Arc::new(Tables {
            db: Mutex::new(Db::new(sqlite::Loose::new(dir)?)?),
            open: Mutex::default(),
            losses: AtomicU64::new(0),
            damaged: AtomicBool::new(false),
            place: None,
        })))
    }
    /// Of a file, which is made if there is none or it cannot be read. If someone else has it
    /// open, it is copied and changes are not kept.
    pub fn open(path: &std::path::Path, key: &sqlite::Key) -> Result<Self> {
        Ok(Self(Arc::new(Tables {
            db: Mutex::new(Db::open_or_new(path, key)?),
            open: Mutex::default(),
            losses: AtomicU64::new(0),
            damaged: AtomicBool::new(false),
            place: Some((path.into(), key.clone())),
        })))
    }
    /// Puts the last changes where a loss of power cannot reach them, and leaves nothing of
    /// the older ones.
    pub(crate) fn settle(&self) -> Result<()> {
        let db = self.0.db.lock().unwrap();
        db.file.as_ref().map_or(Ok(()), |_| sqlite::CacheFile::settle(&db.db))
    }
    /// All views are empty from now on, and what is written next is not kept.
    pub(crate) fn leave_file(&self) -> Result<()> {
        self.start_again(false)
    }
    /// Views that find another number than before have to begin again.
    pub(crate) fn losses(&self) -> Result<u64> {
        if self.0.damaged.load(Ordering::Relaxed) {
            self.start_again(true)?;
        }
        Ok(self.0.losses.load(Ordering::Relaxed))
    }
    fn start_again(&self, in_file: bool) -> Result<()> {
        let mut db = self.0.db.lock().unwrap();
        let file = db.file.take();
        // The connection has to be closed before the file is deleted.
        *db = Db::new(sqlite::Loose::new(None)?)?;
        if let Some(file) = file {
            file.delete()?;
            if let Some((path, key)) = self.0.place.as_ref().filter(|_| in_file) {
                *db = Db::open_or_new(path, key)?;
            }
        }
        for (n, (id, generation)) in self.0.open.lock().unwrap().iter() {
            // Two views may have had the same name, one after the other.
            db.db.execute("INSERT OR IGNORE INTO view (n, id, state) VALUES (?, ?, '')", params![n, id])?;
            add_root(&db.db, *n)?;
            generation.fetch_add(1, Ordering::Relaxed);
        }
        self.0.damaged.store(false, Ordering::Relaxed);
        self.0.losses.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    fn with<T>(&self, f: impl FnOnce(&mut Connection) -> Result<T>) -> Result<T> {
        let done = f(&mut self.0.db.lock().unwrap().db);
        if done.as_ref().is_err_and(sqlite::is_damaged) {
            self.0.damaged.store(true, Ordering::Relaxed);
        }
        done
    }
    fn changed(&self, n: i64) {
        if let Some((_, generation)) = self.0.open.lock().unwrap().get(&n) {
            generation.fetch_add(1, Ordering::Relaxed);
        }
    }
    fn generation(&self, n: i64, id: &str) -> Arc<AtomicU64> {
        self.0.open.lock().unwrap().entry(n).or_insert_with(|| (id.into(), Arc::default())).1.clone()
    }

    pub fn ids(&self) -> Result<Vec<String>> {
        self.with(|db| {
            let mut q = db.prepare_cached("SELECT id FROM view ORDER BY id")?;
            let rows = q.query_map([], |r| r.get(0))?;
            Ok(rows.collect::<Result<_, _>>()?)
        })
    }
    /// The id for a view with this design, that nobody has to name. Others like it are removed when
    /// they were not used for long.
    pub fn automatic(&self, design: &str) -> Result<String> {
        let id = format!("{AUTOMATIC}{}", sha256_hex(design.as_bytes()));
        let now = crate::clock::now();
        // A page that follows a list asks often.
        let known = self.with(|db| {
            let used = db.prepare_cached("SELECT used FROM view WHERE id=?")?.query_row([&id], |r| r.get::<_, i64>(0)).optional()?;
            if used.is_none_or(|at| (now - at).abs() > 60_000) {
                let add = "INSERT INTO view (id, state, used) VALUES (?, '', ?) ON CONFLICT (id) DO UPDATE SET used=excluded.used";
                db.execute(add, params![id, now])?;
            }
            Ok(used.is_some())
        })?;
        if !known {
            let old: Vec<String> = self.with(|db| {
                let mut q = db.prepare("SELECT id, used FROM view WHERE id GLOB ? AND id<>? ORDER BY used DESC, n DESC")?;
                let all = q.query_map([&format!("{AUTOMATIC}*"), &id], |r| Ok((r.get(0)?, r.get(1)?)))?;
                let all = all.collect::<Result<Vec<(String, i64)>, _>>()?.into_iter().enumerate();
                Ok(all.filter(|(n, (_, used))| n + 1 >= AUTOMATIC_MOST || now - used > AUTOMATIC_AGE).map(|(_, (id, _))| id).collect())
            })?;
            for id in &old {
                self.remove(id)?;
            }
        }
        Ok(id)
    }
    /// Returns whether it was there. An open one is empty from now on.
    pub fn remove(&self, id: &str) -> Result<bool> {
        let removed = self.with(|db| {
            let Some(n) = number(db, id)? else { return Ok(None) };
            let tx = db.transaction()?;
            clear(&tx, n)?;
            tx.execute("DELETE FROM view WHERE n=?", [n])?;
            tx.commit()?;
            Ok(Some(n))
        })?;
        removed.iter().for_each(|n| self.changed(*n));
        Ok(removed.is_some())
    }
    /// The id of a view as a draft shows it.
    pub fn draft_id(id: &str, draft: &str) -> String {
        format!("{id}@draft:{draft}")
    }
    /// When a draft is over. Returns how many there were.
    pub fn remove_drafts(&self, draft: &str) -> Result<usize> {
        let end = Self::draft_id("", draft);
        let of_draft: Vec<String> = self.ids()?.into_iter().filter(|id| id.ends_with(&end)).collect();
        for id in &of_draft {
            self.remove(id)?;
        }
        Ok(of_draft.len())
    }
}
fn number(db: &Connection, id: &str) -> Result<Option<i64>> {
    Ok(db.prepare_cached("SELECT n FROM view WHERE id=?")?.query_row([id], |r| r.get(0)).optional()?)
}
fn clear(db: &Connection, n: i64) -> Result<()> {
    db.execute("DELETE FROM row WHERE view=?", [n])?;
    db.execute("DELETE FROM cat WHERE view=?", [n])?;
    Ok(())
}
fn add_root(db: &Connection, n: i64) -> Result<()> {
    db.execute("INSERT OR IGNORE INTO cat VALUES (?,'',NULL,'root','null','',0,0,0,0,0,'{}')", [n])?;
    Ok(())
}

/// Documents that come into a view or leave it.
#[derive(Clone, Debug, Default)]
pub struct Change {
    /// Where the documents are from. Ids need only be different within it.
    pub origin: String,
    /// All others of this origin leave.
    pub reset: bool,
    pub removed: Vec<String>,
    /// In place of what was there of the same documents.
    pub added: Vec<Added>,
}
#[derive(Clone, Debug, Default)]
pub struct Added {
    pub doc_id: String,
    /// By the names of the columns.
    pub values: Map<String, Value>,
    /// What the document is encrypted with: without the key it has to leave.
    pub key_id: Option<String>,
}
impl Change {
    pub fn of(origin: &str) -> Self {
        Self { origin: origin.into(), ..Default::default() }
    }
    /// `values` is an object.
    pub fn add(mut self, doc_id: &str, values: Value) -> Self {
        let Value::Object(values) = values else { panic!("the values of the columns are an object") };
        self.added.push(Added { doc_id: doc_id.into(), values, key_id: None });
        self
    }
    pub fn remove(mut self, doc_id: &str) -> Self {
        self.removed.push(doc_id.into());
        self
    }
    pub fn is_empty(&self) -> bool {
        !self.reset && self.removed.is_empty() && self.added.is_empty()
    }
}
/// How many documents an update changed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// New ones, and those that look different now.
    pub added: usize,
    pub removed: usize,
}
impl std::ops::AddAssign for Stats {
    fn add_assign(&mut self, o: Self) {
        self.added += o.added;
        self.removed += o.removed;
    }
}

pub(crate) struct Index {
    pub views: Views,
    n: i64,
    pub layout: Layout,
    generation: Arc<AtomicU64>,
    /// Statements that read rows, for tests.
    pub reads: AtomicUsize,
}
/// A category as it is in the table.
pub(crate) struct Cat {
    pub key: String,
    pub parent: Option<String>,
    pub id: String,
    pub value: Value,
    pub column: String,
    pub cats: usize,
    pub docs: usize,
    pub all_cats: usize,
    pub all_docs: usize,
    pub totals: BTreeMap<String, f64>,
}
pub(crate) struct Doc {
    pub cat: String,
    pub sort: String,
    pub origin: String,
    pub id: String,
    pub values: Map<String, Value>,
    pub key_id: Option<String>,
}
const CAT: &str = "key, parent, id, value, col, cats, docs, all_cats, all_docs, totals";
const DOC: &str = "cat, sort, origin, doc, key_id, cols";
type RawCat = (Cat, String, String);
fn cat(r: &rusqlite::Row) -> rusqlite::Result<RawCat> {
    let count = |i: usize| r.get::<_, i64>(i).map(|n| n as usize);
    let c = Cat {
        key: r.get(0)?,
        parent: r.get(1)?,
        id: r.get(2)?,
        value: Value::Null,
        column: r.get(4)?,
        cats: count(5)?,
        docs: count(6)?,
        all_cats: count(7)?,
        all_docs: count(8)?,
        totals: BTreeMap::new(),
    };
    Ok((c, r.get(3)?, r.get(9)?))
}
fn read_cat((mut c, value, totals): RawCat) -> Result<Cat> {
    c.value = serde_json::from_str(&value)?;
    c.totals = serde_json::from_str(&totals)?;
    Ok(c)
}
fn doc(r: &rusqlite::Row) -> rusqlite::Result<(Doc, String)> {
    let d = Doc { cat: r.get(0)?, sort: r.get(1)?, origin: r.get(2)?, id: r.get(3)?, key_id: r.get(4)?, values: Map::new() };
    Ok((d, r.get(5)?))
}
fn read_doc((mut d, values): (Doc, String)) -> Result<Doc> {
    d.values = serde_json::from_str(&values).with_context(|| format!("the row of {}", d.id))?;
    Ok(d)
}

/// Where to start: behind this key, or at the beginning. A negative limit is none.
#[derive(Clone, Copy)]
pub(crate) struct Slice<'a> {
    pub from: Option<&'a str>,
    pub forward: bool,
    pub limit: i64,
}
impl Slice<'_> {
    fn sql(&self, column: &str) -> String {
        let (cmp, order) = if self.forward { (">", "ASC") } else { ("<", "DESC") };
        let from = if self.from.is_some() { format!(" AND {column}{cmp}?") } else { String::new() };
        format!("{from} ORDER BY {column} {order} LIMIT {}", self.limit)
    }
}

/// What a batch does to the categories.
#[derive(Default)]
struct Deltas {
    by_key: HashMap<String, Delta>,
    parents: HashMap<String, Option<String>>,
}
#[derive(Default)]
struct Delta {
    cats: i64,
    docs: i64,
    all_cats: i64,
    all_docs: i64,
    totals: BTreeMap<String, f64>,
}
impl Deltas {
    /// The category itself first, the root last.
    fn chain(&mut self, db: &Connection, n: i64, key: &str) -> Result<Vec<String>> {
        let (mut out, mut at) = (vec![], Some(key.to_string()));
        while let Some(key) = at {
            at = match self.parents.get(&key) {
                Some(p) => p.clone(),
                None => {
                    let p: Option<String> =
                        db.prepare_cached("SELECT parent FROM cat WHERE view=? AND key=?")?.query_row(params![n, key], |r| r.get(0))?;
                    self.parents.insert(key.clone(), p.clone());
                    p
                }
            };
            out.push(key);
        }
        Ok(out)
    }
    fn document(&mut self, db: &Connection, n: i64, key: &str, sign: i64, totals: &BTreeMap<String, f64>) -> Result<()> {
        for (i, key) in self.chain(db, n, key)?.into_iter().enumerate() {
            let d = self.by_key.entry(key).or_default();
            d.docs += if i == 0 { sign } else { 0 };
            d.all_docs += sign;
            for (name, v) in totals {
                *d.totals.entry(name.clone()).or_default() += v * sign as f64;
            }
        }
        Ok(())
    }
    fn category(&mut self, db: &Connection, n: i64, parent: &str, sign: i64) -> Result<()> {
        for (i, key) in self.chain(db, n, parent)?.into_iter().enumerate() {
            let d = self.by_key.entry(key).or_default();
            d.cats += if i == 0 { sign } else { 0 };
            d.all_cats += sign;
        }
        Ok(())
    }
}

impl Index {
    pub fn open(views: &Views, id: &str, layout: Layout) -> Result<Self> {
        // Before anything of a broken one is read.
        views.losses()?;
        let n = views.with(|db| {
            db.execute("INSERT OR IGNORE INTO view (id, state) VALUES (?, '')", [id])?;
            let n = number(db, id)?.expect("just added");
            add_root(db, n)?;
            Ok(n)
        })?;
        Ok(Self { views: views.clone(), n, layout, generation: views.generation(n, id), reads: AtomicUsize::new(0) })
    }
    /// Whether both read the same rows, now and later.
    pub fn is_same(&self, other: &Self) -> bool {
        self.n == other.n && Arc::ptr_eq(&self.generation, &other.generation)
    }
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Relaxed)
    }
    fn read<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        self.views.with(|db| f(db))
    }

    // ---- writing

    /// Empty if nothing was written yet.
    pub fn state(&self) -> Result<String> {
        let state = self.views.with(|db| Ok(db.query_row("SELECT state FROM view WHERE n=?", [self.n], |r| r.get(0)).optional()?))?;
        Ok(state.unwrap_or_default())
    }
    pub fn set_state(&self, state: &str) -> Result<()> {
        self.views.with(|db| Ok(db.execute("UPDATE view SET state=? WHERE n=? AND state<>?", params![state, self.n, state])?)).map(|_| ())
    }
    /// All of it or nothing.
    fn change<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        self.views.with(|db| {
            let tx = db.transaction()?;
            let done = f(&tx)?;
            tx.commit()?;
            Ok(done)
        })
    }
    pub fn clear(&self) -> Result<()> {
        self.change(|db| {
            clear(db, self.n)?;
            add_root(db, self.n)?;
            Ok(db.execute("UPDATE view SET state='' WHERE n=?", [self.n])?)
        })?;
        self.views.changed(self.n);
        Ok(())
    }
    /// Takes over the rows and the state of another view with the same columns.
    pub fn copy_from(&self, id: &str) -> Result<()> {
        self.change(|db| {
            let Some(from) = number(db, id)? else { return Ok(()) };
            clear(db, self.n)?;
            for (table, columns) in [("row", DOC), ("cat", "key, parent, id, value, col, indent, cats, docs, all_cats, all_docs, totals")] {
                db.execute(
                    &format!("INSERT INTO {table} (view, {columns}) SELECT ?, {columns} FROM {table} WHERE view=?"),
                    [self.n, from],
                )?;
            }
            db.execute("UPDATE view SET state=(SELECT state FROM view WHERE n=?) WHERE n=?", [from, self.n])?;
            Ok(())
        })?;
        self.views.changed(self.n);
        Ok(())
    }
    /// All of it or nothing, together with the state.
    pub fn apply(&self, c: &Change, state: Option<&str>) -> Result<Stats> {
        let stats = self.change(|db| {
            add_root(db, self.n)?;
            let stats = self.write(db, c)?;
            if let Some(state) = state {
                db.prepare_cached("UPDATE view SET state=? WHERE n=?")?.execute(params![state, self.n])?;
            }
            Ok(stats)
        })?;
        if stats != Stats::default() {
            self.views.changed(self.n);
        }
        Ok(stats)
    }
    fn write(&self, db: &Connection, c: &Change) -> Result<Stats> {
        let n = self.n;
        // The last one counts.
        let added: HashMap<&str, &Added> = c.added.iter().map(|a| (a.doc_id.as_str(), a)).collect();
        let mut gone: BTreeSet<String> = c.removed.iter().cloned().collect();
        if c.reset {
            let mut q = db.prepare_cached("SELECT DISTINCT doc FROM row INDEXED BY row_doc WHERE view=? AND origin=?")?;
            for id in q.query_map(params![n, c.origin], |r| r.get(0))? {
                gone.insert(id?);
            }
        }
        gone.retain(|id| !added.contains_key(id.as_str()));
        let mut stats = Stats::default();
        let mut d = Deltas::default();
        for id in gone {
            stats.removed += usize::from(self.remove_doc(db, &c.origin, &id, &mut d)? > 0);
        }
        let mut known: HashSet<String> = HashSet::new();
        for a in &c.added {
            if !std::ptr::eq(added[a.doc_id.as_str()], a) {
                continue;
            }
            let rows = self.layout.rows(&c.origin, &a.doc_id, &a.values);
            let cols = serde_json::to_string(&a.values)?;
            if self.is_there(db, &c.origin, a, &rows, &cols)? {
                continue;
            }
            stats.added += 1;
            self.remove_doc(db, &c.origin, &a.doc_id, &mut d)?;
            let totals = self.layout.totals_of(&a.values);
            for row in rows {
                self.add_categories(db, &row, &mut known, &mut d)?;
                db.prepare_cached("INSERT OR REPLACE INTO row VALUES (?,?,?,?,?,?,?)")?.execute(params![
                    n,
                    row.category(),
                    row.sort,
                    c.origin,
                    a.doc_id,
                    a.key_id,
                    cols
                ])?;
                d.document(db, n, row.category(), 1, &totals)?;
            }
        }
        self.add_up(db, d)?;
        Ok(stats)
    }
    fn is_there(&self, db: &Connection, origin: &str, a: &Added, rows: &[ViewRow], cols: &str) -> Result<bool> {
        let mut q = db.prepare_cached("SELECT cat, sort, cols, key_id FROM row INDEXED BY row_doc WHERE view=? AND origin=? AND doc=?")?;
        let mut old = q.query(params![self.n, origin, a.doc_id])?;
        let mut count = 0;
        while let Some(r) = old.next()? {
            count += 1;
            let (cat, sort) = (r.get_ref(0)?.as_str()?, r.get_ref(1)?.as_str()?);
            let same = r.get_ref(2)?.as_str()? == cols && r.get_ref(3)?.as_str_or_null()? == a.key_id.as_deref();
            if !same || !rows.iter().any(|w| w.category() == cat && w.sort == sort) {
                return Ok(false);
            }
        }
        Ok(count == rows.len())
    }
    fn remove_doc(&self, db: &Connection, origin: &str, id: &str, d: &mut Deltas) -> Result<usize> {
        let mut q = db.prepare_cached("SELECT cat, cols FROM row INDEXED BY row_doc WHERE view=? AND origin=? AND doc=?")?;
        let rows: Vec<(String, String)> =
            q.query_map(params![self.n, origin, id], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?;
        if rows.is_empty() {
            return Ok(0);
        }
        let totals = match self.layout.totals.is_empty() {
            true => BTreeMap::new(),
            false => self.layout.totals_of(&serde_json::from_str(&rows[0].1)?),
        };
        for (cat, _) in &rows {
            d.document(db, self.n, cat, -1, &totals)?;
        }
        db.prepare_cached("DELETE FROM row INDEXED BY row_doc WHERE view=? AND origin=? AND doc=?")?
            .execute(params![self.n, origin, id])?;
        Ok(rows.len())
    }
    fn add_categories(&self, db: &Connection, row: &ViewRow, known: &mut HashSet<String>, d: &mut Deltas) -> Result<()> {
        let mut parent = "";
        for l in &row.levels {
            if known.insert(l.key.clone()) {
                let id = format!("cat_{}", &sha256_hex(l.key.as_bytes())[..16]);
                let new = db.prepare_cached("INSERT OR IGNORE INTO cat VALUES (?,?,?,?,?,?,?,0,0,0,0,'{}')")?.execute(params![
                    self.n,
                    l.key,
                    parent,
                    id,
                    l.value.to_string(),
                    l.column,
                    l.indent as i64
                ])?;
                if new > 0 {
                    d.category(db, self.n, parent, 1)?;
                }
            }
            parent = &l.key;
        }
        Ok(())
    }
    fn add_up(&self, db: &Connection, mut d: Deltas) -> Result<()> {
        let n = self.n;
        let mut empty = vec![];
        for (key, delta) in &d.by_key {
            let old = "SELECT all_docs, totals FROM cat WHERE view=? AND key=?";
            let (docs, totals): (i64, String) = db.prepare_cached(old)?.query_row(params![n, key], |r| Ok((r.get(0)?, r.get(1)?)))?;
            let mut totals: BTreeMap<String, f64> = serde_json::from_str(&totals)?;
            for (name, v) in &delta.totals {
                *totals.entry(name.clone()).or_default() += v;
            }
            if docs + delta.all_docs == 0 {
                // Without what is left of adding and subtracting fractions.
                totals.clear();
                if !key.is_empty() {
                    empty.push(key.clone());
                }
            }
            db.prepare_cached(
                "UPDATE cat SET cats=cats+?, docs=docs+?, all_cats=all_cats+?, all_docs=all_docs+?, totals=? WHERE view=? AND key=?",
            )?
            .execute(params![
                delta.cats,
                delta.docs,
                delta.all_cats,
                delta.all_docs,
                serde_json::to_string(&totals)?,
                n,
                key
            ])?;
        }
        d.by_key.clear();
        for key in &empty {
            let parent = d.chain(db, n, key)?.swap_remove(1);
            d.category(db, n, &parent, -1)?;
        }
        for (key, delta) in &d.by_key {
            db.prepare_cached("UPDATE cat SET cats=cats+?, all_cats=all_cats+? WHERE view=? AND key=?")?.execute(params![
                delta.cats,
                delta.all_cats,
                n,
                key
            ])?;
        }
        for key in empty {
            db.prepare_cached("DELETE FROM cat WHERE view=? AND key=?")?.execute(params![n, key])?;
        }
        Ok(())
    }

    // ---- reading

    pub fn cat(&self, key: &str) -> Result<Option<Cat>> {
        self.read(|db| {
            let mut q = db.prepare_cached(&format!("SELECT {CAT} FROM cat WHERE view=? AND key=?"))?;
            q.query_row(params![self.n, key], cat).optional()?.map(read_cat).transpose()
        })
    }
    pub fn cats(&self, parent: &str, s: Slice) -> Result<Vec<Cat>> {
        self.read(|db| {
            let mut q = db.prepare_cached(&format!("SELECT {CAT} FROM cat WHERE view=? AND parent=?{}", s.sql("key")))?;
            let n = self.n.to_string();
            let rows = q.query_map(params_from_iter([n.as_str(), parent].into_iter().chain(s.from)), cat)?;
            rows.map(|r| read_cat(r?)).collect()
        })
    }
    pub fn docs(&self, of: &str, s: Slice) -> Result<Vec<Doc>> {
        self.read(|db| {
            let mut q = db.prepare_cached(&format!("SELECT {DOC} FROM row WHERE view=? AND cat=?{}", s.sql("sort")))?;
            let n = self.n.to_string();
            let rows = q.query_map(params_from_iter([n.as_str(), of].into_iter().chain(s.from)), doc)?;
            rows.map(|r| read_doc(r?)).collect()
        })
    }
    /// The one with so many before it.
    pub fn cat_at(&self, parent: &str, offset: usize) -> Result<Option<Cat>> {
        self.read(|db| {
            let mut q = db.prepare_cached(&format!("SELECT {CAT} FROM cat WHERE view=? AND parent=? ORDER BY key LIMIT 1 OFFSET ?"))?;
            q.query_row(params![self.n, parent, offset as i64], cat).optional()?.map(read_cat).transpose()
        })
    }
    pub fn doc_at(&self, of: &str, offset: usize) -> Result<Option<Doc>> {
        self.read(|db| {
            let mut q = db.prepare_cached(&format!("SELECT {DOC} FROM row WHERE view=? AND cat=? ORDER BY sort LIMIT 1 OFFSET ?"))?;
            q.query_row(params![self.n, of, offset as i64], doc).optional()?.map(read_doc).transpose()
        })
    }
    pub fn doc(&self, of: &str, sort: &str) -> Result<Option<Doc>> {
        self.read(|db| {
            let mut q = db.prepare_cached(&format!("SELECT {DOC} FROM row WHERE view=? AND cat=? AND sort=?"))?;
            q.query_row(params![self.n, of, sort], doc).optional()?.map(read_doc).transpose()
        })
    }
    pub fn cats_before(&self, parent: &str, key: &str) -> Result<usize> {
        self.count("SELECT count(*) FROM cat WHERE view=? AND parent=? AND key<?", params![self.n, parent, key])
    }
    pub fn docs_before(&self, of: &str, sort: &str) -> Result<usize> {
        self.count("SELECT count(*) FROM row WHERE view=? AND cat=? AND sort<?", params![self.n, of, sort])
    }
    /// How many there are from `from` on and before `to`.
    pub fn docs_from(&self, of: &str, from: &str, to: &str) -> Result<usize> {
        self.count("SELECT count(*) FROM row WHERE view=? AND cat=? AND sort>=? AND sort<?", params![self.n, of, from, to])
    }
    fn count(&self, sql: &str, params: &[&dyn rusqlite::ToSql]) -> Result<usize> {
        self.read(|db| Ok(db.prepare_cached(sql)?.query_row(params, |r| r.get::<_, i64>(0))? as usize))
    }
    /// Where a document is: the categories, and its place in them.
    pub fn places(&self, origin: &str, doc: &str) -> Result<Vec<(String, String)>> {
        self.read(|db| {
            let mut q =
                db.prepare_cached("SELECT cat, sort FROM row INDEXED BY row_doc WHERE view=? AND origin=? AND doc=? ORDER BY cat")?;
            let rows = q.query_map(params![self.n, origin, doc], |r| Ok((r.get(0)?, r.get(1)?)))?;
            Ok(rows.collect::<Result<_, _>>()?)
        })
    }
    pub fn has_docs(&self, origin: &str) -> Result<bool> {
        let sql = "SELECT EXISTS (SELECT 1 FROM row WHERE view=? AND origin=?)";
        self.read(|db| Ok(db.prepare_cached(sql)?.query_row(params![self.n, origin], |r| r.get(0))?))
    }
    /// The documents of an origin behind this one, by id. An empty list: that was all.
    pub fn doc_ids_after(&self, origin: &str, last: &str) -> Result<Vec<String>> {
        self.read(|db| {
            let sql = "SELECT DISTINCT doc FROM row INDEXED BY row_doc WHERE view=? AND origin=? AND doc>? ORDER BY doc LIMIT 10000";
            let mut q = db.prepare_cached(sql)?;
            let rows = q.query_map(params![self.n, origin, last], |r| r.get(0))?;
            Ok(rows.collect::<Result<_, _>>()?)
        })
    }
    /// The documents of an origin with the keys they are encrypted with.
    pub fn doc_keys(&self, origin: &str) -> Result<Vec<(String, Option<String>)>> {
        self.read(|db| {
            let mut q = db.prepare_cached("SELECT DISTINCT doc, key_id FROM row INDEXED BY row_doc WHERE view=? AND origin=?")?;
            let rows = q.query_map(params![self.n, origin], |r| Ok((r.get(0)?, r.get(1)?)))?;
            Ok(rows.collect::<Result<_, _>>()?)
        })
    }
}
