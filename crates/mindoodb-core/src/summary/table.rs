//! The rows of a summary: a SQLite database, encrypted on disk or in memory. It is a cache:
//! whatever is wrong with it, it can be built again.
use super::config::SummaryConfig;
use super::sql::{doc_key, path, Condition, SortColumn};
use crate::collate::Collation;
use crate::ids;
use crate::sort_key::value_key;
use crate::sqlite;
use anyhow::{Context, Result};
use rusqlite::types::ValueRef;
use rusqlite::{params, params_from_iter, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::cell::{Cell, RefCell};

/// Raise it when the tables change: older files are thrown away.
const VERSION: u32 = 4;
const SCHEMA: &str = "
CREATE TABLE row (
  doc_id TEXT NOT NULL UNIQUE, doc_key TEXT NOT NULL, place INTEGER NOT NULL, seq INTEGER NOT NULL,
  last_modified INTEGER NOT NULL, created_at INTEGER NOT NULL, key_id TEXT NOT NULL,
  fields TEXT NOT NULL, sort_keys TEXT NOT NULL);
CREATE INDEX row_seq ON row(seq);
CREATE INDEX row_key ON row(key_id);
CREATE INDEX row_created ON row(created_at, doc_id);
CREATE TABLE removed (seq INTEGER PRIMARY KEY, doc_id TEXT NOT NULL);
CREATE TABLE missing (doc_id TEXT PRIMARY KEY NOT NULL, key_id TEXT NOT NULL, why TEXT NOT NULL) WITHOUT ROWID;
CREATE INDEX missing_key ON missing(key_id);
CREATE TABLE redo (doc_id TEXT PRIMARY KEY NOT NULL) WITHOUT ROWID;
CREATE TABLE state (json TEXT NOT NULL);
";
/// So many removals are remembered.
const REMOVED: i64 = 5000;
const LOST: usize = 1000;

/// A document in a summary.
#[derive(Clone, Debug, PartialEq)]
pub struct SummaryEntry {
    pub doc_id: String,
    /// See `field_value` for how to read one.
    pub fields: Map<String, Value>,
    pub last_modified: i64,
    pub created_at: i64,
    pub key_id: String,
    /// Where in the feed its last change is.
    pub place: i64,
    /// Where in the changes of this summary.
    pub seq: i64,
}
/// What a document gives.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) enum Found {
    Row {
        fields: Map<String, Value>,
        last_modified: i64,
        created_at: i64,
        key_id: String,
    },
    /// Deleted, or not for this summary.
    Nothing,
    /// It is there, but it cannot be read here.
    Unreadable {
        key_id: String,
        why: String,
    },
}
/// Where a reader of a summary is.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Position {
    pub generation: String,
    pub seq: i64,
}
#[derive(Clone, Debug, PartialEq)]
pub struct SummaryChanges {
    pub position: Position,
    /// As they are now.
    pub entries: Vec<SummaryEntry>,
    pub removed: Vec<String>,
}

/// Always written together with the rows.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct State {
    version: u32,
    pub epoch: String,
    /// The feed was read up to here.
    pub cursor: i64,
    /// The configuration of the rows.
    pub fingerprint: String,
    /// All documents have to be read again, from here on.
    pub backfill: Option<i64>,
    pub collation: String,
    pub indexes: Vec<Vec<String>>,
    pub position: Position,
    /// Removals before this are forgotten.
    horizon: i64,
    /// Numbers that were given out and then lost, because the program ended before the
    /// file was written: behind the first, up to the second.
    lost: Vec<(i64, i64)>,
    /// Of the store when the rows were compared with it, see `Backend::gaps`.
    #[serde(default)]
    pub gaps: Option<i64>,
}
/// So many counts are kept until something changes.
const COUNTS: usize = 16;
pub(crate) struct Table {
    pub db: Connection,
    pub state: State,
    /// Of the store when the rows were compared with it. None: they have to be.
    pub removals: Option<u64>,
    pub keys: Option<String>,
    /// For a draft: where the live rows were taken over.
    pub copied_at: Option<Position>,
    /// The next number must be far behind the last one in the file.
    loaded: bool,
    _loose: Option<sqlite::LooseFile>,
    /// None if it is gone when it is closed.
    file: Option<sqlite::CacheFile>,
    /// The file turned out to be broken.
    damaged: Cell<bool>,
    collation: Collation,
    /// How many rows meet these conditions, as of this position.
    counts: RefCell<(Position, Vec<(Condition, usize)>)>,
    /// See `is_reading`.
    asked: Vec<String>,
}

/// So many indexes that nobody declared, with so many fields at most, and only from so many rows on.
const OWN: usize = 12;
const OWN_FIELDS: usize = 6;
const OWN_FROM: usize = 1000;

/// Which rows, and in which order. Without an order they come as they lie.
#[derive(Clone, Debug, Default)]
pub struct Select {
    pub order: Option<String>,
    pub limit: Option<usize>,
    pub offset: usize,
}

const COLUMNS: &str = "doc_id, fields, last_modified, created_at, key_id, place, seq";
fn entry(r: &rusqlite::Row) -> rusqlite::Result<(SummaryEntry, String)> {
    let e = SummaryEntry {
        doc_id: r.get(0)?,
        fields: Map::new(),
        last_modified: r.get(2)?,
        created_at: r.get(3)?,
        key_id: r.get(4)?,
        place: r.get(5)?,
        seq: r.get(6)?,
    };
    Ok((e, r.get(1)?))
}

impl State {
    fn new() -> Self {
        let position = Position { generation: ids::uuid_v4(), seq: 0 };
        Self { version: VERSION, position, ..Default::default() }
    }
}
impl Table {
    /// For as long as it is open, see `Loose`.
    pub fn new(dir: Option<&std::path::Path>) -> Result<Self> {
        let t = Self::with(sqlite::Loose::new(dir)?, State::new())?;
        t.create()?;
        Ok(t)
    }
    /// Of a file, which is made if there is none. A copy if someone else has it open.
    /// Fails for one of another version.
    pub fn open(path: &std::path::Path, key: &sqlite::Key) -> Result<Self> {
        let Some((file, db)) = sqlite::CacheFile::open(path, key)? else {
            let mut t = Self::with(sqlite::CacheFile::copy(path, key)?, State::new())?;
            t.load()?;
            return Ok(t);
        };
        let mut t = Self { file: Some(file), ..Self::with(sqlite::Loose { db, file: None }, State::new())? };
        if t.db.prepare("SELECT 1 FROM sqlite_master")?.exists([])? {
            t.load()?;
        } else {
            t.write(|t| t.create())?;
        }
        Ok(t)
    }
    fn with(db: sqlite::Loose, state: State) -> Result<Self> {
        let collation = Collation::of(&state.collation);
        crate::fulltext::Scores::register(&db.db)?;
        Ok(Self {
            db: db.db,
            _loose: db.file,
            state,
            removals: None,
            keys: None,
            copied_at: None,
            loaded: false,
            file: None,
            damaged: Cell::new(false),
            collation,
            counts: RefCell::default(),
            asked: vec![],
        })
    }
    fn create(&self) -> Result<()> {
        self.db.execute_batch(SCHEMA)?;
        self.keep()
    }
    fn keep(&self) -> Result<()> {
        self.db.prepare_cached("DELETE FROM state")?.execute([])?;
        self.db.prepare_cached("INSERT INTO state VALUES (?)")?.execute([serde_json::to_string(&self.state)?])?;
        Ok(())
    }
    fn load(&mut self) -> Result<()> {
        let json: String = self.db.query_row("SELECT json FROM state", [], |r| r.get(0))?;
        let state: State = serde_json::from_str(&json)?;
        anyhow::ensure!(state.version == VERSION, "a summary of another version");
        (self.collation, self.state, self.loaded) = (Collation::of(&state.collation), state, true);
        Ok(())
    }
    /// For everything that changes rows or the state: all of it is kept, or nothing.
    pub fn write<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        self.db.prepare_cached("BEGIN")?.execute([])?;
        let before = (self.state.clone(), self.removals, self.keys.clone(), self.loaded, self.collation);
        let done = f(self).and_then(|t| {
            if self.state != before.0 {
                self.keep()?;
            }
            self.db.prepare_cached("COMMIT")?.execute([])?;
            Ok(t)
        });
        if done.is_err() {
            if !self.db.is_autocommit() {
                // The error before is the one that matters.
                let _ = self.db.execute_batch("ROLLBACK");
            }
            (self.state, self.removals, self.keys, self.loaded, self.collation) = before;
        }
        self.noting(done)
    }
    fn noting<T>(&self, r: Result<T>) -> Result<T> {
        if r.as_ref().is_err_and(sqlite::is_damaged) {
            self.damaged.set(true);
        }
        r
    }
    /// It has to be built again.
    pub fn is_damaged(&self) -> bool {
        self.damaged.get()
    }
    pub fn settle(&self) -> Result<()> {
        self.file.as_ref().map_or(Ok(()), |_| sqlite::CacheFile::settle(&self.db))
    }
    /// Without its file from now on, which is deleted. Empty unless `keep`.
    pub fn leave_file(&mut self, keep: bool) -> Result<()> {
        let Some(file) = &self.file else { return Ok(()) };
        let dir = file.dir();
        if keep {
            let copy = sqlite::Loose::copy(&mut self.db, dir)?;
            (self.db, self._loose) = (copy.db, copy.file);
        } else {
            let new = Self::new(dir)?;
            *self = Self { file: self.file.take(), ..new };
        }
        self.file.take().map_or(Ok(()), sqlite::CacheFile::delete)
    }
    /// The same rows, to be changed independently.
    pub fn copy(&mut self, dir: Option<&std::path::Path>) -> Result<Self> {
        let db = sqlite::Loose::copy(&mut self.db, dir)?;
        // From now on both give out numbers independently.
        let position = Position { generation: ids::uuid_v4(), ..self.state.position.clone() };
        let state = State { position: position.clone(), ..self.state.clone() };
        let t = Self { removals: self.removals, keys: self.keys.clone(), copied_at: Some(position), ..Self::with(db, state)? };
        t.keep()?;
        Ok(t)
    }
    /// Empty, and no reader knows where it is.
    pub fn reset(&mut self) -> Result<()> {
        let State { fingerprint, collation, indexes, .. } = std::mem::take(&mut self.state);
        self.db.execute_batch("DELETE FROM row; DELETE FROM removed; DELETE FROM missing; DELETE FROM redo;")?;
        let position = Position { generation: ids::uuid_v4(), seq: 0 };
        self.state = State { version: VERSION, fingerprint, collation, indexes, position, ..Default::default() };
        (self.removals, self.keys, self.copied_at, self.loaded) = (None, None, None, false);
        Ok(())
    }

    fn next_seq(&mut self) -> i64 {
        let last = self.state.position.seq;
        if std::mem::take(&mut self.loaded) {
            // A run before may have given out numbers behind the one in the file.
            let gap = i64::from(u32::from_be_bytes(crate::crypto::random())) * 2;
            self.state.position.seq += gap;
            self.state.lost.push((last, last + gap));
            if self.state.lost.len() > LOST {
                let (_, end) = self.state.lost.remove(0);
                self.state.horizon = self.state.horizon.max(end);
            }
        }
        self.state.position.seq += 1;
        self.state.position.seq
    }
    pub fn len(&self) -> Result<usize> {
        self.count(&Condition::all(vec![]))
    }
    pub fn get(&self, id: &str) -> Result<Option<SummaryEntry>> {
        let mut q = self.db.prepare_cached(&format!("SELECT {COLUMNS} FROM row WHERE doc_id=?"))?;
        self.noting(q.query_row([id], entry).optional().map_err(Into::into))?.map(read).transpose()
    }
    pub fn remove(&mut self, id: &str) -> Result<()> {
        self.db.prepare_cached("DELETE FROM missing WHERE doc_id=?")?.execute([id])?;
        if self.db.prepare_cached("DELETE FROM row WHERE doc_id=?")?.execute([id])? == 0 {
            return Ok(());
        }
        let seq = self.next_seq();
        self.db.prepare_cached("INSERT INTO removed VALUES (?,?)")?.execute(params![seq, id])?;
        let old = "SELECT seq FROM removed ORDER BY seq DESC LIMIT 1 OFFSET ?";
        if let Some(old) = self.db.prepare_cached(old)?.query_row([REMOVED], |r| r.get(0)).optional()? {
            self.db.execute("DELETE FROM removed WHERE seq<=?", [old])?;
            self.state.horizon = self.state.horizon.max(old);
        }
        Ok(())
    }
    /// Returns whether it can be read now and could not before.
    pub fn set(&mut self, id: &str, place: i64, found: Found) -> Result<bool> {
        self.db.prepare_cached("DELETE FROM redo WHERE doc_id=?")?.execute([id])?;
        match found {
            Found::Nothing => self.remove(id).map(|()| false),
            Found::Unreadable { key_id, why } => {
                self.remove(id)?;
                self.db.prepare_cached("INSERT INTO missing VALUES (?,?,?)")?.execute([id, &key_id, &why])?;
                Ok(false)
            }
            Found::Row { fields, last_modified, created_at, key_id } => {
                let healed = self.db.prepare_cached("DELETE FROM missing WHERE doc_id=?")?.execute([id])? > 0;
                let old = self.get(id)?;
                // Another place alone tells that something changed which is not in the fields.
                let same =
                    |o: &SummaryEntry| o.fields == fields && o.last_modified == last_modified && o.key_id == key_id && o.place == place;
                if old.as_ref().is_some_and(same) {
                    return Ok(healed);
                }
                let seq = self.next_seq();
                let sort_keys = self.sort_keys(&fields);
                self.db.prepare_cached("DELETE FROM removed WHERE doc_id=?")?.execute([id])?;
                self.db.prepare_cached("INSERT OR REPLACE INTO row VALUES (?,?,?,?,?,?,?,?,?)")?.execute(params![
                    id,
                    doc_key(id, self.collation),
                    place,
                    seq,
                    last_modified,
                    created_at,
                    key_id,
                    serde_json::to_string(&fields)?,
                    sort_keys
                ])?;
                Ok(healed)
            }
        }
    }
    fn sort_keys(&self, fields: &Map<String, Value>) -> String {
        let mut names: Vec<&String> = self.state.indexes.iter().flatten().filter(|f| *f != "_lastModified").collect();
        names.sort();
        names.dedup();
        let keys: Map<String, Value> = names.into_iter().map(|f| (f.clone(), value_key(fields.get(f), self.collation).into())).collect();
        Value::Object(keys).to_string()
    }
    /// The indexes the configuration asks for, and the keys they sort by.
    pub fn index(&mut self, c: &SummaryConfig, collation: Collation) -> Result<()> {
        if self.state.indexes == c.indexes && self.state.collation == collation.name() {
            return Ok(());
        }
        let old: Vec<String> = self
            .db
            .prepare("SELECT name FROM sqlite_master WHERE type='index' AND name LIKE 'by\\_%' ESCAPE '\\'")?
            .query_map([], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        for name in old {
            self.db.execute_batch(&format!("DROP INDEX {name}"))?;
        }
        (self.collation, self.state.collation) = (collation, collation.name().into());
        self.state.indexes.clone_from(&c.indexes);
        self.each_id_of("row", |t, id| {
            let old = "SELECT fields FROM row WHERE doc_id=?";
            let Some(fields) = t.db.prepare_cached(old)?.query_row([id], |r| r.get::<_, String>(0)).optional()? else { return Ok(()) };
            let sort_keys = t.sort_keys(&serde_json::from_str(&fields)?);
            let new = "UPDATE row SET doc_key=?, sort_keys=? WHERE doc_id=?";
            t.db.prepare_cached(new)?.execute([&doc_key(id, collation), &sort_keys, id])?;
            Ok(())
        })?;
        let tx = &self.db;
        for (i, fields) in c.indexes.iter().enumerate() {
            let sorted: Vec<SortColumn> = fields.iter().filter_map(|f| SortColumn::of(f, false, c)).collect();
            let columns: String = sorted.iter().map(|s| format!("{}, ", s.column())).collect();
            tx.execute_batch(&format!("CREATE INDEX by_order{i} ON row({columns}doc_key, doc_id)"))?;
            if fields[0] != "_lastModified" {
                let value = |f: &String| match f.as_str() {
                    "_lastModified" => Ok("last_modified".to_string()),
                    f => Ok(format!("json_extract(fields,{})", path(f)?)),
                };
                let values = fields.iter().map(value).collect::<Result<Vec<_>>>()?.join(", ");
                tx.execute_batch(&format!("CREATE INDEX by_value{i} ON row({values})"))?;
            }
        }
        Ok(())
    }

    /// Asked for again with every page of a list, so the last ones are kept.
    pub fn count(&self, c: &Condition) -> Result<usize> {
        let mut counts = self.counts.borrow_mut();
        if counts.0 != self.state.position {
            *counts = (self.state.position.clone(), vec![]);
        }
        if let Some((_, n)) = counts.1.iter().find(|(o, _)| o == c) {
            return Ok(*n);
        }
        let mut q = self.db.prepare_cached(&format!("SELECT count(*) FROM row WHERE {}", c.sql))?;
        let n = self.noting(q.query_row(params_from_iter(&c.params), |r| r.get::<_, i64>(0)).map_err(Into::into))? as usize;
        if counts.1.len() >= COUNTS {
            counts.1.remove(0);
        }
        counts.1.push((c.clone(), n));
        Ok(n)
    }
    /// All ids, also of what cannot be read. In parts, so that `f` can change the rows.
    pub fn each_id(&mut self, mut f: impl FnMut(&mut Self, &str) -> Result<()>) -> Result<()> {
        ["row", "missing"].into_iter().try_for_each(|table| self.each_id_of(table, &mut f))
    }
    /// Ordered.
    pub fn each_id_of(&mut self, table: &str, mut f: impl FnMut(&mut Self, &str) -> Result<()>) -> Result<()> {
        let mut last = String::new();
        loop {
            let ids: Vec<String> = {
                let mut q = self.db.prepare_cached(&format!("SELECT doc_id FROM {table} WHERE doc_id>? ORDER BY doc_id LIMIT 1000"))?;
                let rows = q.query_map([&last], |r| r.get(0))?;
                rows.collect::<Result<_, _>>()?
            };
            let Some(id) = ids.last() else { return Ok(()) };
            last.clone_from(id);
            ids.iter().try_for_each(|id| f(self, id))?;
        }
    }
    /// The place of a row, or None if there is none.
    pub fn place(&self, id: &str) -> Result<Option<i64>> {
        Ok(self.db.prepare_cached("SELECT place FROM row WHERE doc_id=?")?.query_row([id], |r| r.get(0)).optional()?)
    }
    /// Until `f` returns false.
    pub fn select(&self, c: &Condition, s: &Select, mut f: impl FnMut(SummaryEntry) -> Result<bool>) -> Result<()> {
        let order = s.order.as_ref().map(|o| format!(" ORDER BY {o}")).unwrap_or_default();
        let limit = s.limit.map_or(-1, |l| i64::try_from(l).unwrap_or(-1));
        let sql = format!("SELECT {COLUMNS} FROM row WHERE {}{order} LIMIT {limit} OFFSET {}", c.sql, s.offset);
        let mut q = self.db.prepare_cached(&sql)?;
        let mut rows = q.query(params_from_iter(&c.params))?;
        while let Some(r) = self.noting(rows.next().map_err(Into::into))? {
            if !f(read(entry(r)?)?)? {
                break;
            }
        }
        Ok(())
    }
    /// Only these fields, see `value_of`. Null stands for none.
    pub fn values(&self, c: &Condition, fields: &[[String; 2]], mut f: impl FnMut(&str, &[Value]) -> Result<()>) -> Result<()> {
        let list: String = fields.iter().flatten().map(|c| format!(", {c}")).collect();
        let mut q = self.db.prepare_cached(&format!("SELECT doc_id{list} FROM row WHERE {}", c.sql))?;
        let mut rows = q.query(params_from_iter(&c.params))?;
        let mut values = vec![];
        while let Some(r) = self.noting(rows.next().map_err(Into::into))? {
            values.clear();
            for i in 0..fields.len() {
                let is = |t: &str| matches!(r.get_ref(2 * i + 1), Ok(ValueRef::Text(x)) if x == t.as_bytes());
                values.push(match r.get_ref(2 * i + 2)? {
                    ValueRef::Text(t) if is("text") => std::str::from_utf8(t)?.into(),
                    ValueRef::Text(t) => serde_json::from_slice(t)?,
                    ValueRef::Integer(n) if is("true") || is("false") => (n != 0).into(),
                    ValueRef::Integer(n) => n.into(),
                    ValueRef::Real(n) => n.into(),
                    _ => Value::Null,
                });
            }
            f(r.get_ref(0)?.as_str()?, &values)?;
        }
        Ok(())
    }
    /// Somebody reads all rows for these fields, see `value_of`. The second time they get an index with
    /// nothing else in it: that is far less to read and to decrypt than the rows.
    pub fn is_reading(&mut self, fields: Vec<[String; 2]>) -> Result<()> {
        let mut own: Vec<[String; 2]> = fields.into_iter().filter(|[_, v]| v != "last_modified").collect();
        let mut seen = std::collections::HashSet::new();
        own.retain(|f| seen.insert(f.clone()));
        if own.is_empty() || own.len() > OWN_FIELDS {
            return Ok(());
        }
        let columns: String = own.iter().map(|[t, v]| format!("{v}, {t}, ")).collect();
        let sql = format!("ON row({columns}last_modified, doc_id)");
        if !self.asked.contains(&sql) {
            self.asked.push(sql);
            return Ok(());
        }
        let own = "FROM sqlite_master WHERE type='index' AND name LIKE 'own\\_%' ESCAPE '\\'";
        let is_there = self.db.prepare_cached(&format!("SELECT 1 {own} AND substr(sql, -length(?1))=?1"))?.exists([&sql])?;
        if is_there || self.count(&Condition::all(vec![]))? < OWN_FROM {
            return Ok(());
        }
        self.write(|t| {
            let names: Vec<String> =
                t.db.prepare(&format!("SELECT name {own} ORDER BY rowid"))?.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
            for old in names.iter().rev().skip(OWN - 1) {
                t.db.execute_batch(&format!("DROP INDEX {old}"))?;
            }
            Ok(t.db.execute_batch(&format!("CREATE INDEX own_{} {sql}", ids::uuid_v4().replace('-', "")))?)
        })
    }
    pub fn all(&self, c: &Condition, s: &Select) -> Result<Vec<SummaryEntry>> {
        let mut out = vec![];
        self.select(c, s, |e| {
            out.push(e);
            Ok(true)
        })?;
        Ok(out)
    }
    /// How SQLite finds the rows.
    pub fn plan(&self, c: &Condition, s: &Select) -> Result<Vec<String>> {
        let order = s.order.as_ref().map(|o| format!(" ORDER BY {o}")).unwrap_or_default();
        let mut q = self.db.prepare(&format!("EXPLAIN QUERY PLAN SELECT {COLUMNS} FROM row WHERE {}{order}", c.sql))?;
        let rows = q.query_map(params_from_iter(&c.params), |r| r.get("detail"))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// None if the reader has to start again.
    pub fn removed_since(&self, at: &Position) -> Result<Option<Vec<String>>> {
        let now = &self.state.position;
        let lost = || self.state.lost.iter().any(|(from, to)| at.seq > *from && at.seq <= *to);
        // Nothing was removed before the beginning.
        let forgotten = at.seq < self.state.horizon && at.seq > 0;
        if at.generation != now.generation || at.seq > now.seq || forgotten || lost() {
            return Ok(None);
        }
        let mut q = self.db.prepare_cached("SELECT doc_id FROM removed WHERE seq>? ORDER BY seq")?;
        let removed = q.query_map([at.seq], |r| r.get(0))?;
        Ok(Some(removed.collect::<Result<_, _>>()?))
    }
    pub fn changes_since(&self, at: &Position) -> Result<Option<SummaryChanges>> {
        let Some(removed) = self.removed_since(at)? else { return Ok(None) };
        let entries = self.all(&Condition::since(at.seq), &Select { order: Some("seq".into()), ..Default::default() })?;
        Ok(Some(SummaryChanges { position: self.state.position.clone(), entries, removed }))
    }
    pub fn strings(&self, sql: &str) -> Result<Vec<String>> {
        let mut q = self.db.prepare_cached(sql)?;
        let rows = q.query_map([], |r| r.get(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}
fn read((mut e, fields): (SummaryEntry, String)) -> Result<SummaryEntry> {
    e.fields = serde_json::from_str(&fields).with_context(|| format!("the summary of {}", e.doc_id))?;
    Ok(e)
}
