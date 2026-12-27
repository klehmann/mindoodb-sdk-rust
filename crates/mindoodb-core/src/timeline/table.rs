//! Where the versions are: SQLite tables, encrypted on disk or in memory (reference:
//! `history/HistoryTable.ts`).
use super::access::Checkpoints;
use super::build::Outcome;
use super::config::Resolved;
use super::{Run, Timeline, Version};
use crate::attribution::Attribution;
use crate::sqlite::{self, Kept};
use crate::summary::sql::Condition;
use anyhow::Result;
use rusqlite::types::Value as Sql;
use rusqlite::{params, params_from_iter, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};

/// So many names are kept in memory.
const NAMES: usize = 1000;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(super) struct State {
    pub config: Resolved,
    pub epoch: String,
    /// Everything before is in here.
    pub cursor: i64,
    pub covered_until: Option<i64>,
    /// Of the store when it was last compared with it, see `Backend::gaps`.
    pub gaps: Option<i64>,
    /// The rules that decided what counts. None: everything did.
    pub access: Option<Access>,
    pub docs: usize,
    pub versions: usize,
    pub spans: usize,
}
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(super) struct Access {
    pub rules: Checkpoints,
    pub metadata_signature_since: Option<i64>,
}
impl sqlite::State for State {
    const VERSION: u32 = 3;
    /// `ended` is when the first version or run ended that did, `changed` when the last
    /// version began. `dirty` is to be read again, whatever its place, `missing` has no key.
    /// `signer`, with access control: everyone who wrote in the documents, see `Tenant::signers`.
    const SCHEMA: &'static str = "
CREATE TABLE doc (
  doc_id TEXT NOT NULL UNIQUE, place INTEGER NOT NULL, versions INTEGER NOT NULL, spans INTEGER NOT NULL,
  changed INTEGER NOT NULL, ended INTEGER, key_id TEXT NOT NULL, json TEXT NOT NULL);
CREATE INDEX doc_key ON doc(key_id);
CREATE INDEX doc_ended ON doc(ended) WHERE ended IS NOT NULL;
CREATE TABLE run (
  run TEXT NOT NULL, doc_id TEXT NOT NULL, since INTEGER NOT NULL, until INTEGER NOT NULL, via TEXT NOT NULL, app TEXT,
  json TEXT NOT NULL, PRIMARY KEY (run, doc_id)) WITHOUT ROWID;
CREATE INDEX run_doc ON run(doc_id);
CREATE TABLE missing (doc_id TEXT PRIMARY KEY NOT NULL, place INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE dirty (doc_id TEXT PRIMARY KEY NOT NULL) WITHOUT ROWID;
CREATE TABLE name (id INTEGER PRIMARY KEY, text TEXT NOT NULL UNIQUE);
CREATE TABLE signer (key TEXT PRIMARY KEY NOT NULL, sum TEXT NOT NULL) WITHOUT ROWID;
";
}
const EMPTY: &str = "DELETE FROM doc; DELETE FROM run; DELETE FROM missing; DELETE FROM dirty; DELETE FROM name; DELETE FROM signer;";

pub(super) struct Index {
    pub table: Kept<State>,
    /// Keys and removals when it was last compared with the store. New after a start.
    pub keys: Option<String>,
    pub removals: Option<u64>,
    /// The same for the directory: which one, and the administrators then.
    pub directory: Option<(u64, Vec<String>)>,
    names: RefCell<HashMap<u32, String>>,
}
impl Index {
    pub fn new(table: Kept<State>) -> Self {
        Self { table, keys: None, removals: None, directory: None, names: RefCell::default() }
    }
    pub fn write<T>(&mut self, f: impl FnOnce(&mut Kept<State>) -> Result<T>) -> Result<T> {
        self.table.write(f).inspect_err(|_| self.names.borrow_mut().clear())
    }
    pub fn reset(&mut self, state: State) -> Result<()> {
        self.names.borrow_mut().clear();
        (self.keys, self.removals, self.directory) = (None, None, None);
        self.write(|t| {
            t.db.execute_batch(EMPTY)?;
            t.state = state;
            Ok(())
        })
    }
    /// The documents, in no order. `changed`: only those with a version from then on or later.
    pub fn each(
        &self,
        prefixes: &[String],
        only: Option<&String>,
        changed: Option<i64>,
        mut f: impl FnMut(String, Timeline) -> Result<()>,
    ) -> Result<()> {
        let mut wanted = vec![Condition::id_prefixes(prefixes)];
        wanted.extend(only.map(|id| Condition::new("doc_id=?", vec![Sql::Text(id.clone())], true)));
        wanted.extend(changed.map(|t| Condition::new("changed>=?", vec![Sql::Integer(t)], true)));
        let c = Condition::all(wanted);
        let mut read = || -> Result<()> {
            let mut q = self.table.db.prepare_cached(&format!("SELECT doc_id, json FROM doc WHERE {}", c.sql))?;
            let mut rows = q.query(params_from_iter(&c.params))?;
            while let Some(r) = rows.next()? {
                f(r.get(0)?, Timeline { versions: serde_json::from_str(r.get_ref(1)?.as_str()?)? })?;
            }
            Ok(())
        };
        self.table.noting(read())
    }
    /// The last ones first, as pairs of when they ended and their names.
    pub fn runs(&self, c: &Condition, after: Option<&(i64, String)>, limit: usize) -> Result<Vec<(i64, String)>> {
        let (after, mut values) = match after {
            None => ("", c.params.clone()),
            Some((t, run)) => {
                let mut all = c.params.clone();
                all.extend([Sql::Integer(*t), Sql::Text(run.clone())]);
                (" HAVING (max(until), run) < (?, ?)", all)
            }
        };
        values.push(Sql::Integer(limit as i64));
        let read = || -> Result<_> {
            let mut q = self.table.db.prepare_cached(&format!(
                "SELECT max(until) AS last, run FROM run WHERE {} GROUP BY run{after} ORDER BY last DESC, run DESC LIMIT ?",
                c.sql
            ))?;
            let rows = q.query_map(params_from_iter(&values), |r| Ok((r.get(0)?, r.get(1)?)))?;
            Ok(rows.collect::<Result<_, _>>()?)
        };
        self.table.noting(read())
    }
    /// What it did to each document.
    pub fn parts(&self, run: &str, c: &Condition) -> Result<Vec<(String, Run)>> {
        let read = || -> Result<_> {
            let mut q = self.table.db.prepare_cached(&format!("SELECT doc_id, json FROM run WHERE {} AND run=?", c.sql))?;
            let mut all = c.params.clone();
            all.push(Sql::Text(run.into()));
            let mut rows = q.query(params_from_iter(&all))?;
            let mut out = vec![];
            while let Some(r) = rows.next()? {
                out.push((r.get(0)?, serde_json::from_str(r.get_ref(1)?.as_str()?)?));
            }
            Ok(out)
        };
        self.table.noting(read())
    }
    fn name(&self, id: u32) -> Result<String> {
        let mut names = self.names.borrow_mut();
        if let Some(n) = names.get(&id) {
            return Ok(n.clone());
        }
        let read = self.table.db.prepare_cached("SELECT text FROM name WHERE id=?")?.query_row([id], |r| r.get::<_, String>(0));
        let name = self.table.noting(read.map_err(Into::into))?;
        if names.len() >= NAMES {
            names.clear();
        }
        names.insert(id, name.clone());
        Ok(name)
    }
    pub fn author(&self, id: u32) -> Result<String> {
        Ok(self.name(id)?.split_off(AUTHOR.len()))
    }
    pub fn agent(&self, id: Option<u32>) -> Result<Option<Attribution>> {
        id.map(|id| Ok(serde_json::from_str(&self.name(id)?[AGENT.len()..])?)).transpose()
    }
}
const AUTHOR: &str = "a:";
const AGENT: &str = "g:";

/// All but the first are for the inside of `write`.
impl Kept<State> {
    /// Also of one that cannot be read. None: it is not in here.
    pub(super) fn place(&self, id: &str) -> Result<Option<i64>> {
        let sql = "SELECT place FROM doc WHERE doc_id=?1 UNION ALL SELECT place FROM missing WHERE doc_id=?1";
        Ok(self.db.prepare_cached(sql)?.query_row([id], |r| r.get(0)).optional()?)
    }
    fn id_of(&self, name: String) -> Result<u32> {
        let known = self.db.prepare_cached("SELECT id FROM name WHERE text=?")?.query_row([&name], |r| r.get(0)).optional()?;
        match known {
            Some(id) => Ok(id),
            None => Ok(self.db.prepare_cached("INSERT INTO name(text) VALUES (?) RETURNING id")?.query_row([name], |r| r.get(0))?),
        }
    }
    pub(super) fn put(&mut self, id: &str, place: i64, outcome: Outcome) -> Result<()> {
        self.remove(id)?;
        match outcome {
            Outcome::Nothing => {}
            Outcome::Unreadable => {
                self.db.prepare_cached("INSERT INTO missing VALUES (?,?)")?.execute(params![id, place])?;
            }
            Outcome::Built(b) => {
                let mut versions = vec![];
                for (v, author, agent) in b.versions {
                    let author = self.id_of(format!("{AUTHOR}{author}"))?;
                    let agent = agent.map(|a| self.id_of(format!("{AGENT}{}", serde_json::to_string(&a)?))).transpose()?;
                    versions.push(Version { author, agent, ..v });
                }
                let mut runs = vec![];
                for (r, author) in b.runs {
                    runs.push(Run { author: self.id_of(format!("{AUTHOR}{author}"))?, ..r });
                }
                self.insert(id, place, &b.key_id, Timeline { versions }, runs)?;
            }
        }
        Ok(())
    }
    fn insert(&mut self, id: &str, place: i64, key_id: &str, t: Timeline, runs: Vec<Run>) -> Result<()> {
        let spans: usize = (0..self.state.config.fields.len()).map(|f| t.spans(f).len()).sum();
        let ended = t.versions.iter().filter_map(|v| v.to).chain(runs.iter().map(|r| r.to)).min();
        let changed = t.versions.last().map_or(i64::MIN, |v| v.from);
        self.db.prepare_cached("INSERT INTO doc VALUES (?,?,?,?,?,?,?,?)")?.execute(params![
            id,
            place,
            t.versions.len() as i64,
            spans as i64,
            changed,
            ended,
            key_id,
            serde_json::to_string(&t.versions)?
        ])?;
        for r in runs {
            let json = serde_json::to_string(&r)?;
            self.db
                .prepare_cached("INSERT INTO run VALUES (?,?,?,?,?,?,?)")?
                .execute(params![r.run, id, r.from, r.to, r.via, r.app, json])?;
        }
        self.state.docs += 1;
        self.state.versions += t.versions.len();
        self.state.spans += spans;
        Ok(())
    }
    pub(super) fn remove(&mut self, id: &str) -> Result<()> {
        for table in ["dirty", "missing", "run"] {
            self.db.prepare_cached(&format!("DELETE FROM {table} WHERE doc_id=?"))?.execute([id])?;
        }
        let old: Option<(i64, i64)> = {
            let mut q = self.db.prepare_cached("DELETE FROM doc WHERE doc_id=? RETURNING versions, spans")?;
            q.query_row([id], |r| Ok((r.get(0)?, r.get(1)?))).optional()?
        };
        if let Some((versions, spans)) = old {
            self.state.docs -= 1;
            self.state.versions -= versions as usize;
            self.state.spans -= spans as usize;
        }
        Ok(())
    }
    pub(super) fn forget_before(&mut self, t: i64) -> Result<()> {
        loop {
            type Old = (String, i64, String, String);
            let old: Vec<Old> = {
                let mut q = self.db.prepare_cached("SELECT doc_id, place, key_id, json FROM doc WHERE ended<=? LIMIT 100")?;
                let rows = q.query_map([t], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
                rows.collect::<Result<_, _>>()?
            };
            if old.is_empty() {
                return Ok(());
            }
            for (id, place, key_id, json) in old {
                let mut versions: Vec<Version> = serde_json::from_str(&json)?;
                versions.retain(|v| v.to.is_none_or(|to| to > t));
                let runs: Vec<Run> = {
                    let mut q = self.db.prepare_cached("SELECT json FROM run WHERE doc_id=? AND until>?")?;
                    let rows = q.query_map(params![id, t], |r| r.get::<_, String>(0))?;
                    rows.map(|json| Ok(serde_json::from_str(&json?)?)).collect::<Result<_>>()?
                };
                self.remove(&id)?;
                if !versions.is_empty() || !runs.is_empty() {
                    self.insert(&id, place, &key_id, Timeline { versions }, runs)?;
                }
            }
        }
    }
    /// Ids that this gives, ordered, behind the last one, at most 1000.
    pub(super) fn ids_after(&self, table: &str, last: &str) -> Result<Vec<String>> {
        let mut q = self.db.prepare_cached(&format!("SELECT doc_id FROM {table} WHERE doc_id>? ORDER BY doc_id LIMIT 1000"))?;
        let rows = q.query_map([last], |r| r.get(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
    pub(super) fn signers(&self) -> Result<Vec<(String, String)>> {
        let mut q = self.db.prepare_cached("SELECT key, sum FROM signer")?;
        let rows = q.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
    pub(super) fn has_signer(&self, key: &str) -> Result<bool> {
        Ok(self.db.prepare_cached("SELECT 1 FROM signer WHERE key=?")?.exists([key])?)
    }
    pub(super) fn put_signer(&self, key: &str, sum: &str) -> Result<()> {
        self.db.prepare_cached("INSERT OR REPLACE INTO signer VALUES (?,?)")?.execute([key, sum])?;
        Ok(())
    }
    pub(super) fn is_dirty(&self, id: &str) -> Result<bool> {
        Ok(self.db.prepare_cached("SELECT 1 FROM dirty WHERE doc_id=?")?.exists([id])?)
    }
    pub(super) fn set_dirty(&self, id: &str) -> Result<()> {
        self.db.prepare_cached("INSERT OR IGNORE INTO dirty VALUES (?)")?.execute([id])?;
        Ok(())
    }
    /// Those without a key, and those whose key is none of these any more.
    pub(super) fn keys_changed(&self, has: impl Fn(&str) -> bool, used: &BTreeSet<String>) -> Result<()> {
        self.db.execute("INSERT OR IGNORE INTO dirty SELECT doc_id FROM missing", [])?;
        for key in used.iter().filter(|k| !has(k)) {
            self.db.execute("INSERT OR IGNORE INTO dirty SELECT doc_id FROM doc WHERE key_id=?", [key])?;
        }
        Ok(())
    }
    pub(super) fn used_keys(&self) -> Result<BTreeSet<String>> {
        let mut q = self.db.prepare("SELECT DISTINCT key_id FROM doc")?;
        let rows = q.query_map([], |r| r.get(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}
