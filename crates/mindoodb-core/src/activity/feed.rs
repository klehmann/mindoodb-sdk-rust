//! Where the events are: SQLite tables, encrypted on disk or in memory (reference:
//! `SqliteActivityTable.ts`, `MemoryActivityTable.ts`).
use super::rules::{Fields, Role};
use crate::lock::{Mutex, MutexGuard};
use crate::sqlite::{self, Kept};
use crate::store::Cursor;
use anyhow::Result;
use rusqlite::types::Value as Sql;
use rusqlite::{params, params_from_iter, OptionalExtension};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// What one person did to one thing without a longer break, or one business event.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivityEvent {
    /// The feed, `|` and its first entry, with `#` and the rule for a business event.
    pub id: String,
    pub feed_key: String,
    pub subject_doc_id: String,
    /// The rule for the subject.
    pub kind: String,
    pub verb: String,
    /// Public signing key.
    pub actor_key: String,
    /// When a server received the first and the last entry. Until then by the author's clock.
    pub first_time: i64,
    pub last_time: i64,
    /// Servers have received all of it.
    pub trusted: bool,
    /// So many entries no server has received yet.
    pub untrusted: usize,
    pub entry_count: usize,
    pub docs: Vec<EventDoc>,
    /// Of the subject, as they were then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fields: Option<Fields>,
    #[serde(default, skip_serializing_if = "super::rules::is_false")]
    pub highlight: bool,
}
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventDoc {
    pub doc_id: String,
    /// The entries the event built upon, and the last ones of it. `Db::get_at_heads` opens
    /// the document as it was then. None before if the event created it.
    pub before: Vec<String>,
    pub after: Vec<String>,
    pub entry_count: usize,
    /// Of a part, see `PartRule::fields`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fields: Option<Fields>,
}
impl ActivityEvent {
    pub fn cursor(&self) -> ActivityCursor {
        ActivityCursor { last_time: self.last_time, id: self.id.clone() }
    }
    pub(super) fn is_business(&self) -> bool {
        self.id.contains('#')
    }
}

/// The last event of a page.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivityCursor {
    pub last_time: i64,
    pub id: String,
}
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ActivityQuery {
    /// None: all there are.
    pub feed_keys: Option<Vec<String>>,
    pub subject_doc_id: Option<String>,
    pub actor_keys: Option<Vec<String>>,
    pub exclude_actor_keys: Vec<String>,
    pub verbs: Option<Vec<String>>,
    /// Only what went on until then or later.
    pub since: Option<i64>,
    pub after: Option<ActivityCursor>,
    /// At most 500, and 50 if none is given.
    pub limit: Option<usize>,
}
impl ActivityQuery {
    /// What stands behind WHERE.
    fn condition(&self) -> (String, Vec<Sql>) {
        let (mut sql, mut values) = (vec!["1".to_string()], vec![]);
        let list = |column: &str, all: &[String], values: &mut Vec<Sql>| {
            values.extend(all.iter().cloned().map(Sql::Text));
            format!("{column} IN ({})", vec!["?"; all.len()].join(","))
        };
        if let Some(id) = &self.subject_doc_id {
            sql.push(list("subject", std::slice::from_ref(id), &mut values));
        }
        if let Some(all) = &self.actor_keys {
            sql.push(list("actor", all, &mut values));
        }
        if !self.exclude_actor_keys.is_empty() {
            sql.push(format!("NOT {}", list("actor", &self.exclude_actor_keys, &mut values)));
        }
        if let Some(all) = &self.verbs {
            sql.push(list("verb", all, &mut values));
        }
        if let Some(t) = self.since {
            sql.push("last>=?".into());
            values.push(Sql::Integer(t));
        }
        if let Some(a) = &self.after {
            sql.push("(last, id)<(?,?)".into());
            values.extend([Sql::Integer(a.last_time), Sql::Text(a.id.clone())]);
        }
        (sql.join(" AND "), values)
    }
}
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivityPage {
    /// The last one first.
    pub events: Vec<ActivityEvent>,
    pub next_cursor: Option<ActivityCursor>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(super) struct Known {
    pub event: String,
    pub trusted: bool,
}
/// All about one database. As JSON it can be kept somewhere.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Feed {
    state: State,
    events: Vec<ActivityEvent>,
    entries: BTreeMap<String, Known>,
    roles: BTreeMap<String, Option<Role>>,
    subjects: BTreeMap<String, Fields>,
}
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(super) struct State {
    pub cursor: Option<Cursor>,
    pub epoch: Option<String>,
    pub rules: String,
    /// Nothing older comes in.
    pub since: i64,
    /// Entries were left out for want of these keys.
    pub no_keys: BTreeSet<String>,
    /// It was looked at once.
    pub begun: bool,
}
impl sqlite::State for State {
    const VERSION: u32 = 1;
    /// `subject` has the last that was known of each.
    const SCHEMA: &'static str = "
CREATE TABLE event (
  id TEXT NOT NULL UNIQUE, subject TEXT NOT NULL, last INTEGER NOT NULL, actor TEXT NOT NULL, verb TEXT NOT NULL, json TEXT NOT NULL);
CREATE INDEX event_last ON event(last, id);
CREATE INDEX event_subject ON event(subject, last);
CREATE TABLE event_doc (doc_id TEXT NOT NULL, event TEXT NOT NULL, PRIMARY KEY (doc_id, event)) WITHOUT ROWID;
CREATE INDEX event_doc_event ON event_doc(event);
CREATE TABLE entry (id TEXT PRIMARY KEY NOT NULL, event TEXT NOT NULL, trusted INTEGER NOT NULL) WITHOUT ROWID;
CREATE INDEX entry_event ON entry(event);
CREATE TABLE role (doc_id TEXT PRIMARY KEY NOT NULL, json TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE subject (doc_id TEXT PRIMARY KEY NOT NULL, json TEXT NOT NULL) WITHOUT ROWID;
";
}
const COLUMNS: &str = "json FROM event";
/// Everything that changes something is for the inside of `write`.
pub(super) type Table = Kept<State>;
impl Kept<State> {
    /// What a text column has under this id.
    fn one<T: DeserializeOwned>(&self, sql: &str, id: &str) -> Result<Option<T>> {
        let json: Option<String> = self.db.prepare_cached(sql)?.query_row([id], |r| r.get(0)).optional()?;
        Ok(json.map(|j| serde_json::from_str(&j)).transpose()?)
    }
    fn events(&self, rest: &str, values: &[Sql]) -> Result<Vec<ActivityEvent>> {
        let mut q = self.db.prepare_cached(&format!("SELECT {COLUMNS} {rest}"))?;
        let mut rows = q.query(params_from_iter(values))?;
        let mut out = vec![];
        while let Some(r) = rows.next()? {
            out.push(serde_json::from_str(r.get_ref(0)?.as_str()?)?);
        }
        Ok(out)
    }
    pub(super) fn event(&self, id: &str) -> Result<Option<ActivityEvent>> {
        self.one(&format!("SELECT {COLUMNS} WHERE id=?"), id)
    }
    /// Those about one of these that went on until then or later.
    pub(super) fn near(&self, subjects: &[String], since: i64) -> Result<Vec<ActivityEvent>> {
        let mut out = vec![];
        for s in subjects {
            out.extend(self.events("WHERE subject=? AND last>=?", &[Sql::Text(s.clone()), Sql::Integer(since)])?);
        }
        Ok(out)
    }
    pub(super) fn entry(&self, id: &str) -> Result<Option<Known>> {
        let mut q = self.db.prepare_cached("SELECT event, trusted FROM entry WHERE id=?")?;
        Ok(q.query_row([id], |r| Ok(Known { event: r.get(0)?, trusted: r.get(1)? })).optional()?)
    }
    /// None inside: it is no part of the feed.
    pub(super) fn role(&self, id: &str) -> Result<Option<Option<Role>>> {
        self.one("SELECT json FROM role WHERE doc_id=?", id)
    }
    pub(super) fn subject(&self, id: &str) -> Result<Option<Fields>> {
        self.one("SELECT json FROM subject WHERE doc_id=?", id)
    }
    pub(super) fn put_event(&self, e: &ActivityEvent) -> Result<()> {
        self.db.prepare_cached("INSERT OR REPLACE INTO event VALUES (?,?,?,?,?,?)")?.execute(params![
            e.id,
            e.subject_doc_id,
            e.last_time,
            e.actor_key,
            e.verb,
            serde_json::to_string(e)?
        ])?;
        for d in &e.docs {
            self.db.prepare_cached("INSERT OR IGNORE INTO event_doc VALUES (?,?)")?.execute([&d.doc_id, &e.id])?;
        }
        Ok(())
    }
    pub(super) fn put_entry(&self, id: &str, k: &Known) -> Result<()> {
        self.db.prepare_cached("INSERT OR REPLACE INTO entry VALUES (?,?,?)")?.execute(params![id, k.event, k.trusted])?;
        Ok(())
    }
    pub(super) fn put_role(&self, id: &str, role: &Option<Role>) -> Result<()> {
        self.db.prepare_cached("INSERT OR REPLACE INTO role VALUES (?,?)")?.execute([id, &serde_json::to_string(role)?])?;
        Ok(())
    }
    pub(super) fn put_subject(&self, id: &str, fields: &Fields) -> Result<()> {
        self.db.prepare_cached("INSERT OR REPLACE INTO subject VALUES (?,?)")?.execute([id, &serde_json::to_string(fields)?])?;
        Ok(())
    }
    pub(super) fn forget_roles(&self) -> Result<()> {
        self.db.execute("DELETE FROM role", [])?;
        Ok(())
    }
    fn drop_event(&self, id: &str) -> Result<()> {
        for sql in ["DELETE FROM event WHERE id=?", "DELETE FROM event_doc WHERE event=?", "DELETE FROM entry WHERE event=?"] {
            self.db.prepare_cached(sql)?.execute([id])?;
        }
        Ok(())
    }
    fn prune(&mut self, before: i64) -> Result<usize> {
        self.write(|t| {
            t.state.since = t.state.since.max(before);
            for (table, id) in [("event_doc", "event"), ("entry", "event")] {
                t.db.execute(&format!("DELETE FROM {table} WHERE {id} IN (SELECT id FROM event WHERE last<?)"), [before])?;
            }
            Ok(t.db.execute("DELETE FROM event WHERE last<?", [before])?)
        })
    }
    /// The document was deleted for good.
    pub(super) fn forget(&mut self, doc_id: &str) -> Result<()> {
        self.write(|t| {
            t.db.execute("DELETE FROM role WHERE doc_id=?", [doc_id])?;
            t.db.execute("DELETE FROM subject WHERE doc_id=?", [doc_id])?;
            for mut e in t.events("WHERE subject=?1 OR id IN (SELECT event FROM event_doc WHERE doc_id=?1)", &[Sql::Text(doc_id.into())])? {
                e.docs.retain(|d| d.doc_id != doc_id);
                if e.subject_doc_id == doc_id || e.docs.is_empty() {
                    t.drop_event(&e.id)?;
                } else {
                    t.put_event(&e)?;
                }
            }
            t.db.execute("DELETE FROM event_doc WHERE doc_id=?", [doc_id])?;
            Ok(())
        })
    }
    fn export(&self) -> Result<Feed> {
        fn all<T: DeserializeOwned>(t: &Table, sql: &str) -> Result<BTreeMap<String, T>> {
            let mut q = t.db.prepare(sql)?;
            let rows = q.query_map([], |r| Ok((r.get(0)?, r.get::<_, String>(1)?)))?;
            rows.map(|r| r.map_err(anyhow::Error::from).and_then(|(id, json)| Ok((id, serde_json::from_str(&json)?)))).collect()
        }
        let entries = {
            let mut q = self.db.prepare("SELECT id, event, trusted FROM entry")?;
            let rows = q.query_map([], |r| Ok((r.get(0)?, Known { event: r.get(1)?, trusted: r.get(2)? })))?;
            rows.collect::<Result<_, _>>()?
        };
        Ok(Feed {
            state: self.state.clone(),
            events: self.events("ORDER BY id", &[])?,
            entries,
            roles: all(self, "SELECT doc_id, json FROM role")?,
            subjects: all(self, "SELECT doc_id, json FROM subject")?,
        })
    }
    fn of(feed: Feed) -> Result<Self> {
        let mut t = Self::new(None)?;
        t.write(|t| {
            t.state = feed.state;
            feed.events.iter().try_for_each(|e| t.put_event(e))?;
            feed.entries.iter().try_for_each(|(id, k)| t.put_entry(id, k))?;
            feed.roles.iter().try_for_each(|(id, r)| t.put_role(id, r))?;
            feed.subjects.iter().try_for_each(|(id, f)| t.put_subject(id, f))
        })?;
        Ok(t)
    }
}

/// The feeds of any number of databases, also of several tenants.
#[derive(Default)]
pub struct Activities(Mutex<BTreeMap<String, Table>>);
impl Activities {
    #[track_caller]
    pub(super) fn feeds(&self) -> MutexGuard<'_, BTreeMap<String, Table>> {
        self.0.lock().unwrap()
    }
    pub fn keys(&self) -> Vec<String> {
        self.feeds().keys().cloned().collect()
    }
    /// The events of all these feeds together.
    pub fn query(&self, q: &ActivityQuery) -> Result<ActivityPage> {
        let limit = q.limit.unwrap_or(50).clamp(1, 500);
        let feeds = self.feeds();
        let (condition, mut values) = q.condition();
        values.push(Sql::Integer(limit as i64 + 1));
        let mut found: Vec<ActivityEvent> = vec![];
        for (_, t) in feeds.iter().filter(|(key, _)| q.feed_keys.as_ref().is_none_or(|k| k.contains(key))) {
            found.extend(t.noting(t.events(&format!("WHERE {condition} ORDER BY last DESC, id DESC LIMIT ?"), &values))?);
        }
        found.sort_by(|a, b| (b.last_time, &b.id).cmp(&(a.last_time, &a.id)));
        let more = found.len() > limit;
        found.truncate(limit);
        let next_cursor = found.last().filter(|_| more).map(|e| e.cursor());
        Ok(ActivityPage { events: found, next_cursor })
    }
    /// Removes older events, and nothing so old comes in again. Returns how many.
    pub fn prune(&self, key: &str, before: i64) -> Result<usize> {
        self.feeds().get_mut(key).map_or(Ok(0), |t| t.prune(before))
    }
    /// The next update builds it again.
    pub fn clear(&self, key: &str) -> Result<()> {
        self.feeds().remove(key).map_or(Ok(()), |mut t| t.leave_file())
    }
    /// Lets go of its file, if it has one.
    pub(crate) fn close(&self, key: &str) {
        self.feeds().remove(key);
    }
    pub fn export(&self, key: &str) -> Result<Option<Feed>> {
        self.feeds().get(key).map(|t| t.export()).transpose()
    }
    pub fn import(&self, key: &str, feed: Feed) -> Result<()> {
        self.feeds().insert(key.into(), Table::of(feed)?);
        Ok(())
    }
}
