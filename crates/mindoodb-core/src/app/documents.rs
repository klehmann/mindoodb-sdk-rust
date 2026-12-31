//! What an app does with documents beyond reading and writing them: who may read one, copies,
//! conflicts, archives, what the history index knows, the entries, and the words in files that only the app can read. As JSON, so that each
//! platform needs one call; `database.rs` has the same for a client with the interface of the
//! TypeScript variant.
use super::database::named;
use super::show::Names;
use super::{full_name, others, App};
use crate::conflicts::Search;
use crate::copy::{CopyOptions, Target};
use crate::db::{Db, NewDoc};
use crate::entry::EntryMeta;
use crate::sealed::{Listed, Reader, ReaderOptions};
use crate::store::{Cursor, ScanFilter};
use crate::tenant::Kind;
use crate::timeline::{
    AgentRunsQuery, ChangeStat, ChangeStats, ChangeStatsQuery, ChangesBy, DurationsQuery, HistoryConfig, HistoryQuery, TrendQuery,
};
use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

#[derive(Deserialize)]
#[serde(tag = "do", rename_all = "camelCase", rename_all_fields = "camelCase")]
enum Ask {
    /// Only for `readers` and the person at this device.
    Create {
        fields: Map<String, Value>,
        readers: Option<Vec<String>>,
        /// Or for all who have this one, see `App::keys`.
        key: Option<String>,
        /// The id starts with it and `_`.
        id_prefix: Option<String>,
    },
    /// Null if everybody with the key of the database can read it.
    Readers {
        id: String,
    },
    AddReaders {
        id: String,
        readers: Vec<String>,
    },
    RemoveReaders {
        id: String,
        readers: Vec<String>,
    },
    Copy(Copy),
    Conflicts {
        id: String,
    },
    UnreadFiles {
        after: String,
        limit: usize,
    },
    TakeFileText {
        file: String,
        text: Option<String>,
    },
    HistorySetup,
    SetHistorySetup {
        setup: Option<Value>,
    },
    QueryHistory {
        query: Value,
    },
    AgentRuns {
        query: Value,
    },
    Durations {
        query: Value,
    },
    Transitions {
        query: Value,
    },
    Trend {
        query: Value,
    },
    ChangeStats {
        query: Value,
    },
    ScanEntries {
        since: Option<String>,
        limit: usize,
    },
    SendLive {
        kind: String,
        #[serde(default)]
        data: Value,
        key: Option<String>,
    },
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Copy {
    id: String,
    to: String,
    /// Another one that is open here.
    tenant: Option<String>,
    #[serde(default)]
    same_id: bool,
    #[serde(default)]
    history: bool,
    readers: Option<Vec<String>>,
}

fn people(names: &[String]) -> Result<Vec<Reader>> {
    names.iter().map(|n| Ok(Reader::User(full_name(n)?))).collect()
}
fn shown(l: &Listed) -> Value {
    json!({ "id": l.id, "label": l.label, "isDevice": l.is_device })
}
/// Somebody who is not found is an error, and not left out.
const ALL: ReaderOptions = ReaderOptions { without_me: false, strict: true, without_history: false, signer: None };

impl App {
    /// `{ "do": "readers", "id" }` and others, see `Ask`. `db` can also be one of a draft or of the past.
    pub fn documents(&self, db: &str, request: &str) -> Result<String> {
        let ask: Ask = serde_json::from_str(request).context("the request is not valid")?;
        let name = db;
        let db = self.db(db)?;
        let out = match ask {
            Ask::Create { fields, readers, key, id_prefix } => {
                ensure!(readers.is_none() || key.is_none(), "a document has readers or a key, not both");
                let readers = readers.as_deref().map(people).transpose()?;
                let (key_id, id_prefix) = (key.as_deref(), id_prefix.as_deref());
                json!(db.create_doc(NewDoc { values: fields, readers, key_id, id_prefix, strict: true, ..Default::default() })?.id)
            }
            Ask::Readers { id } => {
                let doc = db.get(&id)?;
                if doc.is_sealed() {
                    doc.readers()?.iter().map(shown).collect()
                } else {
                    Value::Null
                }
            }
            Ask::AddReaders { id, readers } => {
                db.add_readers(&mut db.get(&id)?, &people(&readers)?, &ALL)?;
                Value::Null
            }
            Ask::RemoveReaders { id, readers } => {
                db.remove_readers(&mut db.get(&id)?, &people(&readers)?, &ALL)?;
                Value::Null
            }
            Ask::Copy(c) => {
                let elsewhere = c.tenant.filter(|t| t != self.tenant.id()).map(|t| others::find(&t)).transpose()?;
                let to = match &elsewhere {
                    Some(t) => super::draft::database(t, &c.to)?,
                    None => self.db(&c.to)?,
                };
                let readers = c.readers.as_deref().map(people).transpose()?;
                let target = if c.same_id { Target::Same } else { Target::New };
                let o = CopyOptions { history: c.history, target, readers: readers.as_deref(), reader_options: ALL, ..Default::default() };
                json!(db.copy_doc(&c.id, &to, &o)?.doc_id)
            }
            Ask::Conflicts { id } => {
                let found = db.conflicts(&id, &Search { open: true, ..Default::default() })?.found;
                let one = |c: &crate::conflicts::Conflict| {
                    let values: Vec<_> = c.sides.iter().map(|s| &s.value).collect();
                    json!({ "field": named(&c.path), "path": c.path, "at": c.entry.created_at, "values": values })
                };
                found.iter().filter(|c| c.open).map(one).collect()
            }
            Ask::SendLive { kind, data, key } => {
                self.send_live(name, &kind, data, key.as_deref())?;
                Value::Null
            }
            Ask::UnreadFiles { after, limit } => return self.unread_files(name, &after, limit),
            Ask::TakeFileText { file, text } => {
                self.take_file_text(name, &file, text.as_deref())?;
                Value::Null
            }
            Ask::HistorySetup => json!(db.history_setup()?.filter(|c| c.enabled)),
            Ask::SetHistorySetup { setup } => {
                let on = |s: &Value| HistoryConfig::from_json(s).map(|c| HistoryConfig { enabled: true, ..c }).context("this is no setup");
                db.set_history_setup(setup.as_ref().map(on).transpose()?.as_ref())?;
                Value::Null
            }
            Ask::QueryHistory { query } => self.with_names(json!(db.query_history(&HistoryQuery::from_json(&query)?)?), "rows")?,
            Ask::AgentRuns { query } => self.with_names(json!(db.agent_runs(&AgentRunsQuery::from_json(&query)?)?), "runs")?,
            Ask::Durations { query } => json!(db.durations(&DurationsQuery::from_json(&query)?)?),
            Ask::Transitions { query } => json!(db.transitions(&DurationsQuery::from_json(&query)?)?),
            Ask::Trend { query } => json!(db.trend(&TrendQuery::from_json(&query)?)?),
            Ask::ChangeStats { query } => {
                let query = ChangeStatsQuery::from_json(&query)?;
                json!(if query.group_by == ChangesBy::Author { self.by_person(&db, query)? } else { db.change_stats(&query)? })
            }
            Ask::ScanEntries { since, limit } => self.scan_entries(name, since.as_deref(), limit)?,
        };
        Ok(out.to_string())
    }

    /// Who is behind the `author` of each one, as `by`.
    fn with_names(&self, mut result: Value, all: &str) -> Result<Value> {
        let mut names = Names::of(&self.tenant);
        for r in result[all].as_array_mut().into_iter().flatten() {
            r["by"] = names.get(r["author"].as_str().unwrap_or_default())?.into();
        }
        Ok(result)
    }
    /// One for each person, whatever devices they have.
    fn by_person(&self, db: &Db, query: ChangeStatsQuery) -> Result<ChangeStats> {
        let (limit, mut names) = (query.limit, Names::of(&self.tenant));
        let found = db.change_stats(&ChangeStatsQuery { limit: None, ..query })?;
        let mut people: BTreeMap<String, ChangeStat> = BTreeMap::new();
        for s in found.stats {
            let name = names.get(&s.key)?;
            let p = people.entry(name).or_insert_with_key(|key| ChangeStat { key: key.clone(), ..Default::default() });
            (p.changes, p.sets) = (p.changes + s.changes, p.sets + s.sets);
        }
        let mut stats: Vec<_> = people.into_values().collect();
        stats.sort_by(|x, y| (y.changes, y.sets, &x.key).cmp(&(x.changes, x.sets, &y.key)));
        stats.truncate(limit.unwrap_or(usize::MAX));
        Ok(ChangeStats { stats, ..found })
    }
    /// The signed entries that came to this device after a place, in the order they came, without their
    /// content. One comes again when a server has confirmed it.
    fn scan_entries(&self, db: &str, since: Option<&str>, limit: usize) -> Result<Value> {
        ensure!(!super::draft::is_past(db), "a database of the past has no entries of its own; ask the database itself");
        let place = |s: &str| {
            let (order, id) = s.split_once(':')?;
            Some(Cursor { receipt_order: order.parse().ok()?, id: id.into() })
        };
        let since = since.map(|s| place(s).context("this is no place among the entries")).transpose()?;
        let page = {
            let store = super::draft::entries(&self.tenant, db, Kind::Docs)?;
            let store = store.lock().unwrap();
            store.scan_filtered(since.as_ref(), limit.max(1), &ScanFilter::default())?
        };
        let mut names = Names::of(&self.tenant);
        let one = |m: &EntryMeta| {
            let by = names.get(&m.created_by_public_key)?;
            Ok(json!({
                "id": m.id, "docId": m.doc_id, "kind": m.entry_type, "at": m.created_at, "receivedAt": m.received_at,
                "author": m.created_by_public_key, "by": by, "dependsOn": m.dependency_ids, "size": m.original_size,
            }))
        };
        let entries = page.entries.iter().map(one).collect::<Result<Vec<_>>>()?;
        let next = page.next.map_or("0:".into(), |c| format!("{}:{}", c.receipt_order, c.id));
        Ok(json!({ "entries": entries, "next": next, "more": page.more }))
    }

    /// Documents with their history and files, to be kept somewhere else. Not encrypted: whoever has
    /// the archive can read them.
    pub fn export_docs(&self, db: &str, docs: &[String]) -> Result<Vec<u8>> {
        ensure!(!docs.is_empty(), "no documents to export");
        self.export_archive(db, docs, "{}")
    }
    /// Returns the ids of the documents. What is there already is merged with them.
    pub fn import_docs(&self, db: &str, archive: &[u8]) -> Result<Vec<String>> {
        let done = self.import_archive(db, archive, "{}", false)?;
        Ok(serde_json::from_value(done["importedDocIds"].clone())?)
    }
}
