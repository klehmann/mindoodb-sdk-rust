//! Stores that are in another process or thread: an app and its extension with one database, or
//! a web page whose files belong to a worker (reference: `RpcContentAddressedStore.ts`,
//! `StoreRpcServer.ts`). One side has [`RemoteStores`], the other a [`Host`], and an app brings
//! the [`Link`] between them. The host trusts whoever has the link.
use super::{Backend, Cursor, Page, ScanFilter, Sizes, Stats, Stores};
use crate::entry::{Entry, EntryMeta};
use crate::framing::{put_chunk, put_json, Reader};
use crate::lock::Mutex;
use crate::tenant::Kind;
use crate::time::Until;
use anyhow::{bail, Context, Result};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

/// Both sides must have the same. They are parts of one app.
const VERSION: u32 = 1;

/// Takes a request to [`Host::answer`] and brings the answer back.
pub trait Link: Send + Sync {
    fn call(&self, request: &[u8]) -> Result<Vec<u8>>;
}

#[derive(Serialize, Deserialize)]
struct Request {
    v: u32,
    scope: String,
    db: String,
    kind: String,
    what: What,
}
/// The methods of `Stores` and `Backend`. Contents of entries follow the request.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
enum What {
    Has,
    DbIds,
    Remove,
    AreDurable,
    Open,
    LastOrder,
    Note(String),
    SetNote(String, String),
    DeleteNote(String),
    Notes(String),
    Put(Vec<EntryMeta>),
    Replace(Vec<EntryMeta>),
    Delete(Vec<String>),
    Clear,
    Get(String),
    GetMeta(String),
    Scan(Option<Cursor>, usize, ScanFilter),
    Present(Vec<String>),
    DocEntries(String),
    ReplayIds(String),
    CountChanges(String),
    HasDoc(String),
    DocIds(String, usize),
    DocPlace(String),
    ChangedDocs(i64, Option<Until>),
    AllIds,
    Stats,
    Sizes,
}

/// What a tenant's stores look like from the other side.
pub struct RemoteStores {
    link: Arc<dyn Link>,
    scope: String,
    are_durable: bool,
}
impl RemoteStores {
    /// `scope` says which stores of the host: usually the tenant.
    pub fn connect(link: Arc<dyn Link>, scope: &str) -> Result<Self> {
        let place = Place { link, scope: scope.into(), db: String::new(), kind: Kind::Docs };
        let are_durable = place.ask(What::AreDurable)?;
        Ok(Self { link: place.link, scope: place.scope, are_durable })
    }
    fn place(&self, db: &str, kind: Kind) -> Place {
        Place { link: self.link.clone(), scope: self.scope.clone(), db: db.into(), kind }
    }
}
impl Stores for RemoteStores {
    fn open(&self, db_id: &str, kind: Kind) -> Result<Box<dyn Backend>> {
        let at = self.place(db_id, kind);
        let (epoch, last): (String, i64) = at.ask(What::Open)?;
        Ok(Box::new(RemoteBackend { at, epoch, last: last.into() }))
    }
    fn has(&self, db_id: &str, kind: Kind) -> bool {
        self.place(db_id, kind).ask(What::Has).unwrap_or(false)
    }
    fn db_ids(&self) -> Result<BTreeSet<String>> {
        self.place("", Kind::Docs).ask(What::DbIds)
    }
    fn remove(&self, db_id: &str) -> Result<()> {
        self.place(db_id, Kind::Docs).ask(What::Remove)
    }
    fn are_durable(&self) -> bool {
        self.are_durable
    }
}

struct Place {
    link: Arc<dyn Link>,
    scope: String,
    db: String,
    kind: Kind,
}
impl Place {
    fn call(&self, what: What, contents: &[&Entry]) -> Result<Vec<u8>> {
        let mut out = vec![];
        put_json(&mut out, &Request { v: VERSION, scope: self.scope.clone(), db: self.db.clone(), kind: self.kind.name().into(), what })?;
        contents.iter().for_each(|e| put_chunk(&mut out, &e.data));
        self.link.call(&out)
    }
    fn ask<T: DeserializeOwned>(&self, what: What) -> Result<T> {
        read_answer(&mut Reader(&self.call(what, &[])?))
    }
    fn entries(&self, what: What) -> Result<Vec<Entry>> {
        let answer = self.call(what, &[])?;
        let mut r = Reader(&answer);
        let metas: Vec<EntryMeta> = read_answer(&mut r)?;
        metas.into_iter().map(|meta| Ok(Entry { meta, data: r.require()?.to_vec() })).collect()
    }
}
fn read_answer<T: DeserializeOwned>(r: &mut Reader) -> Result<T> {
    match serde_json::from_slice(r.require()?)? {
        Answer::Done(v) => serde_json::from_value(v).context("an answer that this version does not understand"),
        Answer::Failed(why) => bail!(why),
    }
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
enum Answer {
    Done(Value),
    Failed(String),
}

struct RemoteBackend {
    at: Place,
    epoch: String,
    /// The last order the host told, for when it cannot be reached.
    last: AtomicI64,
}
impl Backend for RemoteBackend {
    fn epoch(&self) -> Result<String> {
        Ok(self.epoch.clone())
    }
    fn last_order(&self) -> i64 {
        // Someone else may have written.
        if let Ok(n) = self.at.ask(What::LastOrder) {
            self.last.store(n, Ordering::Relaxed);
        }
        self.last.load(Ordering::Relaxed)
    }
    fn meta(&self, key: &str) -> Result<Option<String>> {
        self.at.ask(What::Note(key.into()))
    }
    fn set_meta(&mut self, key: &str, value: &str) -> Result<()> {
        self.at.ask(What::SetNote(key.into(), value.into()))
    }
    fn delete_meta(&mut self, key: &str) -> Result<()> {
        self.at.ask(What::DeleteNote(key.into()))
    }
    fn metas_starting(&self, prefix: &str) -> Result<Vec<(String, String)>> {
        self.at.ask(What::Notes(prefix.into()))
    }
    fn put(&mut self, entries: &[&Entry]) -> Result<usize> {
        if entries.is_empty() {
            return Ok(0);
        }
        let metas = entries.iter().map(|e| e.meta.clone()).collect();
        read_answer(&mut Reader(&self.at.call(What::Put(metas), entries)?))
    }
    fn replace(&mut self, metas: Vec<EntryMeta>) -> Result<()> {
        self.at.ask(What::Replace(metas))
    }
    fn delete(&mut self, ids: &[String]) -> Result<usize> {
        self.at.ask(What::Delete(ids.into()))
    }
    fn clear(&mut self) -> Result<()> {
        self.epoch = self.at.ask(What::Clear)?;
        Ok(())
    }
    fn get(&self, id: &str) -> Result<Option<Entry>> {
        Ok(self.at.entries(What::Get(id.into()))?.pop())
    }
    fn get_meta(&self, id: &str) -> Result<Option<EntryMeta>> {
        self.at.ask(What::GetMeta(id.into()))
    }
    fn scan(&self, cursor: Option<&Cursor>, limit: usize, filter: &ScanFilter) -> Result<Page> {
        self.at.ask(What::Scan(cursor.cloned(), limit, filter.clone()))
    }
    fn present(&self, ids: &[String]) -> Result<HashSet<String>> {
        self.at.ask(What::Present(ids.into()))
    }
    fn doc_entries(&self, doc_id: &str) -> Result<Vec<Entry>> {
        self.at.entries(What::DocEntries(doc_id.into()))
    }
    fn replay_ids(&self, doc_id: &str) -> Result<Vec<String>> {
        self.at.ask(What::ReplayIds(doc_id.into()))
    }
    fn count_changes(&self, doc_id: &str) -> Result<usize> {
        self.at.ask(What::CountChanges(doc_id.into()))
    }
    fn has_doc(&self, doc_id: &str) -> Result<bool> {
        self.at.ask(What::HasDoc(doc_id.into()))
    }
    fn doc_ids(&self, after: &str, limit: usize) -> Result<Vec<String>> {
        self.at.ask(What::DocIds(after.into(), limit))
    }
    fn doc_place(&self, doc_id: &str) -> Result<Option<i64>> {
        self.at.ask(What::DocPlace(doc_id.into()))
    }
    fn changed_docs(&self, after: i64, until: Option<Until>) -> Result<Vec<(String, i64)>> {
        self.at.ask(What::ChangedDocs(after, until))
    }
    fn each_id(&self, f: &mut dyn FnMut(&str)) -> Result<()> {
        self.all_ids()?.iter().for_each(|id| f(id));
        Ok(())
    }
    fn all_ids(&self) -> Result<Vec<String>> {
        self.at.ask(What::AllIds)
    }
    fn stats(&self) -> Result<Stats> {
        self.at.ask(What::Stats)
    }
    fn sizes(&self) -> Result<Sizes> {
        self.at.ask(What::Sizes)
    }
}

type OpenScope = Box<dyn Fn(&str) -> Result<Box<dyn Stores>> + Send + Sync>;
/// Has the stores and answers for them, also for several at a time. A store stays open until
/// the host is gone, so that it has one owner however many use it.
pub struct Host {
    scope: OpenScope,
    scopes: Mutex<HashMap<String, Arc<Scope>>>,
}
struct Scope {
    stores: Box<dyn Stores>,
    open: Mutex<HashMap<(String, Kind), SharedBackend>>,
}
type SharedBackend = Arc<Mutex<Box<dyn Backend>>>;

impl Host {
    /// `scope` says where the stores of a scope are. An error refuses it.
    pub fn new(scope: impl Fn(&str) -> Result<Box<dyn Stores>> + Send + Sync + 'static) -> Self {
        Self { scope: Box::new(scope), scopes: Default::default() }
    }
    /// What goes wrong is part of the answer.
    pub fn answer(&self, request: &[u8]) -> Vec<u8> {
        self.handle(request).unwrap_or_else(|e| {
            let mut out = vec![];
            // Writing a text to memory does not fail.
            let _ = put_json(&mut out, &Answer::Failed(format!("{e:#}")));
            out
        })
    }
    fn handle(&self, request: &[u8]) -> Result<Vec<u8>> {
        let mut r = Reader(request);
        let head: Value = serde_json::from_slice(r.require()?)?;
        let v = &head["v"];
        anyhow::ensure!(*v == VERSION, "the other side speaks version {v}, this one {VERSION}");
        let Request { scope, db, kind, what, .. } = serde_json::from_value(head)?;
        let kind = Kind::named(&kind).context("no such kind of store")?;
        let scope = self.scope(&scope)?;
        let value = match what {
            What::AreDurable => json!(scope.stores.are_durable()),
            What::DbIds => {
                let mut all = scope.stores.db_ids()?;
                all.extend(scope.open.lock().unwrap().keys().map(|(db, _)| db.clone()));
                json!(all)
            }
            _ => {
                crate::validate::database_id(&db)?;
                match what {
                    What::Has => json!(scope.open.lock().unwrap().contains_key(&(db.clone(), kind)) || scope.stores.has(&db, kind)),
                    What::Remove => {
                        scope.open.lock().unwrap().retain(|(open, _), _| *open != db);
                        json!(scope.stores.remove(&db)?)
                    }
                    what => {
                        let backend = scope.backend(&db, kind)?;
                        let mut backend = backend.lock().unwrap();
                        return answer(&mut **backend, what, &mut r);
                    }
                }
            }
        };
        done(&value, &[])
    }
    fn scope(&self, id: &str) -> Result<Arc<Scope>> {
        let mut all = self.scopes.lock().unwrap();
        if !all.contains_key(id) {
            all.insert(id.into(), Arc::new(Scope { stores: (self.scope)(id)?, open: Default::default() }));
        }
        Ok(all[id].clone())
    }
}
impl Scope {
    fn backend(&self, db: &str, kind: Kind) -> Result<SharedBackend> {
        let (mut open, key) = (self.open.lock().unwrap(), (db.to_string(), kind));
        if !open.contains_key(&key) {
            open.insert(key.clone(), Arc::new(Mutex::new(self.stores.open(db, kind)?)));
        }
        Ok(open[&key].clone())
    }
}

fn answer(b: &mut dyn Backend, what: What, r: &mut Reader) -> Result<Vec<u8>> {
    let entries = |all: Vec<Entry>| done(&all.iter().map(|e| &e.meta).collect::<Vec<_>>(), &all);
    let value = match what {
        What::Get(id) => return entries(b.get(&id)?.into_iter().collect()),
        What::DocEntries(id) => return entries(b.doc_entries(&id)?),
        What::Put(metas) => {
            let all: Vec<Entry> = metas.into_iter().map(|meta| Ok(Entry { meta, data: r.require()?.to_vec() })).collect::<Result<_>>()?;
            json!(b.put(&all.iter().collect::<Vec<_>>())?)
        }
        What::Open => json!((b.epoch()?, b.last_order())),
        What::LastOrder => json!(b.last_order()),
        What::Note(key) => json!(b.meta(&key)?),
        What::SetNote(key, value) => json!(b.set_meta(&key, &value)?),
        What::DeleteNote(key) => json!(b.delete_meta(&key)?),
        What::Notes(prefix) => json!(b.metas_starting(&prefix)?),
        What::Replace(metas) => json!(b.replace(metas)?),
        What::Delete(ids) => json!(b.delete(&ids)?),
        What::Clear => {
            b.clear()?;
            json!(b.epoch()?)
        }
        What::GetMeta(id) => json!(b.get_meta(&id)?),
        What::Scan(cursor, limit, filter) => json!(b.scan(cursor.as_ref(), limit, &filter)?),
        What::Present(ids) => json!(b.present(&ids)?),
        What::ReplayIds(id) => json!(b.replay_ids(&id)?),
        What::CountChanges(id) => json!(b.count_changes(&id)?),
        What::HasDoc(id) => json!(b.has_doc(&id)?),
        What::DocIds(after, limit) => json!(b.doc_ids(&after, limit)?),
        What::DocPlace(id) => json!(b.doc_place(&id)?),
        What::ChangedDocs(after, until) => json!(b.changed_docs(after, until)?),
        What::AllIds => json!(b.all_ids()?),
        What::Stats => json!(b.stats()?),
        What::Sizes => json!(b.sizes()?),
        What::Has | What::DbIds | What::Remove | What::AreDurable => bail!("not a question about one store"),
    };
    done(&value, &[])
}
fn done(value: &impl Serialize, contents: &[Entry]) -> Result<Vec<u8>> {
    let mut out = vec![];
    put_json(&mut out, &Answer::Done(serde_json::to_value(value)?))?;
    contents.iter().for_each(|e| put_chunk(&mut out, &e.data));
    Ok(out)
}
