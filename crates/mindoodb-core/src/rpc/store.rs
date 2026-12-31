//! Two devices that sync with each other: one answers for its stores, the other uses them as
//! a `Peer`. What a server checks nobody checks here, so say in `Listening::authorize` who
//! may connect. Entries are encrypted, and whoever gets some judges them like all others.
use super::{line_to, Call, Endpoint, Line, Locator, Refused, Scope};
use crate::asked::{self, entry_json, metas_json, read, read_entry};
use crate::bloom::BloomSummary;
use crate::dense;
use crate::entry::{Entry, EntryMeta};
use crate::lock::Mutex;
use crate::store::{Cursor, Store};
use crate::tenant::Kind;
use crate::transfer::{Ack, Head, Peer, Scan};
use crate::visible::Visible;
use anyhow::{bail, ensure, Result};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::Arc;

/// Answers a call for a store of the database `db`. `to` is where entries go that the other
/// side sends, for example `WithoutPurged`; `methods` what it may ask, from `STORE_METHODS`.
pub fn answer_for_store(call: &Call, db: &str, store: &Mutex<Store>, to: &dyn Peer, methods: &[&str]) -> Result<Value> {
    answer_with(call, db, (store, &Visible::default()), to, methods)
}
/// The same for a device that may not see everything.
pub(crate) fn answer_with(call: &Call, db: &str, from: (&Mutex<Store>, &Visible), to: &dyn Peer, methods: &[&str]) -> Result<Value> {
    asked::answer(call.method, call.args, db, from, to, methods)
}

/// A store of a database on another device.
pub struct PeerStore {
    line: Arc<Line>,
    name: String,
    scope: Scope,
    kind: Kind,
}
impl PeerStore {
    pub fn new(endpoint: Arc<dyn Endpoint>, ticket: &str, tenant: &str, db: &str, kind: Kind) -> Self {
        Self::over(Arc::new(Line::new(endpoint, ticket)), ticket, tenant, db, kind)
    }
    /// With the endpoint of this program.
    pub fn connect(address: &str, tenant: &str, db: &str, kind: Kind) -> Result<Self> {
        Ok(Self::over(line_to(address)?, address, tenant, db, kind))
    }
    /// Over a connection that several of them share.
    pub fn on(line: &Arc<Line>, tenant: &str, db: &str, kind: Kind) -> Self {
        Self::over(line.clone(), line.address(), tenant, db, kind)
    }
    fn over(line: Arc<Line>, address: &str, tenant: &str, db: &str, kind: Kind) -> Self {
        // A device has many tickets in the course of time, but one key.
        let peer = Locator::id_of(address).unwrap_or_else(|| address.into());
        let scope = Scope { tenant_id: Some(tenant.into()), db_id: Some(db.into()), store_kind: Some(kind.name().into()) };
        Self { line, name: format!("iroh:{peer}:{db}:{}", kind.name()), scope, kind }
    }
    pub fn call(&self, op: &str, args: Value) -> Result<Value> {
        self.line.call(&format!("store.{op}"), args, &self.scope)
    }
    fn fetch(&self, ids: &[String]) -> Result<Vec<Entry>> {
        match self.call("getEntries", json!([ids])) {
            Ok(Value::Array(all)) => all.into_iter().map(read_entry).collect(),
            Ok(_) => bail!("the other device sent no entries"),
            Err(e) if ids.len() > 1 && is_too_large(&e) => {
                let (a, b) = ids.split_at(ids.len() / 2);
                let mut all = self.fetch(a)?;
                all.extend(self.fetch(b)?);
                Ok(all)
            }
            Err(e) => Err(e),
        }
    }
    fn send(&self, entries: &[Entry], ack: &mut Ack) -> Result<()> {
        let all = entries.iter().map(entry_json).collect::<Result<Vec<_>>>()?;
        match self.call("putEntries", json!([all])) {
            Ok(v) => {
                // TypeScript says nothing.
                let a: Option<Ack> = read(v)?;
                let a = a.unwrap_or_default();
                ack.rejected.extend(a.rejected);
                Ok(())
            }
            Err(e) if entries.len() > 1 && is_too_large(&e) => {
                let (a, b) = entries.split_at(entries.len() / 2);
                self.send(a, ack)?;
                self.send(b, ack)
            }
            Err(e) => Err(e),
        }
    }
}
fn is_too_large(e: &anyhow::Error) -> bool {
    e.downcast_ref::<Refused>().is_some_and(|r| r.status == Some(413))
}
impl Peer for PeerStore {
    fn identity(&self) -> Result<String> {
        Ok(self.name.clone())
    }
    fn holds(&self) -> Option<(String, Kind)> {
        Some((self.scope.db_id.clone()?, self.kind))
    }
    fn head(&self) -> Result<Head> {
        read(self.call("getStoreHead", json!([]))?)
    }
    fn scan(&self, cursor: Option<&Cursor>, limit: usize) -> Result<Scan> {
        read(self.call("scanEntriesSince", json!([cursor, limit]))?)
    }
    fn bloom(&self) -> Result<BloomSummary> {
        read(self.call("getIdBloomSummary", json!([]))?)
    }
    fn has(&self, ids: &[String]) -> Result<HashSet<String>> {
        read(self.call("hasEntries", json!([ids]))?)
    }
    fn get(&self, metas: &[EntryMeta]) -> Result<Vec<Entry>> {
        let mut asked: HashSet<&str> = metas.iter().map(|m| m.id.as_str()).collect();
        let found = self.fetch(&metas.iter().map(|m| m.id.clone()).collect::<Vec<_>>())?;
        for e in &found {
            ensure!(asked.remove(e.meta.id.as_str()), "the other device sent an entry nobody asked for: {}", e.meta.id);
        }
        ensure!(asked.is_empty(), "the other device left out {} entries", asked.len());
        Ok(found)
    }
    fn put(&self, entries: Vec<Entry>) -> Result<Ack> {
        let mut ack = Ack::default();
        self.send(&entries, &mut ack)?;
        Ok(ack)
    }
    fn needed(&self) -> Result<Vec<String>> {
        dense::ask(
            |kind| read(self.call("findEntries", json!([kind, null, null]))?),
            |docs| self.call("planDocumentMaterializationBatch", json!([docs])),
        )
    }
    fn by_id(&self, ids: &[String]) -> Result<Vec<Entry>> {
        self.fetch(ids)
    }
    fn receipts(&self, receipts: &[EntryMeta]) -> Result<()> {
        self.call("applyWitnessReceipts", json!([metas_json(receipts)?])).map(|_| ())
    }
}
