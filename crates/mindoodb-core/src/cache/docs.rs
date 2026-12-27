//! Documents that were read before, so that only what is new has to be applied (reference:
//! the L1/L2 cache in `BaseMindooDB.ts`). A few stay in memory, all others go to a
//! `CacheStore`, encrypted.
//!
//! The cache never decides what counts. Each time the entries of the document are listed
//! and judged, and what is kept only stands for entries that still count; if one of them
//! is gone, the document is read from its entries again.
use super::CacheStore;
use crate::crypto::{b64, KeyRing};
use crate::db::Db;
use crate::doc::{Document, Known, Sifted};
use crate::store::SharedStore;
use crate::summary::{Progress, UpdateOptions};
use crate::Tenant;
use anyhow::Result;
use automerge::ChangeHash;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DocCacheConfig {
    /// So many documents of each database stay in memory.
    pub max_docs: usize,
    /// They need about so much, an estimate as in `load.rs`.
    pub max_bytes: u64,
    /// Whether the others are written to the store.
    pub is_stored: bool,
}
impl Default for DocCacheConfig {
    fn default() -> Self {
        Self { max_docs: 64, max_bytes: 32 * 1024 * 1024, is_stored: true }
    }
}

const DOC: &str = "doc";
/// What was added to a large document since its record was written.
const DELTA: &str = "docdelta";
/// Which records there are for a database, with the places of the documents.
const PLACES: &str = "db-meta";
/// Smaller documents are always written as a whole.
const MIN_BASE: usize = 256 * 1024;
const MAX_DELTAS: u32 = 32;
/// Together they have at most this part of the record.
const MAX_RATIO: usize = 4;

pub(crate) const FILE: &str = "documents.cache";

/// In front of what Automerge saved.
#[derive(Serialize, Deserialize)]
struct Header {
    v: u32,
    /// The record and its deltas have the same.
    generation: String,
    /// 0 for the record, then 1, 2, ...
    number: u32,
    /// The entries it stands for, in a delta only the additional ones.
    used: Vec<String>,
    refused: Vec<String>,
    snapshot: Option<String>,
    is_strict: bool,
}
const VERSION: u32 = 1;

/// The records of a document as they are in the store.
#[derive(Clone)]
struct Chain {
    generation: String,
    deltas: u32,
    base_bytes: usize,
    delta_bytes: usize,
    heads: Vec<ChangeHash>,
    used: HashSet<String>,
    /// A delta could not be read: nothing can be added.
    is_broken: bool,
}
struct Kept {
    doc: Document,
    known: Known,
    place: i64,
    is_dirty: bool,
    used: u64,
}
/// A document as it was written, and what was added to it.
type Record = (Option<Vec<u8>>, Vec<Vec<u8>>);

#[derive(Default)]
struct State {
    docs: HashMap<String, Kept>,
    bytes: u64,
    /// Documents with a record. None until the store was asked. The place, if it is
    /// known, is that of the document when it was written.
    records: Option<HashMap<String, Option<i64>>>,
    places_changed: bool,
    chains: HashMap<String, Chain>,
    /// Records that were read together and are needed soon.
    ahead: HashMap<String, Record>,
    warming: Option<Warming>,
}

/// How far `Db::warm_documents` is or was.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Warming {
    pub processed: usize,
    pub total: usize,
    pub phase: WarmingPhase,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum WarmingPhase {
    Warming,
    Done,
    Cancelled,
}

/// What the cache did, for tests and measurements.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DocCacheStats {
    /// In memory now.
    pub docs: usize,
    pub bytes: u64,
    /// Documents that were in memory, came from the store, or were read from all their
    /// entries.
    pub hits: u64,
    pub restored: u64,
    pub replayed: u64,
    /// Of the first two, those that had new entries.
    pub caught_up: u64,
    pub written: u64,
    pub written_deltas: u64,
}

/// The documents of one database.
pub(crate) struct DocCache {
    of: SharedStore,
    /// Starts the names of its records.
    prefix: String,
    config: DocCacheConfig,
    store: Option<Arc<dyn CacheStore>>,
    state: Mutex<State>,
    /// Being read by somebody.
    busy: (Mutex<HashSet<String>>, Condvar),
    warming: Mutex<()>,
    counts: [AtomicU64; 6],
    clock: AtomicU64,
}
#[derive(Clone, Copy)]
enum Count {
    Hit,
    Restored,
    Replayed,
    CaughtUp,
    Written,
    WrittenDelta,
}
pub(crate) type DocCaches = Mutex<HashMap<String, Arc<DocCache>>>;

/// Lets others read the document again.
struct Busy<'c>(&'c DocCache, &'c str);
impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.busy.0.lock().unwrap().remove(self.1);
        self.0.busy.1.notify_all();
    }
}

impl DocCache {
    #[track_caller]
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }
    fn count(&self, c: Count) {
        self.counts[c as usize].fetch_add(1, Relaxed);
    }
    fn key(&self, doc_id: &str) -> String {
        format!("{}{doc_id}", self.prefix)
    }
    /// If several want the same document, one reads it and the others get it from memory.
    fn begin<'c>(&'c self, doc_id: &'c str) -> Busy<'c> {
        let mut busy = self.busy.0.lock().unwrap();
        while !busy.insert(doc_id.into()) {
            busy = self.busy.1.wait(busy).unwrap();
        }
        Busy(self, doc_id)
    }

    /// Reads the document. `keep` is for those that somebody works with; whoever reads
    /// one after the other should not push them out.
    fn load(&self, db: &Db, keys: &KeyRing, doc_id: &str, sifted: Sifted, keep: bool) -> Result<Document> {
        let _busy = self.begin(doc_id);
        let place = db.store().doc_place(doc_id)?.unwrap_or(0);
        let in_memory = self.state().docs.get_mut(doc_id).map(|k| {
            k.used = self.clock.fetch_add(1, Relaxed);
            (k.doc.twin(), k.known.clone(), k.is_dirty)
        });
        let (kept, was_dirty, origin) = match in_memory {
            Some((doc, known, dirty)) => (Some((doc, known)), dirty, Count::Hit),
            None => (self.restore(db.tenant, doc_id), false, Count::Restored),
        };
        if let Some((doc, known)) = kept {
            let before = known.used.len();
            if let Some((mut doc, known)) = doc.catch_up(&self.of, keys, &sifted, known)? {
                self.count(origin);
                let is_new = known.used.len() != before;
                if is_new {
                    self.count(Count::CaughtUp);
                }
                match origin {
                    // As it is there.
                    Count::Hit if !is_new => {
                        if let Some(k) = self.state().docs.get_mut(doc_id) {
                            k.place = place;
                        }
                    }
                    Count::Hit => self.keep(db.tenant, &mut doc, known, place, true),
                    _ if keep => self.keep(db.tenant, &mut doc, known, place, was_dirty || is_new),
                    _ => {}
                }
                return Ok(doc);
            }
        }
        self.count(Count::Replayed);
        self.drop_doc(doc_id);
        let read = Document::load_known(&self.of, keys, doc_id, sifted);
        let (mut doc, known) = match read {
            Err(e) => {
                // What nobody can read now, for want of a key, must not stay here.
                if !crate::summary::is_storage(&e) {
                    self.delete_records(db.tenant, doc_id)?;
                }
                return Err(e);
            }
            Ok(read) => read,
        };
        if keep {
            self.keep(db.tenant, &mut doc, known, place, true);
        }
        Ok(doc)
    }
    fn drop_doc(&self, doc_id: &str) {
        let mut s = self.state();
        if let Some(k) = s.docs.remove(doc_id) {
            s.bytes -= k.doc.memory();
        }
    }
    fn keep(&self, tenant: &Tenant, doc: &mut Document, known: Known, place: i64, is_dirty: bool) {
        self.drop_doc(&doc.id);
        let mut out = vec![];
        {
            let mut s = self.state();
            let used = self.clock.fetch_add(1, Relaxed);
            s.bytes += doc.memory();
            s.docs.insert(doc.id.clone(), Kept { doc: doc.twin(), known, place, is_dirty, used });
            while s.docs.len() > self.config.max_docs || (s.bytes > self.config.max_bytes && !s.docs.is_empty()) {
                let Some(oldest) = s.docs.iter().min_by_key(|(_, k)| k.used).map(|(id, _)| id.clone()) else { break };
                if let Some(k) = s.docs.remove(&oldest) {
                    s.bytes -= k.doc.memory();
                    out.push(k);
                }
            }
        }
        for mut k in out.into_iter().filter(|k| k.is_dirty) {
            // It can be read from its entries again.
            let _ = self.write(tenant, &mut k);
        }
    }

    // ---- the store

    /// Asks once, so that a new device need not look for each document.
    #[track_caller]
    fn records(&self, tenant: &Tenant) -> MutexGuard<'_, State> {
        let mut s = self.state();
        if s.records.is_none() {
            let mut all: HashMap<String, Option<i64>> = HashMap::new();
            if let Some(store) = &self.store {
                let ids = store.list(DOC, &self.prefix).unwrap_or_default();
                all.extend(ids.iter().filter_map(|id| Some((id.strip_prefix(&self.prefix)?.to_string(), None))));
                let places = store.get(PLACES, &self.prefix).ok().flatten().and_then(|d| tenant.open_cache(&d, &self.prefix).ok());
                let places: HashMap<String, i64> = places.and_then(|p| serde_json::from_slice(&p).ok()).unwrap_or_default();
                for (id, place) in places {
                    all.entry(id).and_modify(|p| *p = Some(place));
                }
            }
            s.records = Some(all);
        }
        s
    }
    fn read(&self, tenant: &Tenant, ids: &[String]) -> Vec<Record> {
        let Some(store) = &self.store else { return ids.iter().map(|_| (None, vec![])).collect() };
        let keys: Vec<String> = ids.iter().map(|id| self.key(id)).collect();
        let open = |key: &str, data: Option<Vec<u8>>| tenant.open_cache(&data?, key).ok();
        let found = store.get_many(DOC, &keys).unwrap_or_else(|_| vec![None; keys.len()]);
        keys.iter()
            .zip(found)
            .map(|(key, data)| {
                let base = open(key, data);
                let mut deltas = vec![];
                if base.as_ref().is_some_and(|b| b.len() >= MIN_BASE) {
                    for n in 1..=MAX_DELTAS {
                        let name = format!("{key}#{n}");
                        match store.get(DELTA, &name) {
                            // One that cannot be opened ends the chain, see `restore`.
                            Ok(Some(d)) => deltas.push(open(&name, Some(d)).unwrap_or_default()),
                            _ => break,
                        }
                    }
                }
                (base, deltas)
            })
            .collect()
    }
    fn restore(&self, tenant: &Tenant, doc_id: &str) -> Option<(Document, Known)> {
        self.store.as_ref()?;
        let ahead = {
            let mut s = self.records(tenant);
            s.records.as_ref()?.get(doc_id)?;
            s.ahead.remove(doc_id)
        };
        let (base, deltas) = ahead.or_else(|| self.read(tenant, &[doc_id.to_string()]).pop())?;
        let base = base?;
        let (h, saved) = unframe(&base).filter(|(h, _)| h.number == 0)?;
        let mut known = Known { used: h.used.into_iter().collect(), refused: h.refused, snapshot: h.snapshot, is_strict: h.is_strict };
        let mut doc = Document::from_saved(doc_id, saved).ok()?;
        let mut chain = Chain {
            generation: h.generation,
            deltas: 0,
            base_bytes: saved.len(),
            delta_bytes: 0,
            heads: vec![],
            used: HashSet::new(),
            is_broken: false,
        };
        for d in deltas {
            let next = unframe(&d).filter(|(h, _)| h.generation == chain.generation && h.number == chain.deltas + 1);
            let Some((h, saved)) = next.filter(|(_, saved)| doc.add_saved(saved).is_ok()) else {
                chain.is_broken = true;
                break;
            };
            known.used.extend(h.used);
            (known.refused, known.snapshot, known.is_strict) = (h.refused, h.snapshot, h.is_strict);
            chain.deltas += 1;
            chain.delta_bytes += saved.len();
        }
        (chain.heads, chain.used) = (doc.am.get_heads(), known.used.clone());
        self.state().chains.insert(doc_id.into(), chain);
        Some((doc, known))
    }
    /// Reads the records of these documents at once. They are kept until they are used.
    fn read_ahead(&self, tenant: &Tenant, ids: &[String]) {
        let wanted: Vec<String> = {
            let s = self.records(tenant);
            let has_record = |id: &&String| s.records.as_ref().is_some_and(|r| r.contains_key(*id));
            ids.iter().filter(|id| !s.docs.contains_key(*id)).filter(has_record).cloned().collect()
        };
        let read = if wanted.is_empty() { vec![] } else { self.read(tenant, &wanted) };
        self.state().ahead = wanted.into_iter().zip(read).collect();
    }

    fn write(&self, tenant: &Tenant, k: &mut Kept) -> Result<()> {
        let Some(store) = &self.store else { return Ok(()) };
        let key = self.key(&k.doc.id);
        let chain = self.records(tenant).chains.get(&k.doc.id).cloned();
        let heads = k.doc.am.get_heads();
        let mut header = Header {
            v: VERSION,
            generation: String::new(),
            number: 0,
            used: vec![],
            refused: k.known.refused.clone(),
            snapshot: k.known.snapshot.clone(),
            is_strict: k.known.is_strict,
        };
        if let Some(mut c) = chain.filter(|c| c.takes_more() && c.used.is_subset(&k.known.used)) {
            let delta = k.doc.am.save_after(&c.heads);
            if c.delta_bytes + delta.len() <= c.base_bytes / MAX_RATIO {
                (header.generation, header.number) = (c.generation.clone(), c.deltas + 1);
                header.used = k.known.used.difference(&c.used).cloned().collect();
                let name = format!("{key}#{}", header.number);
                store.put(DELTA, &name, &tenant.seal_cache(&frame(&header, &delta)?, &name)?)?;
                c.deltas += 1;
                c.delta_bytes += delta.len();
                (c.heads, c.used) = (heads, k.known.used.clone());
                self.count(Count::WrittenDelta);
                self.wrote(k, c);
                return Ok(());
            }
        }
        header.generation = b64(&crate::crypto::random::<12>());
        header.used = k.known.used.iter().cloned().collect();
        let saved = k.doc.am.save();
        store.put(DOC, &key, &tenant.seal_cache(&frame(&header, &saved)?, &key)?)?;
        let chain = Chain {
            generation: header.generation,
            deltas: 0,
            base_bytes: saved.len(),
            delta_bytes: 0,
            heads,
            used: k.known.used.clone(),
            is_broken: false,
        };
        self.count(Count::Written);
        self.wrote(k, chain);
        // Those of the record before belong to nothing now.
        self.delete_deltas(&key)
    }
    fn wrote(&self, k: &mut Kept, chain: Chain) {
        k.is_dirty = false;
        let mut s = self.state();
        s.ahead.remove(&k.doc.id);
        s.chains.insert(k.doc.id.clone(), chain);
        s.records.get_or_insert_default().insert(k.doc.id.clone(), Some(k.place));
        s.places_changed = true;
    }
    fn delete_deltas(&self, key: &str) -> Result<()> {
        let Some(store) = &self.store else { return Ok(()) };
        store.list(DELTA, &format!("{key}#"))?.iter().try_for_each(|d| store.delete(DELTA, d))
    }
    /// Writes down what the store does not have yet.
    fn save(&self, tenant: &Tenant) -> Result<()> {
        let Some(store) = &self.store else { return Ok(()) };
        let dirty: Vec<String> = self.state().docs.iter().filter(|(_, k)| k.is_dirty).map(|(id, _)| id.clone()).collect();
        for id in dirty {
            let _busy = self.begin(&id);
            // Not in the way of those who read other documents.
            let kept = self.state().docs.get_mut(&id).map(|k| Kept { doc: k.doc.twin(), known: k.known.clone(), ..*k });
            if let Some(mut k) = kept {
                self.write(tenant, &mut k)?;
                if let Some(k) = self.state().docs.get_mut(&id) {
                    k.is_dirty = false;
                }
            }
        }
        let places = {
            let s = self.state();
            let all = s.records.iter().flatten().filter_map(|(id, p)| Some((id.clone(), (*p)?)));
            s.places_changed.then(|| all.collect::<HashMap<String, i64>>())
        };
        if let Some(places) = places {
            store.put(PLACES, &self.prefix, &tenant.seal_cache(&serde_json::to_vec(&places)?, &self.prefix)?)?;
            self.state().places_changed = false;
        }
        Ok(())
    }
    /// The document was deleted for good.
    fn forget(&self, tenant: &Tenant, doc_id: &str) -> Result<()> {
        let _busy = self.begin(doc_id);
        self.drop_doc(doc_id);
        self.delete_records(tenant, doc_id)
    }
    fn delete_records(&self, tenant: &Tenant, doc_id: &str) -> Result<()> {
        let had_record = {
            let mut s = self.records(tenant);
            s.ahead.remove(doc_id);
            s.chains.remove(doc_id);
            let had = s.records.as_mut().and_then(|r| r.remove(doc_id)).is_some();
            s.places_changed |= had;
            had
        };
        if let Some(store) = self.store.as_ref().filter(|_| had_record) {
            let key = self.key(doc_id);
            store.delete(DOC, &key)?;
            self.delete_deltas(&key)?;
        }
        Ok(())
    }
}
impl Chain {
    fn takes_more(&self) -> bool {
        !self.is_broken && self.base_bytes >= MIN_BASE && self.deltas < MAX_DELTAS
    }
}
fn frame(h: &Header, saved: &[u8]) -> Result<Vec<u8>> {
    let h = serde_json::to_vec(h)?;
    Ok([&(h.len() as u32).to_be_bytes()[..], &h, saved].concat())
}
fn unframe(data: &[u8]) -> Option<(Header, &[u8])> {
    let (length, rest) = data.split_at_checked(4)?;
    let (h, saved) = rest.split_at_checked(u32::from_be_bytes(length.try_into().ok()?) as usize)?;
    let h: Header = serde_json::from_slice(h).ok()?;
    (h.v == VERSION).then_some((h, saved))
}

impl Db<'_> {
    /// None where every reading is another one: in drafts and in the past.
    fn doc_cache(&self) -> Option<Arc<DocCache>> {
        if self.draft.is_some() || self.until.is_some() {
            return None;
        }
        let key = self.summary_key().0;
        let mut all = self.tenant.doc_caches.lock().unwrap();
        if let Some(c) = all.get(&key).filter(|c| Arc::ptr_eq(&c.of, &self.store)) {
            return Some(c.clone());
        }
        let config = *self.tenant.doc_cache_config.lock().unwrap();
        let store = if config.is_stored && !self.ephemeral { self.tenant.cache_store(&self.id) } else { None };
        let cache = Arc::new(DocCache {
            of: self.store.clone(),
            prefix: format!("{}/{}/", self.tenant.id(), self.id),
            config,
            store,
            state: Mutex::default(),
            busy: Default::default(),
            warming: Mutex::default(),
            counts: Default::default(),
            clock: AtomicU64::new(0),
        });
        all.insert(key, cache.clone());
        Some(cache)
    }
    pub(crate) fn read_doc(&self, keys: &KeyRing, doc_id: &str, sifted: Sifted, keep: bool) -> Result<Document> {
        match self.doc_cache() {
            Some(cache) => cache.load(self, keys, doc_id, sifted, keep),
            None => Document::load_from(&self.store, keys, doc_id, sifted),
        }
    }
    /// These documents are read next, one after the other.
    pub(crate) fn read_ahead(&self, ids: &[String]) {
        if let Some(cache) = self.doc_cache() {
            cache.read_ahead(self.tenant, ids);
        }
    }
    pub(crate) fn forget_cached(&self, doc_id: &str) -> Result<()> {
        self.doc_cache().map_or(Ok(()), |c| c.forget(self.tenant, doc_id))
    }
    pub fn doc_cache_stats(&self) -> DocCacheStats {
        let Some(c) = self.doc_cache() else { return Default::default() };
        let n = |i: Count| c.counts[i as usize].load(Relaxed);
        let s = c.state();
        DocCacheStats {
            docs: s.docs.len(),
            bytes: s.bytes,
            hits: n(Count::Hit),
            restored: n(Count::Restored),
            replayed: n(Count::Replayed),
            caught_up: n(Count::CaughtUp),
            written: n(Count::Written),
            written_deltas: n(Count::WrittenDelta),
        }
    }

    /// Reads every document that the cache does not have as it is now, so that opening
    /// them is quick later, also after a restart. Good for a moment when nothing else
    /// happens; `progress` can stop it, and what was done until then stays. If it is
    /// running already, this waits for it.
    pub fn warm_documents(&self, o: &UpdateOptions) -> Result<Warming> {
        let done = Warming { processed: 0, total: 0, phase: WarmingPhase::Done };
        let Some(cache) = self.doc_cache().filter(|c| c.store.is_some()) else { return Ok(done) };
        let _one = match cache.warming.try_lock() {
            Ok(one) => one,
            Err(_) => {
                drop(cache.warming.lock().unwrap());
                return Ok(cache.state().warming.unwrap_or(done));
            }
        };
        let mut stale: Vec<String> = vec![];
        for (id, place) in self.store().changed_docs(0, None)? {
            let s = cache.records(self.tenant);
            let is_current = |k: &Kept| k.place == place && k.is_dirty;
            if s.records.as_ref().and_then(|r| r.get(&id)) != Some(&Some(place)) && !s.docs.get(&id).is_some_and(is_current) {
                stale.push(id);
            }
        }
        let mut now = Warming { processed: 0, total: stale.len(), phase: WarmingPhase::Warming };
        let origin = self.origin();
        for batch in stale.chunks(o.batch.max(1)) {
            cache.state().warming = Some(now);
            cache.read_ahead(self.tenant, batch);
            for id in batch {
                // One that cannot be read now is not kept.
                if let Ok(doc) = self.load(id, None) {
                    self.note_written(&doc);
                }
                cache.confirm(self, id)?;
            }
            now.processed += batch.len();
            let p = Progress { processed: now.processed, total: now.total, origin: &origin, what: "documents" };
            if now.processed < now.total && !o.progress.is_none_or(|f| f(p)) {
                now.phase = WarmingPhase::Cancelled;
                break;
            }
        }
        if now.phase == WarmingPhase::Warming {
            now.phase = WarmingPhase::Done;
            let p = Progress { processed: now.processed, total: now.total, origin: &origin, what: "documents" };
            _ = o.progress.is_none_or(|f| f(p));
        }
        cache.save(self.tenant)?;
        cache.state().warming = Some(now);
        Ok(now)
    }
    /// How far the current or the last run is. None if there was none.
    pub fn warming(&self) -> Option<Warming> {
        self.doc_cache()?.state().warming
    }
}
impl DocCache {
    /// The record is what the document is now, though its place is not that of then.
    fn confirm(&self, db: &Db, doc_id: &str) -> Result<()> {
        let place = db.store().doc_place(doc_id)?;
        let mut s = self.state();
        let is_dirty = s.docs.get(doc_id).is_some_and(|k| k.is_dirty);
        if let Some(p) = s.records.as_mut().and_then(|r| r.get_mut(doc_id)).filter(|p| !is_dirty && **p != place) {
            *p = place;
            s.places_changed = true;
        }
        Ok(())
    }
}

impl Tenant {
    /// For all databases, also those that are open. What is in memory is dropped.
    pub fn set_doc_cache(&self, config: DocCacheConfig) {
        *self.doc_cache_config.lock().unwrap() = config;
        self.doc_caches.lock().unwrap().clear();
    }
    /// Where documents are kept instead of a file next to each database, for example in a
    /// browser. Values are encrypted before they get there.
    pub fn set_cache_store(&self, store: Option<Arc<dyn CacheStore>>) {
        *self.cache_store.lock().unwrap() = store;
        self.doc_caches.lock().unwrap().clear();
    }
    fn cache_store(&self, db_id: &str) -> Option<Arc<dyn CacheStore>> {
        let given = self.cache_store.lock().unwrap().clone();
        let given = given.or_else(|| {
            let dir = self.dir.as_ref()?.join(db_id);
            // Without it everything works, only slower.
            let cache = crate::disk::has_dir(&dir).then(|| super::SqliteCache::open(&dir.join(FILE)).ok())??;
            Some(Arc::new(cache))
        });
        given
    }
    pub(crate) fn save_docs(&self) -> Result<()> {
        let all: Vec<_> = self.doc_caches.lock().unwrap().values().cloned().collect();
        all.iter().try_for_each(|c| c.save(self))
    }
    /// Nothing of the database stays in the cache.
    pub(crate) fn wipe_docs(&self, db_id: &str) -> Result<()> {
        self.doc_caches.lock().unwrap().remove(db_id);
        if let Some(store) = self.cache_store(db_id) {
            let prefix = format!("{}/{db_id}/", self.id());
            for kind in [DOC, DELTA, PLACES] {
                store.list(kind, &prefix)?.iter().try_for_each(|id| store.delete(kind, id))?;
            }
        }
        if let Some(dir) = &self.dir {
            super::sqlite::delete(&dir.join(db_id).join(FILE))?;
        }
        Ok(())
    }
}
