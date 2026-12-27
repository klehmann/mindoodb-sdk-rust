//! The entries of a database: content-addressed, only ever added, in the order in which they
//! arrived. `Store` knows the rules; where the entries lie is the business of a [`Backend`].
use crate::bloom::{Bloom, BloomSummary};
use crate::entry::{Entry, EntryMeta};
use crate::lock::{Mutex, MutexGuard};
use crate::plan::{plan, Plan};
use crate::time::Until;
use crate::watch::Watcher;
use anyhow::{bail, ensure, Result};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::Arc;

mod backend;
#[cfg(not(target_family = "wasm"))]
mod files;
mod memory;
mod places;
mod remote;
#[cfg(not(target_family = "wasm"))]
mod single_files;
mod sqlite;
pub use backend::{Backend, Part};
#[cfg(not(target_family = "wasm"))]
pub use files::FileBackend;
pub use memory::MemoryBackend;
#[cfg(not(target_family = "wasm"))]
pub use places::FileStores;
pub use places::{Location, MemoryStores, MixedStores, MovedStores, SqliteStores, Storage, Stores};
pub use remote::{Host, Link, RemoteStores};
pub use sqlite::SqliteBackend;

/// So many checked entries are remembered.
const GENUINE: usize = 1 << 19;

pub struct Store {
    own: Box<dyn Backend>,
    pub epoch: String,
    /// For the store of a draft: the live one behind it. Reading combines both, writing
    /// goes into this one.
    base: Option<SharedStore>,
    /// Takes nothing any more, and why.
    pub(crate) closed: Option<&'static str>,
    /// How often entries were deleted. Unlike new ones they leave no trace in the order.
    removals: u64,
    /// See `late.rs`: the place up to which it looked, and with which directory.
    pub(crate) settled: Option<(i64, u64)>,
    payloads_read: Cell<u64>,
    /// Told about every change; see `watch.rs`.
    watchers: Vec<Watcher>,
    /// Entries whose signature was checked, as hashes.
    genuine: RefCell<HashSet<u128>>,
}
pub(crate) type SharedStore = Arc<Mutex<Store>>;

/// In a draft an order of arrival has two halves: entries of the live store keep
/// theirs, those of the draft are multiples of this. A place in the feed holds both.
const DRAFT: i64 = 1 << 40;
/// Whether an entry arrived after a place in the feed.
pub(crate) fn is_after(order: i64, place: i64) -> bool {
    if order >= DRAFT {
        order / DRAFT > place / DRAFT
    } else {
        order > place % DRAFT
    }
}
/// The place, moved back in front of an entry.
pub(crate) fn place_before(place: i64, order: i64) -> i64 {
    let (draft, live) = (place / DRAFT, place % DRAFT);
    if order >= DRAFT {
        draft.min(order / DRAFT - 1) * DRAFT + live
    } else {
        draft * DRAFT + live.min(order - 1)
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Cursor {
    pub receipt_order: i64,
    pub id: String,
}

/// Limits a scan; empty means everything.
#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct ScanFilter {
    pub doc_id: Option<String>,
    pub entry_types: Vec<String>,
    /// Inclusive.
    pub created_from: Option<i64>,
    /// Exclusive.
    pub created_until: Option<i64>,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct Page {
    pub entries: Vec<EntryMeta>,
    /// Behind the last entry; the cursor passed in when there was none.
    pub next: Option<Cursor>,
    pub more: bool,
}

/// Bytes, without what SQLite needs beside them.
#[derive(Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Sizes {
    /// Each content once, however many entries have it.
    pub contents: u64,
    pub descriptions: u64,
}
#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Stats {
    pub entries: i64,
    pub contents: i64,
    pub docs: i64,
}

/// A dependency that should be in the store is not. The message is part of the
/// protocol: after a network hop it is all that is left.
#[derive(Debug, PartialEq)]
pub struct MissingDependency {
    pub start: String,
    pub missing: String,
    pub referenced_by: Option<String>,
    pub depth: usize,
    pub resolved: usize,
}
impl std::fmt::Display for MissingDependency {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let Self { start, missing, referenced_by, depth, resolved } = self;
        match referenced_by {
            None => write!(f, "Missing dependency: start entry {missing} is not in the store"),
            Some(by) => write!(
                f,
                "Missing dependency: entry {missing} (referenced by {by}, {depth} hop(s) from {start}, {resolved} entries resolved before it) is not in the store"
            ),
        }
    }
}
impl std::error::Error for MissingDependency {}

pub fn is_missing_dependency(e: &anyhow::Error) -> bool {
    e.is::<MissingDependency>() || e.to_string().contains("Missing dependency:")
}

impl Store {
    pub fn new(own: Box<dyn Backend>) -> Result<Self> {
        Ok(Self {
            epoch: own.epoch()?,
            own,
            base: None,
            closed: None,
            removals: 0,
            watchers: vec![],
            settled: None,
            payloads_read: Cell::default(),
            genuine: Default::default(),
        })
    }
    /// Everything in one SQLite file, which is not encrypted.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::new(Box::new(SqliteBackend::open(path, None)?))
    }
    /// The layout of the server: `store.db`, large payloads in `blobs/ab/cd/<hash>`. Fails if there are single
    /// files that cannot be moved into it; `SqliteStores` goes on with them then.
    pub fn open_dir(dir: impl AsRef<Path>) -> Result<Self> {
        Self::new(Box::new(SqliteBackend::open_dir(dir, None)?))
    }
    pub fn in_memory() -> Result<Self> {
        Self::new(Box::new(SqliteBackend::in_memory()?))
    }

    /// What someone wants to remember with the store. Gone after `clear`.
    pub fn meta(&self, key: &str) -> Result<Option<String>> {
        self.own.meta(key)
    }
    pub fn set_meta(&mut self, key: &str, value: &str) -> Result<()> {
        self.own.set_meta(key, value)
    }
    pub fn delete_meta(&mut self, key: &str) -> Result<()> {
        self.own.delete_meta(key)
    }
    pub fn metas_starting(&self, prefix: &str) -> Result<Vec<(String, String)>> {
        self.own.metas_starting(prefix)
    }

    /// In a draft also of the live store.
    pub(crate) fn watch(&mut self, w: Watcher) {
        if let Some(mut b) = self.behind() {
            b.watchers.push(w.clone());
        }
        self.watchers.push(w);
    }
    pub(crate) fn take_watchers(&mut self) -> Vec<Watcher> {
        std::mem::take(&mut self.watchers)
    }
    /// After `put`, if it was us.
    pub(crate) fn wrote(&self, entries: &[Entry]) {
        let docs: std::collections::BTreeSet<&String> = entries.iter().map(|e| &e.meta.doc_id).collect();
        for w in &self.watchers {
            docs.iter().for_each(|d| w.wrote(d));
        }
    }
    fn changed(&mut self) {
        self.watchers.retain(Watcher::notify);
    }
    /// Writes new entries in one transaction and returns how many were new.
    pub fn put(&mut self, entries: &[Entry]) -> Result<usize> {
        if let Some(why) = self.closed {
            bail!(why);
        }
        let ids: Vec<String> = if self.base.is_some() { entries.iter().map(|e| e.meta.id.clone()).collect() } else { vec![] };
        let behind = self.behind().map(|b| b.present(&ids)).transpose()?.unwrap_or_default();
        let new: Vec<&Entry> = entries.iter().filter(|e| !behind.contains(&e.meta.id)).collect();
        let added = self.own.put(&new)?;
        if added > 0 {
            self.changed();
        }
        Ok(added)
    }

    /// Whether the author signed this. What arrives from others is checked before it is
    /// stored; this is for a file that somebody changed. Remembered, as checking takes
    /// longer than decrypting.
    pub(crate) fn is_genuine(&self, e: &Entry) -> bool {
        let is_genuine = self.knows_genuine(e) || e.verify().is_ok();
        if is_genuine {
            self.note_genuine(&e.meta);
        }
        is_genuine
    }
    fn print(m: &EntryMeta) -> u128 {
        let signature = m.metadata_signature.as_deref().unwrap_or_default();
        crate::crypto::print(&[&m.id, &m.content_hash, &m.signature, signature, &m.created_by_public_key].map(str::as_bytes))
    }
    /// Whether it was checked before.
    pub(crate) fn knows_genuine(&self, e: &Entry) -> bool {
        self.genuine.borrow().contains(&Self::print(&e.meta))
    }
    pub(crate) fn note_genuine(&self, m: &EntryMeta) {
        let mut known = self.genuine.borrow_mut();
        if known.len() >= GENUINE {
            known.clear();
        }
        known.insert(Self::print(m));
    }
    /// How many contents were read since it was opened. The metadata does not count.
    pub fn payloads_read(&self) -> u64 {
        self.payloads_read.get()
    }
    fn read(&self, e: Option<Entry>) -> Option<Entry> {
        self.payloads_read.set(self.payloads_read.get() + e.is_some() as u64);
        e
    }

    pub fn missing(&self, ids: &[String]) -> Result<Vec<String>> {
        let present = self.present(ids)?;
        Ok(ids.iter().filter(|i| !present.contains(*i)).cloned().collect())
    }
    fn own_for_each(&self, ids: &[String], mut f: impl FnMut(Entry) -> Result<()>) -> Result<()> {
        for id in ids {
            self.read(self.own.get(id)?).map_or(Ok(()), &mut f)?;
        }
        Ok(())
    }
    /// Raw metadata JSON in receipt order after `cursor`.
    pub fn scan_json(&self, cursor: Option<&Cursor>, limit: usize) -> Result<Vec<String>> {
        self.own.scan_json(cursor, limit)
    }
    fn own_doc_entries(&self, doc_id: &str) -> Result<Vec<Entry>> {
        let out = self.own.doc_entries(doc_id)?;
        self.payloads_read.set(self.payloads_read.get() + out.len() as u64);
        Ok(out)
    }
    /// How many changes a document has, without snapshots.
    pub(crate) fn count_changes(&self, doc_id: &str) -> Result<usize> {
        self.own.count_changes(doc_id)
    }
    /// Where in the feed the last change of a document is.
    pub(crate) fn doc_place(&self, doc_id: &str) -> Result<Option<i64>> {
        let Some(b) = self.behind() else { return self.own.doc_place(doc_id) };
        let live = b.max_order();
        Ok(match self.own.doc_place(doc_id)? {
            Some(p) => Some(p * DRAFT + live),
            None => b.own.doc_place(doc_id)?,
        })
    }
    pub fn count(&self) -> Result<i64> {
        if self.base.is_some() {
            return Ok(self.all_ids()?.len() as i64);
        }
        self.own.count()
    }
    /// Metadata of a scan page plus the cursor behind it.
    pub fn scan(&self, cursor: Option<&Cursor>, limit: usize) -> Result<(Vec<EntryMeta>, Option<Cursor>)> {
        if self.base.is_some() {
            let mut page = self.scan_filtered(cursor, limit, &ScanFilter::default())?;
            while page.entries.is_empty() && page.more {
                page = self.scan_filtered(page.next.as_ref(), limit, &ScanFilter::default())?;
            }
            return Ok((page.entries, page.next));
        }
        let metas: Vec<EntryMeta> = self.scan_json(cursor, limit)?.iter().map(|j| serde_json::from_str(j)).collect::<Result<_, _>>()?;
        let next = metas.last().map(|m| Cursor { receipt_order: m.receipt_order.unwrap_or(0), id: m.id.clone() });
        Ok((metas, next))
    }

    pub fn get(&self, ids: &[String]) -> Result<Vec<Entry>> {
        let mut out = vec![];
        self.for_each(ids, |e| {
            out.push(e);
            Ok(())
        })?;
        Ok(out)
    }
    /// Adds receipts that a server returned. A changed entry gets a new receipt
    /// order, so that scans from an older cursor see it again.
    pub fn apply_receipts(&mut self, receipts: &[EntryMeta]) -> Result<()> {
        let mut changed = vec![];
        for r in receipts.iter().filter(|r| r.received_at.is_some()) {
            let Some(mut m) = self.own.get_meta(&r.id)? else { continue };
            if m.received_at == r.received_at && m.received_by_public_key == r.received_by_public_key {
                continue;
            }
            m.received_at = r.received_at;
            m.received_by_public_key.clone_from(&r.received_by_public_key);
            m.received_date_signature.clone_from(&r.received_date_signature);
            match r.extra.get("receiptScheme") {
                Some(s) => m.extra.insert("receiptScheme".into(), s.clone()),
                None => m.extra.remove("receiptScheme"),
            };
            changed.push(m);
        }
        self.own.replace(changed)?;
        self.changed();
        Ok(())
    }

    /// Puts entries at the end of the order of arrival.
    pub(crate) fn arrive_again(&mut self, ids: &[String]) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let metas = ids.iter().filter_map(|id| self.own.get_meta(id).transpose()).collect::<Result<_>>()?;
        self.own.replace(metas)?;
        self.changed();
        Ok(())
    }

    /// Removes entries, and contents that no other entry uses.
    pub fn delete(&mut self, ids: &[String]) -> Result<usize> {
        self.removals += 1;
        self.changed();
        self.own.delete(ids)
    }
    /// Removes one file's chunks, for example to free space on this device.
    pub fn delete_attachment(&mut self, doc_id: &str, attachment_id: &str) -> Result<usize> {
        let of_file = |m: &EntryMeta| m.extra.get("attachmentId").is_some_and(|a| a == attachment_id);
        let ids: Vec<String> = self.own_metas(Some(doc_id))?.into_iter().filter(of_file).map(|m| m.id).collect();
        self.delete(&ids)
    }
    pub fn purge_doc(&mut self, doc_id: &str) -> Result<usize> {
        let ids: Vec<String> = self.own_metas(Some(doc_id))?.into_iter().map(|m| m.id).collect();
        self.delete(&ids)
    }

    // ---- a draft's store and the live one behind it

    /// Shows `base` behind its own entries from now on.
    pub(crate) fn set_base(&mut self, base: SharedStore) {
        self.base = Some(base);
    }
    pub(crate) fn is_draft(&self) -> bool {
        self.base.is_some()
    }
    // A draft's store is locked before the live one, never the other way around.
    fn behind(&self) -> Option<MutexGuard<'_, Store>> {
        self.base.as_ref().map(|b| b.lock().unwrap())
    }
    /// In a draft only its own entries.
    pub(crate) fn own_scan(&self, cursor: Option<&Cursor>, limit: usize) -> Result<Page> {
        self.own.scan(cursor, limit, &ScanFilter::default())
    }
    /// The entries that are only in the draft.
    pub(crate) fn own_metas(&self, doc_id: Option<&str>) -> Result<Vec<EntryMeta>> {
        Ok(self.own.scan(None, usize::MAX, &ScanFilter { doc_id: doc_id.map(String::from), ..Default::default() })?.entries)
    }
    pub(crate) fn own_entries(&self, ids: &[String]) -> Result<Vec<Entry>> {
        let mut out = vec![];
        self.own_for_each(ids, |e| {
            out.push(e);
            Ok(())
        })?;
        Ok(out)
    }

    // An entry that is in both, because a commit stopped halfway, counts as live.
    pub fn present(&self, ids: &[String]) -> Result<HashSet<String>> {
        let mut out = self.own.present(ids)?;
        if let Some(b) = self.behind() {
            out.extend(b.present(ids)?);
        }
        Ok(out)
    }
    /// Calls `f` for each found entry, one at a time, so that a large batch
    /// never sits in memory as a whole.
    pub fn for_each(&self, ids: &[String], mut f: impl FnMut(Entry) -> Result<()>) -> Result<()> {
        let Some(b) = self.behind() else { return self.own_for_each(ids, f) };
        for id in ids.chunks(1) {
            let live = b.own_entries(id)?;
            let found = if live.is_empty() { self.own_entries(id)? } else { live };
            found.into_iter().try_for_each(&mut f)?;
        }
        Ok(())
    }
    /// The first of these entries until they are about so many bytes, and how many ids that
    /// took.
    pub(crate) fn portion(&self, ids: &[String], bytes: usize) -> Result<(usize, Vec<Entry>)> {
        let (mut out, mut size) = (vec![], 0);
        for (i, id) in ids.iter().enumerate() {
            self.for_each(std::slice::from_ref(id), |e| {
                size += e.data.len();
                out.push(e);
                Ok(())
            })?;
            if size >= bytes {
                return Ok((i + 1, out));
            }
        }
        Ok((ids.len(), out))
    }
    pub fn get_meta(&self, id: &str) -> Result<Option<EntryMeta>> {
        match self.behind().map(|b| b.get_meta(id)).transpose()?.flatten() {
            Some(m) => Ok(Some(m)),
            None => self.own.get_meta(id),
        }
    }
    pub fn doc_entries(&self, doc_id: &str) -> Result<Vec<Entry>> {
        let Some(b) = self.behind() else { return self.own_doc_entries(doc_id) };
        let mut out = b.doc_entries(doc_id)?;
        let known: HashSet<String> = out.iter().map(|e| e.meta.id.clone()).collect();
        out.extend(self.own_doc_entries(doc_id)?.into_iter().filter(|e| !known.contains(&e.meta.id)));
        Ok(out)
    }
    /// The entries that make up the document.
    pub fn replay_ids(&self, doc_id: &str) -> Result<Vec<String>> {
        self.both(|s| s.own.replay_ids(doc_id))
    }
    pub fn all_ids(&self) -> Result<Vec<String>> {
        self.both(|s| s.own.all_ids())
    }
    fn both(&self, ids: impl Fn(&Store) -> Result<Vec<String>>) -> Result<Vec<String>> {
        let Some(b) = self.behind() else { return ids(self) };
        let mut out = ids(&b)?;
        let known: HashSet<String> = out.iter().cloned().collect();
        out.extend(ids(self)?.into_iter().filter(|id| !known.contains(id)));
        Ok(out)
    }
    /// Whether there is a state of the document, be it only a snapshot.
    pub fn has_doc(&self, doc_id: &str) -> Result<bool> {
        Ok(self.own.has_doc(doc_id)? || self.behind().map(|b| b.has_doc(doc_id)).transpose()?.unwrap_or(false))
    }
    pub fn doc_ids(&self, after: &str, limit: usize) -> Result<Vec<String>> {
        let own = self.own.doc_ids(after, limit)?;
        let Some(b) = self.behind() else { return Ok(own) };
        let all: BTreeSet<String> = own.into_iter().chain(b.doc_ids(after, limit)?).collect();
        Ok(all.into_iter().take(limit).collect())
    }
    pub fn doc_metas(&self, doc_id: &str) -> Result<Vec<EntryMeta>> {
        Ok(self.scan_filtered(None, usize::MAX, &ScanFilter { doc_id: Some(doc_id.into()), ..Default::default() })?.entries)
    }
    /// Who created a document and when, as far as its first entry is here.
    pub fn creator(&self, doc_id: &str) -> Result<Option<(String, i64)>> {
        let f = ScanFilter { doc_id: Some(doc_id.into()), entry_types: vec!["doc_create".into()], ..Default::default() };
        let first = self.scan_filtered(None, 1, &f)?.entries.pop();
        Ok(first.map(|m| (m.created_by_public_key, m.received_at.unwrap_or(m.created_at))))
    }
    pub(crate) fn removals(&self) -> u64 {
        self.removals + self.behind().map_or(0, |b| b.removals())
    }
    /// In a draft, of the live store alone.
    pub(crate) fn live_removals(&self) -> Option<u64> {
        self.behind().map(|b| b.removals())
    }
    /// The place of the last entry.
    pub fn max_order(&self) -> i64 {
        self.behind().map_or(self.own.last_order(), |b| self.own.last_order() * DRAFT + b.max_order())
    }
    /// The documents with entries behind a place in the order of arrival, each with the
    /// place of its last change. A snapshot changes nothing, unless it is all there is.
    pub fn changed_docs(&self, after: i64, until: Option<Until>) -> Result<Vec<(String, i64)>> {
        let Some(b) = self.behind() else { return self.own.changed_docs(after, until) };
        let (draft, live) = (after / DRAFT, after % DRAFT);
        let own = self.own.changed_docs(draft, until)?;
        let changed: HashSet<&String> = own.iter().map(|(id, _)| id).collect();
        let mut out = b.changed_docs(live, until)?;
        out.retain(|(id, _)| !changed.contains(id));
        out.iter_mut().for_each(|(_, place)| *place += draft * DRAFT);
        let live = b.max_order();
        out.extend(own.into_iter().map(|(id, place)| (id, place * DRAFT + live)));
        Ok(out)
    }
    /// See `Backend::changed_part`. For a draft and the past all of them at once.
    pub fn changed_part(&self, after: i64, until: Option<Until>, limit: usize) -> Result<Part> {
        if until.is_some() || self.is_draft() {
            return Ok((self.changed_docs(after, until)?, None));
        }
        self.own.changed_part(after, limit)
    }
    /// See `Backend::places`. Not for drafts.
    pub(crate) fn places(&self, after: &str, limit: usize) -> Result<Vec<(String, i64)>> {
        self.own.places(after, limit)
    }
    /// See `Backend::gaps`. None for drafts.
    pub(crate) fn gaps(&self) -> Result<Option<i64>> {
        if self.is_draft() {
            Ok(None)
        } else {
            self.own.gaps()
        }
    }
    /// The live entries, then those of the draft. The cursor is a place in both, so that
    /// a later scan finds what has arrived in either.
    pub fn scan_filtered(&self, cursor: Option<&Cursor>, limit: usize, f: &ScanFilter) -> Result<Page> {
        let Some(b) = self.behind() else { return self.own.scan(cursor, limit, f) };
        // Every entry has an order of its own, so its id does not matter.
        let at = |order| Some(Cursor { receipt_order: order, id: "\u{7f}".into() });
        let place = cursor.map_or(0, |c| c.receipt_order);
        let (mut draft, mut live) = (place / DRAFT, place % DRAFT);
        let mut page = b.scan_filtered(at(live).as_ref(), limit, f)?;
        if let Some(c) = page.next.take().filter(|_| !page.entries.is_empty()) {
            live = c.receipt_order;
        }
        if !page.more {
            let own = self.own.scan(at(draft).as_ref(), limit - page.entries.len(), f)?;
            page.more = own.more;
            if let Some(c) = own.next.filter(|_| !own.entries.is_empty()) {
                draft = c.receipt_order;
            }
            let ids: Vec<String> = own.entries.iter().map(|m| m.id.clone()).collect();
            let known = b.present(&ids)?;
            for mut m in own.entries.into_iter().filter(|m| !known.contains(&m.id)) {
                m.receipt_order = m.receipt_order.map(|o| o * DRAFT);
                page.entries.push(m);
            }
        }
        let next = draft * DRAFT + live;
        page.next = if next == place { cursor.cloned() } else { at(next) };
        Ok(page)
    }

    /// In a draft only of its own entries.
    pub fn stats(&self) -> Result<Stats> {
        self.own.stats()
    }
    /// What the store takes up, to show it. Reads all descriptions. In a draft only its own.
    pub fn sizes(&self) -> Result<Sizes> {
        self.own.sizes()
    }
    pub fn bloom(&self) -> Result<BloomSummary> {
        let mut b = Bloom::new(self.count()? as u64);
        self.own.each_id(&mut |id| b.insert(id))?;
        Ok(b.into_summary())
    }

    pub fn plan(&self, doc_id: &str) -> Result<Plan> {
        Ok(plan(doc_id, &self.doc_metas(doc_id)?))
    }

    /// `start` and all it builds on, oldest first. Stops behind an entry of type
    /// `stop_at` and `max_depth` hops away; a gap before that is an error
    /// ([`MissingDependency`]).
    pub fn resolve(&self, start: &str, stop_at: Option<&str>, max_depth: Option<usize>) -> Result<Vec<String>> {
        let mut out: Vec<String> = vec![];
        let mut seen = HashSet::new();
        let mut queue = VecDeque::from([(start.to_string(), 0, None::<String>)]);
        while let Some((id, depth, from)) = queue.pop_front() {
            if !seen.insert(id.clone()) || max_depth.is_some_and(|m| depth > m) {
                continue;
            }
            let Some(m) = self.get_meta(&id)? else {
                return Err(MissingDependency { start: start.into(), missing: id, referenced_by: from, depth, resolved: out.len() }.into());
            };
            out.push(id.clone());
            if stop_at == Some(m.entry_type.as_str()) && id != start {
                continue;
            }
            // Older versions appended to an empty attachment like this.
            let before = m.dependency_ids.into_iter().filter(|d| !d.is_empty());
            queue.extend(before.map(|d| (d, depth + 1, Some(id.clone()))));
        }
        out.reverse();
        Ok(out)
    }

    /// Deletes everything. The new epoch tells peers that their cursors are void.
    pub fn clear(&mut self) -> Result<()> {
        self.removals += 1;
        self.changed();
        self.settled = None;
        self.own.clear()?;
        self.epoch = self.own.epoch()?;
        Ok(())
    }

    /// Copies all entries of `source` behind `from`, in its receipt order.
    /// `progress` gets the position after each batch; pass the last one as `from`
    /// to go on after an interruption. Returns the number of entries copied.
    pub fn copy_from(
        &mut self,
        source: &Store,
        from: Option<Cursor>,
        batch: usize,
        mut progress: impl FnMut(&Cursor) -> Result<()>,
    ) -> Result<usize> {
        let (mut cursor, mut copied) = (from, 0);
        loop {
            let page = source.scan_filtered(cursor.as_ref(), batch.max(1), &ScanFilter::default())?;
            let ids: Vec<String> = page.entries.into_iter().map(|m| m.id).collect();
            let entries = source.get(&ids)?;
            ensure!(entries.len() == ids.len(), "source store lacks payloads of {} entries", ids.len() - entries.len());
            self.put(&entries)?;
            copied += entries.len();
            match page.next {
                Some(c) if !ids.is_empty() => progress(cursor.insert(c))?,
                _ => {}
            }
            if !page.more {
                return Ok(copied);
            }
        }
    }
}

/// What a purge removed.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Purged {
    pub entries: usize,
    pub chunks: usize,
    /// Of files that another document uses.
    pub chunks_kept: usize,
}

/// Removes a document's history from both stores of its database. Attachments that
/// another document still uses stay.
pub fn purge(docs: &mut Store, attachments: &mut Store, doc_id: &str) -> Result<Purged> {
    let own: HashMap<String, EntryMeta> = attachments.doc_metas(doc_id)?.into_iter().map(|m| (m.id.clone(), m)).collect();
    let (mut kept, mut open) = (HashSet::new(), vec![]);
    let mut cursor = None;
    while !own.is_empty() {
        let (metas, next) = docs.scan(cursor.as_ref(), 1000)?;
        let Some(next) = next else { break };
        cursor = Some(next);
        let others = metas.iter().filter(|m| m.doc_id != doc_id);
        open.extend(others.flat_map(|m| m.attachment_refs.iter().flatten()).map(|r| r.last_chunk_id.clone()));
    }
    while let Some(id) = open.pop() {
        if let Some(chunk) = own.get(&id).filter(|_| !kept.contains(&id)) {
            open.extend(chunk.dependency_ids.iter().cloned());
            kept.insert(id);
        }
    }
    let gone: Vec<String> = own.into_keys().filter(|id| !kept.contains(id)).collect();
    let chunks = attachments.delete(&gone)?;
    Ok(Purged { entries: docs.purge_doc(doc_id)?, chunks, chunks_kept: kept.len() })
}
