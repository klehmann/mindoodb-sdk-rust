//! Moves entries from one store to another (reference: `syncStores.ts`). Works on
//! encrypted entries only and is the same for a server, another device and a local copy.
//!
//! What was read so far is remembered as a place in the source's order of arrival. Each
//! store has an order of its own, so a place counts for one pair of stores only.
use crate::bloom::{Bloom, BloomSummary};
use crate::db::Db;
use crate::draft::DraftNotAllowed;
use crate::entry::{Entry, EntryMeta};
use crate::from_device::Checked;
use crate::lock::Mutex;
use crate::store::{Cursor, ScanFilter, Store};
use crate::tenant::Kind;
use anyhow::{bail, ensure, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{Scope, ScopedJoinHandle};

pub const PURGE_REQUEST_PREFIX: &str = "purgereq_";
/// Stands for the epoch of a store that does not tell it.
const DROP_ONLY: &str = "drop-only";
/// One of these per entry the target holds, or…
const BLOOM_BYTES: i64 = 2;
/// …one of these per entry on offer: what is cheaper to ask.
const HAS_BYTES: i64 = 100;

/// What becomes of a refused entry: with `signature` it is lost for good, a right
/// (`policy`) may come back.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Class {
    UntrustedKey,
    RevokedKey,
    Policy,
    Purged,
    /// A guest delivered it before.
    Exists,
    /// Also for what older servers and later versions say.
    #[default]
    #[serde(other)]
    Signature,
}
impl Class {
    /// Goes away by itself, as soon as the target knows the author.
    pub fn resolves_itself(self) -> bool {
        self == Self::UntrustedKey
    }
    /// Offering the entry again can help after something else has changed.
    pub fn may_be_offered_again(self) -> bool {
        matches!(self, Self::Policy | Self::UntrustedKey)
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Signature => "signature",
            Self::UntrustedKey => "untrusted-key",
            Self::RevokedKey => "revoked-key",
            Self::Policy => "policy",
            Self::Purged => "purged",
            Self::Exists => "exists",
        }
    }
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Rejected {
    pub id: String,
    pub reason: String,
    #[serde(rename = "rejectionClass", default)]
    pub class: Class,
}
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Ack {
    /// The metadata as stored, for new entries and for known ones.
    pub receipts: Vec<EntryMeta>,
    pub rejected: Vec<Rejected>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Head {
    /// Changes when the order of arrival starts anew.
    pub epoch: String,
    pub max_receipt_order: i64,
    pub entry_count: Option<i64>,
}
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Scan {
    pub entries: Vec<EntryMeta>,
    pub next_cursor: Option<Cursor>,
    pub has_more: bool,
    pub epoch: Option<String>,
}

/// The server does not let this device do that with the database, or it is closed to its user.
#[derive(Clone, Debug, PartialEq)]
pub struct AccessDenied(pub String);
impl std::fmt::Display for AccessDenied {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for AccessDenied {}
/// The server does not know the device that signs in, or no longer lets it.
#[derive(Debug)]
pub struct SignInRefused(pub String);
impl std::fmt::Display for SignInRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for SignInRefused {}
/// The server does not take the sign-in any more, not even a new one.
#[derive(Debug)]
pub struct InvalidToken(pub String);
impl std::fmt::Display for InvalidToken {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for InvalidToken {}
/// More than the server takes in one request.
#[derive(Debug)]
pub struct TooLarge(pub String);
impl std::fmt::Display for TooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for TooLarge {}
/// The server wants to be left alone for a while.
#[derive(Debug)]
pub struct RateLimited {
    pub message: String,
    /// How long, if it said so.
    pub wait: Option<std::time::Duration>,
}
impl std::fmt::Display for RateLimited {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for RateLimited {}

/// One side of a sync. Calls may come from several threads.
pub trait Peer: Sync {
    /// Names the store; stays the same when its epoch changes.
    fn identity(&self) -> Result<String>;
    /// Which database it is, if the peer knows.
    fn holds(&self) -> Option<(String, Kind)> {
        None
    }
    fn head(&self) -> Result<Head>;
    fn scan(&self, cursor: Option<&Cursor>, limit: usize) -> Result<Scan>;
    fn bloom(&self) -> Result<BloomSummary>;
    fn has(&self, ids: &[String]) -> Result<HashSet<String>>;
    /// Asks for what `scan` and `get` need soon, without waiting for it. For a browser, where nothing else can. What was
    /// asked for last is what a sync in parts waits for.
    fn scan_ahead(&self, _cursor: Option<&Cursor>, _limit: usize) {}
    fn get_ahead(&self, _metas: &[EntryMeta]) {}
    fn get(&self, metas: &[EntryMeta]) -> Result<Vec<Entry>>;
    fn put(&self, entries: Vec<Entry>) -> Result<Ack>;
    /// The ids of the entries that make up the present state of all documents.
    fn needed(&self) -> Result<Vec<String>> {
        bail!("this side cannot tell which entries the present state needs")
    }
    /// Entries of which only the ids are known.
    fn by_id(&self, _ids: &[String]) -> Result<Vec<Entry>> {
        bail!("this side cannot look up entries by their ids alone")
    }
    /// Keeps the receipts of a server for entries that were here before.
    fn receipts(&self, _receipts: &[EntryMeta]) -> Result<()> {
        Ok(())
    }
}

fn open(store: &Mutex<Store>) -> Result<crate::lock::MutexGuard<'_, Store>> {
    let s = store.lock().unwrap();
    if s.is_draft() {
        return Err(DraftNotAllowed("Syncing").into());
    }
    Ok(s)
}
pub(crate) fn head_of(s: &Store) -> Result<Head> {
    Ok(Head { epoch: s.epoch.clone(), max_receipt_order: s.max_order(), entry_count: Some(s.count()?) })
}
/// Those that are what their author signed, and why the others are not.
pub(crate) fn verified(mut entries: Vec<Entry>) -> (Vec<Entry>, Vec<Rejected>) {
    let mut rejected = vec![];
    entries.retain(|e| match e.verify() {
        Ok(()) => true,
        Err(why) => {
            rejected.push(Rejected { id: e.meta.id.clone(), reason: why.to_string(), class: Class::Signature });
            false
        }
    });
    (entries, rejected)
}
pub(crate) fn put_verified(store: &mut Store, (entries, rejected): (Vec<Entry>, Vec<Rejected>)) -> Result<Ack> {
    store.put(&entries)?;
    // Whoever reads them next need not check them again.
    entries.iter().for_each(|e| store.note_genuine(&e.meta));
    Ok(Ack { receipts: vec![], rejected })
}
impl Peer for Mutex<Store> {
    fn identity(&self) -> Result<String> {
        Ok(open(self)?.epoch.clone())
    }
    fn head(&self) -> Result<Head> {
        head_of(&*open(self)?)
    }
    fn scan(&self, cursor: Option<&Cursor>, limit: usize) -> Result<Scan> {
        let s = open(self)?;
        let p = s.scan_filtered(cursor, limit, &ScanFilter::default())?;
        Ok(Scan { entries: p.entries, next_cursor: p.next, has_more: p.more, epoch: Some(s.epoch.clone()) })
    }
    fn bloom(&self) -> Result<BloomSummary> {
        open(self)?.bloom()
    }
    fn has(&self, ids: &[String]) -> Result<HashSet<String>> {
        open(self)?.present(ids)
    }
    fn get(&self, metas: &[EntryMeta]) -> Result<Vec<Entry>> {
        open(self)?.get(&metas.iter().map(|m| m.id.clone()).collect::<Vec<_>>())
    }
    /// Whoever hands over an entry may have changed it: one with a wrong signature or
    /// content stays out, and the others get in.
    fn put(&self, entries: Vec<Entry>) -> Result<Ack> {
        let checked = verified(entries);
        put_verified(&mut *open(self)?, checked)
    }
    fn needed(&self) -> Result<Vec<String>> {
        crate::dense::needed(&*open(self)?)
    }
    fn by_id(&self, ids: &[String]) -> Result<Vec<Entry>> {
        open(self)?.get(ids)
    }
    fn receipts(&self, receipts: &[EntryMeta]) -> Result<()> {
        open(self)?.apply_receipts(receipts)
    }
}

/// Lets nothing in that belongs to an erased document: whoever has not erased it yet
/// would bring it back.
pub struct WithoutPurged<'a> {
    pub to: &'a dyn Peer,
    pub purged: HashSet<String>,
}
impl Peer for WithoutPurged<'_> {
    fn identity(&self) -> Result<String> {
        self.to.identity()
    }
    fn holds(&self) -> Option<(String, Kind)> {
        self.to.holds()
    }
    fn head(&self) -> Result<Head> {
        self.to.head()
    }
    fn scan(&self, cursor: Option<&Cursor>, limit: usize) -> Result<Scan> {
        self.to.scan(cursor, limit)
    }
    fn bloom(&self) -> Result<BloomSummary> {
        self.to.bloom()
    }
    fn has(&self, ids: &[String]) -> Result<HashSet<String>> {
        self.to.has(ids)
    }
    fn get(&self, metas: &[EntryMeta]) -> Result<Vec<Entry>> {
        self.to.get(metas)
    }
    fn put(&self, entries: Vec<Entry>) -> Result<Ack> {
        let (out, rest): (Vec<_>, Vec<_>) = entries.into_iter().partition(|e| self.purged.contains(&e.meta.doc_id));
        let mut ack = if rest.is_empty() { Ack::default() } else { self.to.put(rest)? };
        ack.rejected.extend(out.into_iter().map(|e| Rejected {
            reason: format!("Entry {} belongs to a purged document and may not be stored", e.meta.id),
            id: e.meta.id,
            class: Class::Purged,
        }));
        Ok(ack)
    }
    fn needed(&self) -> Result<Vec<String>> {
        self.to.needed()
    }
    fn by_id(&self, ids: &[String]) -> Result<Vec<Entry>> {
        self.to.by_id(ids)
    }
    fn receipts(&self, receipts: &[EntryMeta]) -> Result<()> {
        self.to.receipts(receipts)
    }
}

/// How far the last sync between two stores came.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Place {
    pub source_epoch: String,
    pub target_epoch: String,
    /// None is the beginning.
    pub cursor: Option<Cursor>,
    /// The refused entry it waits for, and how often it was offered.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hold: Option<(String, u32)>,
}
/// Where these places are kept.
pub trait Places: Sync {
    fn place(&self, key: &str) -> Result<Option<Place>>;
    fn set_place(&self, key: &str, place: Option<&Place>) -> Result<()>;
}
impl Places for Mutex<Store> {
    fn place(&self, key: &str) -> Result<Option<Place>> {
        Ok(self.lock().unwrap().meta(key)?.and_then(|s| serde_json::from_str(&s).ok()))
    }
    fn set_place(&self, key: &str, place: Option<&Place>) -> Result<()> {
        let mut s = self.lock().unwrap();
        match place {
            Some(p) => s.set_meta(key, &serde_json::to_string(p)?),
            None => s.delete_meta(key),
        }
    }
}
pub fn place_key(source: &dyn Peer, target: &dyn Peer) -> Result<String> {
    Ok(format!("sync/{}->{}", source.identity()?, target.identity()?))
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Phase {
    /// Finding out what is needed, with `latest_only`.
    Planning,
    Preparing,
    Transferring,
    Complete,
}
#[derive(Clone, Debug)]
pub struct Progress {
    pub phase: Phase,
    pub transferred: usize,
    pub bytes: usize,
    pub scanned: usize,
    /// All entries of the source.
    pub total: Option<i64>,
    pub page: usize,
    /// Which batch of how many, while a page is transferred.
    pub batch: Option<(usize, usize)>,
    pub batch_size: usize,
}

pub struct Options<'a> {
    /// Entries per look at the source.
    pub page: usize,
    /// Entries per request, and at most this much of their content (but one at least).
    pub batch: usize,
    pub batch_bytes: i64,
    /// How many requests at the same time. Each keeps a batch in memory.
    pub parallel: usize,
    /// Only what the present state of the documents needs, without attachments and what
    /// snapshots stand for. For a new device with a slow connection; a sync without this
    /// brings the rest later.
    pub latest_only: bool,
    /// Looks at all entries again.
    pub everything: bool,
    /// What to do about refusals that resolve themselves: None goes on, as a client
    /// must; between servers, offer the entry again up to so many times.
    pub hold: Option<u32>,
    pub cancel: Option<&'a AtomicBool>,
    pub progress: Option<&'a (dyn Fn(&Progress) + Sync)>,
    /// Runs after each page that brought something, while the next one is transferred.
    pub after_page: Option<&'a (dyn Fn() -> Result<()> + Sync)>,
    /// For a sync in several parts: what it knows of the target stays here for the next one,
    /// which then need not ask again.
    pub known: Option<&'a Mutex<Option<Known>>>,
}
/// Which entries the target has, as far as one sync found out, and what the source said last.
pub struct Known {
    epoch: String,
    from: Head,
    /// The page that the next part goes on with.
    page: Option<Scan>,
    /// It had nothing.
    empty: bool,
    bloom: Option<Bloom>,
    /// What it took since then.
    sent: HashSet<String>,
}
impl Known {
    fn can_have(&self, id: &str) -> bool {
        !self.empty && self.bloom.as_ref().is_none_or(|b| b.might_contain(id))
    }
}
impl Default for Options<'_> {
    fn default() -> Self {
        Self {
            // In a browser one request waits for the other, and every commit for the disk. Besides, a commit writes and
            // encrypts nearly all pages of the indexes again, however few entries there are.
            page: if cfg!(target_family = "wasm") { 2000 } else { 1000 },
            batch: if cfg!(target_family = "wasm") { 1000 } else { 250 },
            batch_bytes: 4 * 1024 * 1024,
            parallel: 3,
            latest_only: false,
            everything: false,
            hold: None,
            cancel: None,
            progress: None,
            after_page: None,
            known: None,
        }
    }
}
/// Batches that a browser asks for at the same time, the one that is needed next among them.
const AHEAD: usize = 2;
/// Learning about a new device takes a run or two; this many mean that it never comes.
pub const HOLD_ATTEMPTS: u32 = 20;

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Outcome {
    pub scanned: usize,
    pub transferred: usize,
    pub payload_bytes: usize,
    pub cancelled: bool,
    pub rejected: Vec<Rejected>,
    /// Those that will not be offered again.
    pub abandoned: Vec<Rejected>,
    /// Waits for the target to learn something; try again later.
    pub held: bool,
}

/// Runs beside the caller, or right away where there are no threads.
enum Job<'s, T> {
    Later(Box<dyn FnOnce() -> T + 's>),
    Running(ScopedJoinHandle<'s, T>),
    Done(T),
}
impl<'s, T: Send + 's> Job<'s, T> {
    fn start<'e>(s: &'s Scope<'s, 'e>, f: impl FnOnce() -> T + Send + 's) -> Self {
        if cfg!(target_family = "wasm") {
            Self::Done(f())
        } else {
            Self::Running(s.spawn(f))
        }
    }
    fn wait(self) -> T {
        match self {
            Self::Running(h) => h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)),
            Self::Done(t) => t,
            Self::Later(f) => f(),
        }
    }
}

/// What must be complete before the next goes: a document before what builds on it, and
/// last the requests to erase, which refer to deletions of the same page.
pub fn phases(metas: Vec<EntryMeta>) -> Vec<Vec<EntryMeta>> {
    let (purges, rest): (Vec<_>, Vec<_>) = metas.into_iter().partition(|m| m.id.starts_with(PURGE_REQUEST_PREFIX));
    let (creates, rest) = rest.into_iter().partition(|m| m.entry_type == "doc_create");
    let all: [Vec<EntryMeta>; 3] = [creates, rest, purges];
    all.into_iter().filter(|p| !p.is_empty()).collect()
}

/// Brings everything to `target` that `source` has and `target` does not.
pub fn sync(source: &dyn Peer, target: &dyn Peer, places: &dyn Places, o: &Options) -> Result<Outcome> {
    if o.latest_only {
        return crate::dense::sync(source, target, o);
    }
    let key = place_key(source, target)?;
    let run = |everything| {
        Run { source, target, places, o, key: &key, out: Mutex::default(), total: None, sent: Mutex::default() }.run(everything)
    };
    let (mut out, moved) = run(o.everything)?;
    if moved {
        // The source counts anew since the last page, so a place in it says nothing.
        places.set_place(&key, None)?;
        let (rest, again) = run(true)?;
        if again {
            bail!("the source was replaced again during the sync; try again later");
        }
        out.scanned += rest.scanned;
        out.transferred += rest.transferred;
        out.payload_bytes += rest.payload_bytes;
        out.rejected.extend(rest.rejected);
        out.abandoned.extend(rest.abandoned);
        (out.cancelled, out.held) = (rest.cancelled, rest.held);
    }
    Ok(out)
}

struct Run<'a> {
    source: &'a dyn Peer,
    target: &'a dyn Peer,
    places: &'a dyn Places,
    o: &'a Options<'a>,
    key: &'a str,
    out: Mutex<Outcome>,
    total: Option<i64>,
    /// What the target took, for `Options::known`.
    sent: Mutex<HashSet<String>>,
}
impl Run<'_> {
    fn cancelled(&self) -> bool {
        self.o.cancel.is_some_and(|c| c.load(Ordering::Relaxed))
    }
    fn report(&self, phase: Phase, page: usize, batch: Option<(usize, usize)>) {
        if let Some(f) = self.o.progress {
            let p = {
                let out = self.out.lock().unwrap();
                Progress {
                    phase,
                    transferred: out.transferred,
                    bytes: out.payload_bytes,
                    scanned: out.scanned,
                    total: self.total,
                    page,
                    batch,
                    batch_size: self.o.batch,
                }
            };
            f(&p);
        }
    }

    /// True if the source was replaced meanwhile.
    fn run(mut self, everything: bool) -> Result<(Outcome, bool)> {
        // An empty source needs no question to the other side.
        let before = self.o.known.and_then(|k| k.lock().unwrap().as_ref().map(|k| k.from.clone()));
        let from = before.map_or_else(|| self.source.head(), Ok)?;
        self.total = from.entry_count;
        self.report(Phase::Preparing, 0, None);
        if from.max_receipt_order == 0 {
            return Ok((self.out.into_inner().unwrap(), false));
        }
        // Who may only drop documents there is told nothing about the store.
        let to = self.target.head().map(Some).or_else(|e| if e.is::<AccessDenied>() { Ok(None) } else { Err(e) })?;
        let to = to.unwrap_or_else(|| Head { epoch: DROP_ONLY.into(), max_receipt_order: 1, entry_count: None });
        let saved = if everything { None } else { self.places.place(self.key)? };
        let saved = saved.filter(|p| p.source_epoch == from.epoch && p.target_epoch == to.epoch);
        let (cursor, held) = saved.map_or((None, None), |p| (p.cursor, p.hold));
        if cursor.as_ref().is_some_and(|c| from.max_receipt_order <= c.receipt_order) {
            return Ok((self.out.into_inner().unwrap(), false));
        }
        let moved = std::thread::scope(|s| self.pages(s, &from, &to, cursor, held))?;
        Ok((self.out.into_inner().unwrap(), moved))
    }

    fn pages<'s>(
        &'s self,
        s: &'s Scope<'s, '_>,
        from: &Head,
        to: &Head,
        cursor: Option<Cursor>,
        held: Option<(String, u32)>,
    ) -> Result<bool> {
        let known = self.o.known.and_then(|k| k.lock().unwrap().take()).filter(|k| k.epoch == to.epoch);
        let known = match known {
            Some(known) => known,
            None => {
                // An empty target misses everything.
                let empty = to.max_receipt_order == 0;
                let offered = from.max_receipt_order.saturating_sub(cursor.as_ref().map_or(0, |c| c.receipt_order));
                let pays = to.epoch != DROP_ONLY
                    && to.entry_count.is_none_or(|n| offered.saturating_mul(HAS_BYTES) > n.saturating_mul(BLOOM_BYTES));
                let bloom = if empty || !pays { None } else { Some(Bloom::from_summary(self.target.bloom()?)?) };
                Known { epoch: to.epoch.clone(), from: from.clone(), page: None, empty, bloom, sent: HashSet::new() }
            }
        };
        let (first, mut known) = (known.page.clone().filter(|_| self.o.known.is_some()), Some(known));
        let moved = self.page_by_page(s, from, to, cursor, held, &mut known);
        if let (Err(_), Some(k), Some(known)) = (&moved, self.o.known, known) {
            // The next one begins at the same place.
            *k.lock().unwrap() = Some(Known { page: first, ..known });
        }
        moved
    }
    fn page_by_page<'s>(
        &'s self,
        s: &'s Scope<'s, '_>,
        from: &Head,
        to: &Head,
        mut cursor: Option<Cursor>,
        held: Option<(String, u32)>,
        kept: &mut Option<Known>,
    ) -> Result<bool> {
        let limit = self.o.page.max(1);
        let look = |at: Option<Cursor>| {
            if cfg!(target_family = "wasm") {
                return Job::Later(Box::new(move || self.source.scan(at.as_ref(), limit)));
            }
            Job::start(s, move || self.source.scan(at.as_ref(), limit))
        };
        let first = kept.as_mut().expect("the caller has it").page.take();
        let mut next = Some(first.map_or_else(|| look(cursor.clone()), |page| Job::Later(Box::new(|| Ok(page)))));
        // Set as soon as the place stays in front of a refused entry.
        let mut hold: Option<(Option<Cursor>, (String, u32))> = None;
        let mut after: Option<Job<Result<()>>> = None;
        let mut page = 0;
        let save = |cursor: Option<Cursor>, hold: &Option<(Option<Cursor>, (String, u32))>| {
            let (cursor, hold) = hold.clone().map_or((cursor, None), |(c, h)| (c, Some(h)));
            if cursor.is_none() && hold.is_none() {
                return Ok(());
            }
            let place = Place { source_epoch: from.epoch.clone(), target_epoch: to.epoch.clone(), cursor, hold };
            self.places.set_place(self.key, Some(&place))
        };
        let stop = |known: Option<Known>, cursor, page: Option<Scan>, hold: &_| {
            self.out.lock().unwrap().cancelled = true;
            save(cursor, hold)?;
            if let (Some(k), Some(mut known)) = (self.o.known, known) {
                known.sent.extend(self.sent.lock().unwrap().drain());
                known.page = page;
                *k.lock().unwrap() = Some(known);
            }
            anyhow::Ok(())
        };
        while let Some(job) = next.take() {
            // The next page may be on its way.
            if page > 0 && self.cancelled() {
                stop(kept.take(), cursor, None, &hold)?;
                return after.map_or(Ok(()), Job::wait).map(|()| false);
            }
            let mut found = job.wait()?;
            let again = self.o.known.map(|_| found.clone());
            page += 1;
            if found.epoch.as_ref().is_some_and(|e| *e != from.epoch) {
                after.map_or(Ok(()), Job::wait)?;
                return Ok(true);
            }
            // A receipt puts an entry at the end again. Without this limit the first
            // push would never end.
            let all = found.entries.len();
            found.entries.retain(|m| m.receipt_order.is_none_or(|o| o <= from.max_receipt_order));
            let entries = found.entries;
            if entries.len() == all && found.has_more && !self.cancelled() {
                // Otherwise the other side could keep this one busy forever.
                let at = |c: &Option<Cursor>| c.as_ref().map(|c| c.receipt_order);
                let goes_on = found.next_cursor.is_some() && found.next_cursor != cursor && at(&found.next_cursor) >= at(&cursor);
                ensure!(goes_on, "the other side says that there is more, but not where");
                if cfg!(target_family = "wasm") {
                    self.source.scan_ahead(found.next_cursor.as_ref(), limit);
                }
                next = Some(look(found.next_cursor.clone()));
            }
            self.out.lock().unwrap().scanned += entries.len();
            self.report(Phase::Transferring, page, None);
            let at = |m: &EntryMeta| Some(Cursor { receipt_order: m.receipt_order.unwrap_or(0), id: m.id.clone() });
            let end = if entries.len() == all { found.next_cursor } else { entries.last().and_then(at).or_else(|| cursor.clone()) };
            // For a refused entry: where it is, and what comes before it.
            let places: Vec<(String, Option<Cursor>)> = if self.o.hold.is_some() {
                let before = std::iter::once(cursor.clone()).chain(entries.iter().map(at));
                entries.iter().map(|m| m.id.clone()).zip(before).collect()
            } else {
                vec![]
            };
            let missing = if self.cancelled() { entries } else { self.missing(entries, kept.as_ref().expect("it goes at the end"))? };
            let any = !missing.is_empty();
            let mut rejected = vec![];
            for phase in phases(missing) {
                if !self.cancelled() {
                    rejected.extend(self.transfer(phase, page)?);
                }
            }
            let mut out = self.out.lock().unwrap();
            let mut wait: Vec<Rejected> = vec![];
            for r in &rejected {
                let waits = self.o.hold.is_some() && r.class.resolves_itself();
                if waits { &mut wait } else { &mut out.abandoned }.push(r.clone());
            }
            out.rejected.extend(rejected);
            if hold.is_none() {
                if let Some((id, before)) = places.into_iter().find(|(id, _)| wait.iter().any(|r| r.id == *id)) {
                    let times = held.as_ref().filter(|h| h.0 == id).map_or(1, |h| h.1 + 1);
                    if self.o.hold.is_some_and(|max| times > max) {
                        out.abandoned.append(&mut wait);
                    } else {
                        hold = Some((before, (id, times)));
                        out.held = true;
                    }
                }
            }
            drop(out);
            if self.cancelled() {
                // This page may be incomplete.
                stop(kept.take(), cursor, again, &hold)?;
                return after.map_or(Ok(()), Job::wait).map(|()| false);
            }
            cursor = end;
            if let Some(f) = self.o.after_page.filter(|_| any) {
                // One at a time, so that a slow one slows down the transfer.
                after.take().map_or(Ok(()), Job::wait)?;
                after = Some(Job::start(s, f));
            }
            if cfg!(target_family = "wasm") && next.is_some() {
                self.source.scan_ahead(cursor.as_ref(), limit);
            }
            self.report(Phase::Transferring, page, None);
        }
        save(cursor, &hold)?;
        after.map_or(Ok(()), Job::wait).map(|()| false)
    }

    fn missing(&self, mut metas: Vec<EntryMeta>, known: &Known) -> Result<Vec<EntryMeta>> {
        metas.retain(|m| !known.sent.contains(&m.id));
        let ids: Vec<String> = metas.iter().filter(|m| known.can_have(&m.id)).map(|m| m.id.clone()).collect();
        if !ids.is_empty() {
            let have = self.target.has(&ids)?;
            metas.retain(|m| !have.contains(&m.id));
        }
        Ok(metas)
    }

    /// Several requests at a time; returns what the target refused.
    fn transfer(&self, metas: Vec<EntryMeta>, page: usize) -> Result<Vec<Rejected>> {
        let mut batches = vec![];
        let mut rest = &metas[..];
        while !rest.is_empty() {
            let (now, later) = rest.split_at(self.fit(rest));
            batches.push(now);
            rest = later;
        }
        let (next, failed, rejected) = (AtomicUsize::new(0), Mutex::new(None), Mutex::new(vec![]));
        let work = || {
            while !self.cancelled() && failed.lock().unwrap().is_none() {
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some(batch) = batches.get(i) else { return };
                if cfg!(target_family = "wasm") {
                    // The one that is needed now comes last.
                    batches[i..].iter().take(AHEAD).rev().for_each(|b| self.source.get_ahead(b));
                }
                self.report(Phase::Transferring, page, Some((i + 1, batches.len())));
                if self.cancelled() {
                    return;
                }
                match self.batch(batch) {
                    Ok(r) => rejected.lock().unwrap().extend(r),
                    Err(e) => _ = failed.lock().unwrap().get_or_insert(e),
                }
                self.report(Phase::Transferring, page, Some((i + 1, batches.len())));
            }
        };
        let workers = if cfg!(target_family = "wasm") { 1 } else { self.o.parallel.clamp(1, batches.len()) };
        std::thread::scope(|s| {
            for _ in 1..workers {
                s.spawn(work);
            }
            work();
        });
        match failed.into_inner().unwrap() {
            Some(e) => Err(e),
            None => Ok(rejected.into_inner().unwrap()),
        }
    }
    fn batch(&self, metas: &[EntryMeta]) -> Result<Vec<Rejected>> {
        let entries = self.source.get(metas)?;
        if self.cancelled() {
            return Ok(vec![]);
        }
        let sizes: Vec<(String, usize)> = entries.iter().map(|e| (e.meta.id.clone(), e.data.len())).collect();
        let ack = self.target.put(entries)?;
        if !ack.receipts.is_empty() {
            self.source.receipts(&ack.receipts)?;
        }
        let refused: HashSet<&str> = ack.rejected.iter().map(|r| r.id.as_str()).collect();
        let mut out = self.out.lock().unwrap();
        for (id, size) in sizes.iter().filter(|(id, _)| !refused.contains(id.as_str())) {
            out.transferred += 1;
            out.payload_bytes += size;
            if self.o.known.is_some() {
                self.sent.lock().unwrap().insert(id.clone());
            }
        }
        Ok(ack.rejected)
    }
    /// How many of the next entries go into one request.
    fn fit(&self, metas: &[EntryMeta]) -> usize {
        let mut bytes = 0;
        let fit = metas.iter().take(self.o.batch.max(1)).take_while(|m| {
            let first = bytes == 0;
            bytes = m.encrypted_size.max(1).saturating_add(bytes);
            first || bytes <= self.o.batch_bytes
        });
        fit.count()
    }
}

impl Db<'_> {
    /// One of the two stores of this database, for `sync` or as the other side of one.
    pub fn peer(&self, kind: Kind) -> Result<Arc<Mutex<Store>>> {
        match kind {
            Kind::Docs => Ok(self.store.clone()),
            Kind::Attachments => self.files_store(),
        }
    }
    /// Brings everything new from another device or a server. Documents and attachments
    /// go apart; a server's client says which it is.
    pub fn pull_from(&self, from: &dyn Peer, o: &Options) -> Result<Outcome> {
        self.pull(from, o, false)
    }
    pub(crate) fn all_purged(&self) -> Result<HashSet<String>> {
        let mut purged = self.tenant.purged_docs(&self.id)?;
        purged.extend(self.purge_requested(false)?);
        Ok(purged)
    }
    pub(crate) fn pull(&self, from: &dyn Peer, o: &Options, is_device: bool) -> Result<Outcome> {
        let store = self.other_side(from, "pull entries from")?;
        let checked = Checked::new(self, &*store);
        let to: &dyn Peer = if is_device { &checked } else { &*store };
        if !is_device {
            self.start_over_after_withheld(from, &store)?;
        }
        let out = sync(from, &WithoutPurged { to, purged: self.all_purged()? }, &*store, o).inspect_err(|e| {
            if e.is::<AccessDenied>() {
                // The refusal matters more than whether this worked. The next pull tries again.
                _ = self.drop_if_revoked();
            }
        })?;
        self.after_pull(from.holds().map_or(Kind::Docs, |(_, kind)| kind))?;
        done(out, o)
    }
    /// A server keeps to itself what has a key that was taken from the person. When they get it back, the place of the last
    /// pull says nothing about these entries.
    fn start_over_after_withheld(&self, from: &dyn Peer, store: &Mutex<Store>) -> Result<()> {
        if self.id == crate::trust::DIRECTORY_DB {
            return Ok(());
        }
        let now = self.tenant.revoked_keys(&self.tenant.who.signing_public_pem)?;
        let name = format!("withheld/{}", from.identity()?);
        let before = store.lock().unwrap().meta(&name)?;
        let before: HashSet<String> = before.map(|s| serde_json::from_str(&s)).transpose()?.unwrap_or_default();
        if before == now {
            return Ok(());
        }
        if !before.is_subset(&now) {
            store.set_place(&place_key(from, store)?, None)?;
        }
        store.lock().unwrap().set_meta(&name, &serde_json::to_string(&now)?)
    }
    /// Sends everything new. What the other side refuses is in the outcome, see also
    /// `Tenant::record_refusals`.
    pub fn push_to(&self, to: &dyn Peer, o: &Options) -> Result<Outcome> {
        let store = self.other_side(to, "push entries to")?;
        done(sync(&*store, to, &*store, o)?, o)
    }
    fn other_side(&self, peer: &dyn Peer, what: &str) -> Result<Arc<Mutex<Store>>> {
        ensure!(!self.is_read_only(), "database \"{}\" is opened in time travel read-only mode", self.id);
        let (db, kind) = peer.holds().unwrap_or((self.id.clone(), Kind::Docs));
        ensure!(db == self.id, "Cannot {what} the incompatible store {db}/{}", kind.name());
        if self.draft.is_some() {
            return Err(DraftNotAllowed("Syncing").into());
        }
        self.peer(kind)
    }
}
fn done(out: Outcome, o: &Options) -> Result<Outcome> {
    if let Some(f) = o.progress.filter(|_| !out.cancelled) {
        let (transferred, bytes, scanned) = (out.transferred, out.payload_bytes, out.scanned);
        f(&Progress { phase: Phase::Complete, transferred, bytes, scanned, total: None, page: 0, batch: None, batch_size: o.batch });
    }
    Ok(out)
}
