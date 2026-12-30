//! Which values a few fields of all documents had when (reference:
//! `history/HistoryIndex.ts` and `HistoryTable.ts`).
//!
//! The setup document says which fields. The index is an encrypted SQLite file next to the
//! summary, and brought up to date when someone asks. For the
//! fields it tracks it gives the same answers as opening the database at a time of the past.
//!
//! With access control only what the rules accept is in here, judged as of its own time like
//! in a document. When the directory changes, the documents that this can affect are read again.
mod access;
mod buckets;
mod build;
mod config;
mod queries;
mod table;
use crate::clock;
use crate::db::Db;
use crate::draft::DraftNotAllowed;
use crate::lock::{Mutex, MutexGuard};
use crate::parallel;
use crate::query::{canonical, fail};
use crate::rights::{JOIN_REQUESTS_DB, USER_DIRECTORY_DB};
use crate::sqlite::Kept;
use crate::summary::{is_storage, Places};
use crate::tenant::SharedStore;
use crate::time::{TimeBasis, Until};
use crate::trust::{Directory, DIRECTORY_DB, HEAD};
use access::Checkpoints;
use anyhow::{bail, Result};
pub use buckets::{buckets, Bucket};
use build::{Outcome, Values};
use config::Resolved;
pub use config::{HistoryConfig, SETUP_FIELD};
pub use queries::*;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use table::{Access, Index, State};

pub(crate) const FILE: &str = "history.cache";
/// So many changes of the store are looked at at once.
const PART: usize = 10_000;

/// The document had these values from `from` on, before `to`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct Version {
    pub from: i64,
    /// None: until now.
    pub to: Option<i64>,
    /// In the order of the fields. None: the document had no such field.
    #[serde(with = "lists")]
    pub values: Values,
    pub author: u32,
    /// Several changes were made one. The first of them was then.
    pub run_from: Option<i64>,
    pub agent: Option<u32>,
}
/// JSON has no difference between null and nothing.
mod lists {
    use super::Values;
    use serde::{Deserialize, Deserializer, Serializer};
    use serde_json::Value;
    pub fn serialize<S: Serializer>(v: &Values, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(v.iter().map(|v| Vec::from_iter(v.as_ref())))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Values, D::Error> {
        let all = Vec::<Vec<Value>>::deserialize(d)?;
        Ok(all.into_iter().map(|mut v| v.pop()).collect())
    }
}
/// What one run of an agent did to a document.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct Run {
    pub run: String,
    pub run_id: Option<String>,
    pub from: i64,
    pub to: i64,
    pub author: u32,
    pub via: String,
    pub app: Option<String>,
    pub model: Option<String>,
    pub tools: Vec<String>,
    pub fields: BTreeSet<String>,
    pub entries: usize,
    pub confirmed: bool,
}
struct Timeline {
    versions: Vec<Version>,
}
/// While a field keeps its value.
#[derive(Clone, Copy, Debug)]
struct Span<'t> {
    from: i64,
    to: Option<i64>,
    value: &'t Value,
    author: u32,
    agent: Option<u32>,
    /// What it had right before, and since when.
    previous: Option<(i64, &'t Value)>,
    version: &'t Version,
}
impl Timeline {
    /// A gap, while the document was deleted, ends it.
    fn spans(&self, field: usize) -> Vec<Span<'_>> {
        let mut spans: Vec<Span> = vec![];
        let (mut open, mut key, mut last_to): (bool, String, Option<i64>) = (false, String::new(), None);
        for v in &self.versions {
            let value = v.values[field].as_ref();
            let new_key = value.map(canonical).unwrap_or_default();
            let mut previous = None;
            if let Some(s) = spans.last_mut().filter(|_| open) {
                let adjacent = last_to == Some(v.from);
                if !adjacent || key != new_key {
                    s.to = last_to;
                    previous = adjacent.then_some((s.from, s.value));
                    open = false;
                }
            }
            if let Some(value) = value.filter(|_| !open) {
                spans.push(Span { from: v.from, to: None, value, author: v.author, agent: v.agent, previous, version: v });
                (open, key) = (true, new_key);
            }
            last_to = v.to;
        }
        if let Some(s) = spans.last_mut().filter(|_| open) {
            s.to = last_to;
        }
        spans
    }
    /// The number of the version.
    fn at(&self, t: i64) -> Option<usize> {
        self.versions.iter().position(|v| v.from < t && v.to.is_none_or(|to| to >= t))
    }
    /// Only the last of several changes that were made one is known.
    fn is_blurred(&self, t: i64) -> bool {
        self.versions.iter().any(|v| v.run_from.is_some_and(|f| f < t && v.from >= t))
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum HistoryState {
    /// No setup, or it says so.
    Disabled,
    /// Not looked at since the start.
    #[default]
    Idle,
    /// For the first time.
    Building,
    CatchingUp,
    Ready,
    /// Somebody stopped it. The next update goes on from there.
    Paused,
    Error,
}
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryStatus {
    pub state: HistoryState,
    pub fields: Vec<String>,
    pub time_basis: TimeBasis,
    /// Changes read in this update.
    pub entries_done: usize,
    pub entries_total: usize,
    pub docs_done: usize,
    pub docs_total: usize,
    /// None: since the beginning.
    pub covered_from: Option<i64>,
    pub covered_until: Option<i64>,
    pub docs: usize,
    pub versions: usize,
    /// Of single fields.
    pub spans: usize,
    pub last_error: Option<String>,
}

pub(crate) struct Shared {
    store: SharedStore,
    updating: Mutex<()>,
    index: Mutex<Index>,
    status: Mutex<HistoryStatus>,
    replayed: AtomicUsize,
}
impl Shared {
    pub fn is_of(&self, store: &SharedStore) -> bool {
        Arc::ptr_eq(&self.store, store)
    }
}
/// By the id of the database and what kind it is.
pub(crate) type Timelines = Mutex<HashMap<String, Arc<Shared>>>;

/// How to bring it up to date.
pub struct HistoryUpdate<'a> {
    /// It asks whether to go on after so many changes.
    pub batch: usize,
    /// No stops it. What was done until then stays.
    pub progress: Option<&'a dyn Fn(&HistoryStatus) -> bool>,
}
impl Default for HistoryUpdate<'_> {
    fn default() -> Self {
        Self { batch: 2000, progress: None }
    }
}

/// The history index of a database. All of the same database see the same.
#[derive(Clone)]
pub struct HistoryIndex<'a> {
    db: Db<'a>,
    shared: Arc<Shared>,
}

/// A document to read.
struct Work {
    id: String,
    place: i64,
    changes: usize,
}

/// A document as it was at a time, with the fields of the index.
pub(crate) struct RowAt {
    pub doc_id: String,
    pub values: Values,
    pub last_modified: i64,
}

impl<'a> Db<'a> {
    fn has_history_index(&self) -> bool {
        self.until.is_none() && ![DIRECTORY_DB, USER_DIRECTORY_DB, JOIN_REQUESTS_DB].contains(&self.id.as_str())
    }
    /// For a draft it is the one of the database itself. Nothing is read before somebody
    /// asks for something.
    pub fn history_index(&self) -> Result<HistoryIndex<'a>> {
        if !self.has_history_index() {
            bail!("Database \"{}\" has no history index (system database or time-travel instance).", self.id);
        }
        if self.draft.is_some() {
            return self.tenant.open_db(&self.id)?.history_index();
        }
        let key = self.summary_key().0;
        let mut all = self.tenant.timelines.lock().unwrap();
        if let Some(shared) = all.get(&key).filter(|s| s.is_of(&self.store)) {
            return Ok(HistoryIndex { db: self.clone(), shared: shared.clone() });
        }
        // Nobody else has it yet, so its lock is not needed for that.
        let index = match self.kept_history() {
            Some(index) => index,
            None => Index::new(Kept::new(self.loose_dir().as_deref())?),
        };
        let shared = Arc::new(Shared {
            store: self.store.clone(),
            updating: Mutex::default(),
            index: Mutex::new(index),
            status: Mutex::default(),
            replayed: AtomicUsize::new(0),
        });
        all.insert(key, shared.clone());
        Ok(HistoryIndex { db: self.clone(), shared })
    }
    /// What was read before the last start.
    fn kept_history(&self) -> Option<Index> {
        let key = self.tenant.cache_file_key(&format!("{}/history", self.id));
        Kept::open(&self.history_file()?, &key).ok().map(Index::new)
    }
    /// The configuration everyone uses for this database. None if there is none.
    pub fn history_setup(&self) -> Result<Option<HistoryConfig>> {
        Ok(self.setup(SETUP_FIELD)?.as_ref().and_then(HistoryConfig::from_json))
    }
    pub fn set_history_setup(&self, config: Option<&HistoryConfig>) -> Result<()> {
        if self.draft.is_some() {
            return Err(DraftNotAllowed("set_history_setup").into());
        }
        // Only what will be read.
        let clean = config.map(|c| Ok::<_, anyhow::Error>(HistoryConfig::from_json(&serde_json::to_value(c)?).unwrap_or_default()));
        self.set_setup(SETUP_FIELD, clean.transpose()?.map(serde_json::to_value).transpose()?)
    }
    /// The clock that times of the past are meant by, if nobody says.
    pub(crate) fn default_basis(&self) -> TimeBasis {
        let setup = if self.has_history_index() { self.history_setup().ok().flatten() } else { None };
        setup.filter(|c| c.enabled).map_or(TimeBasis::Author, |c| c.time_basis)
    }
    /// The index, if it knows these fields at these times as well as the documents do.
    pub(crate) fn exact_history<'f>(
        &self,
        times: &[i64],
        basis: TimeBasis,
        mut fields: impl Iterator<Item = &'f String>,
        filter: Option<&crate::expr::Expr>,
    ) -> Result<Option<HistoryIndex<'a>>> {
        if !self.has_history_index() || self.draft.is_some() {
            return Ok(None);
        }
        if !self.history_setup().ok().flatten().is_some_and(|c| c.enabled && c.time_basis == basis) {
            return Ok(None);
        }
        let h = self.history_index()?;
        let status = h.update()?;
        let index = h.index();
        let covered = |t: i64| status.covered_from.is_none_or(|f| t >= f) && status.covered_until.is_some_and(|u| t <= u);
        let exact = status.state == HistoryState::Ready
            && times.iter().all(|t| covered(*t))
            && fields.all(|f| index.table.state.config.fields.contains(f))
            && filter.is_none_or(|f| queries::Matcher::new(f, &index.table.state.config).is_ok());
        drop(index);
        Ok(exact.then_some(h))
    }
    pub(crate) fn forget_history(&self, doc_id: &str) -> Result<()> {
        let mut is_kept = self.tenant.timelines.lock().unwrap().contains_key(&self.summary_key().0);
        if self.draft.is_none() {
            is_kept |= self.history_file().is_some_and(|p| crate::disk::exists(&p));
        }
        if is_kept && self.has_history_index() {
            let h = self.history_index()?;
            h.remove(doc_id)?;
            h.save()?;
        }
        Ok(())
    }
    /// None for drafts, the past and what must not stay here.
    fn history_file(&self) -> Option<std::path::PathBuf> {
        crate::summary::file(self, FILE).filter(|_| self.until.is_none())
    }
}

impl HistoryIndex<'_> {
    #[track_caller]
    fn index(&self) -> MutexGuard<'_, Index> {
        self.shared.index.lock().unwrap()
    }
    fn set_status(&self, f: impl FnOnce(&mut HistoryStatus)) -> HistoryStatus {
        let mut s = self.shared.status.lock().unwrap();
        f(&mut s);
        s.clone()
    }
    pub fn status(&self) -> Result<HistoryStatus> {
        let s = self.set_status(|_| ());
        let off = s.state == HistoryState::Idle && !self.db.history_setup()?.is_some_and(|c| c.enabled);
        Ok(if off { HistoryStatus { state: HistoryState::Disabled, ..s } } else { s })
    }
    pub fn update(&self) -> Result<HistoryStatus> {
        self.update_with(&HistoryUpdate::default())
    }
    /// Reads the documents that changed since the last time.
    pub fn update_with(&self, o: &HistoryUpdate) -> Result<HistoryStatus> {
        let _one = self.shared.updating.lock().unwrap();
        self.follow(o).inspect_err(|e| {
            self.set_status(|s| (s.state, s.last_error) = (HistoryState::Error, Some(e.to_string())));
        })
    }
    fn follow(&self, o: &HistoryUpdate) -> Result<HistoryStatus> {
        let done = self.run(o);
        if done.is_ok() || !self.replace_damaged()? {
            done
        } else {
            self.run(o)
        }
    }
    fn replace_damaged(&self) -> Result<bool> {
        let mut index = self.index();
        if !index.table.is_damaged() {
            return Ok(false);
        }
        index.table.start_again()?;
        *index = Index::new(std::mem::replace(&mut index.table, Kept::new(None)?));
        Ok(true)
    }
    fn run(&self, o: &HistoryUpdate) -> Result<HistoryStatus> {
        let db = &self.db;
        let of_summary = || db.summary_setup().ok().flatten().map(|c| c.include).unwrap_or_default();
        let config = db.history_setup()?.unwrap_or_default().resolve(of_summary);
        self.set_status(|s| (s.fields, s.time_basis, s.last_error) = (config.fields.clone(), config.basis, None));
        if !config.enabled || config.fields.is_empty() {
            self.index().reset(State::default())?;
            self.index().table.leave_file()?;
            let why = "No fields to track: set historySetup.fields or summarySetup.include.";
            return Ok(self.set_status(|s| {
                let last_error = config.enabled.then(|| why.to_string());
                *s = HistoryStatus {
                    state: HistoryState::Disabled,
                    fields: std::mem::take(&mut s.fields),
                    time_basis: s.time_basis,
                    last_error,
                    ..Default::default()
                };
            }));
        }
        if std::mem::take(&mut self.index().table.left) {
            self.open_file();
        }
        // What is written from here on is for the next time.
        let now = clock::now();
        let end = db.settle()?;
        self.compare(&config)?;
        let (first, cursor) = {
            let index = self.index();
            (index.table.state.covered_until.is_none(), index.table.state.cursor)
        };
        let (mut docs, mut entries) = (0, 0);
        self.each_part(&config, cursor, |work, _| {
            docs += work.len();
            entries += work.iter().map(|w| w.changes).sum::<usize>();
            Ok(true)
        })?;
        let mut status = self.set_status(|s| {
            s.state = if first { HistoryState::Building } else { HistoryState::CatchingUp };
            (s.entries_done, s.docs_done) = (0, 0);
            (s.entries_total, s.docs_total) = (entries, docs);
        });
        let went_on = self.each_part(&config, cursor, |work, next| {
            let mut left = work;
            while !left.is_empty() {
                if !o.progress.is_none_or(|f| f(&status)) {
                    return Ok(false);
                }
                let mut entries = 0;
                let fits = |w: &&Work| {
                    let fits = entries == 0 || entries + w.changes <= o.batch;
                    entries += w.changes;
                    fits
                };
                let size = left.iter().take_while(fits).count();
                let (batch, rest) = left.split_at(size);
                self.take_in(batch, &config)?;
                status = self.set_status(|s| {
                    s.docs_done += batch.len();
                    s.entries_done += batch.iter().map(|w| w.changes).sum::<usize>();
                });
                left = rest;
            }
            if let Some(next) = next {
                self.index().write(|t| {
                    t.state.cursor = next;
                    Ok(())
                })?;
            }
            Ok(true)
        })?;
        if !went_on {
            return Ok(self.set_status(|s| s.state = HistoryState::Paused));
        }
        {
            let mut index = self.index();
            index.write(|t| {
                (t.state.cursor, t.state.covered_until) = (end, Some(now));
                config.retention.map_or(Ok(()), |keep| t.forget_before(now - keep))
            })?;
            let state = &index.table.state;
            status = self.set_status(|s| {
                s.state = HistoryState::Ready;
                (s.covered_from, s.covered_until) = (config.retention.map(|r| now - r), Some(now));
                (s.docs, s.versions, s.spans) = (state.docs, state.versions, state.spans);
            });
        }
        if let Some(progress) = o.progress {
            progress(&status);
        }
        Ok(status)
    }
    /// Reads these documents.
    fn take_in(&self, batch: &[Work], config: &Resolved) -> Result<()> {
        let db = &self.db;
        // A later one shows as a change at the next update.
        let directory = db.tenant.directory()?;
        let enforced = self.index().table.state.access.is_some();
        // The clock that receipts are held against.
        let now = crate::now_ms();
        let built = parallel::map(batch, |w| {
            let metas = if enforced { db.metas(&db.store(), &w.id) } else { db.valid_metas(&w.id) };
            let mut signers = BTreeSet::new();
            let mut is_early = false;
            let built = metas.and_then(|metas| {
                if enforced {
                    signers.extend(metas.iter().map(|m| m.created_by_public_key.clone()));
                    // A receipt from the future is refused only until then.
                    is_early = metas.iter().any(|m| m.received_at.is_some_and(|at| at > now));
                }
                build::build(db, &w.id, metas, config, enforced)
            });
            match built {
                Err(e) if is_storage(&e) => Err(e),
                // It will not get better by trying again.
                built => Ok((built.unwrap_or(Outcome::Unreadable), signers, is_early)),
            }
        });
        let built = built.into_iter().collect::<Result<Vec<_>>>()?;
        let mut new = vec![];
        for key in built.iter().flat_map(|(_, signers, _)| signers).collect::<BTreeSet<_>>() {
            if !self.index().table.has_signer(key)? {
                new.push(key.clone());
            }
        }
        let sums = if new.is_empty() { vec![] } else { db.tenant.signers(&directory, &new) };
        self.index().write(|t| {
            new.iter().zip(&sums).try_for_each(|(key, sum)| t.put_signer(key, sum))?;
            for (w, (outcome, _, is_early)) in batch.iter().zip(built) {
                // Somebody may have purged it meanwhile.
                let is_there = self.db.store().doc_place(&w.id)?.is_some();
                t.put(&w.id, w.place, if is_there { outcome } else { Outcome::Nothing })?;
                if is_early && is_there {
                    t.set_dirty(&w.id)?;
                }
            }
            Ok(())
        })
    }
    /// The documents to read, a part at a time: first those that are to be read again, then
    /// what is behind this place in the feed. With where the feed goes on; `f` says whether to.
    fn each_part(&self, config: &Resolved, cursor: i64, mut f: impl FnMut(&[Work], Option<i64>) -> Result<bool>) -> Result<bool> {
        let work = |id: String, place: i64| -> Result<Work> {
            let changes = self.db.store().count_changes(&id)?;
            Ok(Work { id, place, changes })
        };
        let mut last = String::new();
        loop {
            let ids = self.index().table.ids_after("dirty", &last)?;
            let Some(id) = ids.last() else { break };
            last.clone_from(id);
            let mut part = vec![];
            for id in ids {
                let place = self.db.store().doc_place(&id)?;
                match place.filter(|_| config.wants(&id)) {
                    Some(place) => part.push(work(id, place)?),
                    None => self.index().write(|t| t.remove(&id))?,
                }
            }
            if !f(&part, None)? {
                return Ok(false);
            }
        }
        let mut from = Some(cursor);
        while let Some(at) = from {
            let (changed, next) = self.db.store().changed_part(at, None, PART)?;
            let mut part = vec![];
            for (id, place) in changed.into_iter().filter(|(id, _)| config.wants(id)) {
                // Those that an update that was stopped had done already have their place.
                let index = self.index();
                if !index.table.is_dirty(&id)? && index.table.place(&id)? != Some(place) {
                    drop(index);
                    part.push(work(id, place)?);
                }
            }
            if !f(&part, next)? {
                return Ok(false);
            }
            from = next;
        }
        Ok(true)
    }
    /// The feed does not say when entries were removed, or when keys came and went.
    fn compare(&self, config: &Resolved) -> Result<()> {
        let db = &self.db;
        let mut index = self.index();
        let (epoch, removals, gaps) = {
            let s = db.store();
            let gaps = if index.removals == Some(s.removals()) { None } else { s.gaps()? };
            (s.epoch.clone(), s.removals(), gaps)
        };
        // Not in one line: the lock of `keys` would last until its end, and `key_state` needs it, too.
        let cursor = db.tenant.keys().cursor();
        let keys = format!("{cursor} {}", db.tenant.key_state()?);
        let directory = db.tenant.directory()?;
        let access = directory.is_enforced().then(|| (directory.serial, directory.admins_now()));
        let state = &index.table.state;
        if state.config != *config || state.epoch != epoch || state.access.is_some() != access.is_some() {
            let access = access.is_some().then(Access::default);
            index.reset(State { config: config.clone(), epoch, access, ..State::default() })?;
        }
        if access.is_some() && index.directory != access {
            self.rules_changed(&mut index, &directory)?;
            index.directory = access;
        }
        let state = &index.table.state;
        let has_all = state.cursor == 0 || index.removals == Some(removals) || (gaps.is_some() && state.gaps == gaps);
        if !has_all {
            index.write(|t| {
                for table in ["doc", "missing"] {
                    let (mut places, mut last) = (Places::of(db)?, String::new());
                    loop {
                        let ids = t.ids_after(table, &last)?;
                        let Some(id) = ids.last() else { break };
                        last.clone_from(id);
                        for id in ids {
                            match places.of_doc(&id)? {
                                None => t.remove(&id)?,
                                Some(now) if now <= t.state.cursor && t.place(&id)? != Some(now) => t.set_dirty(&id)?,
                                Some(_) => {}
                            }
                        }
                    }
                }
                Ok(())
            })?;
        }
        if index.table.state.gaps != gaps && gaps.is_some() {
            index.write(|t| {
                t.state.gaps = gaps;
                Ok(())
            })?;
        }
        index.removals = Some(removals);
        if index.keys.as_ref() != Some(&keys) {
            let used = index.table.used_keys()?;
            let ring = db.ring(used.iter().map(String::as_str))?;
            index.write(|t| t.keys_changed(|k| ring.has(k), &used))?;
            index.keys = Some(keys);
        }
        Ok(())
    }
    /// Finds the documents that this directory can judge differently than the last one.
    fn rules_changed(&self, index: &mut Index, directory: &Directory) -> Result<()> {
        let db = &self.db;
        let inputs = directory.verdict_inputs(&db.id);
        let access = Access { rules: Checkpoints::of(&inputs), metadata_signature_since: directory.metadata_signature_since() };
        let state = &index.table.state;
        let old = state.access.clone().unwrap_or_default();
        let from = match old.metadata_signature_since == access.metadata_signature_since {
            true => old.rules.changed_from(&inputs),
            false => Some(i64::MIN),
        };
        let trusted = state.config.basis == TimeBasis::Trusted;
        let (keys, sums): (Vec<String>, Vec<String>) = index.table.signers()?.into_iter().unzip();
        let mut others = HashMap::new();
        for ((key, old), sum) in keys.iter().zip(&sums).zip(db.tenant.signers(directory, &keys)) {
            if *old != sum {
                others.insert(key.as_str(), sum);
            }
        }
        index.write(|t| {
            // Without signers nothing was read yet.
            if !keys.is_empty() && (from.is_some() || !others.is_empty()) {
                let mut cursor = None;
                loop {
                    let (metas, next) = db.store().scan(cursor.as_ref(), PART)?;
                    if metas.is_empty() {
                        break;
                    }
                    for m in metas.iter().filter(|m| m.is_replay() && !(trusted && m.is_provisional())) {
                        let at = m.trusted_time(HEAD);
                        if from.is_some_and(|from| at >= from) || others.contains_key(m.created_by_public_key.as_str()) {
                            t.set_dirty(&m.doc_id)?;
                        }
                    }
                    cursor = next;
                }
            }
            others.iter().try_for_each(|(key, sum)| t.put_signer(key, sum))?;
            t.state.access = Some(access);
            Ok(())
        })
    }
    /// Takes a document out until it changes, or all are looked at again.
    pub fn remove(&self, doc_id: &str) -> Result<()> {
        self.index().write(|t| t.remove(doc_id))
    }
    /// Throws everything away. The next update reads every document.
    pub fn clear(&self) -> Result<()> {
        self.index().reset(State::default())?;
        self.set_status(|s| *s = HistoryStatus::default());
        Ok(())
    }

    /// How many documents had to be read for questions about a time, because changes on both
    /// sides of it were made one.
    pub fn replayed(&self) -> usize {
        self.shared.replayed.load(Ordering::Relaxed)
    }
    /// The documents as they were before `t`, in no order.
    pub(crate) fn each_at(
        &self,
        t: i64,
        filter: Option<&crate::expr::Expr>,
        prefixes: &[String],
        mut f: impl FnMut(RowAt) -> Result<()>,
    ) -> Result<()> {
        let mut again = vec![];
        let config = self.index().table.state.config.clone();
        let matcher = filter.map(|f| queries::Matcher::new(f, &config)).transpose()?;
        let mut tell = |r: RowAt| {
            let fits = matcher.as_ref().is_none_or(|m| m.test(&r.values, &r.doc_id, r.last_modified));
            if fits {
                f(r)
            } else {
                Ok(())
            }
        };
        self.index().each(prefixes, None, None, |id, mut d| {
            if d.is_blurred(t) {
                again.push(id);
            } else if let Some(i) = d.at(t) {
                let v = d.versions.swap_remove(i);
                tell(RowAt { doc_id: id, values: v.values, last_modified: v.from })?;
            }
            Ok(())
        })?;
        let past = Db { until: Some(Until { before: t, basis: config.basis }), ..self.db.clone() };
        for id in &again {
            match past.load(id, past.until) {
                Ok(d) if !d.deleted => tell(RowAt { doc_id: id.clone(), values: build::values(&d, &config.fields)?, last_modified: t })?,
                Err(e) if is_storage(&e) => return Err(e),
                _ => {}
            }
        }
        self.shared.replayed.fetch_add(again.len(), Ordering::Relaxed);
        Ok(())
    }
    pub(crate) fn fields(&self) -> Vec<String> {
        self.index().table.state.config.fields.clone()
    }
    /// The index for a query, up to date.
    fn ready(&self) -> Result<(MutexGuard<'_, Index>, HistoryStatus)> {
        let status = self.update()?;
        if status.state == HistoryState::Disabled {
            return fail("The history index is not enabled for this database (see set_history_setup).");
        }
        Ok((self.index(), status))
    }

    // ---- the file

    fn open_file(&self) {
        if let Some(index) = self.db.kept_history() {
            *self.index() = index;
        }
    }
    /// What was read is on disk at once. This puts the last of it where a loss of power cannot
    /// reach it, and leaves nothing of what was there before.
    pub fn save(&self) -> Result<()> {
        self.index().table.settle()
    }
}
impl crate::Tenant {
    pub(crate) fn save_timelines(&self) -> Result<()> {
        let open: Vec<_> = self.timelines.lock().unwrap().values().cloned().collect();
        open.iter().try_for_each(|s| s.index.lock().unwrap().table.settle())
    }
    pub(crate) fn wipe_timelines(&self, db_id: &str) -> Result<()> {
        if let Some(shared) = self.timelines.lock().unwrap().get(db_id) {
            shared.index.lock().unwrap().table.leave_file()?;
        }
        self.dir.as_ref().map_or(Ok(()), |dir| crate::sqlite::delete(&dir.join(db_id).join(FILE)))
    }
}
