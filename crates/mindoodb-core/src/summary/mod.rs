//! The summary of a database: a few fields of each document in a table, so that queries
//! and views need not read the documents (reference: `DocumentSummaryStore.ts`,
//! `docs/adhoc-queries.md`). It follows the feed of the database and is brought up to
//! date by whoever reads it.
mod config;
mod elsewhere;
pub mod extract;
pub mod sql;
mod table;
#[cfg(test)]
mod tests;

pub use config::{is_indexable, SummaryConfig};
pub use elsewhere::{read_packet, Ahead};
pub use table::{Position, Select, SummaryChanges, SummaryEntry};

pub(crate) use config::prefixes;
pub(crate) use extract::{evaluation_doc, field_value, of_doc};
use sql::Condition;
use table::{Found, State, Table};

use crate::collate::Collation;
use crate::db::Db;
use crate::doc::{Document, Gone};
pub(crate) use crate::draft::SETUP_DOC;
use crate::lock::{Mutex, MutexGuard};
use crate::parallel;
use crate::query::related::Kept;
use crate::store::SharedStore;
use crate::time::{TimeBasis, Until};
use crate::{load, sealed, Tenant};
use anyhow::Result;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering, Ordering::Relaxed};
use std::sync::Arc;

/// In the directory of the database.
pub(crate) const FILE: &str = "summary.cache";
/// The directory for summaries of the past, each named after its time.
const PAST: &str = "past";
/// So many times of the past stay open.
const PAST_OPEN: usize = 3;
/// Where the configuration is in the setup document.
const SETUP_FIELD: &str = "summarySetup";
/// So many written documents wait to be put into the summary without reading them again.
const WRITTEN: usize = 10_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Coverage {
    /// Every document is in it with the fields of the configuration.
    Full,
    /// Some still have those of an earlier configuration.
    Rebuilding,
    /// The documents themselves were read.
    FullScan,
}
impl Coverage {
    pub(crate) fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::Rebuilding, _) | (_, Self::Rebuilding) => Self::Rebuilding,
            (Self::FullScan, _) | (_, Self::FullScan) => Self::FullScan,
            _ => Self::Full,
        }
    }
}

/// How far an update is.
#[derive(Clone, Debug, PartialEq)]
pub struct Progress<'a> {
    /// Documents, of those that are new or changed.
    pub processed: usize,
    pub total: usize,
    /// The tenant and the database.
    pub origin: &'a str,
    pub what: &'static str,
}
/// Every so many documents it asks whether to go on. What was done until then stays.
pub struct UpdateOptions<'a> {
    pub batch: usize,
    pub progress: Option<&'a dyn Fn(Progress) -> bool>,
}
impl Default for UpdateOptions<'_> {
    fn default() -> Self {
        Self { batch: 100, progress: None }
    }
}

#[derive(Debug)]
struct Rules {
    config: SummaryConfig,
    /// Given in code: the setup document does not matter.
    fixed: bool,
    /// Another one after every change.
    serial: u64,
}
impl Rules {
    fn new(config: SummaryConfig, fixed: bool) -> Arc<Self> {
        static SERIAL: AtomicU64 = AtomicU64::new(1);
        Arc::new(Self { config: config.resolved(), fixed, serial: SERIAL.fetch_add(1, Ordering::Relaxed) })
    }
}
/// A document as it was written, with its place in the feed and the rules it was read by.
struct Written {
    place: i64,
    serial: u64,
    found: Found,
}

/// Lock the table before a store, never the other way around.
pub(crate) struct Shared {
    store: SharedStore,
    updating: Mutex<()>,
    table: Mutex<Table>,
    /// None until the setup document was read.
    rules: Mutex<Option<Arc<Rules>>>,
    written: Mutex<HashMap<String, Written>>,
    figures: Mutex<Kept>,
    filing: crate::filing::Indexes,
    /// Everyone's, not one for a single purpose: it may have a file.
    is_main: bool,
    /// When somebody last asked for it, in no unit.
    used: AtomicU64,
}
impl Shared {
    fn touch(&self) {
        static NOW: AtomicU64 = AtomicU64::new(1);
        self.used.store(NOW.fetch_add(1, Relaxed), Relaxed);
    }
}
/// By the id of the database, what kind it is, and its time.
pub(crate) type Summaries = Mutex<HashMap<(String, Option<Until>), Arc<Shared>>>;

/// The summary of a database. All of the same database see the same rows.
#[derive(Clone)]
pub struct Summary<'a> {
    db: Db<'a>,
    shared: Arc<Shared>,
}

enum Step {
    Done,
    Stopped,
    /// Under other rules: what was read by the old ones is worth nothing.
    Changed,
}

impl<'a> Db<'a> {
    pub(crate) fn summary_key(&self) -> (String, Option<Until>) {
        let kind = match &self.draft {
            // No database id has a colon.
            Some(draft) => format!("draft:{draft}:"),
            None if self.ephemeral => "ephemeral:".into(),
            None if self.until.is_some() && self.keep_past => "past:".into(),
            None => String::new(),
        };
        (format!("{kind}{}", self.id), self.until)
    }
    /// With the configuration of the setup document, unless `summary_with` gave another.
    pub fn summary(&self) -> Result<Summary<'a>> {
        let key = self.summary_key();
        let mut all = self.tenant.summaries.lock().unwrap();
        if let Some(shared) = all.get(&key).filter(|s| s.is_of(&self.store)) {
            shared.touch();
            return Ok(Summary { db: self.clone(), shared: shared.clone() });
        }
        let summary = Summary::stored(self, None)?;
        // A few times of the past, unless they are kept: each is as large as the summary
        // of today.
        if self.until.is_some() && !self.keep_past {
            let mut open: Vec<(u64, Option<Until>)> =
                all.iter().filter(|((id, at), _)| *id == key.0 && at.is_some()).map(|((_, at), s)| (s.used.load(Relaxed), *at)).collect();
            open.sort_by_key(|(used, _)| std::cmp::Reverse(*used));
            for (_, at) in open.into_iter().skip(PAST_OPEN - 1) {
                all.remove(&(key.0.clone(), at));
            }
        }
        summary.shared.touch();
        all.insert(key, summary.shared.clone());
        Ok(summary)
    }
    /// With this configuration from now on, whatever the setup document says.
    pub fn summary_with(&self, config: SummaryConfig) -> Result<Summary<'a>> {
        let summary = self.summary()?;
        summary.set_config(config)?;
        Ok(summary)
    }
    /// The configuration everyone uses for this database. None if there is none.
    pub fn summary_setup(&self) -> Result<Option<SummaryConfig>> {
        Ok(self.setup(SETUP_FIELD)?.as_ref().and_then(SummaryConfig::from_json))
    }
    pub fn set_summary_setup(&self, config: Option<&SummaryConfig>) -> Result<()> {
        self.set_setup(SETUP_FIELD, config.map(serde_json::to_value).transpose()?)
    }
    /// A configuration in the setup document.
    pub(crate) fn setup(&self, field: &str) -> Result<Option<Value>> {
        Ok(self.find(SETUP_DOC)?.map(|d| d.get(field)).transpose()?.flatten())
    }
    pub(crate) fn set_setup(&self, field: &str, config: Option<Value>) -> Result<()> {
        if self.setup(field)? == config {
            return Ok(());
        }
        // Creating returns the one that exists.
        let mut doc = self.create_doc(crate::db::NewDoc { id: Some(SETUP_DOC), ..Default::default() })?;
        self.edit(&mut doc, |d| match &config {
            Some(c) => d.set(field, c.clone()),
            None => d.remove(field),
        })
    }
    /// A summary that knows every document, whatever the configuration leaves out.
    pub(crate) fn all_docs(&self) -> Result<Summary<'a>> {
        let summary = self.summary()?;
        if summary.config()?.has_all(&[]) {
            return Ok(summary);
        }
        let (id, until) = self.summary_key();
        let mut all = self.tenant.summaries.lock().unwrap();
        let key = (format!("all:{id}"), until);
        if let Some(shared) = all.get(&key).filter(|s| s.is_of(&self.store)) {
            return Ok(Summary { db: self.clone(), shared: shared.clone() });
        }
        let summary = Summary::new(self, Some(SummaryConfig::ids_only(vec![])))?;
        all.insert(key, summary.shared.clone());
        Ok(summary)
    }
    /// A document was written, so it need not be read for the summary.
    pub(crate) fn note_written(&self, doc: &Document) {
        // One that nobody asked for yet reads everything anyway.
        let shared = self.tenant.summaries.lock().unwrap().get(&self.summary_key()).cloned();
        if let Some(shared) = shared.filter(|s| s.is_of(&self.store) && self.draft.is_none()) {
            // Without it the document is read later.
            let _ = shared.note(doc);
        }
    }
    pub(crate) fn forget_summary(&self, doc_id: &str) -> Result<()> {
        let (id, until) = self.summary_key();
        for (id, is_main) in [(format!("all:{id}"), false), (id, true)] {
            let shared = self.tenant.summaries.lock().unwrap().get(&(id, until)).cloned();
            if let Some(s) = &shared {
                s.remove(doc_id)?;
            }
            if let Some(path) = file(self, FILE).filter(|p| is_main && crate::disk::exists(p)) {
                match shared {
                    Some(shared) => Summary { db: self.clone(), shared }.save()?,
                    None => crate::sqlite::delete(&path)?,
                }
            }
        }
        // It must not live on in what is kept from before.
        self.tenant.forget_all_past(&self.id)
    }
}

impl Shared {
    pub(crate) fn is_of(&self, store: &SharedStore) -> bool {
        Arc::ptr_eq(&self.store, store)
    }
    #[track_caller]
    fn table(&self) -> MutexGuard<'_, Table> {
        self.table.lock().unwrap()
    }
    fn note(&self, doc: &Document) -> Result<()> {
        let Some(rules) = self.rules.lock().unwrap().clone() else { return Ok(()) };
        let place = {
            let store = self.store.lock().unwrap();
            // Someone else's change may have arrived in between.
            if !store.replay_ids(&doc.id)?.iter().all(|id| doc.knows(id)) {
                return Ok(());
            }
            store.doc_place(&doc.id)?
        };
        let Some(place) = place else { return Ok(()) };
        let found = found(doc, &rules.config)?;
        let mut written = self.written.lock().unwrap();
        if written.len() < WRITTEN || written.contains_key(&doc.id) {
            written.insert(doc.id.clone(), Written { place, serial: rules.serial, found });
        }
        Ok(())
    }
    fn remove(&self, doc_id: &str) -> Result<()> {
        self.written.lock().unwrap().remove(doc_id);
        self.table().write(|t| t.remove(doc_id))
    }
}
fn found(doc: &Document, c: &SummaryConfig) -> Result<Found> {
    if doc.deleted || doc.id == SETUP_DOC || !c.has_doc(&doc.id) {
        return Ok(Found::Nothing);
    }
    Ok(Found::Row { fields: of_doc(doc, c)?, last_modified: doc.last_modified, created_at: doc.created_at, key_id: doc.key_id().into() })
}
/// The storage failed, not the document.
pub(crate) fn is_storage(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.is::<rusqlite::Error>() || c.is::<std::io::Error>())
}

impl<'a> Summary<'a> {
    /// One of its own, which nobody else sees. Without a configuration it uses the one of
    /// the setup document.
    pub fn new(db: &Db<'a>, config: Option<SummaryConfig>) -> Result<Self> {
        let s = Self::make(db, false)?;
        if let Some(config) = config {
            s.set_config(config)?;
        }
        Ok(s)
    }
    /// One from the file of the database, as after a restart. It writes that file, too.
    pub fn stored(db: &Db<'a>, config: Option<SummaryConfig>) -> Result<Self> {
        let s = Self::make(db, true)?;
        s.open_file();
        if let Some(config) = config {
            s.set_config(config)?;
        }
        Ok(s)
    }
    fn make(db: &Db<'a>, is_main: bool) -> Result<Self> {
        let table = Table::new(db.loose_dir().as_deref())?;
        let shared = Shared {
            store: db.store.clone(),
            updating: Mutex::default(),
            table: Mutex::new(table),
            rules: Mutex::default(),
            written: Mutex::default(),
            figures: Mutex::default(),
            filing: Default::default(),
            is_main,
            used: AtomicU64::new(0),
        };
        Ok(Self { db: db.clone(), shared: Arc::new(shared) })
    }
    pub fn db(&self) -> &Db<'a> {
        &self.db
    }

    // ---- configuration

    /// The setup document is read once; later changes to it come with the feed.
    fn rules(&self) -> Result<Arc<Rules>> {
        if let Some(r) = self.shared.rules.lock().unwrap().clone() {
            return Ok(r);
        }
        let config = self.db.summary_setup()?.unwrap_or_default();
        self.apply_rules(config, false)
    }
    fn apply_rules(&self, config: SummaryConfig, fixed: bool) -> Result<Arc<Rules>> {
        let rules = Rules::new(config, fixed);
        let mut t = self.shared.table();
        let mut current = self.shared.rules.lock().unwrap();
        if let Some(c) = current.as_ref().filter(|c| c.config == rules.config && c.fixed == fixed) {
            return Ok(c.clone());
        }
        let print = rules.config.fingerprint();
        t.write(|t| {
            if t.state.fingerprint != print {
                t.state.fingerprint = print;
                // An empty one has nothing to read again.
                t.state.backfill = (t.state.cursor > 0 || t.len()? > 0).then_some(0);
                if !rules.config.id_prefixes.is_empty() {
                    t.each_id(|t, id| if rules.config.has_doc(id) { Ok(()) } else { t.remove(id) })?;
                }
            }
            t.index(&rules.config, self.db.tenant.collation())
        })?;
        *current = Some(rules.clone());
        Ok(rules)
    }
    /// From now on, whatever the setup document says. The rows follow with the next update.
    pub fn set_config(&self, config: SummaryConfig) -> Result<()> {
        self.apply_rules(config, true).map(|_| ())
    }
    /// With what is always there.
    pub fn config(&self) -> Result<SummaryConfig> {
        Ok(self.rules()?.config.clone())
    }
    /// As the setup document says now, without waiting for the next update.
    pub(crate) fn current_config(&self) -> Result<SummaryConfig> {
        let rules = self.rules()?;
        if rules.fixed {
            return Ok(rules.config.clone());
        }
        Ok(self.apply_rules(self.db.summary_setup()?.unwrap_or_default(), false)?.config.clone())
    }
    /// Whether queries can ask for the field.
    pub fn covers(&self, path: &str) -> Result<bool> {
        Ok(self.rules()?.config.covers(path))
    }

    // ---- reading

    /// Several reads of the same state. Nobody can update it meanwhile.
    #[track_caller]
    pub(crate) fn read(&self) -> MutexGuard<'_, Table> {
        self.shared.table()
    }
    /// Where the live rows were taken over, if this is a draft.
    pub(crate) fn copied_at(&self) -> Option<Position> {
        self.shared.table().copied_at.clone()
    }
    #[track_caller]
    pub(crate) fn figures_kept(&self) -> MutexGuard<'_, Kept> {
        self.shared.figures.lock().unwrap()
    }
    pub(crate) fn filing(&self) -> &crate::filing::Indexes {
        &self.shared.filing
    }
    pub fn len(&self) -> Result<usize> {
        self.shared.table().len()
    }
    pub fn is_empty(&self) -> Result<bool> {
        Ok(self.len()? == 0)
    }
    pub fn get(&self, doc_id: &str) -> Result<Option<SummaryEntry>> {
        self.shared.table().get(doc_id)
    }
    /// By id. Large: `select` reads one after the other.
    pub fn entries(&self) -> Result<Vec<SummaryEntry>> {
        self.shared.table().all(&Condition::all(vec![]), &Select { order: Some("doc_key, doc_id".into()), ..Default::default() })
    }
    /// The ids of all documents that are not deleted, the oldest first. None if this summary
    /// has not all of them, or would have to be made first, which takes longer than reading
    /// the entries.
    pub(crate) fn all_ids(&self) -> Result<Option<Vec<String>>> {
        if self.is_empty()? || self.coverage() != Coverage::Full || !self.rules()?.config.id_prefixes.is_empty() {
            return Ok(None);
        }
        if !self.update_with(&UpdateOptions::default())? {
            return Ok(None);
        }
        let setup = self.db.find(SETUP_DOC)?.map(|d| (d.created_at, d.id));
        let t = self.shared.table();
        if t.db.query_row("SELECT EXISTS (SELECT 1 FROM missing)", [], |r| r.get(0))? {
            return Ok(None);
        }
        let mut q = t.db.prepare_cached("SELECT created_at, doc_id FROM row")?;
        let mut all: Vec<(i64, String)> = q.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?;
        all.extend(setup);
        all.sort();
        Ok(Some(all.into_iter().map(|(_, id)| id).collect()))
    }
    /// Rows until `f` returns false. It must not use this summary.
    pub fn select(&self, c: &Condition, s: &Select, f: impl FnMut(SummaryEntry) -> Result<bool>) -> Result<()> {
        self.shared.table().select(c, s, f)
    }
    pub fn count(&self, c: &Condition) -> Result<usize> {
        self.shared.table().count(c)
    }
    /// How SQLite finds these rows, to see whether an index helps.
    pub fn plan(&self, c: &Condition, s: &Select) -> Result<Vec<String>> {
        self.shared.table().plan(c, s)
    }
    pub fn coverage(&self) -> Coverage {
        match self.shared.table().state.backfill {
            None => Coverage::Full,
            Some(_) => Coverage::Rebuilding,
        }
    }
    /// Documents that are here but could not be read, and why. No row stands for them.
    pub fn unreadable(&self) -> Result<Vec<(String, String)>> {
        let t = self.shared.table();
        let mut q = t.db.prepare_cached("SELECT doc_id, why FROM missing ORDER BY doc_id")?;
        let rows = q.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
    pub fn position(&self) -> Position {
        self.shared.table().state.position.clone()
    }
    /// What changed in the summary after a position. None if the reader has to start
    /// again. Everything is new after the default position with the current generation.
    pub fn changes_since(&self, at: &Position) -> Result<Option<SummaryChanges>> {
        self.shared.table().changes_since(at)
    }
    /// Where it is now, and what was removed since then. None if the reader has to start
    /// again.
    pub(crate) fn removed_since(&self, at: Option<&Position>) -> Result<(Position, Option<Vec<String>>)> {
        let t = self.shared.table();
        let removed = at.map(|p| t.removed_since(p)).transpose()?.flatten();
        Ok((t.state.position.clone(), removed))
    }

    // ---- updating

    /// Takes a document out before the feed says so.
    pub fn remove(&self, doc_id: &str) -> Result<()> {
        self.shared.remove(doc_id)
    }
    /// Throws all rows away. The next update reads every document.
    pub fn reset(&self) -> Result<()> {
        self.shared.table().write(Table::reset)
    }
    pub fn update(&self) -> Result<()> {
        self.update_with(&UpdateOptions::default()).map(|_| ())
    }
    /// Returns whether it is complete. `progress` must not update the same summary.
    pub fn update_with(&self, o: &UpdateOptions) -> Result<bool> {
        self.update_some(o, None)
    }
    /// At most so many documents. What was done stays.
    fn update_some(&self, o: &UpdateOptions, most: Option<usize>) -> Result<bool> {
        let _one = self.shared.updating.lock().unwrap();
        self.replace_damaged()?;
        let done = self.follow(o, most);
        if done.is_err() && self.replace_damaged()? {
            return self.follow(o, most);
        }
        done
    }
    fn follow(&self, o: &UpdateOptions, most: Option<usize>) -> Result<bool> {
        let mut progress = Count { most, ..Default::default() };
        loop {
            let now = self.db.settle()?;
            let rules = self.rules()?;
            // The language of the device may have changed.
            self.shared.table().write(|t| t.index(&rules.config, self.db.tenant.collation()))?;
            self.compare_with_store()?;
            match self.take_over(&rules, o)? {
                Step::Stopped => return Ok(false),
                Step::Changed => continue,
                Step::Done => {}
            }
            let (cursor, redo) = {
                let t = self.shared.table();
                (t.state.cursor, t.strings("SELECT doc_id FROM redo ORDER BY doc_id")?)
            };
            // A draft counts otherwise: its places do not say how far it was read.
            let ordered = !self.db.store().is_draft();
            let again = {
                let store = self.db.store();
                let place = |id: String| store.doc_place(&id).map(|p| (id, p.unwrap_or(0)));
                redo.into_iter().map(place).collect::<Result<Vec<_>>>()?
            };
            let mut step = self.work(&rules, &again, o, &mut progress, None)?;
            if matches!(step, Step::Done) {
                step = self.work_from(&rules, cursor, o, &mut progress, ordered.then_some(|s, at| s.cursor = at))?;
            }
            match step {
                Step::Stopped => return Ok(false),
                Step::Changed => continue,
                Step::Done => {}
            }
            let backfill = {
                let mut t = self.shared.table();
                if t.state.cursor != now {
                    t.write(|t| {
                        t.state.cursor = now;
                        Ok(())
                    })?;
                }
                // Documents became readable by what was just read.
                if !t.strings("SELECT doc_id FROM redo LIMIT 1")?.is_empty() {
                    continue;
                }
                t.state.backfill
            };
            let Some(from) = backfill else { break };
            match self.work_from(&rules, from, o, &mut progress, ordered.then_some(|s, at| s.backfill = Some(at)))? {
                Step::Stopped => return Ok(false),
                Step::Changed => continue,
                Step::Done => {}
            }
            let mut t = self.shared.table();
            if self.shared.rules.lock().unwrap().as_ref().is_some_and(|r| r.serial == rules.serial) {
                t.write(|t| {
                    t.state.backfill = None;
                    Ok(())
                })?;
                break;
            }
        }
        self.shared.written.lock().unwrap().clear();
        if let Some(tell) = o.progress {
            tell(Progress { processed: progress.done, total: progress.done, origin: &self.db.origin(), what: "summary" });
        }
        Ok(true)
    }
    /// A draft starts with the rows of the live database, so that only its own changes are left
    /// to read. A place in the live feed is the same place in the draft.
    fn take_over(&self, rules: &Rules, o: &UpdateOptions) -> Result<Step> {
        if self.db.draft.is_none() || !self.shared.is_main || self.shared.table().state.cursor > 0 {
            return Ok(Step::Done);
        }
        let live = self.db.tenant.open_db(&self.db.id)?.summary()?;
        if !live.update_with(o)? {
            return Ok(Step::Stopped);
        }
        let mut from = live.read();
        let (epoch, removals, of_live) = {
            let s = self.db.store();
            (s.epoch.clone(), s.removals(), s.live_removals())
        };
        // Another configuration, nothing there yet, or something was just removed.
        if from.state.fingerprint != rules.config.fingerprint()
            || from.state.cursor == 0
            || from.state.backfill.is_some()
            || from.removals != of_live
        {
            return Ok(Step::Done);
        }
        let mut t = from.copy(self.db.loose_dir().as_deref())?;
        drop(from);
        t.write(|t| {
            t.state.epoch = epoch;
            t.removals = Some(removals);
            t.index(&rules.config, self.db.tenant.collation())
        })?;
        *self.shared.table() = t;
        Ok(Step::Changed)
    }
    /// Looks at everything that changed behind this place.
    fn work_from(&self, rules: &Rules, from: i64, o: &UpdateOptions, count: &mut Count, mark: Option<Mark>) -> Result<Step> {
        let mut from = Some(from);
        while let Some(at) = from {
            let part = count.most.map_or(PART, |most| (2 * most).clamp(100, PART));
            let (work, next) = self.db.store().changed_part(at, self.db.until, part)?;
            if next.is_some() && o.progress.is_some() && count.total == 0 {
                // How many there are in all is only known at the end.
                let s = self.db.store();
                count.total = s.stats()?.docs.min(s.max_order() - at) as usize;
            }
            from = next;
            let step = self.work(rules, &work, o, count, mark)?;
            if !matches!(step, Step::Done) {
                return Ok(step);
            }
        }
        Ok(Step::Done)
    }
    /// Looks at documents in batches and writes down how far it got.
    fn work(&self, rules: &Rules, work: &[(String, i64)], o: &UpdateOptions, count: &mut Count, mark: Option<Mark>) -> Result<Step> {
        let origin = self.db.origin();
        let total = count.total.max(count.done + work.len());
        let left = count.most.map_or(usize::MAX, |most| most.saturating_sub(count.done));
        let (work, is_all) = (&work[..work.len().min(left)], work.len() <= left);
        let mut read = vec![];
        for batch in work.chunks(o.batch.max(1)) {
            self.db.read_ahead(&batch.iter().map(|(id, _)| id.clone()).collect::<Vec<_>>());
            let found = parallel::map(batch, |(id, place)| self.look(id, *place, rules));
            for ((id, place), found) in batch.iter().zip(found) {
                read.push((id.as_str(), *place, found?));
            }
            count.done += batch.len();
            let go = |f: &dyn Fn(Progress) -> bool| f(Progress { processed: count.done, total, origin: &origin, what: "summary" });
            let is_setup = !rules.fixed && batch.iter().any(|(id, _)| id == SETUP_DOC);
            let goes_on = is_setup || o.progress.is_none_or(go);
            if (read.len() >= WRITE || is_setup || !goes_on) && !self.write_down(rules, std::mem::take(&mut read), mark)? {
                return Ok(Step::Changed);
            }
            if is_setup {
                let config = self.db.summary_setup()?.unwrap_or_default();
                if self.apply_rules(config, false)?.serial != rules.serial {
                    return Ok(Step::Changed);
                }
            }
            if !goes_on || is_setup && !o.progress.is_none_or(go) {
                return Ok(Step::Stopped);
            }
        }
        Ok(match self.write_down(rules, read, mark)? {
            true if is_all => Step::Done,
            true => Step::Stopped,
            false => Step::Changed,
        })
    }
    /// False: the rules are other ones by now.
    fn write_down(&self, rules: &Rules, read: Vec<(&str, i64, Found)>, mark: Option<Mark>) -> Result<bool> {
        let mut t = self.shared.table();
        if self.shared.rules.lock().unwrap().as_ref().is_none_or(|r| r.serial != rules.serial) {
            return Ok(false);
        }
        if read.is_empty() {
            return Ok(true);
        }
        t.write(|t| {
            for (id, place, found) in read {
                if t.set(id, place, found)? {
                    // Whoever got the key of a group can read what is sealed for it.
                    t.db.prepare_cached("INSERT OR IGNORE INTO redo SELECT doc_id FROM missing WHERE key_id=?")?
                        .execute([sealed::key_id(id)])?;
                }
                if let Some(mark) = mark {
                    mark(&mut t.state, place);
                }
            }
            Ok(true)
        })
    }
    fn look(&self, id: &str, place: i64, rules: &Rules) -> Result<Found> {
        if id == SETUP_DOC || !rules.config.has_doc(id) {
            return Ok(Found::Nothing);
        }
        let written = self.shared.written.lock().unwrap().remove(id);
        if let Some(w) = written.filter(|w| w.place == place && w.serial == rules.serial) {
            return Ok(w.found);
        }
        match self.db.load_passing(id) {
            Ok(doc) => found(&doc, &rules.config),
            Err(e) if e.is::<Gone>() => Ok(Found::Nothing),
            Err(e) if is_storage(&e) => Err(e),
            Err(e) => {
                let key_id = self.db.store().doc_metas(id)?.pop().map(|m| m.decryption_key_id).unwrap_or_default();
                Ok(Found::Unreadable { key_id, why: e.to_string() })
            }
        }
    }
    /// The feed does not say when entries were removed, or when keys came and went.
    fn compare_with_store(&self) -> Result<()> {
        // The table is locked before the store, never the other way around.
        let known = self.shared.table().removals;
        let (epoch, removals, gaps, is_draft) = {
            let s = self.db.store();
            // Counting takes a moment, so only if something may have been removed.
            let gaps = if known == Some(s.removals()) { None } else { s.gaps()? };
            (s.epoch.clone(), s.removals(), gaps.filter(|_| self.db.until.is_none()), s.is_draft())
        };
        let budget = load::budget();
        // Not in one line: the lock of `keys` would last until its end, and `key_state` needs it, too.
        let cursor = self.db.tenant.keys().cursor();
        let keys = format!("{cursor} {} {budget:?}", self.db.tenant.key_state()?);
        self.shared.table().write(|t| self.compare(t, epoch, (removals, gaps), is_draft, keys))
    }
    fn compare(&self, t: &mut Table, epoch: String, (removals, gaps): (u64, Option<i64>), is_draft: bool, keys: String) -> Result<()> {
        if t.state.epoch != epoch {
            if !t.state.epoch.is_empty() {
                t.reset()?;
            }
            t.state.epoch = epoch;
        }
        if t.state.cursor > 0 && t.removals != Some(removals) && is_draft {
            // Something was discarded or committed: from the live rows again.
            t.reset()?;
            t.state.epoch = self.db.store().epoch.clone();
        } else if t.state.cursor > 0 && t.removals != Some(removals) && (gaps.is_none() || t.state.gaps != gaps) {
            for table in ["row", "missing"] {
                let mut places = Places::of(&self.db)?;
                t.each_id_of(table, |t, id| match places.of_doc(id)? {
                    None => t.remove(id),
                    Some(now) if now <= t.state.cursor && t.place(id)?.is_some_and(|p| p != now) => {
                        t.db.prepare_cached("INSERT OR IGNORE INTO redo VALUES (?)")?.execute([id])?;
                        Ok(())
                    }
                    Some(_) => Ok(()),
                })?;
            }
        }
        t.removals = Some(removals);
        t.state.gaps = gaps.or(t.state.gaps);
        if t.keys.as_ref() != Some(&keys) {
            t.db.execute("INSERT OR IGNORE INTO redo SELECT doc_id FROM missing", [])?;
            let used = t.strings("SELECT DISTINCT key_id FROM row")?;
            let ring = self.db.ring(used.iter().map(String::as_str))?;
            for id in used.iter().filter(|id| !ring.has(id)) {
                t.db.execute("INSERT OR IGNORE INTO redo SELECT doc_id FROM row WHERE key_id=?", [id])?;
            }
            t.keys = Some(keys);
        }
        Ok(())
    }

    // ---- the file

    fn file(&self) -> Option<std::path::PathBuf> {
        file(&self.db, FILE).filter(|_| self.shared.is_main)
    }
    fn sealed_for(&self) -> String {
        self.db.until.map_or_else(|| self.db.id.clone(), |u| format!("{}<{}", self.db.id, u.before))
    }
    /// One that cannot be read is built again. Without a file it stays in memory.
    fn open_file(&self) {
        let Some(path) = self.file() else { return };
        let key = self.db.tenant.cache_file_key(&self.sealed_for());
        let table = crate::sqlite::CacheFile::open_or_new(&path, || Table::open(&path, &key));
        if let Ok(t) = table {
            *self.shared.table() = t;
        }
    }
    /// Returns whether it was. The new one is empty and has to follow from the beginning.
    fn replace_damaged(&self) -> Result<bool> {
        if !self.shared.table().is_damaged() {
            return Ok(false);
        }
        self.shared.table().leave_file(false)?;
        self.open_file();
        let config = self.shared.rules.lock().unwrap().take();
        if let Some(r) = config {
            self.apply_rules(r.config.clone(), r.fixed)?;
        }
        Ok(true)
    }
    /// The rows are on disk as soon as they are known. This puts the last ones where a
    /// loss of power cannot reach them, and leaves nothing of the older ones.
    pub fn save(&self) -> Result<()> {
        self.shared.table().settle()?;
        Ok(())
    }
}
type Mark = fn(&mut State, i64);
/// So many entries of the store are looked at for documents that changed.
const PART: usize = 10_000;
/// So many documents are written at once: each time costs a moment.
const WRITE: usize = 1000;
/// Documents of an update.
#[derive(Default)]
struct Count {
    done: usize,
    /// As far as it is known.
    total: usize,
    /// It stops after so many.
    most: Option<usize>,
}

/// The places of documents in the store, for whoever asks in the order of their ids.
pub(crate) struct Places<'d, 'a> {
    db: &'d Db<'a>,
    page: std::iter::Peekable<std::vec::IntoIter<(String, i64)>>,
    /// The last id of the page. None: there is no other page.
    last: Option<String>,
}
impl<'d, 'a> Places<'d, 'a> {
    pub fn of(db: &'d Db<'a>) -> Result<Self> {
        let is_whole = db.until.is_some() || db.store().is_draft();
        let mut all = if is_whole { db.store().changed_docs(0, db.until)? } else { vec![] };
        all.sort_unstable();
        Ok(Self { db, page: all.into_iter().peekable(), last: (!is_whole).then(String::new) })
    }
    pub fn of_doc(&mut self, id: &str) -> Result<Option<i64>> {
        loop {
            while self.page.next_if(|(i, _)| i.as_str() < id).is_some() {}
            if let Some((i, place)) = self.page.peek() {
                return Ok((i == id).then_some(*place));
            }
            let Some(last) = &self.last else { return Ok(None) };
            let page = self.db.store().places(last, 1000)?;
            self.last = page.last().map(|(id, _)| id.clone());
            self.page = page.into_iter().peekable();
        }
    }
}

/// Where something built from a database is kept. None for drafts, what must not stay
/// here, and the past unless someone wants it.
pub(crate) fn file(db: &Db, name: &str) -> Option<std::path::PathBuf> {
    let dir = db.tenant.dir.as_ref().filter(|_| db.draft.is_none() && !db.ephemeral)?.join(&db.id);
    match db.until {
        None => Some(dir.join(name)),
        Some(u) => db.keep_past.then(|| dir.join(PAST).join(format!("{}.cache", u.before))),
    }
}
impl Tenant {
    /// How texts are ordered in queries and views on this device.
    pub fn collation(&self) -> Collation {
        *self.collation.lock().unwrap()
    }
    pub fn set_collation(&self, c: Collation) {
        *self.collation.lock().unwrap() = c;
    }
    /// Writes down what was built from the documents, so that the next start is quick.
    /// Good to call when the app goes to the background.
    pub fn save_caches(&self) -> Result<()> {
        let open: Vec<_> = self.summaries.lock().unwrap().iter().map(|(k, s)| (k.clone(), s.clone())).collect();
        for ((id, until), shared) in open {
            let past = id.strip_prefix("past:");
            let id = past.unwrap_or(&id);
            // Drafts and what must not stay here have a colon, too.
            if !id.contains(':') && until.is_some() == past.is_some() {
                let db = Db { until, keep_past: past.is_some(), ..self.db(id, shared.store.clone(), false) };
                Summary { db, shared }.save()?;
            }
        }
        self.save_docs()?;
        // After what they were built from: they may be older, not newer.
        self.save_texts()?;
        self.save_timelines()?;
        self.save_activities()?;
        self.save_views()
    }
    /// The times of the past that are kept on disk, see `open_db_at_kept`.
    pub fn kept_past(&self, db_id: &str) -> Result<Vec<i64>> {
        if let Some(dir) = &self.dir {
            crate::validate::database_id(db_id)?;
            let files = crate::disk::names(&dir.join(db_id).join(PAST))?;
            let mut times: Vec<i64> = files.iter().filter_map(|f| f.strip_suffix(".cache")?.parse().ok()).collect();
            times.sort();
            return Ok(times);
        }
        Ok(vec![])
    }
    /// Deletes what is kept of a time. Whoever has it open can go on reading.
    pub fn forget_past(&self, db_id: &str, at: i64) -> Result<()> {
        let open = self.summaries.lock().unwrap().remove(&(format!("past:{db_id}"), Some(Until { before: at, basis: TimeBasis::Author })));
        if let Some(open) = open {
            open.table().leave_file(true)?;
        }
        if let Some(dir) = &self.dir {
            crate::validate::database_id(db_id)?;
            crate::sqlite::delete(&dir.join(db_id).join(PAST).join(format!("{at}.cache")))?;
        }
        Ok(())
    }
    pub(crate) fn forget_all_past(&self, db_id: &str) -> Result<()> {
        self.kept_past(db_id)?.into_iter().try_for_each(|at| self.forget_past(db_id, at))
    }
    /// Another one for each file, so that they cannot be exchanged.
    pub(crate) fn cache_file_key(&self, db: &str) -> crate::sqlite::Key {
        self.who.cache_file_key(&self.cache_context(db))
    }
    pub(crate) fn wipe_summaries(&self, db_id: &str) -> Result<()> {
        for ((id, _), shared) in self.summaries.lock().unwrap().iter() {
            if id == db_id {
                shared.table().leave_file(false)?;
            }
        }
        self.dir.as_ref().map_or(Ok(()), |dir| crate::sqlite::delete(&dir.join(db_id).join(FILE)))
    }
    pub(crate) fn seal_cache(&self, plain: &[u8], db: &str) -> Result<Vec<u8>> {
        let iv = crate::crypto::random();
        let sealed = crate::crypto::aes_seal_with(&self.who.cache_key(), &iv, plain, self.cache_context(db).as_bytes())?;
        Ok([&iv[..], &sealed].concat())
    }
    pub(crate) fn open_cache(&self, data: &[u8], db: &str) -> Result<Vec<u8>> {
        anyhow::ensure!(data.len() > 12, "no cache");
        crate::crypto::aes_open_with(&self.who.cache_key(), &data[..12], &data[12..], self.cache_context(db).as_bytes())
    }
    fn cache_context(&self, db: &str) -> String {
        serde_json::json!(["summary", self.id(), db]).to_string()
    }
}
