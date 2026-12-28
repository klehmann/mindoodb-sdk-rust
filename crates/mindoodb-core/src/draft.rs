//! Drafts: changes to a tenant's databases that stay on this device until somebody has
//! looked at them (reference: `core/drafts/`, `docs/drafts.md`).
//!
//! What a draft writes goes into stores of its own, which no sync reads. Its databases
//! show those together with the live ones, so changes that arrive meanwhile are visible
//! in it at once. A commit moves the entries into the live stores as they are.
use crate::db::Db;
use crate::doc::{is_state, Gone};
use crate::lock::MutexGuard;
use crate::rights::{JOIN_REQUESTS_DB, USER_DIRECTORY_DB};
use crate::store::SharedStore;
use crate::tenant::{Kind, Tenant};
use crate::trust::DIRECTORY_DB;
use crate::{clock, ids, plan, EntryMeta, Store};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;

/// Configures the indexes of a database for everyone.
pub(crate) const SETUP_DOC: &str = "dbsetup";
/// In the settings of the directory's store, which are not synced.
const INFO: &str = "draft:";
const BATCH_BYTES: i64 = 4 * 1024 * 1024;

/// What reaches beyond a draft.
#[derive(Debug, PartialEq)]
pub struct DraftNotAllowed(pub &'static str);
impl fmt::Display for DraftNotAllowed {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{} is not available in a draft: commit or discard the draft first", self.0)
    }
}
impl std::error::Error for DraftNotAllowed {}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DraftInfo {
    /// Sorts by time of creation.
    pub id: String,
    pub created_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Those opened in it so far.
    pub databases: Vec<String>,
}

/// A draft over the whole tenant. Several objects of the same one see the same.
#[derive(Clone)]
pub struct TenantDraft<'a> {
    tenant: &'a Tenant,
    id: String,
}

/// Which part of a draft to commit or discard.
#[derive(Clone, Copy, Debug, Default)]
pub enum Part<'a> {
    #[default]
    All,
    Db(&'a str),
    Docs(&'a str, &'a [&'a str]),
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Difference {
    Created,
    Changed,
    Deleted,
    /// Only with `TenantDraft::diff`.
    #[serde(rename = "unchanged")]
    None,
}
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangedDoc {
    pub doc_id: String,
    pub kind: Difference,
    pub entries: usize,
    pub bytes: i64,
    pub first_changed_at: i64,
    pub last_changed_at: i64,
}
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangedDb {
    pub db_id: String,
    /// In the order of their first change.
    pub docs: Vec<ChangedDoc>,
    /// With files.
    pub entries: usize,
    pub bytes: i64,
}
impl ChangedDb {
    pub fn count(&self, kind: Difference) -> usize {
        self.docs.iter().filter(|d| d.kind == kind).count()
    }
}
#[derive(Clone, Debug, PartialEq)]
pub struct DocDiff {
    pub kind: Difference,
    pub fields: Vec<FieldDiff>,
}
/// A top-level field. None where it does not exist.
#[derive(Clone, Debug, PartialEq)]
pub struct FieldDiff {
    pub field: String,
    pub before: Option<Value>,
    pub after: Option<Value>,
}
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Committed {
    pub databases: Vec<CommittedDb>,
    /// Nothing is left, so the draft has ended.
    pub finished: bool,
}
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CommittedDb {
    pub db_id: String,
    pub doc_ids: Vec<String>,
    pub entries: usize,
}

impl Tenant {
    pub fn create_draft(&self, label: Option<&str>) -> Result<TenantDraft<'_>> {
        let info = DraftInfo { id: ids::object_id(), created_at: clock::now(), label: label.map(String::from), databases: vec![] };
        self.save_info(&mut self.infos()?.lock().unwrap(), &info)?;
        Ok(TenantDraft { tenant: self, id: info.id })
    }
    /// The oldest first.
    pub fn drafts(&self) -> Result<Vec<DraftInfo>> {
        let found = self.infos()?.lock().unwrap().metas_starting(INFO)?;
        let mut out = found.iter().map(|(_, v)| Ok(serde_json::from_str(v)?)).collect::<Result<Vec<DraftInfo>>>()?;
        out.sort_by(|a, b| (a.created_at, &a.id).cmp(&(b.created_at, &b.id)));
        Ok(out)
    }
    /// None if there is none, or if it has ended.
    pub fn draft(&self, id: &str) -> Result<Option<TenantDraft<'_>>> {
        let known = self.infos()?.lock().unwrap().meta(&format!("{INFO}{id}"))?.is_some();
        Ok(known.then(|| TenantDraft { tenant: self, id: id.into() }))
    }
    /// One that was begun elsewhere on this device, with its id. Its entries come into its databases.
    pub fn take_draft(&self, info: &DraftInfo) -> Result<()> {
        if self.draft(&info.id)?.is_none() {
            self.save_info(&mut self.infos()?.lock().unwrap(), info)?;
        }
        Ok(())
    }
    /// The newest one. For programs that work with one draft at a time.
    pub fn active_draft(&self) -> Result<Option<TenantDraft<'_>>> {
        Ok(self.drafts()?.pop().map(|i| TenantDraft { tenant: self, id: i.id }))
    }
    /// The newest one, or a new one.
    pub fn start_draft(&self, label: Option<&str>) -> Result<TenantDraft<'_>> {
        self.active_draft()?.map_or_else(|| self.create_draft(label), Ok)
    }

    fn infos(&self) -> Result<SharedStore> {
        self.store(DIRECTORY_DB, Kind::Docs)
    }
    fn save_info(&self, store: &mut Store, info: &DraftInfo) -> Result<()> {
        store.set_meta(&format!("{INFO}{}", info.id), &serde_json::to_string(info)?)
    }
    /// What the draft wrote, with the live store behind it.
    pub(crate) fn draft_store(&self, draft: &str, db_id: &str, kind: Kind) -> Result<SharedStore> {
        let (own, live) = (self.store(&store_id(draft, db_id), kind)?, self.store(db_id, kind)?);
        own.lock().unwrap().set_base(live);
        Ok(own)
    }
    pub(crate) fn purge_drafts(&self, db_id: &str, doc_id: &str) -> Result<()> {
        for d in self.drafts()?.iter().filter(|d| d.databases.iter().any(|id| id == db_id)) {
            for kind in [Kind::Docs, Kind::Attachments] {
                self.draft_store(&d.id, db_id, kind)?.lock().unwrap().purge_doc(doc_id)?;
            }
        }
        Ok(())
    }
}
/// Whether a draft keeps its changes under this id, see `store_id`.
pub(crate) fn is_of_draft(id: &str) -> bool {
    let draft = id.strip_prefix("draft.").and_then(|r| r.split_once('.')).map(|(draft, _)| draft);
    draft.is_some_and(|d| d.len() == 24 && d.bytes().all(|b| b.is_ascii_hexdigit()))
}
/// A database id of its own, so the entries lie next to those of the live databases.
fn store_id(draft: &str, db_id: &str) -> String {
    let plain = format!("draft.{draft}.{db_id}");
    if plain.len() <= 64 && !db_id.contains(|c: char| c.is_ascii_uppercase()) {
        return plain;
    }
    let (mut a, mut b) = (0x811c_9dc5_u32, 0x0100_0193_u32);
    for c in db_id.encode_utf16() {
        a = (a ^ u32::from(c)).wrapping_mul(0x0100_0193);
        b = (b ^ u32::from(c)).wrapping_mul(0x5bd1_e995);
    }
    format!("draft.{draft}.h{a:08x}{b:08x}")
}

impl<'a> TenantDraft<'a> {
    pub fn id(&self) -> &str {
        &self.id
    }
    /// Fails once the draft has ended.
    pub fn info(&self) -> Result<DraftInfo> {
        self.read_info(&self.tenant.infos()?.lock().unwrap())
    }
    fn read_info(&self, store: &Store) -> Result<DraftInfo> {
        let info = store.meta(&format!("{INFO}{}", self.id))?;
        Ok(serde_json::from_str(&info.with_context(|| format!("Draft {} has ended (committed or discarded)", self.id))?)?)
    }

    /// The database as the draft sees it. What is written with it stays in the draft.
    pub fn open_db(&self, db_id: &str) -> Result<Db<'a>> {
        if [DIRECTORY_DB, USER_DIRECTORY_DB, JOIN_REQUESTS_DB].contains(&db_id) {
            return Err(DraftNotAllowed("Opening an administrative database").into());
        }
        let live = self.tenant.open_db(db_id)?;
        {
            let infos = self.tenant.infos()?;
            let mut infos = infos.lock().unwrap();
            let mut info = self.read_info(&infos)?;
            if !info.databases.iter().any(|id| id == db_id) {
                info.databases.push(db_id.into());
                self.tenant.save_info(&mut infos, &info)?;
            }
        }
        Ok(Db { store: self.store(db_id, Kind::Docs)?, draft: Some(self.id.clone()), ..live })
    }
    pub(crate) fn store(&self, db_id: &str, kind: Kind) -> Result<SharedStore> {
        self.tenant.draft_store(&self.id, db_id, kind)
    }
    fn databases(&self, only: Option<&str>) -> Result<Vec<String>> {
        let mut all = self.info()?.databases;
        all.retain(|id| only.is_none_or(|o| o == id));
        Ok(all)
    }

    // ---- looking at it

    /// What the draft changed, per database. Needs no keys.
    pub fn changes(&self, db_id: Option<&str>) -> Result<Vec<ChangedDb>> {
        let mut out = vec![];
        for db_id in self.databases(db_id)? {
            let (db, live) = (self.open_db(&db_id)?, self.tenant.store(&db_id, Kind::Docs)?);
            let own = db.store().own_metas(None)?;
            let files = self.store(&db_id, Kind::Attachments)?.lock().unwrap().own_metas(None)?;
            let bytes = |metas: &[EntryMeta]| metas.iter().map(|m| m.encrypted_size).sum::<i64>();
            let (entries, all_bytes) = (own.len() + files.len(), bytes(&own) + bytes(&files));
            let mut by_doc: BTreeMap<String, Vec<EntryMeta>> = BTreeMap::new();
            own.into_iter().filter(is_state).for_each(|m| by_doc.entry(m.doc_id.clone()).or_default().push(m));
            let mut docs = vec![];
            for (doc_id, metas) in by_doc {
                let valid = plan::grounded(db.valid_metas(&doc_id)?);
                let there = !valid.is_empty() && !plan::is_deleted(valid.iter().filter(|m| m.is_replay()));
                let kind = match (there, live.lock().unwrap().has_doc(&doc_id)?) {
                    (false, _) => Difference::Deleted,
                    (_, true) => Difference::Changed,
                    _ => Difference::Created,
                };
                let times = || metas.iter().map(|m| m.created_at);
                docs.push(ChangedDoc {
                    doc_id,
                    kind,
                    entries: metas.len(),
                    bytes: bytes(&metas),
                    first_changed_at: times().min().unwrap_or(0),
                    last_changed_at: times().max().unwrap_or(0),
                });
            }
            docs.sort_by(|a, b| (a.first_changed_at, &a.doc_id).cmp(&(b.first_changed_at, &b.doc_id)));
            out.push(ChangedDb { db_id, docs, entries, bytes: all_bytes });
        }
        Ok(out)
    }

    /// The top-level fields that differ between the live document and the draft's.
    pub fn diff(&self, db_id: &str, doc_id: &str) -> Result<DocDiff> {
        let read = |db: Db| -> Result<Option<Map<String, Value>>> {
            match db.get(doc_id) {
                Ok(d) => Ok(d.to_json()?.as_object().cloned()),
                Err(e) if e.is::<Gone>() => Ok(None),
                Err(e) => Err(e),
            }
        };
        let (before, after) = (read(self.tenant.open_db(db_id)?)?, read(self.open_db(db_id)?)?);
        let there = (before.is_some(), after.is_some());
        let (before, after) = (before.unwrap_or_default(), after.unwrap_or_default());
        // `_lastModified` moves with every change.
        let names: BTreeSet<&String> = before.keys().chain(after.keys()).filter(|k| *k != "_lastModified").collect();
        let one = |k: &String| FieldDiff { field: k.clone(), before: before.get(k).cloned(), after: after.get(k).cloned() };
        let fields: Vec<FieldDiff> = names.into_iter().map(one).filter(|f| f.before != f.after).collect();
        let kind = match there {
            (false, true) => Difference::Created,
            (true, false) => Difference::Deleted,
            _ if fields.is_empty() => Difference::None,
            _ => Difference::Changed,
        };
        Ok(DocDiff { kind, fields })
    }

    // ---- ending it

    /// Moves changes into the live databases, where the next sync finds them. If it
    /// stops halfway, the rest stays in the draft and it can be called again.
    pub fn commit(&self, part: Part) -> Result<Committed> {
        let (db, docs) = part.split();
        let mut databases = vec![];
        for db_id in self.databases(db)? {
            databases.push(self.commit_db(db_id, docs)?);
        }
        Ok(Committed { databases, finished: self.finish(false)? })
    }
    fn commit_db(&self, db_id: String, only: Option<&[&str]>) -> Result<CommittedDb> {
        let (docs, files) = (self.own(&db_id, Kind::Docs, only)?, self.own(&db_id, Kind::Attachments, only)?);
        // Files first: a document must not name what is not there.
        self.move_to_live(&db_id, Kind::Attachments, &files, BATCH_BYTES)?;
        // Documents at once, so that nobody sees half of what belongs together.
        let docs = plan::causal(docs);
        self.move_to_live(&db_id, Kind::Docs, &docs, i64::MAX)?;
        let doc_ids: BTreeSet<&String> = docs.iter().map(|m| &m.doc_id).collect();
        Ok(CommittedDb { doc_ids: doc_ids.into_iter().cloned().collect(), entries: docs.len() + files.len(), db_id })
    }
    fn own(&self, db_id: &str, kind: Kind, only: Option<&[&str]>) -> Result<Vec<EntryMeta>> {
        let mut metas = self.store(db_id, kind)?.lock().unwrap().own_metas(None)?;
        metas.retain(|m| only.is_none_or(|ids| ids.contains(&m.doc_id.as_str())));
        Ok(metas)
    }
    fn move_to_live(&self, db_id: &str, kind: Kind, metas: &[EntryMeta], max_bytes: i64) -> Result<()> {
        let (own, live) = (self.store(db_id, kind)?, self.tenant.store(db_id, kind)?);
        let mut rest = metas;
        while !rest.is_empty() {
            let mut bytes = 0;
            let fits = |m: &&EntryMeta| {
                bytes += m.encrypted_size;
                bytes <= max_bytes
            };
            let (batch, later) = rest.split_at(rest.iter().take_while(fits).count().max(1));
            let ids = ids_of(batch);
            let entries = own.lock().unwrap().own_entries(&ids)?;
            live.lock().unwrap().put(&entries)?;
            rest = later;
        }
        own.lock().unwrap().delete(&ids_of(metas))?;
        Ok(())
    }

    /// Drops changes. The live databases never saw them.
    pub fn discard(&self, part: Part) -> Result<()> {
        let (db, docs) = part.split();
        for db_id in self.databases(db)? {
            for kind in [Kind::Docs, Kind::Attachments] {
                let gone = ids_of(&self.own(&db_id, kind, docs)?);
                self.store(&db_id, kind)?.lock().unwrap().delete(&gone)?;
            }
        }
        self.finish(matches!(part, Part::All)).map(|_| ())
    }

    /// As if nobody had opened the database in it.
    pub(crate) fn forget_db(&self, db_id: &str) -> Result<()> {
        {
            let infos = self.tenant.infos()?;
            let mut infos = infos.lock().unwrap();
            let mut info = self.read_info(&infos)?;
            let before = info.databases.len();
            info.databases.retain(|id| id != db_id);
            if info.databases.len() == before {
                return Ok(());
            }
            self.tenant.save_info(&mut infos, &info)?;
        }
        self.tenant.remove_stores(&store_id(&self.id, db_id))
    }
    /// How many changes it has of a database.
    pub(crate) fn count(&self, db_id: &str) -> Result<usize> {
        let mut n = 0;
        for db in self.databases(Some(db_id))? {
            for kind in [Kind::Docs, Kind::Attachments] {
                n += self.store(&db, kind)?.lock().unwrap().own_metas(None)?.len();
            }
        }
        Ok(n)
    }
    /// Ends the draft if nothing is left in it. Returns whether it did.
    fn finish(&self, anyway: bool) -> Result<bool> {
        let databases = self.databases(None)?;
        let mut stores = vec![];
        for db_id in &databases {
            for kind in [Kind::Docs, Kind::Attachments] {
                stores.push(self.store(db_id, kind)?);
            }
        }
        {
            // Together, so that nothing is written in between. Whoever still holds a
            // database of the draft cannot write from then on.
            let mut open: Vec<MutexGuard<Store>> = stores.iter().map(|s| s.lock().unwrap()).collect();
            for s in &open {
                if !anyway && !s.own_metas(None)?.is_empty() {
                    return Ok(false);
                }
            }
            open.iter_mut().for_each(|s| s.closed = Some("the draft has ended (committed or discarded)"));
        }
        self.tenant.infos()?.lock().unwrap().delete_meta(&format!("{INFO}{}", self.id))?;
        let ids: HashSet<String> = databases.iter().map(|db| store_id(&self.id, db)).collect();
        ids.iter().try_for_each(|id| self.tenant.remove_stores(id))?;
        Ok(true)
    }
}
fn ids_of(metas: &[EntryMeta]) -> Vec<String> {
    metas.iter().map(|m| m.id.clone()).collect()
}
impl<'a> Part<'a> {
    fn split(self) -> (Option<&'a str>, Option<&'a [&'a str]>) {
        match self {
            Part::All => (None, None),
            Part::Db(db) => (Some(db), None),
            Part::Docs(db, ids) => (Some(db), Some(ids)),
        }
    }
}

impl Db<'_> {
    /// None for a live database.
    pub fn draft_id(&self) -> Option<&str> {
        self.draft.as_deref()
    }
}
