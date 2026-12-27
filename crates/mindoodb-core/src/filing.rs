//! Folders for documents that know nothing of it (reference: `src/core/filing`,
//! `docs/filing.md`). Where a document is filed is in a document of its own, whose id
//! says neither what it is about nor in which store. Documents of other databases and
//! tenants can be filed, too.
use crate::collate::{self, Collation, Strength};
use crate::crypto::hex;
use crate::db::{Db, NewDoc};
use crate::doc::{Document, Gone};
use crate::edit::Draft;
use crate::lock::{Mutex, MutexGuard};
use crate::summary::sql::Condition;
use crate::summary::{Position, Select, Summary, SummaryConfig, SummaryEntry};
use crate::{ids, plan, value, EntryMeta, Tenant};
use anyhow::{anyhow, bail, ensure, Result};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

const FILED: &str = "$filing";
const FOLDER: &str = "$folder";
/// In front of the names of fields that stand for a folder. Each holds when it was filed.
const FIELD: &str = "f:";
const DAY: i64 = 24 * 60 * 60 * 1000;
/// So many changed references are remembered for views.
const LOG: usize = 20_000;

impl Tenant {
    /// The same on every device with this key, and nobody else can compute it. For ids
    /// that several devices should agree on without telling what they stand for.
    pub fn keyed_hash(&self, key_id: &str, purpose: &str, data: &str) -> Result<String> {
        let mac = |key: &[u8], data: &str| {
            let mut m = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(key).expect("any length works");
            m.update(data.as_bytes());
            m.finalize().into_bytes().to_vec()
        };
        let ring = self.ring();
        let key = ring.newest(key_id).ok_or_else(|| anyhow!("no key {key_id}"))?;
        Ok(hex(&mac(&mac(key, &format!("mindoodb/keyed-hash/v1/{purpose}")), data)))
    }
}

/// A document, wherever it is.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Target {
    pub tenant: String,
    pub db: String,
    pub doc: String,
}
impl Target {
    pub fn new(tenant: &str, db: &str, doc: &str) -> Self {
        Self { tenant: tenant.into(), db: db.into(), doc: doc.into() }
    }
    /// `reference` is an id, `mdbref:/<db>/<doc>` or `mdbref://<tenant>/<db>/<doc>`. What
    /// it leaves out is that of the filing store.
    pub fn parse(reference: &str, tenant: &str, db: &str) -> Result<Self> {
        let parts = |rest: &str| rest.split('/').map(String::from).collect::<Vec<_>>();
        let (tenant, db, doc) = match reference.strip_prefix("mdbref:") {
            None => (tenant.into(), db.into(), reference.into()),
            Some(rest) => {
                if let Some(rest) = rest.strip_prefix("//") {
                    let Ok([tenant, db, doc]) = <[String; 3]>::try_from(parts(rest)) else {
                        bail!("Invalid filing reference \"{reference}\": expected mdbref://<tenantId>/<dbId>/<docId>.");
                    };
                    (tenant, db, doc)
                } else if let Some(rest) = rest.strip_prefix('/') {
                    let Ok([db, doc]) = <[String; 2]>::try_from(parts(rest)) else {
                        bail!("Invalid filing reference \"{reference}\": expected mdbref:/<dbId>/<docId>.");
                    };
                    (tenant.into(), db, doc)
                } else {
                    bail!("Invalid filing reference \"{reference}\".");
                }
            }
        };
        let t = Self { tenant, db, doc };
        t.check(reference)?;
        Ok(t)
    }
    fn check(&self, shown: &str) -> Result<()> {
        for (part, what) in [(&self.tenant, "tenant id"), (&self.db, "database id"), (&self.doc, "document id")] {
            ensure!(!part.is_empty() && !part.contains('/'), "Invalid filing reference \"{shown}\": missing or malformed {what}.");
        }
        Ok(())
    }
    /// As short as it can be, seen from a database.
    pub fn reference(&self, tenant: &str, db: &str) -> String {
        let Self { tenant: t, db: d, doc } = self;
        match (t == tenant, d == db) {
            (false, _) => format!("mdbref://{t}/{d}/{doc}"),
            (true, false) => format!("mdbref:/{d}/{doc}"),
            (true, true) => doc.clone(),
        }
    }
    /// The database as in `Db::origin`.
    fn origin(&self) -> String {
        format!("{}/{}", self.tenant, self.db)
    }
}
/// What is filed: a reference as text, or a target.
#[derive(Clone, Debug)]
pub enum Ref {
    Text(String),
    Target(Target),
}
impl From<&str> for Ref {
    fn from(s: &str) -> Self {
        Self::Text(s.into())
    }
}
impl From<&String> for Ref {
    fn from(s: &String) -> Self {
        Self::Text(s.clone())
    }
}
impl From<&Target> for Ref {
    fn from(t: &Target) -> Self {
        Self::Target(t.clone())
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Folder {
    pub id: String,
    pub name: String,
    pub parent: Option<String>,
    /// What an app uses it for, like `inbox`.
    pub role: Option<String>,
    /// Which view shows it.
    pub design: Option<String>,
}
/// How to create a folder.
#[derive(Clone, Debug, Default)]
pub struct NewFolder<'a> {
    pub name: &'a str,
    /// Devices that create the same one apart end up with one folder.
    pub id: Option<&'a str>,
    pub parent: Option<&'a str>,
    pub role: Option<&'a str>,
    pub design: Option<&'a str>,
}
impl<'a> NewFolder<'a> {
    pub fn named(name: &'a str) -> Self {
        Self { name, ..Self::default() }
    }
    pub fn with_id(self, id: &'a str) -> Self {
        Self { id: Some(id), ..self }
    }
}
/// None leaves it as it is, an empty text takes it away.
#[derive(Clone, Debug, Default)]
pub struct FolderChange<'a> {
    pub name: Option<&'a str>,
    pub parent: Option<&'a str>,
    pub role: Option<&'a str>,
    pub design: Option<&'a str>,
}
#[derive(Clone, Debug, PartialEq)]
pub struct Filed {
    pub reference: String,
    pub target: Target,
    pub at: i64,
}
#[derive(Clone, Debug)]
pub struct FilingOptions {
    /// Whoever has this key sees what is filed where.
    pub key_id: String,
    /// A deleted document may come back: so long its folders are remembered.
    pub grace_ms: i64,
    /// Forgets the folders of deleted documents without being asked. `prune` does it, too.
    pub auto_prune: bool,
}
impl Default for FilingOptions {
    fn default() -> Self {
        Self { key_id: "default".into(), grace_ms: 30 * DAY, auto_prune: true }
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pruned {
    /// Documents that are not in any folder any more.
    pub removed: usize,
    /// Deleted ones that may still come back.
    pub pending: usize,
}

/// Documents whose folders are others now.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Changed {
    All,
    These(BTreeSet<Target>),
}
struct Sidecar {
    target: Target,
    folders: BTreeMap<String, i64>,
}
/// All of a filing store. It is built from the summary of the database.
#[derive(Default)]
pub(crate) struct Index {
    position: Option<Position>,
    /// Where the summary was when this was built.
    start: i64,
    sidecars: HashMap<String, Sidecar>,
    by_target: HashMap<Target, BTreeSet<String>>,
    members: HashMap<String, BTreeSet<Target>>,
    /// With whether they are deleted.
    folders: BTreeMap<String, (Folder, bool)>,
    folder_docs: HashMap<String, String>,
    log: Vec<(i64, BTreeSet<Target>)>,
    /// Filed documents of this database that are not there: deleted, or not here yet.
    absent: BTreeSet<Target>,
}
pub(crate) type Indexes = Mutex<HashMap<(String, String), Arc<Mutex<Index>>>>;

fn folders_in(data: &Map<String, Value>) -> BTreeMap<String, i64> {
    let time = |v: &Value| v.as_f64().map(|n| n as i64).or_else(|| value::parse_iso(v.as_str()?)).unwrap_or(0);
    let named = data.iter().filter_map(|(k, v)| Some((k.strip_prefix(FIELD)?, v)));
    named.filter(|(id, v)| !id.is_empty() && !v.is_null()).map(|(id, v)| (id.to_string(), time(v))).collect()
}
impl Index {
    pub fn folders_of(&self, t: &Target) -> Vec<String> {
        let all = self.by_target.get(t).into_iter().flatten().filter_map(|id| self.sidecars.get(id));
        let ids: BTreeSet<&String> = all.flat_map(|s| s.folders.keys()).filter(|f| !self.is_hidden(f)).collect();
        ids.into_iter().cloned().collect()
    }
    fn is_hidden(&self, folder: &str) -> bool {
        self.folders.get(folder).is_some_and(|(_, deleted)| *deleted)
    }
    pub fn members_of(&self, folder: &str) -> BTreeSet<Target> {
        if self.is_hidden(folder) {
            return BTreeSet::new();
        }
        self.members.get(folder).cloned().unwrap_or_default()
    }
    fn filed_at(&self, t: &Target, folder: &str) -> i64 {
        let all = self.by_target.get(t).into_iter().flatten().filter_map(|id| self.sidecars.get(id)?.folders.get(folder));
        all.min().copied().unwrap_or(0)
    }
    fn set_sidecar(&mut self, id: &str, new: Option<Sidecar>, changed: &mut BTreeSet<Target>) {
        let old = self.sidecars.remove(id);
        let targets: BTreeSet<Target> = old.iter().chain(&new).map(|s| s.target.clone()).collect();
        if let Some(old) = &old {
            self.sidecars.insert(id.into(), Sidecar { target: old.target.clone(), folders: old.folders.clone() });
        }
        let before: Vec<_> = targets.iter().map(|t| self.folders_of(t)).collect();
        if let Some(old) = self.sidecars.remove(id) {
            if let Some(ids) = self.by_target.get_mut(&old.target) {
                ids.remove(id);
                if ids.is_empty() {
                    self.by_target.remove(&old.target);
                }
            }
            for f in old.folders.keys() {
                self.look_at_member(f, &old.target);
            }
        }
        if let Some(new) = new {
            let (target, folders): (_, Vec<String>) = (new.target.clone(), new.folders.keys().cloned().collect());
            self.by_target.entry(target.clone()).or_default().insert(id.into());
            self.sidecars.insert(id.into(), new);
            folders.iter().for_each(|f| self.look_at_member(f, &target));
        }
        let after = targets.into_iter().zip(before).filter(|(t, before)| self.folders_of(t) != *before);
        changed.extend(after.map(|(t, _)| t));
    }
    fn look_at_member(&mut self, folder: &str, t: &Target) {
        let ids = self.by_target.get(t).into_iter().flatten();
        if ids.filter_map(|id| self.sidecars.get(id)).any(|s| s.folders.contains_key(folder)) {
            self.members.entry(folder.into()).or_default().insert(t.clone());
        } else if let Some(m) = self.members.get_mut(folder) {
            m.remove(t);
            if m.is_empty() {
                self.members.remove(folder);
            }
        }
    }
    fn set_folder(&mut self, folder: Folder, deleted: bool, changed: &mut BTreeSet<Target>) {
        let id = folder.id.clone();
        if self.is_hidden(&id) != deleted {
            changed.extend(self.members.get(&id).into_iter().flatten().cloned());
        }
        self.folders.insert(id, (folder, deleted));
    }
}

/// A set of folders in a database. The same name with the same key is the same everywhere.
#[derive(Clone)]
pub struct Filing<'a> {
    db: Db<'a>,
    name: String,
    options: FilingOptions,
    prefix: String,
    summary: Summary<'a>,
    index: Arc<Mutex<Index>>,
}
impl<'a> Db<'a> {
    pub fn filing(&self, name: &str) -> Result<Filing<'a>> {
        self.filing_with(name, FilingOptions::default())
    }
    pub fn filing_with(&self, name: &str, options: FilingOptions) -> Result<Filing<'a>> {
        ensure!(!name.is_empty(), "db.filing(store): store must be a non-empty string.");
        let prefix = format!("fil_{}", &self.tenant.keyed_hash(&options.key_id, "filing/store", name)?[..16]);
        let shared = self.summary()?;
        let config = shared.config()?;
        let has_all = config.auto_include && config.id_prefixes.is_empty() && config.exclude.is_empty();
        let summary = if has_all { shared } else { Summary::new(self, Some(SummaryConfig::default()))? };
        let index = summary.filing().lock().unwrap().entry((name.into(), options.key_id.clone())).or_default().clone();
        Ok(Filing { db: self.clone(), name: name.into(), options, prefix, summary, index })
    }
}
fn folder_id(id: &str) -> Result<&str> {
    let fits = (1..=200).contains(&value::utf16_len(id));
    ensure!(
        fits && !id.chars().any(|c| c == '\\' || c < ' '),
        "Invalid folder id {id:?}: 1-200 characters, no backslash and no control characters."
    );
    Ok(id)
}
impl std::fmt::Debug for Filing<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}:{}", self.db.origin(), self.name)
    }
}

impl<'a> Filing<'a> {
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn db(&self) -> &Db<'a> {
        &self.db
    }
    #[track_caller]
    pub(crate) fn index(&self) -> MutexGuard<'_, Index> {
        self.index.lock().unwrap()
    }
    fn target(&self, r: impl Into<Ref>) -> Result<Target> {
        match r.into() {
            Ref::Text(s) => Target::parse(&s, self.db.tenant.id(), &self.db.id),
            Ref::Target(t) => t.check(&format!("{t:?}")).map(|()| t),
        }
    }
    fn hash(&self, kind: &str, data: &str) -> Result<String> {
        let hash = self.db.tenant.keyed_hash(&self.options.key_id, &format!("filing/{kind}"), &format!("{}\n{data}", self.name))?;
        Ok(hash[..32].into())
    }
    fn sidecar_id(&self, t: &Target) -> Result<String> {
        Ok(format!("{}_r{}", self.prefix, self.hash("sidecar", &format!("{}/{}", t.origin(), t.doc))?))
    }
    fn folder_doc_id(&self, folder: &str) -> Result<String> {
        Ok(format!("{}_f{}", self.prefix, self.hash("folder", folder)?))
    }

    // ---- reading

    /// Reads what changed. All other functions do it, too.
    pub fn update(&self) -> Result<()> {
        if self.follow()? && self.options.auto_prune && self.db.until.is_none() {
            // Not everyone who reads may write. The next one tries again.
            if self.prune_due().unwrap_or(false) {
                self.follow()?;
            }
        }
        Ok(())
    }
    /// Returns whether anything changed.
    fn follow(&self) -> Result<bool> {
        self.summary.update()?;
        let mut guard = self.index();
        let i = &mut *guard;
        let table = self.summary.read();
        let delta = i.position.as_ref().map(|p| table.changes_since(p)).transpose()?.flatten();
        let (first, entries, removed) = match delta {
            Some(d) => (false, d.entries, d.removed),
            None => {
                *i = Index { start: table.state.position.seq, ..Index::default() };
                let c = Condition::id_prefixes(std::slice::from_ref(&self.prefix));
                (true, table.all(&c, &Select::default())?, vec![])
            }
        };
        let position = table.state.position.clone();
        let mut changed = BTreeSet::new();
        let mut any = first;
        let here = |id: &str| Target::new(self.db.tenant.id(), &self.db.id, id);
        for id in &removed {
            any |= i.by_target.contains_key(&here(id)) && i.absent.insert(here(id));
            if i.sidecars.contains_key(id) {
                i.set_sidecar(id, None, &mut changed);
            } else if let Some((folder, _)) = i.folder_docs.get(id).and_then(|f| i.folders.get(f)).cloned() {
                i.set_folder(folder, true, &mut changed);
                any = true;
            }
        }
        let mut filed = vec![];
        for e in &entries {
            i.absent.remove(&here(&e.doc_id));
            if ids::has_prefix(&e.doc_id, &self.prefix) {
                filed.extend(self.read(i, e, &mut changed).map(|()| e));
                any = true;
            }
        }
        for t in filed.iter().filter_map(|e| i.sidecars.get(&e.doc_id)).map(|s| s.target.clone()).collect::<Vec<_>>() {
            if t == here(&t.doc) && table.get(&t.doc)?.is_none() {
                i.absent.insert(t);
            }
        }
        if !changed.is_empty() && !first {
            i.log.push((position.seq, changed));
            while i.log.len() > 1 && i.log.iter().map(|(_, l)| l.len()).sum::<usize>() > LOG {
                i.start = i.log.remove(0).0;
            }
        }
        i.position = Some(position);
        Ok(any)
    }
    fn read(&self, i: &mut Index, e: &SummaryEntry, changed: &mut BTreeSet<Target>) -> Option<()> {
        let text = |k: &str| e.fields.get(k).and_then(Value::as_str).filter(|s| !s.is_empty());
        if text("store") != Some(&self.name) {
            return None;
        }
        match text("type") {
            Some(FILED) => {
                let target = text("ref").and_then(|r| self.target(r).ok());
                i.set_sidecar(&e.doc_id, target.map(|target| Sidecar { target, folders: folders_in(&e.fields) }), changed);
            }
            Some(FOLDER) => {
                let id = text("folderId")?.to_string();
                i.folder_docs.insert(e.doc_id.clone(), id.clone());
                let own = |k| text(k).map(String::from);
                let name = own("name").unwrap_or_else(|| id.clone());
                let folder = Folder { id, name, parent: own("parentId"), role: own("role"), design: own("design") };
                i.set_folder(folder, e.fields.get("deleted") == Some(&true.into()), changed);
            }
            _ => {}
        }
        Some(())
    }
    pub(crate) fn position(&self) -> Option<Position> {
        self.index().position.clone()
    }
    /// Also across a restart, when only the summary knows what happened.
    pub(crate) fn changed_since(&self, at: Option<&Position>) -> Result<Changed> {
        let i = self.index();
        let (Some(at), Some(now)) = (at, &i.position) else { return Ok(Changed::All) };
        if at.generation != now.generation || at.seq > now.seq {
            return Ok(Changed::All);
        }
        if at.seq >= i.start {
            return Ok(Changed::These(i.log.iter().filter(|(seq, _)| *seq > at.seq).flat_map(|(_, l)| l.iter().cloned()).collect()));
        }
        let Some(c) = self.summary.changes_since(at)? else { return Ok(Changed::All) };
        if c.removed.iter().any(|id| ids::has_prefix(id, &self.prefix)) {
            return Ok(Changed::All);
        }
        let mut out = BTreeSet::new();
        for e in c.entries.iter().filter(|e| ids::has_prefix(&e.doc_id, &self.prefix)) {
            out.extend(i.sidecars.get(&e.doc_id).map(|s| s.target.clone()));
            let folder = i.folder_docs.get(&e.doc_id).and_then(|f| i.members.get(f));
            out.extend(folder.into_iter().flatten().cloned());
        }
        Ok(Changed::These(out))
    }
    pub fn folders_of(&self, r: impl Into<Ref>) -> Result<Vec<String>> {
        let t = self.target(r)?;
        self.update()?;
        Ok(self.index().folders_of(&t))
    }
    /// The oldest first.
    pub fn contents(&self, folder: &str) -> Result<Vec<Filed>> {
        folder_id(folder)?;
        self.update()?;
        let i = self.index();
        let filed = |t: Target| Filed { reference: self.reference(&t), at: i.filed_at(&t, folder), target: t };
        let mut out: Vec<Filed> = i.members_of(folder).into_iter().map(filed).collect();
        out.sort_by_cached_key(|f| (f.at, collate::key(&f.reference, Collation::default(), Strength::Case)));
        Ok(out)
    }
    pub fn reference(&self, t: &Target) -> String {
        t.reference(self.db.tenant.id(), &self.db.id)
    }
    pub fn count(&self, folder: &str) -> Result<usize> {
        folder_id(folder)?;
        self.update()?;
        Ok(self.index().members_of(folder).len())
    }
    pub fn folder(&self, id: &str) -> Result<Option<Folder>> {
        self.update()?;
        Ok(self.index().folders.get(id).filter(|(_, deleted)| !deleted).map(|(f, _)| f.clone()))
    }
    /// By id.
    pub fn folders(&self) -> Result<Vec<Folder>> {
        self.update()?;
        Ok(self.index().folders.values().filter(|(_, deleted)| !deleted).map(|(f, _)| f.clone()).collect())
    }

    // ---- filing

    fn open_sidecar(&self, t: &Target) -> Result<Document> {
        let id = self.sidecar_id(t)?;
        let mut doc = self.db.create_doc(NewDoc { id: Some(&id), key_id: Some(&self.options.key_id), ..Default::default() })?;
        let text = |doc: &Document, k: &str| Ok::<_, anyhow::Error>(doc.get(k)?.and_then(|v| v.as_str().map(String::from)));
        let is_one = text(&doc, "type")?.as_deref() == Some(FILED) && text(&doc, "store")?.as_ref() == Some(&self.name);
        if !is_one || text(&doc, "ref")?.is_none() {
            self.db.edit(&mut doc, |d| {
                d.set("type", value::atomic(FILED))?;
                d.set("store", value::atomic(&self.name))?;
                d.set("ref", value::atomic(self.reference(t)))
            })?;
        }
        Ok(doc)
    }
    fn present(doc: &Document) -> Result<BTreeMap<String, i64>> {
        Ok(doc.to_json()?.as_object().map(folders_in).unwrap_or_default())
    }
    fn write(&self, doc: &mut Document, out: &[&str], into: &[&str]) -> Result<()> {
        if out.is_empty() && into.is_empty() {
            return Ok(());
        }
        let now = crate::clock::now();
        self.db.edit(doc, |d| {
            out.iter().try_for_each(|f| d.remove(format!("{FIELD}{f}").as_str()))?;
            into.iter().try_for_each(|f| d.set(format!("{FIELD}{f}").as_str(), now))
        })
    }
    /// Puts a document into folders. Where it is already, it keeps its time.
    pub fn add(&self, r: impl Into<Ref>, folders: &[&str]) -> Result<()> {
        folders.iter().try_for_each(|f| folder_id(f).map(|_| ()))?;
        let mut doc = self.open_sidecar(&self.target(r)?)?;
        let present = Self::present(&doc)?;
        let new: Vec<&str> = folders.iter().copied().filter(|f| !present.contains_key(*f)).collect();
        self.write(&mut doc, &[], &new)
    }
    /// Takes it out of these folders and puts it into others. Without `from` it is only
    /// in the others then.
    pub fn move_to(&self, r: impl Into<Ref>, from: Option<&[&str]>, to: &[&str]) -> Result<()> {
        from.unwrap_or_default().iter().chain(to).try_for_each(|f| folder_id(f).map(|_| ()))?;
        let t = self.target(r)?;
        self.update()?;
        let mut doc = self.open_sidecar(&t)?;
        let leaves = |f: &str| !to.contains(&f) && from.is_none_or(|l| l.contains(&f));
        let present = Self::present(&doc)?;
        let out: Vec<&str> = present.keys().map(String::as_str).filter(|f| leaves(f)).collect();
        let into: Vec<&str> = to.iter().copied().filter(|f| !present.contains_key(*f)).collect();
        self.write(&mut doc, &out, &into)?;
        let main = doc.id;
        self.take_out(&t, |id, f| id != main && leaves(f))
    }
    /// Takes it out of these folders, or of all.
    pub fn remove(&self, r: impl Into<Ref>, folders: Option<&[&str]>) -> Result<()> {
        folders.unwrap_or_default().iter().try_for_each(|f| folder_id(f).map(|_| ()))?;
        let t = self.target(r)?;
        self.update()?;
        self.take_out(&t, |_, f| folders.is_none_or(|l| l.contains(&f)))
    }
    fn take_out(&self, t: &Target, which: impl Fn(&str, &str) -> bool) -> Result<()> {
        let mut all = self.index().by_target.get(t).cloned().unwrap_or_default();
        all.insert(self.sidecar_id(t)?);
        for id in all {
            let Some(mut doc) = self.find(&id) else { continue };
            let present = Self::present(&doc)?;
            let out: Vec<&str> = present.keys().map(String::as_str).filter(|f| which(&id, f)).collect();
            self.write(&mut doc, &out, &[])?;
        }
        Ok(())
    }
    /// None also if it cannot be read.
    fn find(&self, id: &str) -> Option<Document> {
        self.db.get(id).ok()
    }

    // ---- folders

    pub fn create_folder(&self, new: NewFolder) -> Result<Folder> {
        ensure!(!new.name.trim().is_empty(), "createFolder: name must be a non-empty string.");
        let id = match new.id {
            Some(id) => folder_id(id)?.to_string(),
            None => format!("fld_{}", &ids::uuid_v4().replace('-', "")[..24]),
        };
        if let Some(p) = new.parent.filter(|p| !p.is_empty()) {
            folder_id(p)?;
        }
        let doc_id = self.folder_doc_id(&id)?;
        let mut doc = self.db.create_doc(NewDoc { id: Some(&doc_id), key_id: Some(&self.options.key_id), ..Default::default() })?;
        self.db.edit(&mut doc, |d| {
            for (k, v) in [("type", FOLDER), ("store", &self.name), ("folderId", &id), ("name", new.name)] {
                d.set(k, value::atomic(v))?;
            }
            optional(d, &[("parentId", new.parent), ("role", new.role), ("design", new.design)])?;
            d.set("deleted", false)
        })?;
        let own = |v: Option<&str>| v.filter(|v| !v.is_empty()).map(String::from);
        Ok(Folder { id, name: new.name.into(), parent: own(new.parent), role: own(new.role), design: own(new.design) })
    }
    pub fn change_folder(&self, id: &str, c: FolderChange) -> Result<()> {
        let found = self.find(&self.folder_doc_id(folder_id(id)?)?);
        let Some(mut doc) = found.filter(|d| matches!(d.get("type"), Ok(Some(t)) if t == FOLDER)) else {
            bail!("Folder \"{id}\" does not exist in filing store \"{}\".", self.name);
        };
        ensure!(c.name.is_none_or(|n| !n.trim().is_empty()), "updateFolder: name must be a non-empty string.");
        if let Some(p) = c.parent.filter(|p| !p.is_empty()) {
            folder_id(p)?;
        }
        self.db.edit(&mut doc, |d| optional(d, &[("name", c.name), ("parentId", c.parent), ("role", c.role), ("design", c.design)]))
    }
    pub fn rename_folder(&self, id: &str, name: &str) -> Result<()> {
        self.change_folder(id, FolderChange { name: Some(name), ..Default::default() })
    }
    /// Takes all documents out of it. With `keep` they are in it again when someone
    /// creates a folder with this id.
    pub fn delete_folder(&self, id: &str, keep: bool) -> Result<()> {
        if let Some(mut doc) = self.find(&self.folder_doc_id(folder_id(id)?)?) {
            self.db.edit(&mut doc, |d| d.set("deleted", true))?;
        }
        if keep {
            return Ok(());
        }
        self.update()?;
        let members = self.index().members.get(id).cloned().unwrap_or_default();
        members.iter().try_for_each(|t| self.take_out(t, |_, f| f == id))
    }

    // ---- deleted documents

    /// Takes documents out of all folders that were deleted long enough ago, those of
    /// this database and of the others that are given.
    pub fn prune(&self, others: &[&Db]) -> Result<Pruned> {
        self.prune_after(others, self.options.grace_ms)
    }
    pub fn prune_after(&self, others: &[&Db], grace_ms: i64) -> Result<Pruned> {
        self.follow()?;
        let filed: BTreeSet<Target> = self.index().members.values().flatten().cloned().collect();
        let own: &Db = &self.db;
        let dbs: HashMap<String, &Db> = others.iter().copied().chain([own]).map(|db| (db.origin(), db)).collect();
        let mut out = Pruned::default();
        for t in filed {
            let Some(db) = dbs.get(&t.origin()) else { continue };
            match deleted_at(db, &t.doc)? {
                None => {}
                Some(at) if crate::clock::now() - at < grace_ms => out.pending += 1,
                Some(_) => {
                    self.take_out(&t, |_, _| true)?;
                    out.removed += 1;
                }
            }
        }
        Ok(out)
    }
    fn prune_due(&self) -> Result<bool> {
        let absent = self.index().absent.clone();
        let mut any = false;
        for t in absent {
            let is_due = deleted_at(&self.db, &t.doc)?.is_some_and(|at| crate::clock::now() - at >= self.options.grace_ms);
            if is_due && !self.index().folders_of_all(&t).is_empty() {
                self.take_out(&t, |_, _| true)?;
                any = true;
            }
        }
        Ok(any)
    }
}
impl Index {
    fn folders_of_all(&self, t: &Target) -> BTreeSet<&String> {
        self.by_target.get(t).into_iter().flatten().filter_map(|id| self.sidecars.get(id)).flat_map(|s| s.folders.keys()).collect()
    }
}
/// None if it is there, or nobody can tell.
fn deleted_at(db: &Db, id: &str) -> Result<Option<i64>> {
    let metas = plan::grounded(db.valid_metas(id)?);
    let changes = || metas.iter().filter(|m| m.is_replay());
    if !plan::is_deleted(changes()) || !matches!(db.get(id), Err(e) if e.is::<Gone>()) {
        return Ok(None);
    }
    Ok(changes().map(|m: &EntryMeta| m.created_at).max())
}
fn optional(d: &mut Draft, fields: &[(&str, Option<&str>)]) -> Result<()> {
    for (k, v) in fields {
        match v {
            None => {}
            Some("") if d.get(*k)?.is_some() => d.remove(*k)?,
            Some("") => {}
            Some(v) => d.set(*k, value::atomic(*v))?,
        }
    }
    Ok(())
}
