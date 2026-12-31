//! A database of an open tenant: finding, creating, changing and deleting documents
//! (reference: `BaseMindooDB.ts`).
use crate::attribution::Attribution;
use crate::crypto::Identity;
use crate::doc::{is_state, Author, Document, Gone, Snapshots};
use crate::draft::DraftNotAllowed;
use crate::edit::{DocumentUpdate, Draft};
use crate::files::{Files, NewFile};
use crate::guard::Court;
use crate::lock::MutexGuard;
use crate::sealed::{self, Block, Reader};
use crate::store::Purged;
use crate::tenant::{SharedStore, Tenant};
use crate::time::{TimeBasis, Until};
use crate::trust::{Directory, Reason, DIRECTORY_DB, HEAD};
use crate::{ids, plan, value, Entry, EntryMeta, KeyRing, Store};
use anyhow::{bail, ensure, Result};
use automerge::ChangeHash;
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// Clones see the same data.
#[derive(Clone)]
pub struct Db<'a> {
    pub(crate) tenant: &'a Tenant,
    pub(crate) id: String,
    pub(crate) store: SharedStore,
    pub(crate) until: Option<Until>,
    pub(crate) chunk: usize,
    pub(crate) snapshots: Snapshots,
    /// Put on every change; see `attribution.rs`.
    pub(crate) message: Option<String>,
    /// The draft it belongs to; see `draft.rs`.
    pub(crate) draft: Option<String>,
    /// Kept in memory only; see `Tenant::open_ephemeral_db`.
    pub(crate) ephemeral: bool,
    /// What is built from this time of the past stays on disk; see `Tenant::open_db_at_kept`.
    pub(crate) keep_past: bool,
    /// See `without_precheck`.
    pub(crate) unchecked: bool,
}

impl std::fmt::Debug for Db<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.origin())
    }
}

/// Limits of one part of `Db::change_all`, the same as in TypeScript.
const PART_CHANGES: usize = 200;
const PART_BYTES: usize = 4 * 1024 * 1024;

/// What `Db::change_all` did, by id and without repetition.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Changed {
    pub changed: Vec<String>,
    /// Missing, deleted (to undelete: not deleted), or encrypted with a key that is not on this device.
    pub skipped: Vec<String>,
}

#[derive(Default)]
struct Touched {
    changed: HashSet<String>,
    skipped: HashSet<String>,
}
impl Touched {
    fn in_order_of(mut self, ids: &[&str]) -> Changed {
        let mut out = Changed::default();
        for id in ids {
            if self.changed.remove(*id) {
                self.skipped.remove(*id);
                out.changed.push(id.to_string());
            } else if self.skipped.remove(*id) {
                out.skipped.push(id.to_string());
            }
        }
        out
    }
}

/// A part of `Db::change_all` failed, and the ones before it are written. Find out with `Error::downcast_ref`.
#[derive(Debug)]
pub struct StoppedInPart {
    pub done: Changed,
    pub cause: anyhow::Error,
}
impl std::fmt::Display for StoppedInPart {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "Changed {} documents, then failed: {:#}", self.done.changed.len(), self.cause)
    }
}
impl std::error::Error for StoppedInPart {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.cause.as_ref())
    }
}

/// How to create a document. Everything has a default.
#[derive(Clone, Default)]
pub struct NewDoc<'a> {
    /// An id of your own. If the document exists, creating returns it. Devices that
    /// create it apart end up with one document.
    pub id: Option<&'a str>,
    /// Puts `<prefix>_` in front of a generated id.
    pub id_prefix: Option<&'a str>,
    /// `id` is random, so nobody else creates the same document. Saves an entry.
    pub assume_unique_id: bool,
    pub key_id: Option<&'a str>,
    /// Only these can read it, and the user. An empty list means the user alone. See
    /// `sealed.rs`.
    pub readers: Option<Vec<Reader>>,
    /// The user cannot read it either, once the tenant was closed.
    pub without_me: bool,
    /// Fails if a reader has no key yet. They are skipped otherwise.
    pub strict: bool,
    /// Whoever reads this sealed document reads the new one.
    pub group: Option<&'a str>,
    /// First fields, as a JSON object. Names starting with `_` are left out.
    pub values: Map<String, Value>,
    /// Someone else than the tenant's user.
    pub signer: Option<&'a Identity>,
    /// Not together with a chosen `id` that others may create as well.
    pub attachments: Vec<NewFile<'a>>,
}
impl NewDoc<'_> {
    pub(crate) fn check(&self) -> Result<()> {
        if let Some(id) = self.id {
            let valid = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_';
            ensure!(
                id.starts_with(|c: char| c.is_ascii_lowercase()) && id.chars().all(valid),
                "invalid document id {id:?}. Custom document IDs must match ^[a-z][a-z0-9_]*$."
            );
            ensure!(self.id_prefix.is_none(), "id and idPrefix are mutually exclusive");
        }
        if let Some(p) = self.id_prefix {
            let valid = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
            ensure!(
                p.len() <= 10 && p.starts_with(|c: char| c.is_ascii_lowercase()) && p.chars().all(valid),
                "invalid idPrefix {p:?}. ID prefixes must match ^[a-z][a-z0-9]{{0,9}}$."
            );
        }
        ensure!(!self.assume_unique_id || self.id.is_some(), "assumeUniqueId requires a caller-provided id");
        ensure!(
            self.attachments.is_empty() || self.id.is_none() || self.assume_unique_id,
            "attachments are not supported together with a custom id; create the document, then add them"
        );
        let sealed = self.readers.is_some() || self.group.is_some();
        ensure!(self.readers.is_none() || self.key_id.is_none(), "createDocument: recipients and decryptionKeyId are mutually exclusive");
        ensure!(
            self.group.is_none() || (self.readers.is_none() && self.key_id.is_none()),
            "createDocument: groupKeyDocId is mutually exclusive with recipients and decryptionKeyId"
        );
        ensure!(
            !sealed || self.id.is_none() || self.assume_unique_id,
            "createDocument: recipients is not supported together with a convergent custom id; pass assumeUniqueId"
        );
        self.values.values().try_for_each(value::check)
    }
    fn fields(&self) -> Vec<(&str, Value)> {
        self.values.iter().filter(|(k, _)| !k.starts_with('_')).map(|(k, v)| (k.as_str(), v.clone())).collect()
    }
}

/// A document whose key is not on this device.
#[derive(Clone, Debug, PartialEq)]
pub struct Unreadable {
    pub id: String,
    pub created_at: i64,
    pub key_id: String,
    /// Public signing key.
    pub author: String,
}

/// A document in a listing.
#[derive(Clone, Debug, PartialEq)]
pub struct Listed {
    pub id: String,
    pub created_at: i64,
    pub deleted: bool,
}

impl Db<'_> {
    pub fn id(&self) -> &str {
        &self.id
    }
    /// Names the database among those of several tenants.
    pub fn origin(&self) -> String {
        format!("{}/{}", self.tenant.id(), self.id)
    }
    pub fn tenant(&self) -> &Tenant {
        self.tenant
    }
    /// Both see the same data.
    pub fn is_same(&self, other: &Db) -> bool {
        Arc::ptr_eq(&self.store, &other.store) && self.until == other.until
    }
    /// Whether only administrators may write: in the directory, however it is opened.
    pub fn is_admin_only(&self) -> bool {
        self.id == crate::trust::DIRECTORY_DB
    }
    /// Where files may lie that nobody finds again. None for what must not touch the disk.
    pub(crate) fn loose_dir(&self) -> Option<std::path::PathBuf> {
        self.tenant.dir.as_ref().filter(|_| !self.ephemeral).map(|d| d.join(&self.id))
    }
    pub fn is_ephemeral(&self) -> bool {
        self.ephemeral
    }
    pub fn is_read_only(&self) -> bool {
        self.until.is_some()
    }
    /// Whose clock counts, if this is a time of the past.
    pub fn time_basis(&self) -> TimeBasis {
        self.until.map(|u| u.basis).unwrap_or_default()
    }
    /// With what was written in this very millisecond.
    fn right_after(&self, at: i64) -> Until {
        let after = at.saturating_add(1);
        Until { before: self.until.map_or(after, |u| u.before.min(after)), basis: self.time_basis() }
    }
    /// The store, for syncing. Holds a lock.
    #[track_caller]
    pub fn store(&self) -> MutexGuard<'_, Store> {
        self.store.lock().unwrap()
    }

    /// Files that are added from now on are cut into chunks of this many bytes. Those
    /// that exist stay readable.
    pub fn with_chunk_bytes(self, chunk: usize) -> Self {
        Self { chunk: chunk.max(1), ..self }
    }
    pub fn snapshot_policy(&self) -> Snapshots {
        self.snapshots
    }
    pub fn with_snapshots(self, snapshots: Snapshots) -> Self {
        Self { snapshots, ..self }
    }
    /// The same database for someone who acts for the user. Every change made with it
    /// says so.
    pub fn attributed(&self, to: &Attribution) -> Result<Self> {
        Ok(Self { message: Some(to.encode()?), ..self.clone() })
    }
    pub(crate) fn by<'k>(&'k self, keys: &'k KeyRing, who: &'k Identity) -> Author<'k> {
        Author { keys, who, message: self.message.as_deref() }
    }
    pub(crate) fn files<'k>(&self, keys: &'k KeyRing, who: &'k Identity, doc_id: &str, key_id: &str) -> Result<Files<'k>> {
        Ok(Files {
            store: self.files_store()?,
            keys,
            who,
            doc_id: doc_id.into(),
            key_id: key_id.into(),
            chunk: self.chunk,
            written: Default::default(),
            marks: Default::default(),
        })
    }

    // ---- reading

    pub fn get(&self, doc_id: &str) -> Result<Document> {
        let d = self.load(doc_id, self.until)?;
        ensure!(!d.deleted, Gone::Deleted(doc_id.into()));
        Ok(d)
    }
    /// None if there is no such document or it was deleted.
    pub fn find(&self, doc_id: &str) -> Result<Option<Document>> {
        let known = self.store().has_doc(doc_id)?;
        Ok(if known { self.get(doc_id).ok() } else { None })
    }
    /// The document as its authors had written it until `at`, also a deleted one
    /// (see `deleted`). None before it was created.
    pub fn get_at(&self, doc_id: &str, at: i64) -> Result<Option<Document>> {
        none_if_gone(self.load(doc_id, Some(self.right_after(at))))
    }
    /// Also a deleted one.
    pub(crate) fn load(&self, doc_id: &str, until: Option<Until>) -> Result<Document> {
        self.load_kept(doc_id, until, true)
    }
    /// For whoever reads many documents once.
    pub(crate) fn load_passing(&self, doc_id: &str) -> Result<Document> {
        self.load_kept(doc_id, self.until, false)
    }
    fn load_kept(&self, doc_id: &str, until: Option<Until>, keep: bool) -> Result<Document> {
        let mut metas = self.store().doc_metas(doc_id)?;
        let keys = self.ring_for(&metas)?;
        metas.retain(|m| until.is_none_or(|t| t.has(m)));
        // Before the store is locked.
        let sifted = self.sift(Some(&keys), metas, until.is_none())?;
        let doc = match until {
            None => self.read_doc(&keys, doc_id, sifted, keep),
            Some(_) => Document::load_from(&self.store, &keys, doc_id, sifted),
        };
        doc.or_else(|e| {
            let metas = plan::grounded(self.valid_metas(doc_id)?);
            match metas.first() {
                Some(m) if !self.can_read(&keys, &metas) => {
                    bail!("document {doc_id} not found: its key {} is not on this device", m.decryption_key_id)
                }
                _ => Err(e),
            }
        })
    }
    /// The state that some of the entries make up; None if they make up nothing.
    pub(crate) fn load_some(&self, doc_id: &str, pick: impl FnOnce(Vec<EntryMeta>) -> Vec<EntryMeta>) -> Result<Option<Document>> {
        let metas = self.metas(&self.store(), doc_id)?;
        let keys = self.ring_for(&metas)?;
        let sifted = self.sift(Some(&keys), pick(metas), false)?;
        let store = self.store();
        none_if_gone(Document::load_from(&*store, &keys, doc_id, sifted))
    }
    pub(crate) fn metas(&self, store: &Store, doc_id: &str) -> Result<Vec<EntryMeta>> {
        let mut metas = store.doc_metas(doc_id)?;
        metas.retain(|m| is_state(m) && self.until.is_none_or(|t| t.has(m)));
        Ok(metas)
    }
    pub(crate) fn judge<'d>(&'d self, directory: &'d Directory) -> impl Fn(&EntryMeta) -> Result<Option<Reason>> + 'd {
        |m| match self.id == DIRECTORY_DB {
            // Directory entries follow their own rules, applied when it was read.
            true => Ok(directory.refused.iter().find(|(id, _)| *id == m.id).map(|(_, r)| *r)),
            false => directory.judge(m, &self.id),
        }
    }

    /// The documents whose key is here, oldest first. `prefixes` keeps those whose
    /// id is a prefix or starts with one and `_`; none means all.
    // Reads the metadata of the whole database. A large one needs an index.
    pub fn list(&self, prefixes: &[&str]) -> Result<Vec<Listed>> {
        self.list_at(prefixes, self.until)
    }
    /// The documents there were at `at`.
    pub fn doc_ids_at(&self, at: i64) -> Result<Vec<String>> {
        let list = self.list_at(&[], Some(self.right_after(at)))?;
        Ok(list.into_iter().filter(|d| !d.deleted).map(|d| d.id).collect())
    }
    /// How many documents are here that cannot be read, because their key is not, also
    /// deleted ones. No listing shows them, so a device that still waits for its keys
    /// looks like an empty database.
    pub fn unreadable_docs(&self) -> Result<usize> {
        Ok(self.unreadable(&[])?.len())
    }
    /// Which ones, as far as their entries tell.
    pub fn unreadable(&self, prefixes: &[&str]) -> Result<Vec<Unreadable>> {
        Ok(self.walk(prefixes, self.until)?.1)
    }
    fn list_at(&self, prefixes: &[&str], until: Option<Until>) -> Result<Vec<Listed>> {
        Ok(self.walk(prefixes, until)?.0)
    }
    /// The readable ones and the others.
    fn walk(&self, prefixes: &[&str], until: Option<Until>) -> Result<(Vec<Listed>, Vec<Unreadable>)> {
        let mut court = Court::new(self)?;
        let wanted = |id: &str| prefixes.is_empty() || prefixes.iter().any(|p| ids::has_prefix(id, p));
        let (mut out, mut unreadable) = (vec![], vec![]);
        let mut last = String::new();
        // A page at a time: there may be more entries than there is room for.
        loop {
            let docs: Vec<(String, Vec<EntryMeta>)> = {
                let store = self.store();
                let ids = store.doc_ids(&last, 1000)?;
                let Some(id) = ids.last() else { break };
                last.clone_from(id);
                let metas = |id: String| store.doc_metas(&id).map(|m| (id, m));
                ids.into_iter().filter(|id| wanted(id)).map(metas).collect::<Result<_>>()?
            };
            let has = |m: &EntryMeta| is_state(m) && until.is_none_or(|t| t.has(m));
            let docs: Vec<_> = docs.into_iter().map(|(id, l)| (id, l.into_iter().filter(has).collect::<Vec<_>>())).collect();
            let keys = self.ring(docs.iter().flat_map(|(_, l)| l).map(|m| m.decryption_key_id.as_str()))?;
            for (id, entries) in docs {
                let entries = plan::grounded(court.sift(Some(&keys), entries, until.is_none())?.metas);
                let Some(first) = entries.iter().min_by_key(|m| m.created_at) else { continue };
                let created_at = first.created_at;
                if self.can_read(&keys, &entries) {
                    out.push(Listed { id, created_at, deleted: plan::is_deleted(entries.iter().filter(|m| m.is_replay())) });
                } else {
                    let (key_id, author) = (first.decryption_key_id.clone(), first.created_by_public_key.clone());
                    unreadable.push(Unreadable { id, created_at, key_id, author });
                }
            }
        }
        out.sort_by(|a, b| (a.created_at, &a.id).cmp(&(b.created_at, &b.id)));
        Ok((out, unreadable))
    }
    pub fn doc_ids(&self, prefixes: &[&str]) -> Result<Vec<String>> {
        Ok(self.list(prefixes)?.into_iter().filter(|d| !d.deleted).map(|d| d.id).collect())
    }
    pub fn deleted_doc_ids(&self, prefixes: &[&str]) -> Result<Vec<String>> {
        Ok(self.list(prefixes)?.into_iter().filter(|d| d.deleted).map(|d| d.id).collect())
    }

    // ---- creating

    pub fn create_doc(&self, new: NewDoc) -> Result<Document> {
        let seeded = new.id.is_some() && !new.assume_unique_id;
        ensure!(
            !seeded || new.fields().is_empty(),
            "initialValues is not supported together with a custom id; create the document, then change it"
        );
        if let Some(id) = new.id {
            new.check()?;
            let who = new.signer.unwrap_or(&self.tenant.who);
            self.check_writable(who)?;
            if let Some(doc) = self.existing(who, id)? {
                return Ok(doc);
            }
        }
        self.create_docs(&[new]).map(|mut d| d.remove(0))
    }
    /// The document with this id, restored if it was deleted.
    fn existing(&self, who: &Identity, id: &str) -> Result<Option<Document>> {
        if !self.store().has_doc(id)? {
            return Ok(None);
        }
        let mut doc = self.load(id, None)?;
        if doc.deleted {
            self.end(who, &mut doc, "doc_undelete")?;
        }
        Ok(Some(doc))
    }
    /// The new ones as one write. Unlike `create_doc` this takes first fields for
    /// chosen ids; they become a second entry. For a document that exists they are
    /// changed there.
    pub fn create_docs(&self, new: &[NewDoc]) -> Result<Vec<Document>> {
        for n in new {
            n.check()?;
            self.check_writable(n.signer.unwrap_or(&self.tenant.who))?;
        }
        let mut keys = self.ring(new.iter().filter_map(|n| n.group).map(sealed::key_id).collect::<Vec<_>>().iter().map(String::as_str))?;
        // All of it is decided before anything is written.
        let mut sealings = vec![];
        for n in new {
            let id = n.id.map_or_else(|| ids::doc_id(n.id_prefix), str::to_string);
            let (key_id, sealing) = self.sealing(n, &id, n.signer.unwrap_or(&self.tenant.who))?;
            if let Some(s) = &sealing {
                keys.put_sealed(&key_id, vec![s.key.clone()], false);
            }
            sealings.push((id, key_id, sealing));
        }
        let (mut out, mut entries, mut uploads) = (vec![], vec![], vec![]);
        for (n, (id, key_id, sealing)) in new.iter().zip(sealings) {
            let who = n.signer.unwrap_or(&self.tenant.who);
            let (key_id, fields) = (key_id.as_str(), n.fields());
            if let Some(id) = n.id {
                if let Some(mut doc) = self.existing(who, id)? {
                    if !fields.is_empty() {
                        self.change_as(who, &mut doc, &fields)?;
                    }
                    out.push(doc);
                    continue;
                }
            }
            let named = n.values.get("username_hash").and_then(Value::as_str).map(String::from);
            match n.id {
                Some(id) if !n.assume_unique_id => {
                    self.check_fixed_rules(who, "doc_create", id, None)?;
                    let (mut doc, first) = Document::create_named(id, key_id, &keys, who)?;
                    self.check_rules(who, "doc_create", &mut doc, None, true)?;
                    if !fields.is_empty() {
                        self.check_fixed_rules(who, "doc_change", id, Some((&first.meta, named)))?;
                        let before = doc.am.get_heads();
                        let change = doc.write("doc_change", self.by(&keys, who), None, None, |d| crate::edit::set_all(d, &fields))?;
                        self.check_rules(who, "doc_change", &mut doc, Some(&before), true)?;
                        entries.extend([first, change]);
                    } else {
                        entries.push(first);
                    }
                    out.push(doc);
                }
                _ => {
                    let (block, list) = sealing.map(|s| (s.block, s.list)).unzip();
                    let files = (!n.attachments.is_empty()).then(|| self.files(&keys, who, &id, key_id)).transpose()?;
                    let (mut doc, entry) = Document::create_with(&id, key_id, self.by(&keys, who), files.as_ref(), block, |d| {
                        crate::edit::set_all(d, &fields)?;
                        list.map_or(Ok(()), |l| d.set(sealed::READERS, l))?;
                        n.attachments.iter().try_for_each(|f| d.add_attachment(f.name, f.mime_type, f.data).map(|_| ()))
                    })?;
                    self.check_fixed_rules(who, "doc_create", &id, Some((&entry.meta, named)))?;
                    self.check_rules(who, "doc_create", &mut doc, None, true)?;
                    uploads.extend(files);
                    entries.push(entry);
                    out.push(doc);
                }
            }
        }
        self.put(&entries)?;
        out.iter().for_each(|d| self.note_written(d));
        uploads.into_iter().try_for_each(Files::keep)?;
        Ok(out)
    }
    /// Short form of `create_docs`. `id` None makes a new id.
    pub fn create(&self, id: Option<&str>, fields: &[(&str, Value)]) -> Result<Document> {
        self.create_new(&self.tenant.who, id, None, fields)
    }
    pub(crate) fn create_as(&self, who: &Identity, id: Option<&str>, key_id: &str, fields: &[(&str, Value)]) -> Result<Document> {
        self.create_new(who, id, Some(key_id), fields)
    }
    fn create_new(&self, who: &Identity, id: Option<&str>, key_id: Option<&str>, fields: &[(&str, Value)]) -> Result<Document> {
        let values = fields.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
        self.create_docs(&[NewDoc { id, key_id, values, signer: Some(who), ..Default::default() }]).map(|mut d| d.remove(0))
    }

    // ---- changing

    /// One change with everything `f` does to the draft; nothing if it fails. `doc`
    /// is brought up to date first.
    ///
    /// The draft is the only way to change a document, and it ends with `f`. These do
    /// not compile:
    // ts: Attachments › should throw error when addAttachment is called outside changeDoc
    // ts: Attachments › should throw error when addAttachmentStream is called outside changeDoc
    /// ```compile_fail,E0599
    /// # use mindoodb_core::doc::Document;
    /// fn f(doc: &mut Document) { doc.add_attachment("a", "b", &[1u8][..]); }
    /// ```
    // ts: Attachments › should throw error when removeAttachment is called outside changeDoc
    /// ```compile_fail,E0599
    /// # use mindoodb_core::doc::Document;
    /// fn f(doc: &mut Document) { doc.remove_attachment("a"); }
    /// ```
    // ts: Attachments › should throw error when appendToAttachment is called outside changeDoc
    /// ```compile_fail,E0599
    /// # use mindoodb_core::doc::Document;
    /// fn f(doc: &mut Document) { doc.append_to_attachment("a", &[1u8][..]); }
    /// ```
    // ts: Counter › throws when incrementCounter is used outside changeDoc
    /// ```compile_fail,E0599
    /// # use mindoodb_core::doc::Document;
    /// fn f(doc: &mut Document) { doc.increment("count", 1); }
    /// ```
    // ts: Attachments › should throw error when captured doc reference is used after callback completes
    /// ```compile_fail,E0521
    /// # use mindoodb_core::{db::Db, doc::Document};
    /// fn f(db: &Db, doc: &mut Document) {
    ///     let mut kept = None;
    ///     db.edit(doc, |d| { kept = Some(d); Ok(()) }).unwrap();
    /// }
    /// ```
    /// This does:
    /// ```
    /// # use mindoodb_core::{db::Db, doc::Document};
    /// fn f(db: &Db, doc: &mut Document) -> anyhow::Result<()> {
    ///     db.edit(doc, |d| {
    ///         let file = d.add_attachment("a", "b", &[1u8][..])?;
    ///         d.append_to_attachment(&file.attachment_id, &[2u8][..])?;
    ///         d.increment("count", 1)?;
    ///         d.remove_attachment(&file.attachment_id)
    ///     })
    /// }
    /// ```
    pub fn edit(&self, doc: &mut Document, f: impl FnOnce(&mut Draft) -> Result<()>) -> Result<()> {
        self.write_as(&self.tenant.who, doc, None, f)
    }
    /// The same made to the document as it was at `base`, and merged with what came after it.
    pub(crate) fn edit_since(
        &self,
        doc: &mut Document,
        base: Option<&[ChangeHash]>,
        f: impl FnOnce(&mut Draft) -> Result<()>,
    ) -> Result<()> {
        self.write_as(&self.tenant.who, doc, base, f)
    }
    pub fn edit_with(&self, who: &Identity, doc: &mut Document, f: impl FnOnce(&mut Draft) -> Result<()>) -> Result<()> {
        self.write_as(who, doc, None, f)
    }
    /// A patch or several kinds of edits, as one change. With `base_heads` they are
    /// made against that state and merged with what came after it.
    pub fn update(&self, doc: &mut Document, update: impl Into<DocumentUpdate>) -> Result<()> {
        let update = update.into();
        update.check()?;
        self.write_as(&self.tenant.who, doc, update.base()?.as_deref(), |d| d.apply(&update))
    }
    pub fn change(&self, doc: &mut Document, fields: &[(&str, Value)]) -> Result<()> {
        self.change_as(&self.tenant.who, doc, fields)
    }
    pub(crate) fn change_as(&self, who: &Identity, doc: &mut Document, fields: &[(&str, Value)]) -> Result<()> {
        self.edit_as(who, doc, fields, &[])
    }
    pub(crate) fn edit_as(&self, who: &Identity, doc: &mut Document, fields: &[(&str, Value)], remove: &[&str]) -> Result<()> {
        self.write_as(who, doc, None, |d| {
            crate::edit::set_all(d, fields)?;
            remove.iter().try_for_each(|k| d.remove(*k))
        })
    }
    /// Does `f` to every one of the documents, with few writes. `f` gets the position in `ids`; an id that occurs twice is
    /// changed twice.
    ///
    /// Every document gets the same entry as with `edit`. They are written in parts of up to 200 changes or 4 MiB. Of a part
    /// where one fails nothing is written. If it is not the first one, the error is `StoppedInPart`.
    pub fn change_all(&self, ids: &[&str], f: impl FnMut(usize, &mut Draft) -> Result<()>) -> Result<Changed> {
        self.change_all_with(&self.tenant.who, ids, PART_CHANGES, f)
    }
    pub fn change_all_with(
        &self,
        who: &Identity,
        ids: &[&str],
        part: usize,
        f: impl FnMut(usize, &mut Draft) -> Result<()>,
    ) -> Result<Changed> {
        self.in_parts(who, "doc_change", ids, part, |_| Ok(None), f)
    }
    /// `undelete` for many documents, written like in `change_all`. Those that are not deleted count as skipped.
    pub fn undelete_all(&self, ids: &[&str]) -> Result<Changed> {
        self.undelete_all_with(&self.tenant.who, ids, PART_CHANGES)
    }
    pub fn undelete_all_with(&self, who: &Identity, ids: &[&str], part: usize) -> Result<Changed> {
        self.in_parts(who, "doc_undelete", ids, part, |_| Ok(None), |_, d| keep_attachments(d))
    }
    /// `update` for many documents, written like in `change_all`.
    pub fn update_all(&self, updates: &[(&str, DocumentUpdate)]) -> Result<Changed> {
        self.update_all_with(&self.tenant.who, updates)
    }
    pub fn update_all_with(&self, who: &Identity, updates: &[(&str, DocumentUpdate)]) -> Result<Changed> {
        let ids: Vec<&str> = updates.iter().map(|(id, _)| *id).collect();
        let base = |i: usize| updates[i].1.check().and_then(|()| updates[i].1.base());
        self.in_parts(who, "doc_change", &ids, PART_CHANGES, base, |i, d| d.apply(&updates[i].1))
    }
    fn in_parts(
        &self,
        who: &Identity,
        kind: &str,
        ids: &[&str],
        part: usize,
        base: impl Fn(usize) -> Result<Option<Vec<ChangeHash>>>,
        mut f: impl FnMut(usize, &mut Draft) -> Result<()>,
    ) -> Result<Changed> {
        self.check_writable(who)?;
        let (mut done, mut next) = (Touched::default(), 0);
        while next < ids.len() {
            let end = ids.len().min(next.saturating_add(part.max(1)));
            match self.change_part(who, kind, ids, next..end, &base, &mut f) {
                Ok((part, after)) => {
                    done.changed.extend(part.changed);
                    done.skipped.extend(part.skipped);
                    next = after;
                }
                Err(e) if done.changed.is_empty() => return Err(e),
                Err(cause) => return Err(StoppedInPart { done: done.in_order_of(ids), cause }.into()),
            }
        }
        Ok(done.in_order_of(ids))
    }
    /// Returns also where the next part begins: it ends early if it gets too large.
    fn change_part(
        &self,
        who: &Identity,
        kind: &str,
        ids: &[&str],
        range: std::ops::Range<usize>,
        base: impl Fn(usize) -> Result<Option<Vec<ChangeHash>>>,
        mut f: impl FnMut(usize, &mut Draft) -> Result<()>,
    ) -> Result<(Touched, usize)> {
        // For all of them, also those encrypted with the key of their readers.
        let mut key_ids = HashSet::new();
        for id in &ids[range.clone()] {
            key_ids.extend(self.store().doc_metas(id)?.into_iter().map(|m| m.decryption_key_id));
        }
        let keys = self.ring(key_ids.iter().map(String::as_str))?;

        let mut out = Touched::default();
        let mut docs: Vec<Document> = vec![];
        let mut at: HashMap<&str, usize> = HashMap::new();
        // Dropped without `keep`, the files are removed again.
        let mut written: Vec<(usize, Entry, Files)> = vec![];
        let (mut bytes, mut next) = (0, range.start);
        while next < range.end && bytes < PART_BYTES {
            let (i, id) = (next, ids[next]);
            next += 1;
            if !at.contains_key(id) {
                let Some(mut doc) = self.get_for(kind, id)? else {
                    out.skipped.insert(id.into());
                    continue;
                };
                doc.check_heads(&self.store())?;
                self.check_fixed_rules(who, kind, id, None)?;
                at.insert(id, docs.len());
                docs.push(doc);
            } else if kind == "doc_undelete" {
                continue;
            }
            let doc = &mut docs[at[id]];
            let before = doc.am.get_heads();
            let files = self.files(&keys, who, id, doc.key_id())?;
            let entry = doc.write(kind, self.by(&keys, who), base(i)?.as_deref(), Some(&files), |d| f(i, d))?;
            self.check_rules(who, kind, doc, Some(&before), false)?;
            bytes += entry.data.len();
            written.push((at[id], entry, files));
        }

        // Someone else may have deleted one meanwhile, or brought it back.
        let mut gone = HashSet::new();
        for (n, doc) in docs.iter().enumerate() {
            let known = self.store().replay_ids(&doc.id)?.iter().all(|id| doc.knows(id));
            if !known && self.get_for(kind, &doc.id)?.is_none() {
                gone.insert(n);
                out.skipped.insert(doc.id.clone());
            }
        }
        written.retain(|(n, ..)| !gone.contains(n));
        let (mut entries, mut uploads) = (vec![], vec![]);
        for (n, entry, files) in written {
            out.changed.insert(docs[n].id.clone());
            entries.push(entry);
            uploads.push(files);
        }
        self.put(&entries)?;
        uploads.into_iter().try_for_each(Files::keep)?;
        for (_, doc) in docs.iter_mut().enumerate().filter(|(n, _)| !gone.contains(n)) {
            self.note_written(doc);
            self.snapshot_if_due(&keys, who, doc);
        }
        Ok((out, next))
    }
    /// None for what is missing or encrypted with a key that is not on this device, and for what is deleted, or to undelete, is not.
    fn get_for(&self, kind: &str, id: &str) -> Result<Option<Document>> {
        let undelete = kind == "doc_undelete";
        match if undelete { self.load(id, None) } else { self.get(id) } {
            Ok(d) => Ok(Some(d).filter(|d| d.deleted == undelete)),
            Err(e) if e.downcast_ref::<Gone>().is_some() => Ok(None),
            Err(e) => {
                let metas = plan::grounded(self.valid_metas(id)?);
                let unreadable = !metas.is_empty() && !self.can_read(&self.ring_for(&metas)?, &metas);
                if unreadable {
                    Ok(None)
                } else {
                    Err(e)
                }
            }
        }
    }
    fn write_as(
        &self,
        who: &Identity,
        doc: &mut Document,
        base: Option<&[ChangeHash]>,
        f: impl FnOnce(&mut Draft) -> Result<()>,
    ) -> Result<()> {
        self.open_for_writing(who, doc)?;
        self.write(who, doc, "doc_change", base, f)
    }
    pub(crate) fn open_for_writing(&self, who: &Identity, doc: &mut Document) -> Result<()> {
        self.check_writable(who)?;
        self.catch_up(doc)?;
        ensure!(!doc.deleted, Gone::Deleted(doc.id.clone()));
        Ok(())
    }
    pub(crate) fn write(
        &self,
        who: &Identity,
        doc: &mut Document,
        kind: &str,
        base: Option<&[ChangeHash]>,
        f: impl FnOnce(&mut Draft) -> Result<()>,
    ) -> Result<()> {
        let keys = self.ring([doc.key_id()])?;
        self.write_with(&keys, who, doc, kind, base, None, f)
    }
    /// With other readers from here on, and a snapshot with it on request.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn write_with(
        &self,
        keys: &KeyRing,
        who: &Identity,
        doc: &mut Document,
        kind: &str,
        base: Option<&[ChangeHash]>,
        seal: Option<(Block, bool)>,
        f: impl FnOnce(&mut Draft) -> Result<()>,
    ) -> Result<()> {
        doc.check_heads(&self.store())?;
        self.check_fixed_rules(who, kind, &doc.id, None)?;
        let (before, was) = (doc.am.get_heads(), (doc.deleted, doc.last_modified));
        let files = self.files(keys, who, &doc.id, doc.key_id())?;
        doc.next_block = seal.as_ref().map(|(b, _)| serde_json::to_value(b)).transpose()?;
        let mut entries = vec![];
        let done = doc.write(kind, self.by(keys, who), base, Some(&files), f).and_then(|e| {
            entries.push(e);
            self.check_rules(who, kind, doc, Some(&before), false)?;
            if seal.as_ref().is_some_and(|(_, snapshot)| *snapshot) {
                entries.push(doc.take_snapshot(self.by(keys, who))?);
            }
            self.put(&entries)
        });
        doc.next_block = None;
        if let Err(e) = done {
            (doc.deleted, doc.last_modified) = was;
            return doc.back_to(&before).and(Err(e));
        }
        self.note_written(doc);
        files.keep()?;
        if let Some((block, _)) = seal {
            doc.block = Some(block);
        }
        self.snapshot_if_due(keys, who, doc);
        Ok(())
    }
    /// The change is safe; a snapshot only makes reading faster.
    pub(crate) fn snapshot_if_due(&self, keys: &KeyRing, who: &Identity, doc: &mut Document) {
        if doc.needs_snapshot(self.snapshots) {
            let _ = self.snapshot(self.by(keys, who), doc);
        }
    }
    fn snapshot(&self, by: Author, doc: &mut Document) -> Result<()> {
        let e = doc.take_snapshot(by)?;
        let rules = self.tenant.directory()?.rules_for(HEAD);
        // Servers would refuse it again and again.
        if self.id != DIRECTORY_DB && self.tenant.may_write(&rules, &e, &self.id, None)?.allowed {
            self.put(std::slice::from_ref(&e))?;
            doc.has_snapshot(&e.meta);
        }
        Ok(())
    }
    /// Reads the document again if the store has entries it does not know.
    pub fn refresh(&self, doc: &mut Document) -> Result<()> {
        self.catch_up(doc)?;
        if doc.is_awaiting_witness() {
            doc.note_receipts(&self.store().doc_metas(&doc.id)?);
        }
        Ok(())
    }
    /// The same without a look at receipts, before a change.
    fn catch_up(&self, doc: &mut Document) -> Result<()> {
        ensure!(self.store().has_doc(&doc.id)?, Gone::NotFound(doc.id.clone()));
        let ids = self.store().replay_ids(&doc.id)?;
        // Entries are missing for a good reason only where they were discarded with a draft.
        // Anywhere else it is a loss, which the next change reports.
        let discarded = self.draft.is_some() && doc.check_heads(&self.store()).is_err();
        if discarded || !ids.iter().all(|id| doc.knows(id)) {
            *doc = self.load(&doc.id, self.until)?;
        }
        Ok(())
    }

    // ---- deleting

    /// Removes the document with its history and files from this device, also from every
    /// draft. Nothing brings it back but a sync with someone who still has it.
    pub fn purge(&self, doc_id: &str) -> Result<Purged> {
        if self.draft.is_some() {
            return Err(DraftNotAllowed("Purging a document").into());
        }
        ensure!(!self.is_read_only(), "database \"{}\" is opened in time travel read-only mode", self.id);
        let files = self.files_store()?;
        let purged = crate::store::purge(&mut self.store(), &mut files.lock().unwrap(), doc_id)?;
        self.forget_quarantine(doc_id)?;
        self.forget_cached(doc_id)?;
        self.forget_summary(doc_id)?;
        self.forget_text(doc_id)?;
        self.forget_history(doc_id)?;
        self.forget_activity(doc_id)?;
        if !self.ephemeral {
            self.tenant.purge_drafts(&self.id, doc_id)?;
        }
        Ok(purged)
    }

    /// Marks the document as deleted. Its content stays and can be brought back.
    pub fn delete(&self, doc_id: &str) -> Result<()> {
        self.delete_as(&self.tenant.who, doc_id)
    }
    pub fn delete_as(&self, who: &Identity, doc_id: &str) -> Result<()> {
        self.check_writable(who)?;
        // Before it is read: only its owner can read a personal one.
        self.check_fixed_rules(who, "doc_delete", doc_id, None)?;
        let doc = self.load(doc_id, None).ok().filter(|d| !d.deleted);
        let Some(mut doc) = doc else { bail!("Document {doc_id} not found or already deleted") };
        self.end(who, &mut doc, "doc_delete")
    }
    /// As one write. Skips what is missing or already deleted.
    pub fn delete_all(&self, doc_ids: &[&str]) -> Result<()> {
        let who = &self.tenant.who;
        self.check_writable(who)?;
        let mut entries = vec![];
        for id in doc_ids {
            self.check_fixed_rules(who, "doc_delete", id, None)?;
            match self.load(id, None) {
                Ok(mut d) if !d.deleted => {
                    let (keys, before) = (self.ring([d.key_id()])?, d.am.get_heads());
                    entries.push(d.write("doc_delete", self.by(&keys, who), None, None, keep_attachments)?);
                    self.check_rules(who, "doc_delete", &mut d, Some(&before), false)?;
                }
                Err(e) if e.downcast_ref::<Gone>().is_none() => return Err(e),
                _ => {}
            }
        }
        self.put(&entries)
    }
    /// Does nothing for a document that is there.
    pub fn undelete(&self, doc_id: &str) -> Result<()> {
        self.undelete_as(&self.tenant.who, doc_id)
    }
    pub fn undelete_as(&self, who: &Identity, doc_id: &str) -> Result<()> {
        self.check_writable(who)?;
        self.check_fixed_rules(who, "doc_undelete", doc_id, None)?;
        let mut doc = self.load(doc_id, None)?;
        if doc.deleted {
            self.end(who, &mut doc, "doc_undelete")
        } else {
            Ok(())
        }
    }
    pub(crate) fn end(&self, who: &Identity, doc: &mut Document, kind: &str) -> Result<()> {
        self.write(who, doc, kind, None, keep_attachments)
    }

    pub(crate) fn put(&self, entries: &[Entry]) -> Result<()> {
        if self.draft.is_some() && entries.iter().any(|e| e.meta.doc_id == crate::draft::SETUP_DOC) {
            return Err(DraftNotAllowed("Changing the setup document (dbsetup)").into());
        }
        let mut store = self.store();
        store.put(entries)?;
        store.wrote(entries);
        Ok(())
    }
    pub(crate) fn check_writable(&self, who: &Identity) -> Result<()> {
        if self.is_read_only() {
            bail!("database \"{}\" is opened in time travel read-only mode", self.id);
        }
        // Everyone would ignore such an entry, so it must not be stored either.
        let ok = self.id != DIRECTORY_DB || self.tenant.directory()?.is_admin_at(&who.signing_public_pem, HEAD);
        ensure!(
            ok,
            "Admin-only database: only the admin key can modify data. Signing key pair mismatch: the private key belongs to neither the root admin key nor an active delegated admin of this tenant"
        );
        if [DIRECTORY_DB, crate::rights::USER_DIRECTORY_DB, crate::rights::JOIN_REQUESTS_DB].contains(&self.id.as_str()) {
            self.tenant.note_signer(&who.signing_public_pem);
        }
        Ok(())
    }
}

pub(crate) fn none_if_gone(r: Result<Document>) -> Result<Option<Document>> {
    match r {
        Err(e) if matches!(e.downcast_ref(), Some(Gone::NotFound(_))) => Ok(None),
        r => r.map(Some),
    }
}

/// Old documents may lack the list that everyone expects.
pub(crate) fn keep_attachments(d: &mut Draft) -> Result<()> {
    match d.get("_attachments")? {
        Some(Value::Array(_)) => Ok(()),
        _ => d.set("_attachments", json!([])),
    }
}
