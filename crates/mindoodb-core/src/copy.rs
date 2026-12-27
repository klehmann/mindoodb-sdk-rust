//! Copying documents into another database, also of another tenant
//! (reference: `core/copy/`, `docs/document-copy.md`).
//!
//! - *Flatten* writes the current state as a new document.
//! - *Graft* takes the entries over as they are. Their authors stay, so the document id
//!   and its key must stay, too. Needs no key.
//! - *Replay* writes every change again in the name of whoever copies. Each new entry
//!   names the one it came from, with its author's signature (`Origin`).
use crate::crypto::{sha256_hex, unb64, verify_ed25519};
use crate::db::{none_if_gone, Db, NewDoc};
use crate::doc::{is_state, Document, Gone};
use crate::draft::DraftNotAllowed;
use crate::edit::{differences, Draft};
use crate::entry::provenance_source_bytes;
use crate::files::{Attachment, Extraction, Files};
use crate::keys::DEFAULT_KEY;
use crate::tenant::SharedStore;
use crate::time::{TimeBasis, Until};
use crate::trust::{norm, DIRECTORY_DB, HEAD};

use crate::sealed::{Reader, ReaderOptions, READERS};
use crate::{access::Content, clock, ids, path, plan, Entry, EntryMeta, Identity};
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::{self, Read};
use std::sync::atomic::{AtomicBool, Ordering};

/// How many entries are written at once, and how many bytes.
const BATCH: usize = 200;
const BATCH_BYTES: i64 = 4 * 1024 * 1024;
/// Entries whose key only the recipients have.
pub(crate) const SEALED: &str = "$sealed:";

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Target<'a> {
    #[default]
    New,
    /// The id of the source. If it exists in the target, both are merged.
    Same,
    Named(&'a str),
}

/// The defaults make a flat copy under a new id.
#[derive(Clone, Copy, Default)]
pub struct CopyOptions<'a> {
    /// With every change, so that the copy knows its earlier states. Otherwise only
    /// the current one.
    pub history: bool,
    pub target: Target<'a>,
    /// For `Target::New`.
    pub id_prefix: Option<&'a str>,
    /// For a flat copy that keeps its id: the id is random, so nobody else creates the
    /// same document. Saves an entry.
    pub assume_unique_id: bool,
    /// Fails where the entries cannot stay as their authors signed them.
    pub keep_authors: bool,
    /// None: the key of the source, or the default key in another tenant.
    pub key_id: Option<&'a str>,
    /// Only these can read a flat copy, and whoever makes it. The copy of a sealed document has no other
    /// readers than that person if neither this nor `key_id` says something else.
    pub readers: Option<&'a [Reader]>,
    pub reader_options: ReaderOptions<'a>,
    pub without_provenance: bool,
    pub without_attachments: bool,
    /// A flat copy of an earlier state.
    pub at: Option<i64>,
    /// Whose clock `at` means. `Author`: what the devices say they wrote until then, that
    /// moment included, so an author can backdate an entry into the copy. `Trusted`: what a
    /// server had received before then and the access rules accept, like `open_db_by`.
    pub basis: TimeBasis,
    /// Someone else than the target tenant's user.
    pub signer: Option<&'a Identity>,
    pub progress: Option<&'a dyn Fn(&Progress)>,
    /// Stops the copy when it becomes true. Copying again into the same id goes on.
    pub cancel: Option<&'a AtomicBool>,
    /// Entries per write; 0 for the default.
    pub batch: usize,
    /// Does not ask the rules of the target first. Servers still apply them.
    pub skip_rules: bool,
}
impl CopyOptions<'_> {
    fn cancelled(&self) -> bool {
        self.cancel.is_some_and(|c| c.load(Ordering::Relaxed))
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Strategy {
    Flatten,
    Graft,
    Replay,
}

/// Why a copy cannot be made, or cannot keep its authors.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Obstacle {
    DirectoryDatabase,
    SameDocument,
    Flat,
    DifferentTenant,
    DifferentDocId,
    DifferentKey,
}
impl std::fmt::Display for Obstacle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::DirectoryDatabase => "the tenant directory cannot be copied from or to",
            Self::SameDocument => "source and target are the same document; use a new id to duplicate it",
            Self::Flat => "a copy without history has one new change, whose author is whoever copies",
            Self::DifferentTenant => "the target tenant has other keys and does not know the authors, so it cannot preserve them",
            Self::DifferentDocId => "the authors signed the document id, so only a copy with the same id can preserve them",
            Self::DifferentKey => "the authors signed the encrypted content, so only a copy with the same key can preserve them",
        })
    }
}

/// What a copy would do.
#[derive(Clone, Debug, PartialEq)]
pub struct Feasibility {
    pub allowed: bool,
    pub strategy: Strategy,
    /// The target has a document with this id already.
    pub merges: bool,
    pub same_store: bool,
    pub reencrypts: bool,
    /// Why not, or why a replay cannot keep the authors.
    pub obstacles: Vec<Obstacle>,
}
impl Feasibility {
    pub fn keeps_authors(&self) -> bool {
        self.allowed && self.strategy == Strategy::Graft
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Phase {
    #[default]
    Preparing,
    Planning,
    Transferring,
    Processing,
    Complete,
}
#[derive(Clone, Debug, Default)]
pub struct Progress {
    pub phase: Phase,
    /// Written so far.
    pub entries: usize,
    pub bytes: u64,
    /// Looked at so far, and there of the documents known by now.
    pub scanned: usize,
    pub total: usize,
    pub doc_id: String,
    pub docs_done: usize,
    pub docs: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Copied {
    pub source_id: String,
    pub doc_id: String,
    pub strategy: Strategy,
    /// Merged into a document that existed.
    pub merged: bool,
    /// Written now, without what was there already.
    pub entries: usize,
    pub bytes: u64,
    pub attachments: usize,
    /// Files that some state names, but that are not all here or were left out.
    pub missing_files: Vec<String>,
    pub cancelled: bool,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Selector<'a> {
    pub ids: &'a [&'a str],
    /// Documents whose id is a prefix or starts with one and `_`.
    pub prefixes: &'a [&'a str],
}

/// What `copy_docs` did. One document that fails does not stop the others.
#[derive(Clone, Debug, Default)]
pub struct CopiedDocs {
    pub documents: Vec<Copied>,
    /// Document and error.
    pub failed: Vec<(String, String)>,
    pub cancelled: bool,
}
impl CopiedDocs {
    pub fn entries(&self) -> usize {
        self.documents.iter().map(|d| d.entries).sum()
    }
    pub fn bytes(&self) -> u64 {
        self.documents.iter().map(|d| d.bytes).sum()
    }
    pub fn attachments(&self) -> usize {
        self.documents.iter().map(|d| d.attachments).sum()
    }
    /// The documents to erase in the source, for `Tenant::request_purge`. Only after
    /// everything was copied, because that cannot be undone.
    pub fn moved(&self) -> Result<Vec<&str>> {
        ensure!(!self.cancelled, "the copy was cancelled; finish it before erasing the source");
        let failed: Vec<&str> = self.failed.iter().map(|(id, _)| id.as_str()).collect();
        ensure!(failed.is_empty(), "{} document(s) failed to copy: {}", failed.len(), failed.join(", "));
        let lacking: Vec<&str> = self.documents.iter().filter(|d| !d.missing_files.is_empty()).map(|d| d.source_id.as_str()).collect();
        ensure!(lacking.is_empty(), "files of {} document(s) are not in the copy: {}", lacking.len(), lacking.join(", "));
        ensure!(!self.documents.is_empty(), "the copy moved no documents");
        Ok(self.documents.iter().map(|d| d.source_id.as_str()).collect())
    }
}

/// What an entry says about the one it was copied from.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Origin<'a> {
    pub status: OriginStatus,
    /// The original author's signature covers the content of this entry, too.
    pub same_content: bool,
    /// `sourceTenantId`, `sourceDbId` and the signed fields under `source`.
    pub record: &'a Value,
}
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum OriginStatus {
    /// The author it names signed the original entry.
    Verified,
    /// The original has no such signature, because it is too old.
    Unverifiable,
    /// Changed later or made up.
    Invalid,
}

impl EntryMeta {
    /// Where a copied entry came from. None if it is not a copy.
    pub fn origin(&self) -> Option<Origin<'_>> {
        let record = self.provenance.as_ref()?;
        let source = &record["source"];
        let check = |sig: &str| {
            verify_ed25519(source["createdByPublicKey"].as_str()?, &provenance_source_bytes(record).ok()?, &unb64(sig).ok()?).ok()
        };
        let status = match record["sourceMetadataSignature"].as_str() {
            None => OriginStatus::Unverifiable,
            Some(sig) if check(sig) == Some(true) => OriginStatus::Verified,
            Some(_) => OriginStatus::Invalid,
        };
        Some(Origin { status, same_content: source["contentHash"] == self.content_hash.as_str(), record })
    }
    /// The record that a copy of this entry carries.
    pub(crate) fn as_origin(&self, tenant_id: &str, db_id: &str) -> Result<Value> {
        const SIGNED: [&str; 11] = [
            "entryType",
            "id",
            "docId",
            "decryptionKeyId",
            "createdAt",
            "dependencyIds",
            "contentHash",
            "createdByPublicKey",
            "attachmentRefs",
            "provenance",
            "recipients",
        ];
        let mut source = serde_json::to_value(self)?;
        source.as_object_mut().context("no object")?.retain(|k, _| SIGNED.contains(&k.as_str()));
        let mut record = json!({ "sourceTenantId": tenant_id, "sourceDbId": db_id, "source": source });
        if let Some(sig) = &self.metadata_signature {
            record["sourceMetadataSignature"] = json!(sig);
        }
        Ok(record)
    }
    /// A receipt is for one database.
    fn without_receipt(&mut self) {
        (self.received_at, self.received_by_public_key, self.received_date_signature, self.receipt_order) = (None, None, None, None);
        self.extra.remove("receiptScheme");
    }
}

/// How entries become those of another document. Entry ids start with the document id
/// and hold hashes that stay the same, so copying twice leads to the same ids.
pub(crate) struct Rewrite<'a> {
    pub who: &'a Identity,
    pub doc_id: &'a str,
    pub new_id: &'a dyn Fn(&str) -> String,
    pub key_id: &'a str,
    /// The content under the new key, if it changes.
    pub data: Option<(Vec<u8>, usize)>,
    pub created_at: i64,
    pub provenance: Option<Value>,
}
impl Rewrite<'_> {
    pub fn apply(self, mut e: Entry) -> Result<Entry> {
        let m = &mut e.meta;
        if let Some((data, plain)) = self.data {
            (m.content_hash, m.encrypted_size, m.original_size) = (sha256_hex(&data), data.len() as i64, plain as i64);
            e.data = data;
        }
        m.without_receipt();
        m.id = (self.new_id)(&m.id);
        m.dependency_ids.iter_mut().for_each(|d| *d = (self.new_id)(d));
        (m.doc_id, m.decryption_key_id, m.created_at) = (self.doc_id.into(), self.key_id.into(), self.created_at);
        m.created_by_public_key.clone_from(&self.who.signing_public_pem);
        (m.provenance, m.recipients) = (self.provenance, None);
        let known = |k: &str| ["snapshotHeadHashes", "snapshotHeadEntryIds", "attachmentId", "attachmentIds"].contains(&k);
        m.extra = std::mem::take(&mut m.extra).into_iter().filter(|(k, _)| known(k)).collect::<Map<_, _>>();
        if let Some(Value::Array(heads)) = m.extra.get_mut("snapshotHeadEntryIds") {
            heads.iter_mut().for_each(|h| *h = json!((self.new_id)(h.as_str().unwrap_or_default())));
        }
        m.extra.insert("entryVersion".into(), json!(2));
        e.sign(self.who)?;
        Ok(e)
    }
}
/// `<from>_rest` as `<to>_rest`.
pub(crate) fn moved_id(id: &str, from: &str, to: &str) -> String {
    match id.strip_prefix(from).filter(|rest| rest.starts_with('_')) {
        Some(rest) => format!("{to}{rest}"),
        None => id.into(),
    }
}

/// One document on its way.
struct Job<'a> {
    from: &'a Db<'a>,
    to: &'a Db<'a>,
    source_id: &'a str,
    doc_id: String,
    key_id: String,
    source_key: String,
    /// The copy gets readers of its own.
    sealed: bool,
    same_tenant: bool,
    feasible: Feasibility,
    o: &'a CopyOptions<'a>,
    who: &'a Identity,
}

struct Report<'a> {
    now: Progress,
    tell: Option<&'a dyn Fn(&Progress)>,
}
impl Report<'_> {
    fn phase(&mut self, phase: Phase) {
        self.now.phase = phase;
        if let Some(tell) = self.tell {
            tell(&self.now);
        }
    }
}

impl Db<'_> {
    /// What `copy_doc` would do, without writing.
    pub fn can_copy_doc(&self, doc_id: &str, to: &Db, o: &CopyOptions) -> Result<Feasibility> {
        Ok(self.job(doc_id, to, o)?.feasible)
    }
    /// Copies a document with its files. Files that have not arrived here yet are
    /// missing in a copy with history; copying again adds them.
    pub fn copy_doc(&self, doc_id: &str, to: &Db, o: &CopyOptions) -> Result<Copied> {
        self.copy_one(doc_id, to, o, &mut Report { now: Progress { docs: 1, ..Default::default() }, tell: o.progress })
    }
    /// Copies many documents. Choosing them by prefix needs no key.
    pub fn copy_docs(&self, which: &Selector, to: &Db, o: &CopyOptions) -> Result<CopiedDocs> {
        ensure!(!which.ids.is_empty() || !which.prefixes.is_empty(), "copying needs at least one of docIds or idPrefix");
        ensure!(self.id != DIRECTORY_DB && to.id != DIRECTORY_DB, "{}", Obstacle::DirectoryDatabase);
        ensure!(!matches!(o.target, Target::Named(_)), "several documents cannot be copied into one id");
        let mut report = Report { now: Progress::default(), tell: o.progress };
        report.phase(Phase::Preparing);
        let mut ids: BTreeSet<String> = which.ids.iter().map(|s| s.to_string()).collect();
        if !which.prefixes.is_empty() {
            let mut after = String::new();
            loop {
                let page = self.store().doc_ids(&after, 1000)?;
                let Some(last) = page.last() else { break };
                after.clone_from(last);
                ids.extend(page.into_iter().filter(|id| which.prefixes.iter().any(|p| ids::has_prefix(id, p))));
            }
        }
        report.now.docs = ids.len();
        let mut out = CopiedDocs::default();
        for id in ids {
            if o.cancelled() {
                out.cancelled = true;
                break;
            }
            match self.copy_one(&id, to, o, &mut report) {
                Ok(d) => {
                    out.cancelled = d.cancelled;
                    out.documents.push(d);
                    if out.cancelled {
                        break;
                    }
                }
                Err(e) => out.failed.push((id, format!("{e:#}"))),
            }
            report.now.docs_done += 1;
        }
        report.now.doc_id.clear();
        report.phase(Phase::Complete);
        Ok(out)
    }

    fn job<'a>(&'a self, source_id: &'a str, to: &'a Db<'a>, o: &'a CopyOptions<'a>) -> Result<Job<'a>> {
        if self.draft.is_some() && self.draft != to.draft {
            return Err(DraftNotAllowed("Copying into a database outside the draft").into());
        }
        let mut metas = self.store().doc_metas(source_id)?;
        metas.retain(is_state);
        let first = metas.iter().min_by_key(|m| m.created_at);
        let source_key =
            first.with_context(|| format!("Document {source_id} was not found in database {}.", self.id))?.decryption_key_id.clone();
        let doc_id = match o.target {
            Target::New => ids::doc_id(o.id_prefix),
            Target::Same => source_id.into(),
            Target::Named(id) => id.into(),
        };
        let same_tenant = self.tenant.id() == to.tenant.id() && norm(self.tenant.root_admin()) == norm(to.tenant.root_admin());
        let was_sealed = source_key.starts_with(SEALED);
        let keeps_key = same_tenant && (!was_sealed || o.history && o.keep_authors);
        let key_id = o.key_id.unwrap_or(if keeps_key { &source_key } else { DEFAULT_KEY }).to_string();
        let sealed = o.readers.is_some() || was_sealed && !keeps_key && o.key_id.is_none();
        let same_store = std::sync::Arc::ptr_eq(&self.store, &to.store);
        let merges = to.store().has_doc(&doc_id)?;

        let checks = [
            (!same_tenant, Obstacle::DifferentTenant),
            (doc_id != source_id, Obstacle::DifferentDocId),
            (key_id != source_key, Obstacle::DifferentKey),
        ];
        let (allowed, obstacles) = if self.id == DIRECTORY_DB || to.id == DIRECTORY_DB {
            (false, vec![Obstacle::DirectoryDatabase])
        } else if same_store && doc_id == source_id {
            (false, vec![Obstacle::SameDocument])
        } else if !o.history {
            (!o.keep_authors, if o.keep_authors { vec![Obstacle::Flat] } else { vec![] })
        } else {
            let found: Vec<Obstacle> = checks.into_iter().filter(|(there, _)| *there).map(|(_, what)| what).collect();
            (!o.keep_authors || found.is_empty(), found)
        };
        let strategy = match (o.history, o.keep_authors && allowed) {
            (false, _) => Strategy::Flatten,
            (_, true) => Strategy::Graft,
            _ => Strategy::Replay,
        };
        let reencrypts = !same_tenant || key_id != source_key;
        let feasible = Feasibility { allowed, strategy, merges, same_store, reencrypts, obstacles };
        Ok(Job {
            from: self,
            to,
            source_id,
            doc_id,
            key_id,
            source_key,
            sealed,
            same_tenant,
            feasible,
            o,
            who: o.signer.unwrap_or(&to.tenant.who),
        })
    }

    fn copy_one(&self, doc_id: &str, to: &Db, o: &CopyOptions, report: &mut Report) -> Result<Copied> {
        report.now.doc_id = doc_id.into();
        report.phase(Phase::Preparing);
        let job = self.job(doc_id, to, o)?;
        if !job.feasible.allowed {
            let why: Vec<String> = job.feasible.obstacles.iter().map(ToString::to_string).collect();
            bail!("Document copy is not possible with the requested options: {}", why.join("; "));
        }
        // Without that, everyone with the other key would read it.
        ensure!(
            !job.sealed || !o.history,
            "a copy with history has no readers of its own; make a flat copy, or name the key whose holders may read all of it"
        );
        ensure!(!job.sealed || !job.feasible.merges, "a copy with readers of its own cannot become part of a document that exists");
        to.check_writable(job.who)?;
        let before = (report.now.entries, report.now.bytes);
        let mut out = Copied {
            source_id: doc_id.into(),
            doc_id: job.doc_id.clone(),
            strategy: job.feasible.strategy,
            merged: job.feasible.merges,
            entries: 0,
            bytes: 0,
            attachments: 0,
            missing_files: vec![],
            cancelled: o.cancelled(),
        };
        if !out.cancelled {
            let done = if o.history { job.history(report)? } else { job.flatten(report)? };
            out.cancelled = done.is_none();
            (out.attachments, out.missing_files) = done.unwrap_or_default();
        }
        (out.entries, out.bytes) = (report.now.entries - before.0, report.now.bytes - before.1);
        if !out.cancelled {
            report.phase(Phase::Complete);
        }
        Ok(out)
    }
}

impl Db<'_> {
    /// Asks the rules of this database before anything is written: a server would refuse
    /// the entries only afterwards. It names authors that the target may not know.
    pub(crate) fn ask_rules(&self, writes: impl Iterator<Item = (String, String)>, creator: Option<(&str, i64)>) -> Result<()> {
        let mut count: BTreeMap<(String, String), usize> = BTreeMap::new();
        writes.for_each(|w| *count.entry(w).or_default() += 1);
        let directory = self.tenant.directory()?;
        let rules = directory.rules_at(HEAD);
        let mut denied = vec![];
        for ((op, key), n) in count {
            let is_author = creator.is_some_and(|c| directory.is_same_person(c, (&key, HEAD)));
            let d = rules.decide(&op, &self.id, &self.tenant.who(&key, HEAD, is_author)?, Content::Unknown);
            if !d.allowed {
                let short: String = key.lines().filter(|l| !l.starts_with("-----")).collect();
                denied.push(format!("{op} signed by …{} ({n} entries): {}", &short[short.len().saturating_sub(12)..], d.reason));
            }
        }
        ensure!(
            denied.is_empty(),
            "The target database '{}' does not admit every entry this copy would write. {}. Grant the original authors these rights, or copy in your own name.",
            self.id,
            denied.join("; ")
        );
        Ok(())
    }
}

/// How many files were copied, and which ones are not whole.
type Moved = (usize, Vec<String>);
fn file_ids<'a>(chunks: impl Iterator<Item = &'a str>) -> Vec<String> {
    let ids: BTreeSet<&str> = chunks.filter_map(|c| Some(ids::parse_chunk_id(c)?.attachment_id)).collect();
    ids.into_iter().map(String::from).collect()
}

impl Job<'_> {
    fn ask(&self, writes: impl Iterator<Item = (String, String)>, creator: Option<(&str, i64)>) -> Result<()> {
        if self.o.skip_rules {
            Ok(())
        } else {
            self.to.ask_rules(writes, creator)
        }
    }

    // ---- with history

    fn history(&self, report: &mut Report) -> Result<Option<Moved>> {
        report.phase(Phase::Planning);
        let graft = self.feasible.strategy == Strategy::Graft;
        // All there is, also with a view of the past.
        let from = Db { until: None, ..self.from.clone() };
        // Whoever copies vouches for what they sign. A graft leaves that to its readers.
        let metas = match graft {
            true => from.metas(&from.store(), self.source_id)?,
            false => from.valid_metas(self.source_id)?,
        };
        let metas = plan::causal(metas);
        let creator = metas.iter().find(|m| m.entry_type == "doc_create");
        let creator = creator.map(|m| (m.created_by_public_key.as_str(), m.received_at.unwrap_or(m.created_at)));
        let signer = |m: &EntryMeta| if graft { m.created_by_public_key.clone() } else { self.who.signing_public_pem.clone() };
        self.ask(metas.iter().map(|m| (m.entry_type.clone(), signer(m))), creator)?;

        // Files first: a document must not name what is not there.
        let named: Vec<&str> = metas.iter().flat_map(|m| m.attachment_refs.iter().flatten()).map(|r| r.last_chunk_id.as_str()).collect();
        let files = if self.o.without_attachments {
            (0, file_ids(named.iter().copied()))
        } else {
            let Some(files) = self.chunks(&from, &named, report)? else { return Ok(None) };
            files
        };
        report.now.total += metas.len();
        let (keys, new_keys) = (from.ring([self.source_key.as_str()])?, self.to.tenant.ring());
        let new_id = |id: &str| moved_id(id, self.source_id, &self.doc_id);
        // The last one is dated now and the others before it, so their order stays.
        let start = clock::now() - (metas.len() as i64 - 1);
        let done = self.transfer(&from.store, &self.to.store, &metas, &new_id, report, |i, e| {
            let data = match self.feasible.reencrypts {
                true => {
                    let plain = keys.decrypt(&e.meta.decryption_key_id, &e.data)?;
                    Some((new_keys.encrypt(&self.key_id, &plain)?, plain.len()))
                }
                false => None,
            };
            let provenance = (!self.o.without_provenance).then(|| e.meta.as_origin(from.tenant.id(), &from.id)).transpose()?;
            let (doc_id, created_at) = (self.doc_id.as_str(), start + i as i64);
            Rewrite { who: self.who, doc_id, new_id: &new_id, key_id: &self.key_id, data, created_at, provenance }.apply(e)
        })?;
        if !done {
            return Ok(None);
        }
        report.phase(Phase::Processing);
        if self.feasible.same_store && !self.o.without_attachments {
            self.point_to_own_chunks()?;
        }
        Ok(Some(files))
    }

    /// False if it was cancelled. Skips what the target has.
    fn transfer(
        &self,
        from: &SharedStore,
        to: &SharedStore,
        metas: &[EntryMeta],
        new_id: &dyn Fn(&str) -> String,
        report: &mut Report,
        rewrite: impl Fn(usize, Entry) -> Result<Entry>,
    ) -> Result<bool> {
        let graft = self.feasible.strategy == Strategy::Graft;
        let max = if self.o.batch == 0 { BATCH } else { self.o.batch };
        let new_ids: Vec<String> = metas.iter().map(|m| new_id(&m.id)).collect();
        let there: HashSet<String> = to.lock().unwrap().present(&new_ids)?;
        let mut next = 0;
        while next < metas.len() {
            if self.o.cancelled() {
                return Ok(false);
            }
            let (first, mut bytes) = (next, 0);
            while next < metas.len() && next - first < max && (next == first || bytes + metas[next].encrypted_size <= BATCH_BYTES) {
                bytes += metas[next].encrypted_size;
                next += 1;
            }
            let mut batch = vec![];
            for i in (first..next).filter(|i| !there.contains(&new_ids[*i])) {
                // It may have been erased meanwhile.
                let Some(mut e) = from.lock().unwrap().get(std::slice::from_ref(&metas[i].id))?.pop() else { continue };
                if graft {
                    e.meta.without_receipt();
                } else {
                    e.verify()?;
                    e = rewrite(i, e)?;
                }
                batch.push(e);
            }
            to.lock().unwrap().put(&batch)?;
            report.now.scanned += next - first;
            report.now.entries += batch.len();
            report.now.bytes += batch.iter().map(|e| e.data.len() as u64).sum::<u64>();
            report.phase(Phase::Transferring);
        }
        Ok(true)
    }

    /// None if it was cancelled.
    ///
    /// Documents name chunks by their ids, so these stay the same in another database.
    /// Within one they must differ, or they would replace those of the source.
    fn chunks(&self, from: &Db, named: &[&str], report: &mut Report) -> Result<Option<Moved>> {
        let (source, target) = (from.files_store()?, self.to.files_store()?);
        let (mut metas, mut lost) = (vec![], vec![]);
        {
            let store = source.lock().unwrap();
            metas.extend(store.doc_metas(self.source_id)?.into_iter().filter(|m| m.entry_type == "attachment_chunk"));
            // A copy within a database also names chunks of the document it came from.
            let mut seen: HashSet<String> = metas.iter().map(|m| m.id.clone()).collect();
            let mut open: Vec<String> = named.iter().map(|s| s.to_string()).collect();
            open.extend(metas.iter().flat_map(|m| m.dependency_ids.clone()));
            while let Some(id) = open.pop() {
                if id.is_empty() || !seen.insert(id.clone()) {
                    continue;
                }
                match store.get_meta(&id)?.filter(|m| m.entry_type == "attachment_chunk") {
                    Some(m) => {
                        open.extend(m.dependency_ids.clone());
                        metas.push(m);
                    }
                    None => lost.push(id),
                }
            }
        }
        if self.feasible.strategy != Strategy::Graft {
            let directory = from.tenant.directory()?;
            let mut good = vec![];
            for m in metas {
                match directory.judge(&m, &from.id)? {
                    None => good.push(m),
                    Some(_) => lost.push(m.id),
                }
            }
            metas = good;
        }
        let metas = plan::causal(metas);
        report.now.total += metas.len();
        let new_id = |id: &str| if self.feasible.same_store { self.own_chunk(id) } else { id.to_string() };
        let new_ids: Vec<String> = metas.iter().map(|m| new_id(&m.id)).collect();
        let (new, lost) = {
            let target = target.lock().unwrap();
            (target.missing(&new_ids)?, target.missing(&lost)?)
        };
        let files = (file_ids(new.iter().map(String::as_str)).len(), file_ids(lost.iter().map(String::as_str)));

        let (keys, new_keys, now) = (from.tenant.ring(), self.to.tenant.ring(), clock::now());
        let done = self.transfer(&source, &target, &metas, &new_id, report, |_, e| {
            // A file can have a key of its own, for fewer people than the document.
            let old = e.meta.decryption_key_id.clone();
            let key_id = if self.same_tenant && old != self.source_key { &old } else { &self.key_id };
            let data = match self.same_tenant && *key_id == old {
                true => None,
                false => {
                    let plain = keys.decrypt_file(&old, &e.data)?;
                    Some((new_keys.encrypt_file(key_id, &plain)?, plain.len()))
                }
            };
            Rewrite { who: self.who, doc_id: &self.doc_id, new_id: &new_id, key_id, data, created_at: now, provenance: None }.apply(e)
        })?;
        Ok(done.then_some(files))
    }
    /// The id of a chunk under the new document. Its old one need not start with the
    /// source's, if that is a copy itself.
    fn own_chunk(&self, id: &str) -> String {
        ids::parse_chunk_id(id).map_or_else(|| id.into(), |c| ids::chunk_id(&self.doc_id, c.attachment_id, c.chunk))
    }
    /// The changes still name the chunks of the source. One more change corrects the
    /// current state; earlier ones go on reading those of the source.
    fn point_to_own_chunks(&self) -> Result<()> {
        // A deleted document needs no files.
        let Some(mut doc) = self.to.find(&self.doc_id)? else { return Ok(()) };
        let store = self.to.files_store()?;
        let mut moves = vec![];
        for (i, a) in doc.attachments()?.into_iter().enumerate() {
            let own = self.own_chunk(&a.last_chunk_id);
            if own != a.last_chunk_id && store.lock().unwrap().get_meta(&own)?.is_some() {
                moves.push((i, own));
            }
        }
        if moves.is_empty() {
            return Ok(());
        }
        self.to.edit_with(self.who, &mut doc, |d| {
            moves.iter().try_for_each(|(i, id)| d.set(path!["_attachments", *i, "lastChunkId"], id.as_str()))
        })
    }

    // ---- the current state

    fn flatten(&self, report: &mut Report) -> Result<Option<Moved>> {
        report.phase(Phase::Planning);
        let source = match self.o.at {
            Some(at) => {
                let doc = match self.o.basis {
                    TimeBasis::Author => self.from.get_at(self.source_id, at)?.filter(|d| !d.deleted),
                    TimeBasis::Trusted => {
                        let until = Until { before: at, basis: TimeBasis::Trusted };
                        let doc = none_if_gone(self.from.load(self.source_id, Some(until)))?;
                        ensure!(doc.as_ref().is_none_or(|d| !d.deleted), Gone::Deleted(self.source_id.into()));
                        doc
                    }
                };
                doc.with_context(|| format!("Document {} did not exist at timestamp {at}", self.source_id))?
            }
            None => self.from.get(self.source_id)?,
        };
        // An id that several devices may create starts with the same change everywhere,
        // which cannot hold anything else.
        let shared = self.o.target != Target::New && !self.o.assume_unique_id;
        let create = if self.feasible.merges { None } else { Some("doc_create") };
        let change = (self.feasible.merges || shared).then_some("doc_change");
        let me = &self.who.signing_public_pem;
        self.ask(create.into_iter().chain(change).map(|op| (op.to_string(), me.clone())), Some((me, HEAD)))?;

        let files = if self.o.without_attachments { vec![] } else { source.attachments()? };
        let before = self.written()?;
        report.phase(Phase::Transferring);
        let fill = |d: &mut Draft, key: &str| self.fill(d, &source, &files, key);
        let done = if self.o.target == Target::New {
            self.create(&fill)
        } else {
            let id = self.doc_id.as_str();
            let new = NewDoc { id: Some(id), assume_unique_id: self.o.assume_unique_id, ..self.new_doc() };
            new.check().context("a flat copy cannot keep this id; copy with history, or name another one")?;
            match self.feasible.merges || shared {
                true => self.to.create_doc(new).and_then(|mut doc| self.to.edit_with(self.who, &mut doc, |d| fill(d, &self.key_id))),
                false => self.create(&fill),
            }
        };
        if self.o.cancelled() && done.is_err() {
            return Ok(None);
        }
        done?;
        let new = self.written()?.into_iter().filter(|(id, _)| !before.contains_key(id));
        for (_, bytes) in new {
            report.now.entries += 1;
            report.now.bytes += bytes;
        }
        let left: Vec<String> = match self.o.without_attachments {
            true => source.attachments()?.into_iter().map(|a| a.attachment_id).collect(),
            false => vec![],
        };
        Ok(Some((files.len(), left)))
    }
    /// Everything in one entry.
    fn create(&self, fill: &dyn Fn(&mut Draft, &str) -> Result<()>) -> Result<()> {
        let mut keys = self.to.tenant.ring();
        let (key_id, sealing) = self.to.sealing(&self.new_doc(), &self.doc_id, self.who)?;
        if let Some(s) = &sealing {
            keys.put_sealed(&key_id, vec![s.key.clone()], false);
        }
        let (block, list) = sealing.map(|s| (s.block, s.list)).unzip();
        let files = self.to.files(&keys, self.who, &self.doc_id, &key_id)?;
        let (mut doc, entry) = Document::create_with(&self.doc_id, &key_id, self.to.by(&keys, self.who), Some(&files), block, |d| {
            fill(d, &key_id)?;
            list.map_or(Ok(()), |l| d.set(READERS, l))
        })?;
        self.to.check_rules(self.who, "doc_create", &mut doc, None, true)?;
        self.to.store().put(&[entry])?;
        Files::keep(files)
    }
    fn new_doc(&self) -> NewDoc<'_> {
        let (sealed, o) = (self.sealed, &self.o.reader_options);
        NewDoc {
            key_id: (!sealed).then_some(&self.key_id),
            readers: sealed.then(|| self.o.readers.unwrap_or_default().to_vec()),
            without_me: o.without_me,
            strict: o.strict,
            signer: Some(self.who),
            ..Default::default()
        }
    }
    fn fill(&self, d: &mut Draft, source: &Document, files: &[Attachment], key_id: &str) -> Result<()> {
        // Texts stay texts, with their formatting. Fields that only the target has stay.
        let (set, _) = differences(&source.am, d.am)?;
        d.take_fields(&source.am, &set, &[])?;
        if !self.o.without_provenance {
            let mut from = json!({
                "copiedAt": clock::now(),
                "sourceTenantId": self.from.tenant.id(),
                "sourceDbId": self.from.id,
                "sourceDocId": self.source_id,
                "copiedByPublicKey": self.who.signing_public_pem,
            });
            if let Some(at) = self.o.at {
                from["sourceAtTimestamp"] = json!(at);
                from["sourceTimeBasis"] = json!(self.o.basis);
            }
            d.set("_provenance", from)?;
        }
        for f in files {
            let data =
                Pieces { from: self.from.stream_attachment(source, &f.attachment_id, 0)?, rest: vec![], at: 0, cancel: self.o.cancel };
            let own_key = self.same_tenant && f.decryption_key_id != self.source_key;
            let key = if own_key { &f.decryption_key_id } else { key_id };
            let new = d.add_attachment_with_key(&f.file_name, &f.mime_type, data, Some(key))?;
            if f.extracted_text.is_some() || f.extraction_status.is_some() {
                let (text, status, engine, at) =
                    (f.extracted_text.clone(), f.extraction_status, f.extraction_engine.clone(), f.extracted_at);
                d.set_extracted_text(&new.attachment_id, Extraction { text, status, engine, at })?;
            }
        }
        Ok(())
    }
    /// The entries the target has of the document, with their sizes.
    fn written(&self) -> Result<BTreeMap<String, u64>> {
        let docs = self.to.store().doc_metas(&self.doc_id)?;
        let files = self.to.files_store()?.lock().unwrap().doc_metas(&self.doc_id)?;
        Ok(docs.into_iter().chain(files).map(|m| (m.id, m.encrypted_size as u64)).collect())
    }
}

struct Pieces<'a> {
    from: crate::files::AttachmentReader,
    rest: Vec<u8>,
    at: usize,
    cancel: Option<&'a AtomicBool>,
}
impl Read for Pieces<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.at == self.rest.len() {
            if self.cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return Err(io::Error::other("the copy was cancelled"));
            }
            match self.from.next() {
                None => return Ok(0),
                Some(piece) => (self.rest, self.at) = (piece.map_err(io::Error::other)?, 0),
            }
        }
        let n = out.len().min(self.rest.len() - self.at);
        out[..n].copy_from_slice(&self.rest[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}
