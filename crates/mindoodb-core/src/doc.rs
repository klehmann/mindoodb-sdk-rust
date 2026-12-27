//! Documents as Automerge changes in encrypted, signed entries.
use crate::contents::Contents;
use crate::crypto::{sha256_hex, unb64, Identity, KeyRing};
use crate::edit::{self, At, DocumentUpdate, Draft, FieldType, Move, Path, RichSpan};
use crate::entry::{AttachmentRef, Entry, EntryMeta};
use crate::files::{self, Files};
use crate::ids;
use crate::load::{self, Load, Steps};
use crate::sealed::{self, Block};
use crate::trust::{Reason, Trust};
use crate::value::{self, As};
use crate::{clock, plan, Store};
use anyhow::{anyhow, ensure, Result};
use automerge::transaction::{CommitOptions, Transactable};
use automerge::{AutoCommit, Change, ChangeHash, ObjType, ROOT};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

/// Creates the empty list `_attachments`. Must never change: the entry id of
/// every document with a chosen id depends on it.
const FIRST_CHANGE: &str = "hW9Kg7Ve+0UBLwAIAAAAAAAAAMABAQAAAAUVDjQBQgJWAnACfwxfYXR0YWNobWVudHMBfwJ/AH8A";

/// Why there is no document to work with. Find out with `Error::downcast_ref`.
#[derive(Clone, Debug, PartialEq)]
pub enum Gone {
    Deleted(String),
    /// Not there, or nothing in it counts.
    NotFound(String),
}
impl std::error::Error for Gone {}
impl std::fmt::Display for Gone {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Gone::Deleted(id) => write!(f, "document {id} is deleted"),
            Gone::NotFound(id) => write!(f, "document {id} not found or without trusted entries"),
        }
    }
}

#[derive(Clone)]
pub struct Document {
    pub id: String,
    pub deleted: bool,
    pub am: AutoCommit,
    /// Entries that were left out, with the reason.
    pub refused: Vec<(String, Reason)>,
    /// When its first entry was written, or the oldest snapshot if that one is gone.
    pub created_at: i64,
    /// When its newest entry was written.
    pub last_modified: i64,
    /// The snapshot this copy was read from.
    pub snapshot: Option<String>,
    key_id: String,
    /// Automerge hash -> entry id, needed for `dependencyIds`.
    entry_ids: HashMap<String, String>,
    /// The entries of the store this copy takes into account, one way or another.
    seen: HashSet<String>,
    /// The newest snapshot's time, and how many entries came after it.
    snapshot_at: Option<i64>,
    since_snapshot: usize,
    /// Whether one of its entries is from a client that expects receipts, and whether
    /// one has none yet.
    versioned: bool,
    unwitnessed: bool,
    /// Who can read it, if it is sealed; see `sealed.rs`.
    pub(crate) block: Option<Block>,
    /// For the next entry.
    pub(crate) next_block: Option<Value>,
    /// What reading it took.
    load: Load,
}

/// What a document that was read before stands for, see `cache/docs.rs`.
#[derive(Clone, Default)]
pub(crate) struct Known {
    /// All entries that count, snapshots included.
    pub used: HashSet<String>,
    pub refused: Vec<String>,
    pub snapshot: Option<String>,
    pub is_strict: bool,
}
impl Known {
    fn new(metas: &[EntryMeta], refused: &[(String, Reason)], snapshot: Option<&String>, is_strict: bool) -> Self {
        let mut refused: Vec<String> = refused.iter().map(|(id, _)| id.clone()).collect();
        refused.sort();
        Self { used: metas.iter().map(|m| m.id.clone()).collect(), refused, snapshot: snapshot.cloned(), is_strict }
    }
}

/// Who writes a change, with which keys.
#[derive(Clone, Copy)]
pub(crate) struct Author<'a> {
    pub keys: &'a KeyRing,
    pub who: &'a Identity,
    /// Message of the change; see `attribution.rs`.
    pub message: Option<&'a str>,
}

fn is_versioned(m: &EntryMeta) -> bool {
    m.extra.get("entryVersion").is_some_and(|v| !v.is_null())
}

impl Document {
    /// Replays the entries that `trust` accepts. `None` replays everything and is
    /// meant for tools; applications always pass the directory.
    pub fn load(store: &Store, keys: &KeyRing, doc_id: &str, trust: Option<Trust>) -> Result<Self> {
        Self::load_judged(store, keys, doc_id, |m| trust.map_or(Ok(None), |t| t.directory.judge(m, t.db_id)))
    }

    /// Replays what `judge` has no objection to.
    pub fn load_judged(store: &Store, keys: &KeyRing, doc_id: &str, judge: impl Fn(&EntryMeta) -> Result<Option<Reason>>) -> Result<Self> {
        let mut metas = store.doc_metas(doc_id)?;
        metas.retain(is_state);
        Self::load_from(store, keys, doc_id, Sifted::new(metas, judge)?)
    }

    /// The state that these entries of the document make up.
    pub(crate) fn load_from(store: &dyn Contents, keys: &dyn Opens, doc_id: &str, sifted: Sifted) -> Result<Self> {
        Self::load_known(store, keys, doc_id, sifted).map(|(doc, _)| doc)
    }
    pub(crate) fn load_known(store: &dyn Contents, keys: &dyn Opens, doc_id: &str, sifted: Sifted) -> Result<(Self, Known)> {
        let Sifted { mut metas, mut refused, seen, strict } = sifted;
        let (am, snapshot, load) = loop {
            let mut load = Load::default();
            metas = plan::grounded(metas);
            ensure!(!metas.is_empty(), Gone::NotFound(doc_id.into()));
            let mut plan = plan::plan(doc_id, &metas);
            let (mut am, snapshot) = match plan.snapshot.take() {
                Some(id) => match from_snapshot(store, keys, &id, &metas, &plan.apply, strict, &mut load)? {
                    Some(am) => (am, metas.iter().find(|m| m.id == id).cloned()),
                    // Then without it. What only it could vouch for is out, too.
                    None => {
                        metas.retain(|m| m.id != id);
                        continue;
                    }
                },
                None => (AutoCommit::new(), None),
            };
            let (mut steps, mut forged) = (Steps::new(&mut am, load), HashSet::new());
            store.each(&plan.apply, &mut |e, is_genuine| {
                if !is_genuine {
                    forged.insert(e.meta.id.clone());
                }
                // Once one is out, the rest is only looked at to find all of them.
                if forged.is_empty() {
                    steps.add(doc_id, &keys.open(&e.meta.decryption_key_id, &e.data)?)?;
                }
                Ok(())
            })?;
            if forged.is_empty() {
                let load = steps.load.clone();
                steps.finish()?;
                break (am, snapshot, load);
            }
            metas.retain(|m| !forged.contains(&m.id));
            refused.extend(forged.into_iter().map(|id| (id, Reason::InvalidSignature)));
        };
        let known = Known::new(&metas, &refused, snapshot.as_ref().map(|s| &s.id), strict);
        Ok((Self::assemble(doc_id, am, load, &metas, snapshot.as_ref(), refused, seen), known))
    }
    /// All but the content comes from the entries that count.
    pub(crate) fn assemble(
        doc_id: &str,
        am: AutoCommit,
        load: Load,
        metas: &[EntryMeta],
        snapshot: Option<&EntryMeta>,
        refused: Vec<(String, Reason)>,
        seen: HashSet<String>,
    ) -> Self {
        let block = sealed::newest_block(metas);
        let replay = || metas.iter().filter(|m| m.is_replay());
        let hash = |m: &EntryMeta| m.id.rsplit_once('_').map(|(_, h)| (h.to_string(), m.id.clone()));
        let mut entry_ids: HashMap<String, String> = replay().filter_map(hash).collect();
        // Entries the snapshot stands for may be gone. Then it is what later ones build on.
        if let Some(s) = snapshot {
            for h in snapshot_heads(s) {
                entry_ids.entry(h).or_insert_with(|| s.id.clone());
            }
        }
        let snapshot_at = metas.iter().filter(|m| !m.is_replay()).map(|m| m.created_at).max();
        Self {
            id: doc_id.into(),
            deleted: plan::is_deleted(replay()),
            am,
            refused,
            created_at: metas.iter().map(|m| m.created_at).min().unwrap_or(0),
            last_modified: replay().map(|m| m.created_at).max().or(snapshot_at).unwrap_or(0),
            snapshot: snapshot.map(|s| s.id.clone()),
            key_id: replay().next_back().or(metas.last()).map(|m| m.decryption_key_id.clone()).unwrap_or_default(),
            entry_ids,
            seen,
            since_snapshot: replay().filter(|m| snapshot_at.is_none_or(|t| m.created_at > t)).count(),
            snapshot_at,
            versioned: metas.iter().any(is_versioned),
            unwitnessed: metas.iter().any(EntryMeta::is_provisional),
            block,
            next_block: None,
            load,
        }
    }

    // ---- read before

    /// Another one like this. Both can be changed.
    pub(crate) fn twin(&mut self) -> Self {
        // As another author: two changes with the same author and number would not go together.
        let am = self.am.fork();
        let own = std::mem::take(&mut self.am);
        let twin = Self { am, ..self.clone() };
        self.am = own;
        twin
    }
    /// About so many bytes, as in `load.rs`.
    pub(crate) fn memory(&self) -> u64 {
        self.load.ops() * load::SNAPSHOT_OP + 1000
    }
    /// Only the content, for `catch_up`.
    pub(crate) fn from_saved(doc_id: &str, saved: &[u8]) -> Result<Self> {
        let mut doc = Self::empty(doc_id, "", 0);
        doc.load.snapshot(saved);
        doc.load.check(doc_id)?;
        doc.am = AutoCommit::load(saved)?;
        Ok(doc)
    }
    /// What `save_after` returned.
    pub(crate) fn add_saved(&mut self, changes: &[u8]) -> Result<()> {
        self.am.load_incremental(changes)?;
        Ok(())
    }
    /// Applies what is new. None if entries it stands for do not count any more, or if
    /// for another reason it has to be read again from the beginning.
    pub(crate) fn catch_up(mut self, store: &dyn Contents, keys: &KeyRing, sifted: &Sifted, known: Known) -> Result<Option<(Self, Known)>> {
        let metas = plan::grounded(sifted.metas.clone());
        let now = Known::new(&metas, &sifted.refused, known.snapshot.as_ref(), sifted.strict);
        let can_read = metas.iter().all(|m| keys.has(&m.decryption_key_id));
        if metas.is_empty() || !can_read || !known.used.is_subset(&now.used) || known.refused != now.refused {
            return Ok(None);
        }
        if now.is_strict && !known.is_strict {
            return Ok(None);
        }
        // A new snapshot may stand for entries that never got here.
        let covers_more = |m: &EntryMeta| plan::roots(m).iter().any(|r| !now.used.contains(*r));
        if metas.iter().any(|m| !m.is_replay() && !known.used.contains(&m.id) && covers_more(m)) {
            return Ok(None);
        }
        let replay: Vec<EntryMeta> = metas.iter().filter(|m| m.is_replay()).cloned().collect();
        let mut new = plan::plan(&self.id, &replay).apply;
        new.retain(|id| !known.used.contains(id));
        self.load.check(&self.id)?;
        let (id, mut is_genuine) = (self.id.clone(), true);
        let mut steps = Steps::new(&mut self.am, self.load.clone());
        store.each(&new, &mut |e, genuine| {
            is_genuine &= genuine;
            if is_genuine {
                steps.add(&id, &keys.decrypt(&e.meta.decryption_key_id, &e.data)?)?;
            }
            Ok(())
        })?;
        if !is_genuine {
            return Ok(None);
        }
        let load = steps.load.clone();
        steps.finish()?;
        let snapshot = metas.iter().find(|m| Some(&m.id) == now.snapshot.as_ref());
        Ok(Some((Self::assemble(&id, self.am, load, &metas, snapshot, sifted.refused.clone(), sifted.seen.clone()), now)))
    }
    /// Nothing in it yet.
    pub(crate) fn empty(id: &str, key_id: &str, created_at: i64) -> Self {
        Self {
            id: id.into(),
            deleted: false,
            am: AutoCommit::new(),
            refused: vec![],
            created_at,
            last_modified: 0,
            snapshot: None,
            key_id: key_id.into(),
            entry_ids: HashMap::new(),
            seen: HashSet::new(),
            snapshot_at: None,
            since_snapshot: 0,
            versioned: false,
            unwitnessed: false,
            block: None,
            next_block: None,
            load: Load::default(),
        }
    }

    /// A first state from the entries that are there, one change after the other; see
    /// `history.rs`. False if the change made no difference.
    pub(crate) fn step(&mut self, m: &EntryMeta, change: &[u8]) -> Result<bool> {
        let before = self.am.get_heads();
        self.am.load_incremental(change)?;
        if let Some((_, h)) = m.id.rsplit_once('_') {
            self.entry_ids.insert(h.into(), m.id.clone());
        }
        self.seen.insert(m.id.clone());
        self.versioned |= is_versioned(m);
        self.unwitnessed |= m.is_provisional();
        self.last_modified = m.created_at;
        Ok(before != self.am.get_heads())
    }

    pub fn to_json(&self) -> Result<Value> {
        value::read(&self.am, &ROOT, ObjType::Map, As::Plain)
    }
    /// What `to_json` gave when these entries were the newest. None if one is not in it.
    pub(crate) fn json_at(&mut self, entries: &[String]) -> Result<Option<Value>> {
        let hash = |id: &String| id.rsplit_once('_')?.1.parse::<ChangeHash>().ok();
        let Some(heads) = entries.iter().map(hash).collect::<Option<Vec<_>>>() else { return Ok(None) };
        let missing = self.am.get_missing_deps(&heads);
        if heads.iter().any(|h| missing.contains(h)) {
            return Ok(None);
        }
        self.am.isolate(&heads);
        let then = self.to_json();
        self.am.integrate();
        then.map(Some)
    }
    pub fn get(&self, path: impl Into<Path>) -> Result<Option<Value>> {
        edit::get(&self.am, &path.into())
    }
    pub fn field_type(&self, path: impl Into<Path>) -> Result<Option<FieldType>> {
        edit::field_type(&self.am, &ROOT, &path.into())
    }
    /// A text with its formatting.
    pub fn spans(&self, path: impl Into<Path>) -> Result<Vec<RichSpan>> {
        edit::spans(&self.am, &path.into())
    }
    /// Whether no server has received a part of it yet, as of when it was read. Entries
    /// from before receipts never get one and do not count.
    pub fn is_awaiting_witness(&self) -> bool {
        self.unwitnessed
    }
    /// Whether a server has received all of it. No for documents from before receipts.
    pub fn is_witnessed(&self) -> bool {
        self.versioned && !self.unwitnessed
    }
    pub fn key_id(&self) -> &str {
        &self.key_id
    }
    /// The state the document is in, to base later edits on.
    pub fn heads(&mut self) -> Vec<String> {
        self.am.get_heads().iter().map(ToString::to_string).collect()
    }
    /// Marks that stay at their character while the text around it changes, on every
    /// device. `heads` reads the text as it was then.
    pub fn cursors(&self, path: impl Into<Path>, at: &[At], to: Move, heads: Option<&[String]>) -> Result<Vec<String>> {
        edit::cursors(&self.am, &path.into(), at, to, heads.map(edit::heads).transpose()?.as_deref())
    }
    /// Where the marks are now, or were at `heads`.
    pub fn resolve_cursors(&self, path: impl Into<Path>, cursors: &[String], heads: Option<&[String]>) -> Result<Vec<usize>> {
        edit::resolve_cursors(&self.am, &path.into(), cursors, heads.map(edit::heads).transpose()?.as_deref())
    }
    pub(crate) fn note_receipts(&mut self, metas: &[EntryMeta]) {
        self.unwitnessed =
            metas.iter().any(|m| self.seen.contains(&m.id) && !self.refused.iter().any(|(id, _)| *id == m.id) && m.is_provisional());
    }
    pub(crate) fn knows(&self, entry_id: &str) -> bool {
        self.seen.contains(entry_id)
    }
    /// Entries this state builds on that `store` has lost. Nothing may be written then.
    pub(crate) fn check_heads(&mut self, store: &Store) -> Result<()> {
        let heads = self.am.get_heads();
        let ids: Vec<String> = heads.iter().filter_map(|h| self.entry_ids.get(&h.to_string()).cloned()).collect();
        let missing = store.missing(&ids)?;
        ensure!(
            ids.len() == heads.len() && missing.is_empty(),
            "Could not resolve automerge dependency hashes of document {}: missing {missing:?}",
            self.id
        );
        Ok(())
    }

    /// New document; returns it with its `doc_create` entry (not stored yet).
    pub fn create(keys: &KeyRing, who: &Identity, fields: &[(&str, Value)]) -> Result<(Self, Entry)> {
        Self::create_as(&ids::doc_id(None), "default", keys, who, fields)
    }

    pub fn create_as(id: &str, key_id: &str, keys: &KeyRing, who: &Identity, fields: &[(&str, Value)]) -> Result<(Self, Entry)> {
        Self::create_with(id, key_id, Author { keys, who, message: None }, None, None, |d| edit::set_all(d, fields))
    }
    pub(crate) fn create_with(
        id: &str,
        key_id: &str,
        by: Author,
        files: Option<&Files>,
        block: Option<Value>,
        f: impl FnOnce(&mut Draft) -> Result<()>,
    ) -> Result<(Self, Entry)> {
        let mut d = Self::empty(id, key_id, clock::now());
        d.next_block = block;
        let e = d.write("doc_create", by, None, files, |d| {
            d.set("_attachments", Value::Array(vec![]))?;
            f(d)
        })?;
        d.block = Block::of(&e.meta);
        // As whoever reads it finds it: the clock went on meanwhile.
        d.created_at = e.meta.created_at;
        Ok((d, e))
    }

    /// New document under an id of the caller's choice. Its first change is the
    /// same everywhere, so two devices that create it apart end up with one
    /// document. Fields must follow as a separate change.
    pub fn create_named(id: &str, key_id: &str, keys: &KeyRing, who: &Identity) -> Result<(Self, Entry)> {
        let valid = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_';
        ensure!(id.starts_with(|c: char| c.is_ascii_lowercase()) && id.chars().all(valid), "invalid document id {id:?}");
        let mut d = Self::empty(id, key_id, clock::now());
        d.am.load_incremental(&unb64(FIRST_CHANGE)?)?;
        let change = d.am.get_changes(&[]).pop().ok_or_else(|| anyhow!("no first change"))?;
        let e = d.entry("doc_create", Author { keys, who, message: None }, change, clock::now())?;
        d.created_at = e.meta.created_at;
        Ok((d, e))
    }

    pub fn change(&mut self, keys: &KeyRing, who: &Identity, fields: &[(&str, Value)]) -> Result<Entry> {
        self.edit(keys, who, fields, &[])
    }
    /// Sets fields and takes others away.
    pub fn edit(&mut self, keys: &KeyRing, who: &Identity, fields: &[(&str, Value)], remove: &[&str]) -> Result<Entry> {
        self.write("doc_change", Author { keys, who, message: None }, None, None, |d| {
            edit::set_all(d, fields)?;
            remove.iter().try_for_each(|k| d.remove(*k))
        })
    }

    /// A patch or several kinds of edits.
    pub fn update(&mut self, keys: &KeyRing, who: &Identity, update: impl Into<DocumentUpdate>) -> Result<Entry> {
        let update = update.into();
        update.check()?;
        self.write("doc_change", Author { keys, who, message: None }, update.base()?.as_deref(), None, |d| d.apply(&update))
    }

    /// One change and its entry. `base` makes it against an older state and merges
    /// it. When anything fails the document stays as it was.
    pub(crate) fn write(
        &mut self,
        kind: &str,
        by: Author,
        base: Option<&[ChangeHash]>,
        files: Option<&Files>,
        f: impl FnOnce(&mut Draft) -> Result<()>,
    ) -> Result<Entry> {
        let now = clock::now();
        let before = self.am.get_heads();
        let older = base.filter(|b| b.len() != before.len() || !before.iter().all(|h| b.contains(h)));
        let mut fork = older.map(|b| self.am.fork_at(b)).transpose()?;
        let am = fork.as_mut().unwrap_or(&mut self.am);
        let done = f(&mut Draft::new(am, files)).and_then(|()| {
            if kind != "doc_create" {
                am.put(ROOT, "_lastModified", now)?;
            }
            Ok(())
        });
        if let Err(e) = done {
            am.rollback();
            return Err(e);
        }
        let options = || {
            let o = CommitOptions::default().with_time(now / 1000);
            match by.message {
                Some(m) => o.with_message(m),
                None => o,
            }
        };
        if am.commit_with(options()).is_none() {
            // Nothing differs, even the time is the same.
            am.empty_change(options());
        }
        let change = am.get_last_local_change().ok_or_else(|| anyhow!("no change was made"))?;
        if let Some(fork) = &mut fork {
            self.am.merge(fork)?;
        }
        let entry = self.entry(kind, by, change, now);
        if entry.is_err() {
            self.back_to(&before)?;
        }
        entry
    }
    /// Takes back changes that could not be stored: nothing may build on them.
    pub(crate) fn back_to(&mut self, heads: &[ChangeHash]) -> Result<()> {
        self.am = self.am.fork_at(heads)?;
        Ok(())
    }

    /// The signed entry for a change of this document.
    pub(crate) fn entry(&mut self, kind: &str, by: Author, change: Change, now: i64) -> Result<Entry> {
        let hash = change.hash().to_string();
        let deps: Vec<String> = change.deps().iter().map(|h| h.to_string()).collect();
        let id = ids::doc_entry_id(&self.id, &hash, &deps);
        // A deleted document needs none of its files.
        let refs = if kind == "doc_delete" { None } else { files::refs(&self.am)? };
        let e = self.seal(kind, by, id.clone(), &deps, change.raw_bytes(), now, refs)?;
        self.entry_ids.insert(hash, id.clone());
        self.seen.insert(id);
        self.since_snapshot += 1;
        (self.versioned, self.unwitnessed) = (true, true);
        match kind {
            "doc_delete" => self.deleted = true,
            "doc_undelete" => self.deleted = false,
            _ => {}
        }
        self.last_modified = now;
        Ok(e)
    }
    #[allow(clippy::too_many_arguments)]
    fn seal(
        &mut self,
        kind: &str,
        by: Author,
        id: String,
        deps: &[String],
        plain: &[u8],
        now: i64,
        attachment_refs: Option<Vec<AttachmentRef>>,
    ) -> Result<Entry> {
        let dep = |h: &String| self.entry_ids.get(h).cloned().ok_or_else(|| anyhow!("Could not resolve automerge dependency hashes: {h}"));
        let dependency_ids: Vec<String> = deps.iter().map(dep).collect::<Result<_>>()?;
        let data = by.keys.encrypt(&self.key_id, plain)?;
        let extra: &[(&str, Value)] = match kind {
            "doc_snapshot" => &[("snapshotHeadHashes", json!(deps)), ("snapshotHeadEntryIds", json!(dependency_ids))],
            _ => &[("entryVersion", json!(2))],
        };
        let mut e = Entry {
            meta: EntryMeta {
                entry_type: kind.into(),
                id,
                content_hash: sha256_hex(&data),
                doc_id: self.id.clone(),
                dependency_ids,
                created_at: now,
                receipt_order: None,
                created_by_public_key: by.who.signing_public_pem.clone(),
                decryption_key_id: self.key_id.clone(),
                signature: String::new(),
                metadata_signature: None,
                original_size: plain.len() as i64,
                encrypted_size: data.len() as i64,
                received_at: None,
                received_by_public_key: None,
                received_date_signature: None,
                attachment_refs,
                provenance: None,
                recipients: self.next_block.take(),
                extra: extra.iter().map(|(k, v)| (k.to_string(), v.clone())).collect(),
            },
            data,
        };
        e.sign(by.who)?;
        Ok(e)
    }

    // ---- snapshots

    pub(crate) fn needs_snapshot(&self, when: Snapshots) -> bool {
        let rested = self.snapshot_at.is_none_or(|t| clock::now() - t >= when.cooldown_ms);
        self.since_snapshot >= when.min_changes && rested
    }
    /// The whole document as one entry, with its history. Reading starts there.
    pub(crate) fn take_snapshot(&mut self, by: Author) -> Result<Entry> {
        let heads: Vec<String> = self.heads();
        let id = ids::doc_entry_id(&self.id, &format!("snapshot-{}", ids::uuid_v4()), &heads);
        let plain = self.am.save();
        let refs = files::refs(&self.am)?;
        self.seal("doc_snapshot", by, id, &heads, &plain, clock::now(), refs)
    }
    pub(crate) fn has_snapshot(&mut self, e: &EntryMeta) {
        (self.snapshot_at, self.since_snapshot) = (Some(e.created_at), 0);
    }
}

/// When a document gets a snapshot.
#[derive(Clone, Copy, Debug)]
pub struct Snapshots {
    /// So many entries after the last one.
    pub min_changes: usize,
    pub cooldown_ms: i64,
}
impl Default for Snapshots {
    fn default() -> Self {
        Self { min_changes: 100, cooldown_ms: 10 * 60_000 }
    }
}

/// Changes and snapshots; attachment chunks are not part of the state.
pub(crate) fn is_state(m: &EntryMeta) -> bool {
    m.is_replay() || m.entry_type == "doc_snapshot"
}

fn snapshot_heads(m: &EntryMeta) -> Vec<String> {
    let heads = m.extra.get("snapshotHeadHashes").and_then(Value::as_array);
    heads.into_iter().flatten().filter_map(|h| h.as_str().map(String::from)).collect()
}
/// What makes the content of entries readable.
pub(crate) trait Opens {
    fn open(&self, key_id: &str, data: &[u8]) -> Result<Vec<u8>>;
}
impl Opens for KeyRing {
    fn open(&self, key_id: &str, data: &[u8]) -> Result<Vec<u8>> {
        self.decrypt(key_id, data)
    }
}
/// The entries of one document that count, by time.
pub(crate) struct Sifted {
    pub metas: Vec<EntryMeta>,
    pub refused: Vec<(String, Reason)>,
    /// All of them.
    pub seen: HashSet<String>,
    /// Rules decide what counts, so a snapshot may hold nothing else.
    pub strict: bool,
}
impl Sifted {
    pub fn new(mut metas: Vec<EntryMeta>, judge: impl Fn(&EntryMeta) -> Result<Option<Reason>>) -> Result<Self> {
        let seen = Self::seen(&metas);
        let refused = sort_out(&mut metas, judge)?;
        Ok(Self { metas, refused, seen, strict: false })
    }
    pub fn seen(metas: &[EntryMeta]) -> HashSet<String> {
        metas.iter().filter(|m| m.is_replay()).map(|m| m.id.clone()).collect()
    }
}

/// None if the snapshot is not what it claims to be. Its heads are not signed, so it
/// must also hold every entry that is not replayed because of it.
/// Fails only if it is too large.
fn from_snapshot(
    store: &dyn Contents,
    keys: &dyn Opens,
    id: &str,
    metas: &[EntryMeta],
    apply: &[String],
    strict: bool,
    load: &mut Load,
) -> Result<Option<AutoCommit>> {
    let mut found = None;
    let read = store.each(&[id.to_string()], &mut |e, is_genuine| {
        found = is_genuine.then_some(e);
        Ok(())
    });
    let Some(e) = read.ok().and(found) else { return Ok(None) };
    let Ok(plain) = keys.open(&e.meta.decryption_key_id, &e.data) else { return Ok(None) };
    load.snapshot(&plain);
    load.check(&e.meta.doc_id)?;
    let am = AutoCommit::load(&plain).ok().filter(|am| stands_for(am.clone(), &e.meta, metas, apply, strict));
    if am.is_none() {
        *load = Load::default();
    }
    Ok(am)
}
fn stands_for(mut am: AutoCommit, snapshot: &EntryMeta, metas: &[EntryMeta], apply: &[String], strict: bool) -> bool {
    let sorted = |mut v: Vec<String>| {
        v.sort();
        v
    };
    let heads = am.get_heads().iter().map(ToString::to_string).collect();
    if sorted(heads) != sorted(snapshot_heads(snapshot)) {
        return false;
    }
    let apply: HashSet<&str> = apply.iter().map(String::as_str).collect();
    let holds: HashSet<String> = am.get_changes_meta(&[]).iter().map(|c| c.hash.to_string()).collect();
    let hash = |m: &EntryMeta| m.id.rsplit_once('_').map(|(_, h)| h.to_string());
    if strict {
        let allowed: HashSet<String> = metas.iter().filter(|m| m.is_replay()).filter_map(hash).collect();
        if !holds.is_subset(&allowed) {
            return false;
        }
    }
    let left_out = metas.iter().filter(|m| m.is_replay() && !apply.contains(m.id.as_str()));
    left_out.into_iter().all(|m| hash(m).is_some_and(|h| holds.contains(&h)))
}

/// By time, without the entries that do not count. Returns those.
pub(crate) fn sort_out(metas: &mut Vec<EntryMeta>, judge: impl Fn(&EntryMeta) -> Result<Option<Reason>>) -> Result<Vec<(String, Reason)>> {
    metas.sort_by(|a, b| a.replay_order().cmp(&b.replay_order()));
    refuse(metas, judge)
}

/// Removes entries that do not count, together with everything that builds on them.
fn refuse(entries: &mut Vec<EntryMeta>, judge: impl Fn(&EntryMeta) -> Result<Option<Reason>>) -> Result<Vec<(String, Reason)>> {
    let mut out: Vec<(String, Reason)> = vec![];
    let mut bad: HashSet<String> = HashSet::new();
    let mut created = false;
    for e in entries.iter() {
        let second = e.entry_type == "doc_create" && created;
        let reason = match judge(e)? {
            None if second => Some(Reason::OpTypeMismatch),
            r => r,
        };
        match reason {
            Some(r) => {
                bad.insert(e.id.clone());
                out.push((e.id.clone(), r));
            }
            None => created |= e.entry_type == "doc_create",
        }
    }
    // Until nothing changes: clocks can order a change before what it builds on.
    loop {
        let more: Vec<String> = entries
            .iter()
            .filter(|e| !bad.contains(&e.id) && e.dependency_ids.iter().any(|d| bad.contains(d)))
            .map(|e| e.id.clone())
            .collect();
        if more.is_empty() {
            break;
        }
        for id in more {
            bad.insert(id.clone());
            out.push((id, Reason::CascadeDependent));
        }
    }
    entries.retain(|e| !bad.contains(&e.id));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_as_of_parallel_changes() {
        let put = |am: &mut AutoCommit, key: &str| {
            am.put(ROOT, key, 1).unwrap();
            am.commit();
            format!("d_0_{}", am.get_heads()[0])
        };
        let mut doc = Document::empty("d", "default", 0);
        let first = put(&mut doc.am, "first");
        let mut other = doc.am.fork();
        let (left, right) = (put(&mut doc.am, "left"), put(&mut other, "right"));
        doc.am.merge(&mut other).unwrap();
        put(&mut doc.am, "last");
        let now = doc.to_json().unwrap();
        let mut at = |ids: &[&String]| doc.json_at(&ids.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap();
        assert_eq!(at(&[&first]), Some(json!({ "first": 1 })));
        assert_eq!(at(&[&left]), Some(json!({ "first": 1, "left": 1 })));
        assert_eq!(at(&[&right]), Some(json!({ "first": 1, "right": 1 })));
        assert_eq!(at(&[&left, &right]), Some(json!({ "first": 1, "left": 1, "right": 1 })));
        assert_eq!(at(&[&"not_there".to_string()]), None);
        assert_eq!(at(&[&first, &format!("d_0_{}", "0".repeat(64))]), None);
        assert_eq!(doc.to_json().unwrap(), now);
        assert_eq!(now["last"], 1);
    }
}
