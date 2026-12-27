//! Earlier states of a document: going through them, reading one and going back to it
//! (reference: `iterateDocumentHistory`, `getDocumentHistoryPage`,
//! `materializeDocumentAtHeads` and `restoreDocumentToEntry` of `BaseMindooDB.ts`).
use crate::attribution::Attribution;
use crate::crypto::Identity;
use crate::db::{keep_attachments, Db};
use crate::doc::Document;
use crate::edit;
use crate::files::attachments;
use crate::{clock, path, plan, EntryMeta, KeyRing};
use anyhow::{anyhow, bail, ensure, Result};

/// A change with the document as it was right after it.
pub struct Revision {
    pub entry: EntryMeta,
    /// From when on access rules see it. Now, as long as no server has confirmed it.
    pub trusted_time: i64,
    pub attribution: Option<Attribution>,
    pub doc: Document,
}

/// A change without the document.
#[derive(Clone, Debug)]
pub struct Event {
    pub entry: EntryMeta,
    /// Whether the document was deleted then.
    pub deleted: bool,
    /// Only when asked for.
    pub attribution: Option<Attribution>,
}

#[derive(Clone, Debug, Default)]
pub struct HistoryPage {
    pub events: Vec<Event>,
    /// Where the next page starts.
    pub next: Option<usize>,
}

/// What going back to an earlier state changed. All empty if nothing differed.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Restored {
    /// The document had been deleted since.
    pub undeleted: bool,
    pub changed: Vec<String>,
    pub removed: Vec<String>,
    /// Attachment ids.
    pub files_restored: Vec<String>,
    pub files_removed: Vec<String>,
}

/// From the first change to the last.
pub struct History<'a> {
    fold: Fold<'a>,
    events: std::vec::IntoIter<Event>,
}
impl Iterator for History<'_> {
    type Item = Result<Revision>;
    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let e = self.events.next()?;
            let at = e.entry.trusted_time(clock::now());
            if let Some(r) = self.fold.step(e, at).transpose() {
                return Some(r);
            }
        }
    }
}

/// A document that takes in one change after the other.
pub(crate) struct Fold<'a> {
    pub db: &'a Db<'a>,
    pub keys: KeyRing,
    pub doc: Option<Document>,
}
impl Fold<'_> {
    /// None if the change made no difference.
    pub fn step(&mut self, e: Event, trusted_time: i64) -> Result<Option<Revision>> {
        let first = self.doc.is_none();
        if first && e.entry.entry_type != "doc_create" {
            return Ok(None);
        }
        let Some(data) = self.db.read(&self.keys, &e.entry)? else { return Ok(None) };
        let doc = self.doc.get_or_insert_with(|| Document::empty(&e.entry.doc_id, &e.entry.decryption_key_id, e.entry.created_at));
        let differs = doc.step(&e.entry, &data)?;
        doc.deleted = e.deleted;
        let shown = first || differs || matches!(e.entry.entry_type.as_str(), "doc_delete" | "doc_undelete");
        Ok(shown.then(|| Revision { attribution: Attribution::of(&data), entry: e.entry, trusted_time, doc: doc.clone() }))
    }
}
/// Whether the document was deleted after each of the changes.
pub(crate) fn states(metas: Vec<EntryMeta>) -> Vec<Event> {
    let mut deleted = false;
    let state = metas.iter().enumerate().map(|(i, m)| {
        if matches!(m.entry_type.as_str(), "doc_delete" | "doc_undelete") {
            deleted = plan::is_deleted(metas[..=i].iter());
        }
        deleted
    });
    let state: Vec<bool> = state.collect();
    metas.into_iter().zip(state).map(|(entry, deleted)| Event { entry, deleted, attribution: None }).collect()
}

/// The state of a document at some of its entries.
pub struct Branched {
    pub doc: Document,
    /// Of those asked for, by time.
    pub heads: Vec<EntryMeta>,
    /// Where it starts, and what comes on top.
    pub snapshot: Option<String>,
    pub applied: Vec<String>,
    /// All it builds on, by time.
    pub entries: Vec<String>,
}

impl Db<'_> {
    pub(crate) fn plain(&self, keys: &KeyRing, m: &EntryMeta) -> Result<Vec<u8>> {
        self.read(keys, m)?.ok_or_else(|| anyhow!("invalid author signature: {}", m.id))
    }
    /// None if its author did not sign it.
    pub(crate) fn read(&self, keys: &KeyRing, m: &EntryMeta) -> Result<Option<Vec<u8>>> {
        let store = self.store();
        let e = store.get(std::slice::from_ref(&m.id))?.pop().ok_or_else(|| anyhow!("entry {} is gone", m.id))?;
        if !store.is_genuine(&e) {
            return Ok(None);
        }
        drop(store);
        keys.decrypt(&m.decryption_key_id, &e.data).map(Some)
    }
    /// The changes and snapshots of a document that count.
    pub(crate) fn valid_metas(&self, doc_id: &str) -> Result<Vec<EntryMeta>> {
        let metas = self.metas(&self.store(), doc_id)?;
        let keys = self.ring_for(&metas)?;
        Ok(self.sift(Some(&keys), metas, true)?.metas)
    }
    /// None comes before one it builds on.
    fn events(&self, doc_id: &str) -> Result<Vec<Event>> {
        let mut metas = plan::grounded(self.valid_metas(doc_id)?);
        metas.retain(EntryMeta::is_replay);
        Ok(states(plan::causal(metas)))
    }

    /// Every state the document was in. Changes whose content is gone are missing.
    pub fn history(&self, doc_id: &str) -> Result<History<'_>> {
        let events = self.events(doc_id)?;
        let keys = self.ring(events.iter().map(|e| e.entry.decryption_key_id.as_str()))?;
        Ok(History { fold: Fold { db: self, keys, doc: None }, events: events.into_iter() })
    }
    /// `limit` changes from the one numbered `from` on, without reading the document.
    /// To know who else had a part in them, each one has to be decrypted.
    pub fn history_page(&self, doc_id: &str, from: usize, limit: usize, with_attribution: bool) -> Result<HistoryPage> {
        let all = self.events(doc_id)?;
        let end = from.saturating_add(limit.max(1)).min(all.len());
        let mut events: Vec<Event> = all.iter().take(end).skip(from).cloned().collect();
        if with_attribution {
            let keys = self.ring(all.iter().map(|e| e.entry.decryption_key_id.as_str()))?;
            for e in &mut events {
                e.attribution = self.plain(&keys, &e.entry).ok().and_then(|p| Attribution::of(&p));
            }
        }
        Ok(HistoryPage { events, next: (end < all.len()).then_some(end) })
    }

    /// The document as somebody saw it who had these entries and all they build on,
    /// also a deleted one. With the `dependency_ids` of an entry it is the state right
    /// before it. None if no head is there.
    pub fn get_at_heads(&self, doc_id: &str, heads: &[&str]) -> Result<Option<Document>> {
        self.load_some(doc_id, |all| plan::up_to(all, heads))
    }

    /// The same with what the state is made of. Only entries up to `at` count, if given.
    pub fn branch(&self, doc_id: &str, heads: &[&str], at: Option<i64>) -> Result<Option<Branched>> {
        let mut parts = None;
        let doc = self.load_some(doc_id, |all| {
            let all = plan::up_to(all.into_iter().filter(|m| at.is_none_or(|at| m.created_at <= at)).collect(), heads);
            let mut entries: Vec<&EntryMeta> = all.iter().filter(|m| m.is_replay()).collect();
            entries.sort_by_key(|m| (m.created_at, &m.id));
            let found: Vec<EntryMeta> = entries.iter().filter(|m| heads.contains(&m.id.as_str())).map(|m| (*m).clone()).collect();
            parts = Some((found, plan::plan(doc_id, &all), entries.iter().map(|m| m.id.clone()).collect()));
            all
        })?;
        let (Some(doc), Some((heads, plan, entries))) = (doc, parts) else { return Ok(None) };
        Ok((!heads.is_empty()).then_some(Branched { doc, heads, snapshot: plan.snapshot, applied: plan.apply, entries }))
    }

    /// Makes the document read as it did right after an entry, as one more change:
    /// nothing in between is lost. Files come back without being stored again.
    pub fn restore(&self, doc_id: &str, entry_id: &str) -> Result<Restored> {
        self.restore_as(&self.tenant.who, doc_id, entry_id)
    }
    pub fn restore_as(&self, who: &Identity, doc_id: &str, entry_id: &str) -> Result<Restored> {
        self.check_writable(who)?;
        let Some(old) = self.get_at_heads(doc_id, &[entry_id])? else { bail!("no state of document {doc_id} at entry {entry_id}") };
        ensure!(!old.deleted, "document {doc_id} is deleted at entry {entry_id}; delete the document instead");
        let wanted = attachments(&old.am)?;
        for f in wanted.iter().filter(|f| !f.last_chunk_id.is_empty()) {
            let head = self.files_store()?.lock().unwrap().get_meta(&f.last_chunk_id)?;
            ensure!(head.is_some_and(|h| h.doc_id == doc_id), "attachment {} of document {doc_id} is no longer stored", f.attachment_id);
        }
        let mut doc = self.load_some(doc_id, |all| all)?.ok_or_else(|| anyhow!("document {doc_id} is gone"))?;
        let undeleted = doc.deleted;
        let (changed, removed) = edit::differences(&old.am, &doc.am)?;
        let now = attachments(&doc.am)?;
        let restored: Vec<_> = wanted.iter().enumerate().filter(|(_, f)| !now.contains(f)).collect();
        let gone: Vec<_> = now.iter().map(|f| &f.attachment_id).filter(|id| !wanted.iter().any(|f| f.attachment_id == **id)).collect();
        if undeleted {
            self.end(who, &mut doc, "doc_undelete")?;
        }
        if !(changed.is_empty() && removed.is_empty() && restored.is_empty() && gone.is_empty()) {
            self.write(who, &mut doc, "doc_change", None, |d| {
                gone.iter().try_for_each(|id| d.remove_attachment(id))?;
                keep_attachments(d)?;
                for (i, f) in &restored {
                    let list = d.attachments()?;
                    let at = list.iter().position(|a| a.attachment_id == f.attachment_id).unwrap_or(list.len());
                    d.copy_from(&old.am, &path!["_attachments", *i], &path!["_attachments", at])?;
                }
                d.take_fields(&old.am, &changed, &removed)
            })?;
        }
        Ok(Restored {
            undeleted,
            files_restored: restored.iter().map(|(_, f)| f.attachment_id.clone()).collect(),
            files_removed: gone.into_iter().cloned().collect(),
            changed,
            removed,
        })
    }
}
