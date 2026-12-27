//! Documents that this process refuses to read because they need too much memory, see
//! `load.rs`: their changes can be handed to somebody who may fail, such as another
//! process, and they can be deleted with a change that was made there.
use crate::db::Db;
use crate::doc::{is_state, Document};
use crate::load::Load;
use crate::{clock, plan, EntryMeta};
use anyhow::{anyhow, ensure, Result};
use automerge::{legacy, AutoCommit, Change};
use std::collections::HashSet;

pub struct Payloads {
    pub key_id: String,
    /// The decrypted changes of the entries that count, in an order they can be applied.
    pub changes: Vec<Vec<u8>>,
    /// Hashes of the newest changes.
    pub heads: Vec<String>,
    /// What reading them needs.
    pub load: Load,
}

fn hash(m: &EntryMeta) -> &str {
    m.id.rsplit_once('_').map_or("", |(_, h)| h)
}
/// The entries nothing builds on.
fn heads(metas: &[EntryMeta]) -> Vec<String> {
    let used: HashSet<&String> = metas.iter().flat_map(|m| &m.dependency_ids).collect();
    let mut out: Vec<String> = metas.iter().filter(|m| !used.contains(&m.id)).map(|m| hash(m).to_string()).collect();
    out.sort();
    out
}

impl Db<'_> {
    /// None if there is no such document. Not for tenants that enforce access control:
    /// there each change is judged by the state it leads to.
    pub fn payloads(&self, doc_id: &str) -> Result<Option<Payloads>> {
        Ok(self.read_changes(doc_id)?.map(|(_, p)| p))
    }
    fn read_changes(&self, doc_id: &str) -> Result<Option<(Vec<EntryMeta>, Payloads)>> {
        let Some(metas) = self.changes_of(doc_id)? else { return Ok(None) };
        let keys = self.ring_for(&metas)?;
        let mut metas = plan::causal(metas);
        let ids: Vec<String> = metas.iter().map(|m| m.id.clone()).collect();
        let (mut changes, mut load, mut good) = (vec![], Load::default(), HashSet::new());
        let store = self.store();
        store.for_each(&ids, |e| {
            // Neither forged ones nor what builds on them.
            if store.is_genuine(&e) && e.meta.dependency_ids.iter().all(|d| good.contains(d)) {
                changes.push(keys.decrypt(&e.meta.decryption_key_id, &e.data)?);
                good.insert(e.meta.id);
            }
            Ok(())
        })?;
        metas.retain(|m| good.contains(&m.id));
        let Some(first) = metas.first() else { return Ok(None) };
        changes.iter().for_each(|c| _ = load.change(c));
        let payloads = Payloads { key_id: first.decryption_key_id.clone(), changes, heads: heads(&metas), load };
        Ok(Some((metas, payloads)))
    }
    /// Its changes, without snapshots. None if there are none.
    fn changes_of(&self, doc_id: &str) -> Result<Option<Vec<EntryMeta>>> {
        ensure!(
            self.id == crate::trust::DIRECTORY_DB || !self.tenant.directory()?.is_enforced(),
            "Document {doc_id} cannot be read or deleted without loading it while access control is enforced"
        );
        let mut metas = self.store().doc_metas(doc_id)?;
        metas.retain(|m| is_state(m) && m.is_replay());
        let keys = self.ring_for(&metas)?;
        let metas = self.sift(Some(&keys), metas, false)?.metas;
        let here: HashSet<&String> = metas.iter().map(|m| &m.id).collect();
        let whole = metas.iter().all(|m| m.dependency_ids.iter().all(|d| here.contains(d)));
        ensure!(whole, "only a snapshot of document {doc_id} is on this device, not all of its changes");
        Ok(Some(metas).filter(|m| !m.is_empty()))
    }

    /// Deletes a document with a change on top of its newest ones that touches nothing but
    /// `_lastModified` and `_attachments`, as `delete` would make it. `username_hash`: that
    /// field of the document, if it has one; in the user directory it decides who may.
    pub fn delete_by(&self, doc_id: &str, change: &[u8], username_hash: Option<&str>) -> Result<()> {
        let who = &self.tenant.who;
        self.check_writable(who)?;
        let (metas, now) = self.read_changes(doc_id)?.ok_or_else(|| anyhow!("document {doc_id} not found"))?;
        if plan::is_deleted(metas.iter()) {
            return Ok(());
        }
        let change = Change::from_bytes(change.to_vec())?;
        let mut builds_on: Vec<String> = change.deps().iter().map(ToString::to_string).collect();
        builds_on.sort();
        ensure!(builds_on == now.heads, "The delete change for {doc_id} does not build on the document's current heads");
        let touches = |op: &legacy::Op| matches!(&op.key, legacy::Key::Map(k) if k == "_lastModified" || k == "_attachments");
        let is_small = change.decode().operations.iter().all(|op| op.obj == legacy::ObjectId::Root && touches(op));
        ensure!(is_small, "The delete change for {doc_id} touches more than _lastModified and _attachments");
        self.check_fixed_rules(who, "doc_delete", doc_id, Some((&metas[0], username_hash.map(String::from))))?;
        let keys = self.ring_for(&metas)?;
        let mut doc = Document::assemble(doc_id, AutoCommit::new(), Load::default(), &metas, None, vec![], HashSet::new());
        let entry = doc.entry("doc_delete", self.by(&keys, who), change, clock::now())?;
        self.put(&[entry])
    }
}
