//! Exchange with other programs that work on the same document with Automerge, such as an
//! editor with a copy of its own: the document as Automerge stores it, and changes made
//! elsewhere. Nobody has signed those yet, so whoever hands them in here is their author.
use crate::db::Db;
use crate::doc::Document;
use crate::edit;
use anyhow::{ensure, Context, Result};
use automerge::Change;

impl Document {
    /// Everything about it, for `AutoCommit::load` or `Automerge.load`.
    pub fn to_automerge(&mut self) -> Vec<u8> {
        self.am.save()
    }
    /// The changes that somebody at `heads` does not have, each before those that build on it.
    pub fn changes_since(&mut self, heads: &[String]) -> Result<Vec<Vec<u8>>> {
        let heads = edit::heads(heads)?;
        ensure!(heads.iter().all(|h| self.am.get_change_by_hash(h).is_some()), "the document has never been at these heads");
        Ok(self.am.get_changes(&heads).iter().map(|c| c.raw_bytes().to_vec()).collect())
    }
}

impl Db<'_> {
    /// Takes over changes made elsewhere, each as an entry of its own, and merges them with
    /// what has been written here since. Those the document has already are left out. A
    /// change must come after the ones it builds on. If one is not possible, none is made.
    pub fn merge(&self, doc: &mut Document, changes: &[impl AsRef<[u8]>]) -> Result<()> {
        ensure!(!changes.is_empty(), "Automerge changes patch must include at least one change byte sequence");
        let who = &self.tenant.who;
        self.open_for_writing(who, doc)?;
        doc.check_heads(&self.store())?;
        self.check_fixed_rules(who, "doc_change", &doc.id, None)?;
        let keys = self.ring([doc.key_id()])?;
        let (before, was) = (doc.am.get_heads(), doc.last_modified);
        let mut entries = vec![];
        let mut take = |c: &[u8]| -> Result<()> {
            let c = Change::from_bytes(c.to_vec()).context("not an Automerge change")?;
            if doc.am.get_change_by_hash(&c.hash()).is_some() {
                return Ok(());
            }
            let at = doc.am.get_heads();
            doc.am.apply_changes([c.clone()])?;
            ensure!(doc.am.get_change_by_hash(&c.hash()).is_some(), "change {} builds on changes that are not here", c.hash());
            entries.push(doc.entry("doc_change", self.by(&keys, who), c, crate::clock::now())?);
            self.check_rules(who, "doc_change", doc, Some(&at), false)
        };
        let done = changes.iter().try_for_each(|c| take(c.as_ref())).and_then(|()| self.put(&entries));
        if let Err(e) = done {
            doc.last_modified = was;
            return doc.back_to(&before).and(Err(e));
        }
        if !entries.is_empty() {
            self.note_written(doc);
            self.snapshot_if_due(&keys, who, doc);
        }
        Ok(())
    }
}
