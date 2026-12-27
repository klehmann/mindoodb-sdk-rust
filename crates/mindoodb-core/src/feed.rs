//! What has changed since the last look, for keeping something else up to date
//! (reference: `iterateChangeMetadataSince` and `iterateChangeRevisionsSince`).
//!
//! A place in the feed is a number: `Db::latest_change` is now, 0 the beginning. It
//! is about arrival in this store and means nothing to another device.
use crate::db::Db;
use crate::history::{states, Fold, Revision};
use crate::store::{is_after, place_before};
use crate::{clock, ids, plan, EntryMeta};
use anyhow::Result;
use std::collections::HashSet;

/// A document that is not as it was. `Db::get` reads it.
#[derive(Clone, Debug, PartialEq)]
pub struct Change {
    pub doc_id: String,
    pub deleted: bool,
    pub last_modified: i64,
    /// Whether its key is here.
    pub readable: bool,
    /// Continue here after it.
    pub cursor: i64,
}

/// Changed documents, each once, in the order of their last change.
pub struct Changes<'a> {
    db: &'a Db<'a>,
    docs: std::vec::IntoIter<(String, i64)>,
}
impl Changes<'_> {
    /// Keeps the documents whose id is a prefix or starts with one and `_`; none means all.
    pub fn with_prefixes(mut self, prefixes: &[&str]) -> Self {
        let wanted = |id: &str| prefixes.is_empty() || prefixes.iter().any(|p| ids::has_prefix(id, p));
        self.docs = self.docs.filter(|(id, _)| wanted(id)).collect::<Vec<_>>().into_iter();
        self
    }
    /// How many are left.
    pub fn len(&self) -> usize {
        self.docs.len()
    }
    pub fn is_empty(&self) -> bool {
        self.docs.len() == 0
    }
    fn look(&self, doc_id: String, cursor: i64) -> Result<Option<Change>> {
        let metas = plan::grounded(self.db.valid_metas(&doc_id)?);
        let Some(last_modified) = metas.iter().map(|m| (m.is_replay(), m.created_at)).max().map(|(_, at)| at) else { return Ok(None) };
        let readable = self.db.can_read(&self.db.ring_for(&metas)?, &metas);
        let deleted = plan::is_deleted(metas.iter().filter(|m| m.is_replay()));
        Ok(Some(Change { doc_id, deleted, last_modified, readable, cursor }))
    }
}
impl Iterator for Changes<'_> {
    type Item = Result<Change>;
    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let (id, cursor) = self.docs.next()?;
            if let Some(c) = self.look(id, cursor).transpose() {
                return Some(c);
            }
        }
    }
}

/// Every single change of the changed documents, one document after the other.
pub struct Revisions<'a> {
    db: &'a Db<'a>,
    after: i64,
    now: i64,
    docs: std::vec::IntoIter<String>,
    /// The document being read, and which of its changes come next.
    current: Option<(Fold<'a>, std::vec::IntoIter<(i64, crate::history::Event)>)>,
    /// Continue here once all of it was read. Changes no server has seen yet come
    /// again: their place is only settled then.
    pub cursor: i64,
}
impl<'a> Revisions<'a> {
    /// The documents still to come, for asking for each alone.
    pub fn doc_ids(&self) -> &[String] {
        self.docs.as_slice()
    }
    fn open(&mut self, doc_id: &str) -> Result<()> {
        let mut metas = plan::grounded(self.db.valid_metas(doc_id)?);
        let keys = self.db.ring_for(&metas)?;
        if !self.db.can_read(&keys, &metas) {
            return Ok(());
        }
        metas.retain(EntryMeta::is_replay);
        let metas = plan::by_trusted_time(metas, self.now);
        let is_new = |m: &EntryMeta| m.receipt_order.is_some_and(|o| is_after(o, self.after));
        let Some(first) = metas.iter().position(|(_, m)| is_new(m)) else { return Ok(()) };
        // Up to there nothing is different.
        let known: HashSet<String> = metas[..first].iter().map(|(_, m)| m.id.clone()).collect();
        let doc = match first {
            0 => None,
            _ => self.db.load_some(doc_id, |all| plan::up_to(all, &known.iter().map(String::as_str).collect::<Vec<_>>()))?,
        };
        let (times, metas): (Vec<i64>, Vec<EntryMeta>) = metas.into_iter().unzip();
        let events: Vec<_> = times.into_iter().zip(states(metas)).skip(first).collect();
        self.current = Some((Fold { db: self.db, keys, doc }, events.into_iter()));
        Ok(())
    }
    fn step(&mut self) -> Result<Option<Revision>> {
        loop {
            if let Some((fold, events)) = &mut self.current {
                for (at, e) in events {
                    if let Some(r) = fold.step(e, at)? {
                        return Ok(Some(r));
                    }
                }
                self.current = None;
            }
            let Some(id) = self.docs.next() else { return Ok(None) };
            self.open(&id)?;
        }
    }
}
impl Iterator for Revisions<'_> {
    type Item = Result<Revision>;
    fn next(&mut self) -> Option<Self::Item> {
        let r = self.step();
        if r.is_err() {
            // On to the next document.
            self.current = None;
        }
        r.transpose()
    }
}

impl Db<'_> {
    /// The documents that changed after a point, also deleted ones and those whose
    /// key is not here. Reads one after the other: stopping early costs nothing.
    pub fn changes_since(&self, after: i64) -> Result<Changes<'_>> {
        self.settle()?;
        Ok(Changes { db: self, docs: self.store().changed_docs(after, self.until)?.into_iter() })
    }
    /// The same in parts of about `limit`, for many documents. Returns where to go on, now or
    /// later, and whether there is more now.
    pub fn changes_part(&self, after: i64, limit: usize) -> Result<(Vec<Change>, i64, bool)> {
        let (mut at, now) = (after, self.settle()?);
        loop {
            let (docs, next) = self.store().changed_part(at, self.until, limit.max(1))?;
            let last = docs.iter().map(|(_, place)| *place).max().unwrap_or(at);
            let found = Changes { db: self, docs: docs.into_iter() }.collect::<Result<Vec<_>>>()?;
            match next {
                Some(next) if found.is_empty() => at = next,
                Some(next) => return Ok((found, next, true)),
                None => return Ok((found, last.max(now).max(after), false)),
            }
        }
    }

    /// Every state that changes after a point brought about, in the order of the
    /// time that access rules go by. If a change turns out to belong further back, the
    /// states behind it come again.
    pub fn revisions_since(&self, after: i64) -> Result<Revisions<'_>> {
        self.settle()?;
        let mut docs: Vec<String> = self.store().changed_docs(after, self.until)?.into_iter().map(|(id, _)| id).collect();
        docs.sort();
        self.revisions(docs, after)
    }
    pub fn doc_revisions_since(&self, doc_id: &str, after: i64) -> Result<Revisions<'_>> {
        self.revisions(vec![doc_id.into()], after)
    }
    fn revisions(&self, docs: Vec<String>, after: i64) -> Result<Revisions<'_>> {
        let mut cursor = self.settle()?.max(after);
        for id in &docs {
            let waiting = self.valid_metas(id)?.into_iter().filter(|m| m.is_replay() && m.is_provisional());
            cursor = waiting.filter_map(|m| m.receipt_order).filter(|o| is_after(*o, after)).fold(cursor, place_before);
        }
        Ok(Revisions { db: self, after, now: clock::now(), docs: docs.into_iter(), current: None, cursor })
    }
}
