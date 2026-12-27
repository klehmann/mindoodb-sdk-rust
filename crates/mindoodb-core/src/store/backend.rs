use super::{Cursor, Page, ScanFilter, Sizes, Stats};
use crate::entry::{Entry, EntryMeta};
use crate::time::Until;
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Changes of a document. A snapshot is none.
const CHANGES: [&str; 4] = ["doc_create", "doc_change", "doc_delete", "doc_undelete"];
/// Entries read at once where a page has no size.
const PAGE: usize = 1000;

fn states() -> Vec<String> {
    CHANGES.iter().chain(&["doc_snapshot"]).map(|t| t.to_string()).collect()
}
fn is_change(m: &EntryMeta) -> bool {
    CHANGES.contains(&m.entry_type.as_str())
}

/// Documents with their places, and where to go on. None: that was all.
pub type Part = (Vec<(String, i64)>, Option<i64>);

/// Where the entries of one [`Store`](super::Store) lie. The counterpart of
/// `ContentAddressedStore` in TypeScript, but without the rules: checking signatures, drafts,
/// telling others about changes and planning are done by `Store`.
///
/// The methods without a body are enough. The others are made of them, and are there to be
/// replaced where the storage has a faster way, as an index.
///
/// Entries have an order of arrival: each new one gets the number after the last, and a number
/// is never given out twice, not even after deleting. Every method that writes does all of it
/// or, if it fails, nothing.
pub trait Backend: Send {
    /// Names this content. Another one after `clear` tells others that their cursors are void.
    fn epoch(&self) -> Result<String>;
    /// The last number given out; 0 at first.
    fn last_order(&self) -> i64;

    /// Small notes of others beside the entries.
    fn meta(&self, key: &str) -> Result<Option<String>>;
    fn set_meta(&mut self, key: &str, value: &str) -> Result<()>;
    fn delete_meta(&mut self, key: &str) -> Result<()>;
    /// Ordered by key.
    fn metas_starting(&self, prefix: &str) -> Result<Vec<(String, String)>>;

    /// Adds entries, except those whose id is here, and returns how many were new. Their
    /// `receipt_order` is set here. Entries with the same `content_hash` have the same
    /// payload, which should be kept only once. They are durable afterwards.
    fn put(&mut self, entries: &[&Entry]) -> Result<usize>;
    /// Other metadata for entries that are here. They move to the end of the order, so that a
    /// scan from an older place finds them again.
    fn replace(&mut self, metas: Vec<EntryMeta>) -> Result<()>;
    /// Removes entries, and payloads that no other entry uses. Returns how many were here.
    fn delete(&mut self, ids: &[String]) -> Result<usize>;
    /// Deletes everything, also the notes, and starts with another epoch.
    fn clear(&mut self) -> Result<()>;

    fn get(&self, id: &str) -> Result<Option<Entry>>;
    fn get_meta(&self, id: &str) -> Result<Option<EntryMeta>>;
    /// Metadata by (order, id) behind the cursor, at most `limit`.
    fn scan(&self, cursor: Option<&Cursor>, limit: usize, filter: &ScanFilter) -> Result<Page>;

    // ---- made of the ones above

    /// Which of these are here.
    fn present(&self, ids: &[String]) -> Result<HashSet<String>> {
        let mut out = HashSet::new();
        for id in ids {
            if self.get_meta(id)?.is_some() {
                out.insert(id.clone());
            }
        }
        Ok(out)
    }
    /// The metadata as JSON, for a server that only passes it on.
    fn scan_json(&self, cursor: Option<&Cursor>, limit: usize) -> Result<Vec<String>> {
        let page = self.scan(cursor, limit, &ScanFilter::default())?;
        Ok(page.entries.iter().map(serde_json::to_string).collect::<Result<_, _>>()?)
    }
    /// In the order of arrival.
    fn doc_entries(&self, doc_id: &str) -> Result<Vec<Entry>> {
        let all = self.scan(None, usize::MAX, &ScanFilter { doc_id: Some(doc_id.into()), ..Default::default() })?;
        all.entries.iter().filter_map(|m| self.get(&m.id).transpose()).collect()
    }
    /// The changes of a document, without snapshots.
    fn replay_ids(&self, doc_id: &str) -> Result<Vec<String>> {
        let entry_types = CHANGES.map(String::from).into();
        let all = self.scan(None, usize::MAX, &ScanFilter { doc_id: Some(doc_id.into()), entry_types, ..Default::default() })?;
        Ok(all.entries.into_iter().map(|m| m.id).collect())
    }
    fn count_changes(&self, doc_id: &str) -> Result<usize> {
        Ok(self.replay_ids(doc_id)?.len())
    }
    /// Whether there is a change or a snapshot of it.
    fn has_doc(&self, doc_id: &str) -> Result<bool> {
        let filter = ScanFilter { doc_id: Some(doc_id.into()), entry_types: states(), ..Default::default() };
        Ok(!self.scan(None, 1, &filter)?.entries.is_empty())
    }
    /// All ids of documents behind `after`, ordered by id, at most `limit`.
    fn doc_ids(&self, after: &str, limit: usize) -> Result<Vec<String>> {
        let mut out = BTreeSet::new();
        each(self, None, &ScanFilter::default(), &mut |m| {
            if m.doc_id.as_str() > after {
                out.insert(m.doc_id);
                if out.len() > limit {
                    out.pop_last();
                }
            }
            Ok(())
        })?;
        Ok(out.into_iter().collect())
    }
    /// The place of the last change of a document. Of the last snapshot, if there is no
    /// change.
    fn doc_place(&self, doc_id: &str) -> Result<Option<i64>> {
        let filter = ScanFilter { doc_id: Some(doc_id.into()), entry_types: states(), ..Default::default() };
        let all = self.scan(None, usize::MAX, &filter)?.entries;
        let last = all.iter().rfind(|m| is_change(m)).or(all.last());
        Ok(last.and_then(|m| m.receipt_order))
    }
    /// The documents that changed behind a place, each with the place of its last change, in
    /// this order. A snapshot counts only if there is no change of the document at all.
    /// `until`: only entries from before a time.
    fn changed_docs(&self, after: i64, until: Option<Until>) -> Result<Vec<(String, i64)>> {
        let from = Cursor { receipt_order: after, id: "\u{10ffff}".into() };
        let mut found: BTreeMap<String, (bool, i64)> = BTreeMap::new();
        each(self, Some(from), &ScanFilter { entry_types: states(), ..Default::default() }, &mut |m| {
            let new = (is_change(&m), m.receipt_order.unwrap_or(0));
            if until.is_none_or(|u| u.has(&m)) {
                found.entry(m.doc_id).and_modify(|old| *old = new.max(*old)).or_insert(new);
            }
            Ok(())
        })?;
        let mut out = vec![];
        for (id, (changed, place)) in found {
            if changed || self.count_changes(&id)? == 0 {
                out.push((id, place));
            }
        }
        out.sort_by(|a, b| (a.1, &a.0).cmp(&(b.1, &b.0)));
        Ok(out)
    }
    /// The same in parts: looks at `limit` entries behind the place and returns the documents
    /// whose place is among them, and where to go on. None: that was all.
    fn changed_part(&self, after: i64, limit: usize) -> Result<Part> {
        let from = Cursor { receipt_order: after, id: "\u{10ffff}".into() };
        let page = self.scan(Some(&from), limit, &ScanFilter { entry_types: states(), ..Default::default() })?;
        let all = page.entries.into_iter().map(|m| (m.doc_id, m.receipt_order.unwrap_or(0))).collect();
        self.last_places(all, page.more)
    }
    /// Those of these entries that decide about the place of their document.
    fn last_places(&self, entries: Vec<(String, i64)>, more: bool) -> Result<Part> {
        let next = entries.last().filter(|_| more).map(|(_, place)| *place);
        let mut places: HashMap<String, Option<i64>> = HashMap::new();
        let mut out = vec![];
        for (id, place) in entries {
            let last = match places.get(&id) {
                Some(last) => *last,
                None => {
                    let last = self.doc_place(&id)?;
                    places.insert(id.clone(), last);
                    last
                }
            };
            if last == Some(place) {
                out.push((id, place));
            }
        }
        Ok((out, next))
    }
    /// The documents behind this id with their places, ordered by id, at most `limit`.
    fn places(&self, after: &str, limit: usize) -> Result<Vec<(String, i64)>> {
        let (mut out, mut after) = (vec![], after.to_string());
        while out.is_empty() {
            let ids = self.doc_ids(&after, limit)?;
            let Some(last) = ids.last() else { break };
            after.clone_from(last);
            for id in ids {
                out.extend(self.doc_place(&id)?.map(|p| (id, p)));
            }
        }
        Ok(out)
    }
    /// A number that is another one after entries were removed or replaced, also by other
    /// programs. None if there is none that is quick to find.
    fn gaps(&self) -> Result<Option<i64>> {
        Ok(None)
    }
    /// All of them, in the order of arrival.
    fn each_id(&self, f: &mut dyn FnMut(&str)) -> Result<()> {
        each(self, None, &ScanFilter::default(), &mut |m| {
            f(&m.id);
            Ok(())
        })
    }
    fn all_ids(&self) -> Result<Vec<String>> {
        let mut out = vec![];
        self.each_id(&mut |id| out.push(id.into()))?;
        Ok(out)
    }
    fn count(&self) -> Result<i64> {
        Ok(self.stats()?.entries)
    }
    fn stats(&self) -> Result<Stats> {
        let (mut entries, mut contents, mut docs) = (0, HashSet::new(), HashSet::new());
        each(self, None, &ScanFilter::default(), &mut |m| {
            entries += 1;
            contents.insert(m.content_hash);
            docs.insert(m.doc_id);
            Ok(())
        })?;
        Ok(Stats { entries, contents: contents.len() as i64, docs: docs.len() as i64 })
    }
    fn sizes(&self) -> Result<Sizes> {
        let (mut sizes, mut contents) = (Sizes::default(), HashSet::new());
        each(self, None, &ScanFilter::default(), &mut |m| {
            sizes.descriptions += serde_json::to_string(&m)?.len() as u64;
            sizes.contents += if contents.contains(&m.content_hash) { 0 } else { m.encrypted_size as u64 };
            contents.insert(m.content_hash);
            Ok(())
        })?;
        Ok(sizes)
    }
}

pub(super) fn each<B: Backend + ?Sized>(
    b: &B,
    from: Option<Cursor>,
    filter: &ScanFilter,
    f: &mut dyn FnMut(EntryMeta) -> Result<()>,
) -> Result<()> {
    let mut cursor = from;
    loop {
        let page = b.scan(cursor.as_ref(), PAGE, filter)?;
        page.entries.into_iter().try_for_each(&mut *f)?;
        if !page.more {
            return Ok(());
        }
        cursor = page.next;
    }
}
