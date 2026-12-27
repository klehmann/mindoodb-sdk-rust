//! Changes that arrive before the directory says who wrote them. They stay in the
//! store and are left out of their documents. When their author becomes known, the
//! documents are different although nothing new arrived, so the feed has to name them
//! again (reference: `reconcileAuthorTrust`).
use crate::db::Db;
use crate::store::{ScanFilter, Store};
use crate::trust::{Directory, DIRECTORY_DB};
use anyhow::Result;
use std::collections::HashMap;

/// By document: the entries that were left out when the feed was read last.
const WAITING: &str = "waiting:";
/// Up to here all entries were looked at. May be behind: looking again does no harm.
const LOOKED: &str = "waitingLooked";
/// After so many documents the place is written down even if none of them waits.
const MANY: usize = 1000;

impl Db<'_> {
    /// The place of the last change, after entries that count only now were put there.
    pub(crate) fn settle(&self) -> Result<i64> {
        // Before the store is locked.
        let directory = if self.id() == DIRECTORY_DB { None } else { Some(self.tenant().directory()?) };
        let mut store = self.store();
        let now = store.max_order();
        let Some(directory) = directory.filter(|_| !self.is_read_only() && !store.is_draft()) else { return Ok(now) };
        if store.settled == Some((now, directory.serial)) {
            return Ok(now);
        }
        let place = match store.settled {
            Some((place, _)) => place,
            None => store.meta(LOOKED)?.and_then(|v| v.parse().ok()).unwrap_or(0),
        };
        let mut waited: HashMap<String, Vec<String>> = HashMap::new();
        for (key, ids) in store.metas_starting(WAITING)? {
            waited.insert(key[WAITING.len()..].into(), serde_json::from_str(&ids)?);
        }
        if place == 0 && waited.is_empty() {
            return self.settle_first(&mut store, &directory);
        }
        let mut docs: Vec<String> = store.changed_docs(place, None)?.into_iter().map(|(id, _)| id).collect();
        let many = docs.len() >= MANY;
        docs.extend(waited.keys().cloned());
        docs.sort();
        docs.dedup();
        let judge = self.judge(&directory);
        let (mut counts_now, mut changed) = (vec![], vec![]);
        for doc in docs {
            let before = waited.remove(&doc).unwrap_or_default();
            let mut waits = vec![];
            for m in store.doc_metas(&doc)?.iter().filter(|m| crate::doc::is_state(m)) {
                if judge(m)?.is_some() {
                    waits.push(m.id.clone());
                } else if before.contains(&m.id) {
                    counts_now.push(m.id.clone());
                }
            }
            if waits != before {
                changed.push((format!("{WAITING}{doc}"), waits));
            }
        }
        // The order first: after a crash in between they are only named twice.
        store.arrive_again(&counts_now)?;
        for (key, waits) in &changed {
            match waits.is_empty() {
                true => store.delete_meta(key)?,
                false => store.set_meta(key, &serde_json::to_string(waits)?)?,
            }
        }
        if many || !changed.is_empty() {
            store.set_meta(LOOKED, &now.to_string())?;
        }
        let now = store.max_order();
        store.settled = Some((now, directory.serial));
        Ok(now)
    }
    /// The same if nothing was looked at before: one entry after the other as they are stored, which is much quicker
    /// than one document after the other.
    fn settle_first(&self, store: &mut Store, directory: &Directory) -> Result<i64> {
        let judge = self.judge(directory);
        let mut waits: HashMap<String, Vec<String>> = HashMap::new();
        let mut at = None;
        loop {
            let page = store.scan_filtered(at.as_ref(), MANY, &ScanFilter::default())?;
            for m in page.entries.iter().filter(|m| crate::doc::is_state(m)) {
                if judge(m)?.is_some() {
                    waits.entry(m.doc_id.clone()).or_default().push(m.id.clone());
                }
            }
            if !page.more {
                break;
            }
            at = page.next;
        }
        for (doc, waits) in &waits {
            store.set_meta(&format!("{WAITING}{doc}"), &serde_json::to_string(waits)?)?;
        }
        let now = store.max_order();
        if !waits.is_empty() || now >= MANY as i64 {
            store.set_meta(LOOKED, &now.to_string())?;
        }
        store.settled = Some((now, directory.serial));
        Ok(now)
    }
}
