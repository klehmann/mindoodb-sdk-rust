//! Only what makes up the present state of the documents: for a new device with a slow
//! connection. What a snapshot stands for stays away, and so do attachments, which are
//! fetched when somebody opens them. A later sync without this brings the rest.
use crate::entry::EntryMeta;
use crate::store::{ScanFilter, Store};
use crate::transfer::{Options, Outcome, Peer, Phase, Progress};
use anyhow::{Context, Result};
use serde_json::Value;
use std::collections::HashSet;
use std::sync::atomic::Ordering;

/// Creations first: nothing counts without them.
const LIFECYCLE: [&str; 3] = ["doc_create", "doc_delete", "doc_undelete"];

/// Puts together what several answers name, each entry once.
#[derive(Default)]
struct Needed {
    ids: Vec<String>,
    known: HashSet<String>,
}
impl Needed {
    fn add(&mut self, ids: impl IntoIterator<Item = String>) {
        for id in ids {
            if self.known.insert(id.clone()) {
                self.ids.push(id);
            }
        }
    }
    fn done(self) -> Vec<String> {
        self.ids
    }
}

pub(crate) fn needed(store: &Store) -> Result<Vec<String>> {
    let (mut out, mut last) = (Needed::default(), vec![]);
    for kind in LIFECYCLE {
        let f = ScanFilter { entry_types: vec![kind.into()], ..Default::default() };
        let found = store.scan_filtered(None, usize::MAX, &f)?.entries.into_iter().map(|m| m.id);
        if kind == "doc_create" {
            out.add(found);
        } else {
            last.extend(found);
        }
    }
    let mut after = String::new();
    loop {
        let docs = store.doc_ids(&after, 1000)?;
        let Some(end) = docs.last() else { break };
        for id in &docs {
            let plan = store.plan(id)?;
            out.add(plan.snapshot.into_iter().chain(plan.apply));
        }
        after.clone_from(end);
    }
    out.add(last);
    Ok(out.done())
}

/// The same from another device or a server. `find` gives the entries of a kind, `plan`
/// what to read of these documents.
pub(crate) fn ask(find: impl Fn(&str) -> Result<Vec<EntryMeta>>, plan: impl Fn(&[String]) -> Result<Value>) -> Result<Vec<String>> {
    const DOCS: usize = 500;
    let (mut out, mut docs, mut last) = (Needed::default(), vec![], vec![]);
    for kind in LIFECYCLE {
        let found = find(kind)?;
        if kind == "doc_create" {
            docs.extend(found.iter().map(|m| m.doc_id.clone()));
            out.add(found.into_iter().map(|m| m.id));
        } else {
            last.extend(found.into_iter().map(|m| m.id));
        }
    }
    docs.sort();
    docs.dedup();
    for some in docs.chunks(DOCS) {
        let answer = plan(some).context("the server cannot tell which entries the present state needs")?;
        for p in answer["plans"].as_array().into_iter().flatten() {
            let applied = p["entryIdsToApply"].as_array().into_iter().flatten();
            out.add([&p["snapshotEntryId"]].into_iter().chain(applied).filter_map(|id| id.as_str().map(String::from)));
        }
    }
    out.add(last);
    Ok(out.done())
}

pub(crate) fn sync(source: &dyn Peer, target: &dyn Peer, o: &Options) -> Result<Outcome> {
    let mut out = Outcome::default();
    let cancelled = || o.cancel.is_some_and(|c| c.load(Ordering::Relaxed));
    let report = |out: &Outcome, phase, page| {
        if let Some(f) = o.progress {
            let total = (phase != Phase::Planning).then_some(out.scanned as i64);
            let (transferred, bytes) = (out.transferred, out.payload_bytes);
            f(&Progress { phase, transferred, bytes, scanned: out.scanned, total, page, batch: None, batch_size: o.batch });
        }
    };
    report(&out, Phase::Planning, 0);
    let needed = source.needed()?;
    out.scanned = needed.len();
    for (i, ids) in needed.chunks(o.batch.max(1)).enumerate() {
        if cancelled() {
            out.cancelled = true;
            return Ok(out);
        }
        let have = target.has(ids)?;
        let missing: Vec<String> = ids.iter().filter(|id| !have.contains(*id)).cloned().collect();
        if !missing.is_empty() {
            let entries = source.by_id(&missing)?;
            let sizes: Vec<(String, usize)> = entries.iter().map(|e| (e.meta.id.clone(), e.data.len())).collect();
            let ack = target.put(entries)?;
            if !ack.receipts.is_empty() {
                source.receipts(&ack.receipts)?;
            }
            let refused: HashSet<&str> = ack.rejected.iter().map(|r| r.id.as_str()).collect();
            for (_, size) in sizes.iter().filter(|(id, _)| !refused.contains(id.as_str())) {
                out.transferred += 1;
                out.payload_bytes += size;
            }
            out.abandoned.extend(ack.rejected.iter().cloned());
            out.rejected.extend(ack.rejected);
            if let Some(f) = o.after_page {
                f()?;
            }
        }
        report(&out, Phase::Transferring, i + 1);
    }
    report(&out, Phase::Complete, 0);
    Ok(out)
}
