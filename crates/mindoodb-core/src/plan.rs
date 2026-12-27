//! Which snapshot to load for a document and which entries to replay on top, from
//! metadata alone (reference: `MaterializationPlanner.ts`).
use crate::EntryMeta;
use std::collections::{BTreeSet, HashMap, HashSet};

#[derive(Debug, Default, PartialEq)]
pub struct Plan {
    pub doc_id: String,
    pub snapshot: Option<String>,
    /// Dependencies first; ties in id order.
    pub apply: Vec<String>,
}

pub(crate) type ById<'a> = HashMap<&'a str, &'a EntryMeta>;

/// The entries a snapshot was taken at.
pub(crate) fn roots(snapshot: &EntryMeta) -> Vec<&str> {
    let heads: Vec<&str> =
        snapshot.extra.get("snapshotHeadEntryIds").and_then(|v| v.as_array()).into_iter().flatten().filter_map(|v| v.as_str()).collect();
    if heads.is_empty() {
        snapshot.dependency_ids.iter().map(String::as_str).collect()
    } else {
        heads
    }
}

fn covered<'a>(snapshot: &'a EntryMeta, replay: &ById<'a>, snapshots: &ById<'a>) -> HashSet<&'a str> {
    let mut out = HashSet::new();
    let mut seen = HashSet::from([snapshot.id.as_str()]);
    let mut stack = roots(snapshot);
    while let Some(id) = stack.pop() {
        if let Some(e) = replay.get(id) {
            if out.insert(id) {
                stack.extend(e.dependency_ids.iter().map(String::as_str));
            }
        } else if let Some(s) = snapshots.get(id) {
            // A change written on top of a loaded snapshot names that snapshot.
            if seen.insert(id) {
                stack.extend(roots(s));
            }
        }
    }
    out
}

/// All entries that the document's heads build on.
fn reachable<'a>(replay: &ById<'a>) -> HashSet<&'a str> {
    let referenced: HashSet<&str> = replay.values().flat_map(|e| &e.dependency_ids).map(String::as_str).collect();
    let mut stack: Vec<&str> = replay.keys().filter(|id| !referenced.contains(*id)).copied().collect();
    let mut out = HashSet::new();
    while let Some(id) = stack.pop() {
        if let Some(e) = replay.get(id) {
            if out.insert(id) {
                stack.extend(e.dependency_ids.iter().map(String::as_str));
            }
        }
    }
    out
}

/// The entry and all it builds on.
pub(crate) fn ancestors<'a>(id: &'a str, replay: &ById<'a>) -> HashSet<&'a str> {
    let mut out = HashSet::new();
    let mut stack = vec![id];
    while let Some(id) = stack.pop() {
        if let Some(e) = replay.get(id) {
            if out.insert(id) {
                stack.extend(e.dependency_ids.iter().map(String::as_str));
            }
        }
    }
    out
}

/// Whether the last word of a document's entries is a deletion. A delete or
/// undelete that another one builds on is out; of concurrent ones the newest
/// counts. Plain changes never bring a document back.
pub(crate) fn is_deleted<'a>(entries: impl Iterator<Item = &'a EntryMeta> + Clone) -> bool {
    let mut last: Vec<&EntryMeta> = entries.clone().filter(|e| matches!(e.entry_type.as_str(), "doc_delete" | "doc_undelete")).collect();
    if last.len() > 1 {
        let replay: ById = entries.map(|e| (e.id.as_str(), e)).collect();
        let superseded: HashSet<&str> =
            last.iter().flat_map(|e| ancestors(&e.id, &replay).into_iter().filter(|id| *id != e.id).collect::<Vec<_>>()).collect();
        last.retain(|e| !superseded.contains(e.id.as_str()));
    }
    last.iter().max_by_key(|e| (e.created_at, &e.id)).is_some_and(|e| e.entry_type == "doc_delete")
}

/// Leaves out what builds on entries that are missing: Automerge would hold such a
/// change back, while a deletion among them would still count. What a snapshot
/// covers may be gone (reference: `pruneToGroundedEntries`).
pub(crate) fn grounded(entries: Vec<EntryMeta>) -> Vec<EntryMeta> {
    let replay: ById = entries.iter().filter(|e| e.is_replay()).map(|e| (e.id.as_str(), e)).collect();
    let snapshots = || entries.iter().filter(|e| e.entry_type == "doc_snapshot");
    // A change can also build on the snapshot itself, if that was all there was.
    let mut covered: HashSet<&str> = snapshots().map(|e| e.id.as_str()).collect();
    let mut stack: Vec<&str> = snapshots().flat_map(roots).collect();
    while let Some(id) = stack.pop() {
        if covered.insert(id) {
            stack.extend(replay.get(id).into_iter().flat_map(|e| &e.dependency_ids).map(String::as_str));
        }
    }
    let mut dependents: HashMap<&str, Vec<&str>> = HashMap::new();
    let mut loose: HashSet<&str> = HashSet::new();
    for e in replay.values().filter(|e| !covered.contains(e.id.as_str())) {
        for d in &e.dependency_ids {
            if replay.contains_key(d.as_str()) {
                dependents.entry(d).or_default().push(&e.id);
            } else if !covered.contains(d.as_str()) {
                loose.insert(&e.id);
            }
        }
    }
    let mut stack: Vec<&str> = loose.iter().copied().collect();
    while let Some(id) = stack.pop() {
        stack.extend(dependents.get(id).into_iter().flatten().copied().filter(|d| loose.insert(d)));
    }
    let loose: HashSet<String> = loose.into_iter().map(String::from).collect();
    entries.into_iter().filter(|e| !loose.contains(&e.id)).collect()
}

/// What the state at `heads` consists of, with the snapshots that fit in it. Heads
/// that are not there are left out.
pub(crate) fn up_to(entries: Vec<EntryMeta>, heads: &[&str]) -> Vec<EntryMeta> {
    let replay: ById = entries.iter().filter(|e| e.is_replay()).map(|e| (e.id.as_str(), e)).collect();
    let within: HashSet<String> = heads.iter().flat_map(|h| ancestors(h, &replay)).map(String::from).collect();
    let fits = |e: &EntryMeta| {
        let r = roots(e);
        within.contains(&e.id) || (e.entry_type == "doc_snapshot" && !r.is_empty() && r.iter().all(|r| within.contains(*r)))
    };
    entries.into_iter().filter(fits).collect()
}

/// By time, but nothing before what it builds on: the clock may stand still between
/// two changes or differ between devices.
pub(crate) fn causal(entries: Vec<EntryMeta>) -> Vec<EntryMeta> {
    causal_by(entries, |e| e.created_at)
}
/// The same with the times that access rules go by. What builds on a later change
/// counts from then on.
pub(crate) fn by_trusted_time(entries: Vec<EntryMeta>, now: i64) -> Vec<(i64, EntryMeta)> {
    let mut at: HashMap<String, i64> = HashMap::new();
    let mut out = vec![];
    for e in causal_by(entries, |e| e.trusted_time(now)) {
        let time = e.dependency_ids.iter().filter_map(|d| at.get(d).copied()).fold(e.trusted_time(now), i64::max);
        at.insert(e.id.clone(), time);
        out.push((time, e));
    }
    out.sort_by_key(|(time, _)| *time);
    out
}
pub(crate) fn causal_by(entries: Vec<EntryMeta>, time: impl Fn(&EntryMeta) -> i64) -> Vec<EntryMeta> {
    let at: HashMap<String, usize> = entries.iter().enumerate().map(|(i, e)| (e.id.clone(), i)).collect();
    let deps = |e: &EntryMeta| -> Vec<usize> {
        let ids = if e.entry_type == "doc_snapshot" { roots(e) } else { e.dependency_ids.iter().map(String::as_str).collect() };
        ids.into_iter().filter_map(|d| at.get(d).copied()).collect()
    };
    let mut open: Vec<usize> = entries.iter().map(|e| deps(e).len()).collect();
    let mut dependents: Vec<Vec<usize>> = vec![vec![]; entries.len()];
    for (i, e) in entries.iter().enumerate() {
        deps(e).into_iter().for_each(|d| dependents[d].push(i));
    }
    let key = |i: usize| (time(&entries[i]), entries[i].id.as_str(), i);
    let mut ready: BTreeSet<_> = (0..entries.len()).filter(|i| open[*i] == 0).map(key).collect();
    let mut order = vec![];
    while let Some((.., i)) = ready.pop_first() {
        order.push(i);
        for &d in &dependents[i] {
            open[d] -= 1;
            if open[d] == 0 {
                ready.insert(key(d));
            }
        }
    }
    // Only damaged metadata has a cycle; still return every entry.
    let mut rest: Vec<usize> = (0..entries.len()).filter(|i| open[*i] > 0).collect();
    rest.sort_by_key(|i| key(*i));
    order.extend(rest);
    let mut entries: Vec<Option<EntryMeta>> = entries.into_iter().map(Some).collect();
    order.into_iter().filter_map(|i| entries[i].take()).collect()
}

fn dependencies_first(ids: &HashSet<&str>, replay: &ById) -> Vec<String> {
    let mut open: HashMap<&str, usize> = HashMap::new();
    let mut dependents: HashMap<&str, Vec<&str>> = HashMap::new();
    for id in ids {
        let deps = replay[id].dependency_ids.iter().map(String::as_str).filter(|d| ids.contains(d));
        open.insert(id, deps.clone().count());
        for d in deps {
            dependents.entry(d).or_default().push(id);
        }
    }
    let mut ready: BTreeSet<&str> = open.iter().filter(|(_, n)| **n == 0).map(|(id, _)| *id).collect();
    let mut out = Vec::with_capacity(ids.len());
    while let Some(id) = ready.pop_first() {
        out.push(id.to_string());
        for d in dependents.get(id).into_iter().flatten() {
            let n = open.get_mut(d).expect("dependent is in the set");
            *n -= 1;
            if *n == 0 {
                ready.insert(d);
            }
        }
    }
    if out.len() != ids.len() {
        // Only damaged metadata has a cycle; still return every entry.
        out = ids.iter().map(|s| s.to_string()).collect();
        out.sort();
    }
    out
}

pub fn plan(doc_id: &str, entries: &[EntryMeta]) -> Plan {
    let by_id = |keep: fn(&EntryMeta) -> bool| entries.iter().filter(|e| keep(e)).map(|e| (e.id.as_str(), e)).collect::<ById>();
    let replay = by_id(EntryMeta::is_replay);
    let snapshots = by_id(|e| e.entry_type == "doc_snapshot");
    let needed = reachable(&replay);
    let mut best: Option<(&EntryMeta, HashSet<&str>, usize)> = None;
    for s in entries.iter().filter(|e| e.entry_type == "doc_snapshot") {
        let c = covered(s, &replay, &snapshots);
        let n = needed.iter().filter(|id| c.contains(*id)).count();
        if best.as_ref().is_none_or(|(b, _, m)| (n, s.created_at) > (*m, b.created_at)) {
            best = Some((s, c, n));
        }
    }
    let open = match &best {
        Some((_, c, _)) => needed.iter().filter(|id| !c.contains(*id)).copied().collect(),
        None => needed,
    };
    Plan { doc_id: doc_id.into(), snapshot: best.map(|(s, ..)| s.id.clone()), apply: dependencies_first(&open, &replay) }
}
