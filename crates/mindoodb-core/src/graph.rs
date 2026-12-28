//! How the changes of a document build on each other, for showing them as a graph
//! (reference: `DocumentDagAnalysis.ts` and `describeDocumentDagEntry`).
use crate::attribution::Attribution;
use crate::db::Db;
use crate::edit::{Path, Seg};
use crate::plan::{self, ancestors, roots, ById};
use crate::EntryMeta;
use anyhow::Result;
use automerge::{Change, Patch, PatchAction, Prop, ReadDoc};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

#[derive(Clone, Debug, Default)]
pub struct Graph {
    /// The changes nothing builds on. More than one: devices have written apart.
    pub heads: Vec<String>,
    /// How many lines are needed to draw it.
    pub lanes: usize,
    /// None comes before one it builds on.
    pub nodes: Vec<Node>,
    /// One for each head.
    pub branches: Vec<Branch>,
}
impl Graph {
    pub fn node(&self, entry_id: &str) -> Option<&Node> {
        self.nodes.iter().find(|n| n.entry.id == entry_id)
    }
}

/// A change or a snapshot.
#[derive(Clone, Debug)]
pub struct Node {
    pub entry: EntryMeta,
    /// See `Details`. Only from `graph_with_actors`, and none for a snapshot.
    pub actor: Option<String>,
    /// What builds on it.
    pub children: Vec<String>,
    /// The heads that contain it.
    pub heads: Vec<String>,
    /// The lines it is on, its own first.
    pub lanes: Vec<usize>,
    /// Joins what was written apart.
    pub merge: bool,
    /// Several changes build on it.
    pub fork: bool,
    /// Whether the document is deleted after it.
    pub deleted: bool,
}

/// The document as the author of a head saw it. `Db::get_at_heads` reads it.
#[derive(Clone, Debug)]
pub struct Branch {
    pub head: String,
    pub entries: Vec<String>,
    /// Where reading it starts.
    pub snapshot: Option<String>,
    pub deleted: bool,
}

/// What is in a change.
#[derive(Clone, Debug)]
pub struct Details {
    pub entry: EntryMeta,
    /// Which device or session wrote it, as Automerge counts them.
    pub actor: String,
    pub message: Option<String>,
    pub attribution: Option<Attribution>,
    pub operations: usize,
    /// The fields it changed: `title`, `rows[].name`.
    pub touched: Vec<String>,
    /// `{ actorId, hash, seq, dependencyHashes, opCount, actionCounts, touchedKeys, operations }` for
    /// experts, with the first operations.
    pub decoded: Value,
}

fn build(entries: &[EntryMeta]) -> Graph {
    let replay: ById = entries.iter().filter(|e| e.is_replay()).map(|e| (e.id.as_str(), e)).collect();
    let place: HashMap<&str, usize> = entries.iter().enumerate().map(|(i, e)| (e.id.as_str(), i)).collect();
    // What an entry stands on, as far as it is here, the oldest first.
    let bases = |e: &EntryMeta| -> Vec<&str> {
        let ids = if e.is_replay() { e.dependency_ids.iter().map(String::as_str).collect() } else { roots(e) };
        let mut here: Vec<&str> = ids.into_iter().filter_map(|id| replay.get(id).map(|e| e.id.as_str())).collect();
        here.sort_by_key(|id| place[id]);
        here
    };
    let mut children: HashMap<&str, Vec<String>> = HashMap::new();
    for e in entries.iter().filter(|e| e.is_replay()) {
        bases(e).into_iter().for_each(|b| children.entry(b).or_default().push(e.id.clone()));
    }
    let heads: Vec<&str> =
        entries.iter().map(|e| e.id.as_str()).filter(|id| replay.contains_key(id) && !children.contains_key(id)).collect();
    let within: Vec<HashSet<&str>> = heads.iter().map(|h| ancestors(h, &replay)).collect();

    // Backwards from the heads: a change continues the line of the first one that builds on it.
    let mut lanes: HashMap<&str, Vec<usize>> = heads.iter().enumerate().map(|(i, h)| (*h, vec![i])).collect();
    let mut count = heads.len();
    for e in entries.iter().rev().filter(|e| e.is_replay()) {
        let own = lanes[e.id.as_str()][0];
        for (i, b) in bases(e).into_iter().enumerate() {
            let lane = match lanes.get(b) {
                _ if i == 0 => own,
                Some(l) => l[0],
                None => {
                    count += 1;
                    count - 1
                }
            };
            for id in [b, &e.id] {
                let on = lanes.entry(id).or_default();
                if !on.contains(&lane) && (i > 0 || id == b) {
                    on.push(lane);
                }
            }
        }
    }

    let ended = entries.iter().any(|e| e.entry_type == "doc_delete");
    let deleted = |ids: &[&str]| {
        let all: HashSet<&str> = if ended { ids.iter().flat_map(|id| ancestors(id, &replay)).collect() } else { HashSet::new() };
        plan::is_deleted(all.iter().map(|id| replay[id]))
    };
    let node = |e: &EntryMeta| {
        let id = e.id.as_str();
        let at = if e.is_replay() { vec![id] } else { bases(e) };
        let in_head = |i: &usize| !at.is_empty() && at.iter().all(|a| within[*i].contains(a));
        let mut on: Vec<usize> = vec![];
        for lane in at.iter().flat_map(|a| if e.is_replay() { &lanes[a][..] } else { &lanes[a][..1] }) {
            if !on.contains(lane) {
                on.push(*lane);
            }
        }
        let children = if e.is_replay() { children.get(id).cloned().unwrap_or_default() } else { vec![] };
        Node {
            heads: (0..heads.len()).filter(in_head).map(|i| heads[i].to_string()).collect(),
            lanes: on,
            merge: bases(e).len() > 1,
            fork: children.len() > 1,
            children,
            deleted: deleted(&at),
            actor: None,
            entry: e.clone(),
        }
    };
    let branch = |(head, within): (&&str, &HashSet<&str>)| Branch {
        head: head.to_string(),
        entries: entries.iter().map(|e| e.id.as_str()).filter(|id| within.contains(id)).map(String::from).collect(),
        snapshot: plan::plan("", &plan::up_to(entries.to_vec(), &[head])).snapshot,
        deleted: deleted(&[head]),
    };
    Graph {
        nodes: entries.iter().map(node).collect(),
        branches: heads.iter().zip(&within).map(branch).collect(),
        heads: heads.into_iter().map(String::from).collect(),
        lanes: count,
    }
}

pub(crate) fn seg(p: &Prop) -> Seg {
    match p {
        Prop::Map(k) => Seg::Key(k.clone()),
        Prop::Seq(i) => Seg::Index(*i),
    }
}
/// The place a patch is about; for text the text as a whole.
pub(crate) fn place(p: &Patch) -> Path {
    let last = match &p.action {
        PatchAction::PutMap { key, .. } | PatchAction::DeleteMap { key } => Some(Seg::Key(key.clone())),
        PatchAction::PutSeq { index, .. } | PatchAction::Insert { index, .. } | PatchAction::DeleteSeq { index, .. } => {
            Some(Seg::Index(*index))
        }
        PatchAction::Increment { prop, .. } | PatchAction::Conflict { prop } => Some(seg(prop)),
        PatchAction::SpliceText { .. } | PatchAction::Mark { .. } => None,
    };
    Path(p.path.iter().map(|(_, p)| seg(p)).chain(last).collect())
}
fn pattern(path: &Path) -> String {
    let mut s = String::new();
    for seg in &path.0 {
        match seg {
            Seg::Index(_) => s += "[]",
            Seg::Key(k) if s.is_empty() => s += k,
            Seg::Key(k) => s = s + "." + k,
        }
    }
    s
}

const PREVIEWS: usize = 12;
fn preview(v: &Value) -> Value {
    let text = match v {
        Value::Null => return Value::Null,
        Value::String(s) => s.clone(),
        v => v.to_string(),
    };
    match text.chars().count() {
        0..=80 => json!(text),
        _ => json!(text.chars().take(77).chain("...".chars()).collect::<String>()),
    }
}
fn decoded(c: &Change) -> Result<Value> {
    let v = serde_json::to_value(c.decode())?;
    let ops = v["ops"].as_array().map(Vec::as_slice).unwrap_or_default();
    let (mut counts, mut keys) = (BTreeMap::<&str, usize>::new(), BTreeSet::new());
    for op in ops {
        *counts.entry(op["action"].as_str().unwrap_or("unknown")).or_default() += 1;
        keys.extend(op["key"].as_str());
    }
    let one = |op: &Value| {
        let key = op["key"].as_str().or(op["elemId"].as_str());
        let mut one = json!({ "action": op["action"], "key": key, "obj": op["obj"], "valuePreview": preview(&op["value"]) });
        if op["insert"].is_boolean() {
            one["insert"] = op["insert"].clone();
        }
        one
    };
    Ok(json!({
        "actorId": v["actor"], "hash": c.hash().to_string(), "seq": v["seq"], "dependencyHashes": v["deps"], "opCount": ops.len(),
        "actionCounts": counts, "touchedKeys": keys, "operations": ops.iter().take(PREVIEWS).map(one).collect::<Vec<_>>(),
    }))
}

impl Db<'_> {
    /// The changes of a document, on request as they were at an author time.
    pub fn graph(&self, doc_id: &str, at: Option<i64>) -> Result<Graph> {
        let mut metas = self.valid_metas(doc_id)?;
        metas.retain(|m| at.is_none_or(|t| m.created_at <= t));
        Ok(build(&plan::causal(plan::grounded(metas))))
    }

    /// The same, and who wrote each change, for which it reads them all.
    pub fn graph_with_actors(&self, doc_id: &str, at: Option<i64>) -> Result<Graph> {
        let mut g = self.graph(doc_id, at)?;
        let metas: Vec<EntryMeta> = g.nodes.iter().map(|n| n.entry.clone()).collect();
        let keys = self.ring_for(&metas)?;
        for n in g.nodes.iter_mut().filter(|n| n.entry.is_replay()) {
            let change = self.read(&keys, &n.entry).ok().flatten();
            n.actor = change.and_then(|c| crate::foreign::change(&c).ok()).map(|c| c.actor_id().to_string());
        }
        Ok(g)
    }

    /// What a change did. None for a snapshot and for an entry that is not of this
    /// document, does not count or whose document cannot be read back to it.
    pub fn describe(&self, doc_id: &str, entry_id: &str) -> Result<Option<Details>> {
        crate::foreign::guarded(|| self.read_details(doc_id, entry_id))
    }
    fn read_details(&self, doc_id: &str, entry_id: &str) -> Result<Option<Details>> {
        let Some(mut doc) = self.get_at_heads(doc_id, &[entry_id])? else { return Ok(None) };
        let after = doc.am.get_heads();
        let [hash] = after[..] else { return Ok(None) };
        let (Some(change), Some(entry)) = (doc.am.get_change_by_hash(&hash), self.store().get_meta(entry_id)?) else { return Ok(None) };
        let all: BTreeSet<String> = doc.am.diff(change.deps(), &after).iter().map(|p| pattern(&place(p))).collect();
        // A new list is named by what is in it.
        let holds = |p: &str| all.iter().any(|q| q.strip_prefix(p).is_some_and(|rest| rest.starts_with(['.', '['])));
        Ok(Some(Details {
            entry,
            actor: change.actor_id().to_string(),
            message: change.message().map(String::from),
            attribution: change.message().and_then(Attribution::decode),
            operations: change.len(),
            decoded: decoded(&change)?,
            touched: all.iter().filter(|p| !p.is_empty() && !holds(p)).cloned().collect(),
        }))
    }
}
