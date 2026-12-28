//! Where devices that wrote apart have set the same field: Automerge shows one of
//! the values and keeps the others (reference: `DocumentConflictAnalysis.ts` and
//! `analyzeDocumentConflicts`).
use crate::db::Db;
use crate::doc::Document;
use crate::edit::{Path, Seg};
use crate::graph::{place, seg};
use crate::plan::{self, ancestors, ById};
use crate::value::{read, read_scalar, As};
use crate::EntryMeta;
use anyhow::Result;
use automerge::{AutoCommit, ObjId, ObjType, Prop, ReadDoc, ROOT};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Debug, Default)]
pub struct Search {
    /// Only what came to light after this point; see `Db::latest_change`.
    pub since: Option<i64>,
    /// Together with `since`: older conflicts too, as long as they are open.
    pub open: bool,
    /// Stop at the first one.
    pub first_only: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Conflicts {
    pub found: Vec<Conflict>,
    pub resolved: Vec<Resolved>,
}

#[derive(Clone, Debug)]
pub struct Conflict {
    /// With the arrival of this entry the conflict was there.
    pub entry: EntryMeta,
    pub path: Path,
    /// The one the document shows comes first.
    pub sides: Vec<Side>,
    /// Nobody has decided yet.
    pub open: bool,
}
#[derive(Clone, Debug, PartialEq)]
pub struct Side {
    pub value: Value,
    /// Who wrote it.
    pub entry_id: String,
    /// What Automerge calls it.
    pub id: String,
}
#[derive(Clone, Debug)]
pub struct Resolved {
    pub entry: EntryMeta,
    pub path: Path,
    /// What there was to choose from.
    pub sides: Vec<Side>,
}

/// A conflict nobody has decided yet.
struct Open {
    at: ObjId,
    /// None in a list, where places move.
    key: Option<String>,
    values: Vec<ObjId>,
    path: Path,
    /// Its number in the result.
    found: Option<usize>,
}

fn values(am: &AutoCommit, at: &ObjId, key: &Prop) -> Vec<ObjId> {
    am.get_all(at, key.clone()).unwrap_or_default().into_iter().map(|(_, id)| id).collect()
}
/// None if the document does not show the object (any more).
fn path_of(am: &AutoCommit, at: &ObjId, key: &Prop) -> Option<Path> {
    let above = am.parents(at).ok()?.visible_path()?;
    Some(Path(above.iter().map(|(_, p)| seg(p)).chain([seg(key)]).collect()))
}
enum Now {
    Decided,
    Same,
    /// Somebody else has set the field, too.
    Grown(Prop),
}
impl Open {
    fn look(&mut self, am: &AutoCommit) -> Now {
        let keys = match &self.key {
            Some(k) => vec![Prop::Map(k.clone())],
            None => (0..am.length(&self.at)).map(Prop::Seq).collect(),
        };
        let here = |k: Prop| {
            let v = values(am, &self.at, &k);
            (v.len() > 1 && v.iter().any(|v| self.values.contains(v))).then_some((k, v))
        };
        let Some((key, values)) = keys.into_iter().find_map(here) else { return Now::Decided };
        let Some(path) = path_of(am, &self.at, &key) else { return Now::Decided };
        let grown = values.iter().any(|v| !self.values.contains(v));
        (self.path, self.values) = (path, values);
        if grown {
            Now::Grown(key)
        } else {
            Now::Same
        }
    }
}

fn sides(am: &AutoCommit, at: &ObjId, key: &Prop, entries: &HashMap<String, String>) -> Result<Vec<Side>> {
    let side = |(v, id): (automerge::Value, ObjId)| {
        let value = match &v {
            automerge::Value::Object(kind) => read(am, &id, *kind, As::Plain)?,
            automerge::Value::Scalar(s) => read_scalar(s, As::Plain),
        };
        let by = am.hash_for_opid(&id).and_then(|h| entries.get(&h.to_string()).cloned());
        Ok(Side { value, entry_id: by.unwrap_or_default(), id: id.to_string() })
    };
    am.get_all(at, key.clone())?.into_iter().rev().map(side).collect()
}

impl Db<'_> {
    /// How far the database has come. Changes that arrive later are behind it.
    pub fn latest_change(&self) -> i64 {
        // Too early a place only names documents twice.
        self.settle().unwrap_or_else(|_| self.store().settled.map_or(0, |(place, _)| place))
    }

    /// The conflicts a document has had. Decrypts only documents that were written
    /// apart at some time.
    pub fn conflicts(&self, doc_id: &str, search: &Search) -> Result<Conflicts> {
        crate::foreign::guarded(|| self.find_conflicts(doc_id, search))
    }
    fn find_conflicts(&self, doc_id: &str, search: &Search) -> Result<Conflicts> {
        let mut out = Conflicts::default();
        let mut metas = plan::grounded(self.valid_metas(doc_id)?);
        metas.retain(EntryMeta::is_replay);
        let new = |m: &EntryMeta| search.since.is_none_or(|s| m.receipt_order.is_some_and(|o| crate::store::is_after(o, s)));
        let (mut bases, mut apart) = (HashSet::new(), false);
        metas.iter().flat_map(|m| &m.dependency_ids).for_each(|d| apart |= !bases.insert(d.as_str()));
        if !apart || !(search.open || metas.iter().any(new)) {
            return Ok(out);
        }
        // As they arrived: what made the conflict is what came second.
        let metas = plan::causal_by(metas, |m| m.receipt_order.unwrap_or(0));
        let hash = |m: &EntryMeta| m.id.rsplit_once('_').map(|(_, h)| (h.to_string(), m.id.clone()));
        let entries: HashMap<String, String> = metas.iter().filter_map(hash).collect();
        let keys = self.ring_for(&metas)?;
        let mut am = AutoCommit::new();
        let mut open: Vec<Open> = vec![];
        for m in &metas {
            let before = am.get_heads();
            if let Some(change) = self.read(&keys, m)? {
                crate::foreign::check(&change)?;
                am.load_incremental(&change)?;
            }
            let after = am.get_heads();
            // Fields that may have one side more than before.
            let mut check: Vec<(ObjId, Prop)> = vec![];
            open.retain_mut(|o| {
                let path = o.path.clone();
                let now = o.look(&am);
                if let Now::Decided = now {
                    if let Some(i) = o.found {
                        out.found[i].open = false;
                    }
                    if new(m) {
                        let sides = o.found.map(|i| out.found[i].sides.clone()).unwrap_or_default();
                        out.resolved.push(Resolved { entry: m.clone(), path, sides });
                    }
                }
                let lasts = !matches!(now, Now::Decided);
                if let Now::Grown(key) = now {
                    check.push((o.at.clone(), key));
                }
                lasts
            });
            let patches = if after.len() < 2 && before.len() < 2 { vec![] } else { am.diff(&before, &after) };
            for p in patches {
                let key = match (am.object_type(&p.obj), place(&p).0.pop()) {
                    (Ok(ObjType::Map), Some(Seg::Key(k))) if p.obj != ROOT || k != "_lastModified" => Prop::Map(k),
                    (Ok(ObjType::List), Some(Seg::Index(i))) => Prop::Seq(i),
                    _ => continue,
                };
                if !check.contains(&(p.obj.clone(), key.clone())) {
                    check.push((p.obj, key));
                }
            }
            for (at, key) in check {
                let now = values(&am, &at, &key);
                // A value more than before.
                let grown =
                    now.len() > 1 && now.iter().any(|v| am.hash_for_opid(v).is_some_and(|h| after.contains(&h) && !before.contains(&h)));
                let Some(path) = path_of(&am, &at, &key).filter(|_| grown) else { continue };
                open.retain(|o| {
                    let same = o.at == at && o.values.iter().any(|v| now.contains(v));
                    if let Some(i) = o.found.filter(|_| same) {
                        out.found[i].open = false;
                    }
                    !same
                });
                let found = (new(m) || search.open).then_some(out.found.len());
                if found.is_some() {
                    let sides = sides(&am, &at, &key, &entries)?;
                    out.found.push(Conflict { entry: m.clone(), path: path.clone(), sides, open: true });
                }
                let map_key = if let Prop::Map(k) = &key { Some(k.clone()) } else { None };
                open.push(Open { at, key: map_key, values: now, path, found });
                if search.first_only && new(m) {
                    out.found.drain(..out.found.len() - 1);
                    return Ok(out);
                }
            }
        }
        out.found.retain(|c| c.open || new(&c.entry));
        if search.first_only {
            out.found.truncate(1);
        }
        Ok(out)
    }

    /// The document its authors had in common before they wrote apart, for showing
    /// what a field was. None if there is no such state.
    pub fn before_conflict(&self, doc_id: &str, conflict: &Conflict) -> Result<Option<Document>> {
        self.load_some(doc_id, |all| {
            let replay: ById = all.iter().filter(|m| m.is_replay()).map(|m| (m.id.as_str(), m)).collect();
            let mut sets = conflict.sides.iter().map(|s| ancestors(&s.entry_id, &replay));
            let first = sets.next().unwrap_or_default();
            let common: Vec<String> = sets.fold(first, |a, b| &a & &b).into_iter().map(String::from).collect();
            plan::up_to(all, &common.iter().map(String::as_str).collect::<Vec<_>>())
        })
    }
}
