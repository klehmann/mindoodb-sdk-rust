//! How many related documents a row has, and their totals (reference:
//! `executeQueryRelated.ts`). They are there before paging, so that rows can be left
//! out and sorted by them.
use super::aggregate::{identity, side_values, uncovered, Join, Side, Sums, Totals};
use super::{fail, seen, Filter, SortBy, SortKey};
use crate::db::Db;
use crate::expr::{Context, Expr};
use crate::summary::sql::Condition;
use crate::summary::{Coverage, Position, Summary, SummaryEntry, UpdateOptions};
use anyhow::Result;
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

const ENTRIES: usize = 4;
/// So many results are kept for each summary.
const KEPT: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Require {
    /// Only rows that have related documents.
    Some,
    /// Only rows that have none.
    None,
}
#[derive(Clone, Debug, Default)]
pub struct Related<'a> {
    /// None means that of the rows.
    pub db: Option<Db<'a>>,
    /// The field of the row that has the id of the related document, or a list of ids.
    pub local_key: Option<String>,
    /// Without `local_key` it has one condition with `v.parent` or `v.parentDocId`.
    pub filter: Option<Filter>,
    pub totals: Totals,
    pub require: Option<Require>,
    /// Over `count` and the totals, like fields.
    pub having: Option<Filter>,
}
/// By name.
pub type RelatedEntries<'a> = BTreeMap<String, Related<'a>>;

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Figures {
    pub count: usize,
    /// Null where there was no number.
    pub totals: BTreeMap<String, Value>,
}
pub(super) type RowFigures = BTreeMap<String, Figures>;

enum Found {
    /// By the value on their side.
    Groups(HashMap<String, Sums>),
    /// The values of the totals by document, because a row may have a list of them.
    Docs(HashMap<String, Vec<Value>>),
}
/// Results with the position of the summary they were made from.
#[derive(Default)]
pub(crate) struct Kept {
    found: Vec<(String, Position, Arc<Found>)>,
    /// How often there was none to use.
    made: u64,
}

pub(super) struct Plan<'q> {
    name: &'q str,
    related: &'q Related<'q>,
    join: Join,
    having: Option<Expr>,
    found: Arc<Found>,
}
/// Whether rows or their order depend on them.
pub(super) fn decide(all: &RelatedEntries, sort_by: &[SortKey]) -> bool {
    all.values().any(|r| r.require.is_some() || r.having.is_some()) || sort_by.iter().any(|k| matches!(k.by, SortBy::Related { .. }))
}
fn check_sort(all: &RelatedEntries, sort_by: &[SortKey]) -> Result<()> {
    for k in sort_by {
        let SortBy::Related { name, total } = &k.by else { continue };
        if all.is_empty() {
            return fail(format!("sortBy refers to related entry \"{name}\", but the query has no related entries."));
        }
        let Some(r) = all.get(name) else {
            return fail(format!("sortBy refers to related entry \"{name}\", which the query does not define."));
        };
        if let Some(t) = total.as_ref().filter(|t| !r.totals.contains_key(*t)) {
            return fail(format!("sortBy refers to total \"{t}\" of related entry \"{name}\", which it does not define."));
        }
    }
    Ok(())
}

impl Summary<'_> {
    /// How often figures for related documents were computed from this summary.
    pub fn figures_made(&self) -> u64 {
        self.figures_kept().made
    }
    pub(super) fn related<'q>(
        &self,
        all: &'q RelatedEntries<'q>,
        sort_by: &[SortKey],
        o: &UpdateOptions,
    ) -> Result<(Vec<Plan<'q>>, Coverage)> {
        check_sort(all, sort_by)?;
        if all.len() > ENTRIES {
            return fail(format!("A query can have at most {ENTRIES} related entries."));
        }
        let mut coverage = Coverage::Full;
        let mut out = vec![];
        for (name, related) in all {
            let what = format!("Related \"{name}\"");
            let join = Join::plan(&what, related.local_key.as_ref(), related.filter.as_ref())?;
            let having = related.having.as_ref().map(|f| f.parsed(&format!("Having of related \"{name}\""))).transpose()?;
            if related.totals.contains_key("count") {
                return fail(format!("{what} names a total \"count\", which is reserved."));
            }
            if let Some(h) = &having {
                let known: Vec<String> =
                    ["count"].into_iter().chain(related.totals.keys().map(String::as_str)).map(|n| format!("\"{n}\"")).collect();
                let needs = h.needs();
                if needs.parent || needs.fields.iter().any(|f| !known.contains(&format!("\"{f}\""))) {
                    return fail(format!("Having of related \"{name}\" can only read {}.", known.join(", ")));
                }
                super::check_expressions([h].into_iter(), false)?;
            }
            let child = related.db.as_ref().map_or_else(|| Ok(self.clone()), |db| db.summary())?;
            let complete = child.update_with(o)?;
            coverage = coverage.and(if complete { child.coverage() } else { Coverage::Rebuilding });
            if let Side::Field(f) = &join.parent {
                uncovered(&self.config()?, [f].into_iter()).or_else(|e| fail(format!("{what}: {e}")))?;
            }
            let found = child.figures(&join, &related.totals).or_else(|e| match e.is::<super::QueryError>() {
                true => fail(format!("{what}: {e}")),
                false => Err(e),
            })?;
            out.push(Plan { name, related, join, having, found });
        }
        Ok((out, coverage))
    }
    fn figures(&self, join: &Join, totals: &Totals) -> Result<Arc<Found>> {
        let c = self.config()?;
        let mut used = join.filter.as_ref().map(|f| f.needs().fields).unwrap_or_default();
        if let Side::Field(f) = &join.child {
            used.push(f.clone());
        }
        uncovered(&c, used.iter().chain(totals.values().map(|t| &t.field)))?;
        let signature = json!([join.child, join.filter, totals]).to_string();
        let at = self.position();
        let mut kept = self.figures_kept();
        kept.found.retain(|(_, position, _)| *position == at);
        if let Some((_, _, found)) = kept.found.iter().find(|(s, ..)| *s == signature) {
            return Ok(found.clone());
        }
        drop(kept);
        let filter = join.filter.as_ref();
        let found = Arc::new(match &join.child {
            Side::Field(f) => {
                let (groups, _) = self.groups(std::slice::from_ref(f), totals, filter, vec![], &c)?;
                Found::Groups(groups.into_values().map(|(key, sums)| (identity(&key[0]), sums)).collect())
            }
            Side::DocId => {
                let fields: Vec<&String> = totals.values().map(|t| &t.field).collect();
                let mut docs = HashMap::new();
                self.each(filter, Vec::<Condition>::new(), &fields, &c, |id, values| {
                    docs.insert(id.to_string(), values.to_vec());
                    Ok(())
                })?;
                Found::Docs(docs)
            }
        });
        let mut kept = self.figures_kept();
        kept.made += 1;
        if kept.found.len() >= KEPT {
            kept.found.remove(0);
        }
        kept.found.push((signature, at, found.clone()));
        Ok(found)
    }
}
impl Plan<'_> {
    fn of(&self, e: &SummaryEntry, doc: &Value) -> Result<Figures> {
        let values = side_values(&self.join.parent, &e.doc_id, doc);
        let none = Sums::default();
        let mut own = Sums::default();
        let sums = match &*self.found {
            Found::Groups(groups) => {
                if let Side::Field(f) = &self.join.parent {
                    if super::field_value(super::object(doc), f).is_some_and(Value::is_array) {
                        return fail(format!(
                            "Related \"{}\": field \"{f}\" of \"{}\" holds a list, which can only join related documents by their id \
                             (localKey).",
                            self.name, e.doc_id
                        ));
                    }
                }
                values.first().and_then(|v| groups.get(&identity(v))).unwrap_or(&none)
            }
            Found::Docs(docs) => {
                for d in values.iter().filter_map(|v| docs.get(v.as_str()?)) {
                    own.add(&self.related.totals, d);
                }
                &own
            }
        };
        Ok(Figures { count: sums.count, totals: sums.totals(&self.related.totals) })
    }
}
/// None if the row is left out.
pub(super) fn row_figures(plans: &[Plan], e: &SummaryEntry) -> Result<Option<RowFigures>> {
    let mut out = RowFigures::new();
    if plans.is_empty() {
        return Ok(Some(out));
    }
    let doc = seen(e).doc;
    for p in plans {
        let f = p.of(e, &doc)?;
        let kept = match p.related.require {
            Some(Require::Some) => f.count > 0,
            Some(Require::None) => f.count == 0,
            None => true,
        };
        let meets = |h: &Expr| {
            let mut doc = Map::from_iter(f.totals.clone());
            doc.insert("count".into(), f.count.into());
            h.test(&Context::of(&doc.into()))
        };
        if !kept || !p.having.as_ref().is_none_or(meets) {
            return Ok(None);
        }
        out.insert(p.name.into(), f);
    }
    Ok(Some(out))
}
