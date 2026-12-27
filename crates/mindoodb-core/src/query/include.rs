//! Related documents next to the rows of a query, also of other databases and tenants
//! (reference: `executeQueryInclude.ts`). One pass over the related documents finds
//! those of all rows.
use super::aggregate::{identity, side_values, Join, Side};
use super::{check_expressions, fail, project, seen, Filter, Finder, Order, Row, SortBy, SortKey};
use crate::db::Db;
use crate::summary::sql::{self, Condition};
use crate::summary::{Coverage, Select, Summary, SummaryConfig, SummaryEntry, UpdateOptions};
use anyhow::Result;
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Includes inside includes.
const DEPTH: usize = 3;
/// Of related documents per row, without a limit of its own.
const LIMIT: usize = 200;
/// With more values SQLite does not help.
const VALUES: usize = 10_000;

/// By the name of the slot.
pub type Includes<'a> = BTreeMap<String, Include<'a>>;
#[derive(Clone, Debug, Default)]
pub struct Include<'a> {
    /// None means that of the row.
    pub db: Option<Db<'a>>,
    /// False: at most one can match.
    pub many: bool,
    /// The field of the row that has the id of the related document, or a list of ids.
    pub local_key: Option<String>,
    /// Without `local_key` it has one condition with `v.parent` or `v.parentDocId`.
    pub filter: Option<Filter>,
    pub fields: Option<Vec<String>>,
    pub sort_by: Vec<SortKey>,
    /// Per row.
    pub limit: Option<usize>,
    pub include: Includes<'a>,
}
impl Include<'_> {
    /// The document whose id is in this field.
    pub fn one(local_key: &str) -> Self {
        Self { local_key: Some(local_key.into()), ..Self::default() }
    }
    /// All documents that match.
    pub fn many(filter: impl Into<Filter>) -> Self {
        Self { many: true, filter: Some(filter.into()), ..Self::default() }
    }
    pub fn fields(self, fields: &[&str]) -> Self {
        Self { fields: Some(fields.iter().map(|f| f.to_string()).collect()), ..self }
    }
}
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(untagged)]
pub enum Included {
    One(Option<Box<Row>>),
    Many(Vec<Row>),
}
impl Included {
    pub fn one(&self) -> Option<&Row> {
        match self {
            Self::One(r) => r.as_deref(),
            Self::Many(_) => None,
        }
    }
    pub fn many(&self) -> &[Row] {
        match self {
            Self::One(_) => &[],
            Self::Many(r) => r,
        }
    }
}
pub(super) type Slots = BTreeMap<String, Included>;

/// Checked.
pub(super) struct Plan<'q, 'a> {
    slot: &'q str,
    /// `Include "a.b"`.
    what: String,
    include: &'q Include<'a>,
    join: Join,
    inner: Vec<Plan<'q, 'a>>,
}
pub(super) fn plan<'q, 'a>(all: &'q Includes<'a>, path: &str, depth: usize) -> Result<Vec<Plan<'q, 'a>>> {
    all.iter()
        .map(|(slot, include)| {
            if slot.trim().is_empty() {
                return fail("Include slot names must not be empty.");
            }
            let path = if path.is_empty() { slot.clone() } else { format!("{path}.{slot}") };
            let what = format!("Include \"{path}\"");
            if depth > DEPTH {
                return fail(format!("{what} nests {depth} levels deep, more than the maximum of {DEPTH}."));
            }
            if !include.many && !include.sort_by.is_empty() {
                return fail(format!("{what} finds one document: sortBy is meaningless there."));
            }
            if !include.many && include.limit.is_some() {
                return fail(format!("{what} finds one document: limit is meaningless there."));
            }
            for k in &include.sort_by {
                match &k.by {
                    SortBy::TextScore => return fail(format!("{what} sorts by textScore, but includes have no text clause.")),
                    SortBy::Nearness => return fail(format!("{what} sorts by nearness, but includes have no near clause.")),
                    SortBy::Distance => return fail(format!("{what} sorts by distance, but includes have no geo clause.")),
                    SortBy::Related { .. } => return fail(format!("{what} sorts by a related entry, but includes have none.")),
                    SortBy::Expr(e) if e.needs().parent => {
                        return fail(format!("{what} sorts by a field of the parent. Sorting applies to the related documents only."));
                    }
                    SortBy::Expr(e) => check_expressions([e].into_iter(), false).or_else(|e| fail(format!("{what}: {e}")))?,
                    SortBy::Field(_) => {}
                }
            }
            let join = Join::plan(&what, include.local_key.as_ref(), include.filter.as_ref())?;
            Ok(Plan { slot, what, include, join, inner: plan(&include.include, &path, depth + 1)? })
        })
        .collect()
}
/// All databases that are read.
pub(super) fn databases<'q, 'a>(all: &'q Includes<'a>, out: &mut Vec<&'q Db<'a>>) {
    for i in all.values() {
        out.extend(&i.db);
        databases(&i.include, out);
    }
}
impl Plan<'_, '_> {
    fn check(&self, parent: &SummaryConfig, child: &SummaryConfig) -> Result<()> {
        let what = &self.what;
        if let Side::Field(f) = &self.join.parent {
            if !parent.covers(f) {
                return fail(format!(
                    "{what} reads parent field \"{f}\", which is not covered by the summary configuration of the parent database \
                     (check include/exclude in SummaryConfig)."
                ));
            }
        }
        let mut fields = self.join.filter.as_ref().map(|f| f.needs().fields).unwrap_or_default();
        fields.extend(super::sort_fields(&self.include.sort_by));
        if let Side::Field(f) = &self.join.child {
            fields.push(f.clone());
        }
        match fields.iter().find(|f| !child.covers(f)) {
            Some(f) => fail(format!(
                "{what} references field \"{f}\", which is not covered by the summary configuration of the database it looks up \
                 (check include/exclude in SummaryConfig)."
            )),
            None => Ok(()),
        }
    }
}

impl<'a> Summary<'a> {
    /// The related documents of rows of this summary, for each of them.
    pub(super) fn include(&self, plans: &[Plan<'_, 'a>], parents: &[&SummaryEntry], o: &UpdateOptions) -> Result<(Vec<Slots>, Coverage)> {
        let mut out = vec![Slots::new(); parents.len()];
        let mut coverage = Coverage::Full;
        for p in plans {
            let (found, c) = self.slot(p, parents, o)?;
            coverage = coverage.and(c);
            for (slots, included) in out.iter_mut().zip(found) {
                slots.insert(p.slot.into(), included);
            }
        }
        Ok((out, coverage))
    }
    fn slot(&self, p: &Plan<'_, 'a>, parents: &[&SummaryEntry], o: &UpdateOptions) -> Result<(Vec<Included>, Coverage)> {
        let child = p.include.db.as_ref().map_or_else(|| Ok(self.clone()), |db| db.summary())?;
        let complete = child.update_with(o)?;
        let c = child.config()?;
        p.check(&self.config()?, &c)?;
        let mut coverage = if complete { child.coverage() } else { Coverage::Rebuilding };

        let mut values: Vec<Value> = vec![];
        let mut wanted: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, e) in parents.iter().enumerate() {
            for v in side_values(&p.join.parent, &e.doc_id, &seen(e).doc) {
                wanted
                    .entry(identity(&v))
                    .or_insert_with(|| {
                        values.push(v);
                        vec![]
                    })
                    .push(i);
            }
        }
        let order = Order::new(child.db(), &p.include.sort_by, Some(p.include.limit.unwrap_or(LIMIT)), 0);
        let mut hits: Vec<Finder> = parents.iter().map(|_| Finder::new(&order)).collect();
        // Nothing changes until the related documents are read.
        let table = child.read();
        if !values.is_empty() {
            let few = |f: &String| if values.len() > VALUES { None } else { Condition::joins(f, &values.iter().collect::<Vec<_>>(), &c) };
            let mut parts = match &p.join.child {
                Side::DocId => vec![Condition::ids(values.iter().filter_map(Value::as_str))],
                Side::Field(f) => few(f).into_iter().collect(),
            };
            parts.extend(p.join.filter.as_ref().map(|f| sql::compile(f, &c)));
            let origin = child.db().origin();
            table.select(&Condition::all(parts), &Select::default(), |e| {
                let seen = seen(&e);
                let context = seen.context(&origin);
                if p.join.filter.as_ref().is_some_and(|f| !f.test(&context)) {
                    return Ok(true);
                }
                let keys = side_values(&p.join.child, &e.doc_id, &seen.doc);
                let mut of: Vec<usize> = keys.iter().filter_map(|k| wanted.get(&identity(k))).flatten().copied().collect();
                of.sort_unstable();
                of.dedup();
                for i in &of {
                    hits[*i].push(order.hit(&e.doc_id, &context, None));
                }
                Ok(true)
            })?;
        }
        // Only what is shown gets includes of its own.
        let mut pages = vec![];
        for (parent, hits) in parents.iter().zip(hits) {
            if !p.include.many && hits.total > 1 {
                let some: Vec<&str> = hits.hits.iter().take(3).map(|h| h.place.doc_id.as_str()).collect();
                return fail(format!(
                    "{} expects one related document, but {} match for \"{}\" ({}{}). Use cardinality \"many\" or a filter that \
                     matches one.",
                    p.what,
                    hits.total,
                    parent.doc_id,
                    some.join(", "),
                    if hits.total > 3 { ", …" } else { "" }
                ));
            }
            pages.push(hits.page().hits);
        }
        let shown: BTreeSet<&str> = pages.iter().flatten().map(|h| h.place.doc_id.as_str()).collect();
        let found: Vec<SummaryEntry> = shown.into_iter().filter_map(|id| table.get(id).transpose()).collect::<Result<_>>()?;
        drop(table);
        let entries: Vec<&SummaryEntry> = found.iter().collect();
        let (inner, below) = child.include(&p.inner, &entries, o)?;
        coverage = coverage.and(below);
        let mut rows: HashMap<&str, Row> = HashMap::new();
        for (e, slots) in entries.iter().zip(inner) {
            let includes = (!p.inner.is_empty()).then_some(slots);
            let fields = project(seen(e).doc, p.include.fields.as_deref());
            rows.insert(&e.doc_id, Row { includes, ..Row::new(&e.doc_id, fields, e.last_modified) });
        }
        let included = pages.into_iter().map(|hits| {
            let mut rows = hits.iter().map(|h| rows[h.place.doc_id.as_str()].clone());
            if p.include.many {
                Included::Many(rows.collect())
            } else {
                Included::One(rows.next().map(Box::new))
            }
        });
        Ok((included.collect(), coverage))
    }
}
