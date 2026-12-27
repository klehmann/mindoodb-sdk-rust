//! Queries about a time of the past, and what is different between two (reference:
//! `compareAt.ts` and `resolveAsOf` of `BaseMindooDB.ts`).
use super::aggregate::{finish, needs_groups, tally, Groups};
use super::{canonical, fail, json, Aggregate, AggregateResult, Filter, Query, Row, Sums, Totals};
use crate::db::Db;
use crate::summary::{self, field_value, Coverage};
use crate::time::{AsOf, Rounding, TimeBasis, Until};
use crate::timeline::RowAt;
use crate::{clock, Tenant};
use anyhow::Result;
use serde::Serialize;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(Clone, Debug, Default)]
pub struct CompareAt {
    pub from: i64,
    /// None: now.
    pub to: Option<i64>,
    pub filter: Option<Filter>,
    pub id_prefixes: Vec<String>,
    /// Only a difference in these counts. None: all the summary has.
    pub fields: Option<Vec<String>>,
    /// None: that of the history index, or else that of the authors.
    pub basis: Option<TimeBasis>,
    pub round_to: Option<Rounding>,
    pub totals: Totals,
}
impl CompareAt {
    pub fn of(from: i64, to: Option<i64>) -> Self {
        Self { from, to, ..Self::default() }
    }
    pub fn filter(self, filter: impl Into<Filter>) -> Self {
        Self { filter: Some(filter.into()), ..self }
    }
    pub fn fields(self, fields: &[&str]) -> Self {
        Self { fields: Some(fields.iter().map(|f| f.to_string()).collect()), ..self }
    }
    /// As other programs write it.
    pub fn from_json(v: &Value) -> Result<Self> {
        json::compare_at(v)
    }
}
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangedRow {
    pub doc_id: String,
    pub before: Map<String, Value>,
    pub after: Map<String, Value>,
    pub changed_fields: Vec<String>,
}
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct BeforeAfter {
    pub before: Value,
    pub after: Value,
}
/// By the ids of the documents.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Comparison {
    pub from: i64,
    pub to: Option<i64>,
    /// Documents that match only later: also those that did not match before.
    pub added: Vec<Row>,
    pub removed: Vec<Row>,
    pub changed: Vec<ChangedRow>,
    pub unchanged: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub totals: Option<BTreeMap<String, BeforeAfter>>,
    pub coverage: Coverage,
}

impl<'a> Db<'a> {
    pub(crate) fn time_of(&self, at: &AsOf) -> Until {
        Until { before: at.time(), basis: at.basis.unwrap_or_else(|| self.default_basis()) }
    }
    pub(crate) fn past(&self, until: Until) -> Self {
        Self { until: Some(until), ..self.clone() }
    }
    /// The database as it was then, read-only. What is built for it is kept for the last
    /// three times that were asked for.
    pub fn as_of(&self, at: impl Into<AsOf>) -> Self {
        self.past(self.time_of(&at.into()))
    }
    /// What is built for this time of the past stays on disk until `Tenant::forget_past`.
    pub fn kept(self) -> Result<Self> {
        match self.until {
            Some(Until { basis: TimeBasis::Trusted, .. }) => {
                fail("What servers have received by a time can still change: only a past by the authors' clock can be kept (persistTimeTravelCache).")
            }
            until => Ok(Self { keep_past: until.is_some(), ..self }),
        }
    }
    /// Which documents match a filter now and did not then, or the other way round, and
    /// which have other values.
    pub fn compare_at(&self, c: &CompareAt) -> Result<Comparison> {
        let time = |at| self.time_of(&AsOf { at, basis: c.basis, round_to: c.round_to });
        let (from, to) = (time(c.from), c.to.map(time));
        if to.is_some_and(|to| to.before < from.before) {
            return fail("compareAt needs from <= to.");
        }
        let mut fields = c.fields.clone();
        if let Some(fields) = &mut fields {
            for f in c.totals.values().map(|t| &t.field) {
                if !fields.contains(f) {
                    fields.push(f.clone());
                }
            }
        }
        let query = Query { filter: c.filter.clone(), id_prefixes: c.id_prefixes.clone(), fields, ..Query::default() };
        if let Some(fields) = &query.fields {
            let filter = c.filter.as_ref().map(|f| f.parsed("Query filter")).transpose()?;
            let end = to.map_or_else(clock::now, |t| t.before);
            if let Some(h) = self.exact_history(&[from.before, end], from.basis, fields.iter(), filter.as_ref())? {
                let prefixes = summary::prefixes(&c.id_prefixes);
                let rows = |t| -> Result<Vec<Row>> {
                    let names = h.fields();
                    let mut rows = vec![];
                    let row = |r: RowAt| {
                        let of_row = names.iter().zip(r.values).filter(|(f, _)| fields.contains(f));
                        Row::new(&r.doc_id, of_row.filter_map(|(f, v)| Some((f.clone(), v?))).collect(), r.last_modified)
                    };
                    h.each_at(t, filter.as_ref(), &prefixes, |r| {
                        rows.push(row(r));
                        Ok(())
                    })?;
                    rows.sort_unstable_by(|a, b| a.doc_id.cmp(&b.doc_id));
                    Ok(rows)
                };
                return Ok(difference(c, (rows(from.before)?, rows(end)?), Coverage::Full, from.before, to.map(|t| t.before)));
            }
        }
        let before = self.past(from).query(&query)?;
        let after = to.map_or_else(|| self.clone(), |t| self.past(t)).query(&query)?;
        let coverage = before.coverage.and(after.coverage);
        Ok(difference(c, (before.rows, after.rows), coverage, from.before, to.map(|t| t.before)))
    }
    pub(super) fn aggregate_at(&self, a: &Aggregate, at: &AsOf) -> Result<AggregateResult> {
        let until = self.time_of(at);
        let a = Aggregate { as_of: None, ..a.clone() };
        needs_groups(&a)?;
        if a.text.is_none() {
            let filter = a.filter.as_ref().map(|f| f.parsed("Query filter")).transpose()?;
            let fields = a.group_by.iter().chain(a.totals.values().map(|t| &t.field));
            if let Some(h) = self.exact_history(&[until.before], until.basis, fields, filter.as_ref())? {
                let names = h.fields();
                let used = a.group_by.iter().chain(a.totals.values().map(|t| &t.field));
                let places: Vec<Option<usize>> = used.map(|f| names.iter().position(|n| n == f)).collect();
                let (mut groups, mut total) = (Groups::new(), 0);
                h.each_at(until.before, filter.as_ref(), &summary::prefixes(&a.id_prefixes), |r| {
                    let value = |p: &Option<usize>| p.and_then(|p| r.values[p].clone()).unwrap_or(Value::Null);
                    tally(&mut groups, a.group_by.len(), &a.totals, &places.iter().map(value).collect::<Vec<_>>());
                    total += 1;
                    Ok(())
                })?;
                return Ok(AggregateResult { groups: finish(groups, &a, self.tenant().collation()), total, coverage: Coverage::Full });
            }
        }
        self.past(until).aggregate(&a)
    }
}
impl Tenant {
    /// Whether something built for this time of the past is still in memory.
    pub fn has_past_open(&self, db_id: &str, before: i64, basis: TimeBasis) -> bool {
        self.summaries.lock().unwrap().contains_key(&(db_id.to_string(), Some(Until { before, basis })))
    }
    /// Frees it. False if there is nothing.
    pub fn close_past(&self, db_id: &str, before: i64, basis: TimeBasis) -> bool {
        let key = (db_id.to_string(), Some(Until { before, basis }));
        let had_text = self.texts.lock().unwrap().remove(&key).is_some();
        self.summaries.lock().unwrap().remove(&key).is_some() || had_text
    }
}

fn difference(c: &CompareAt, (before, after): (Vec<Row>, Vec<Row>), coverage: Coverage, from: i64, to: Option<i64>) -> Comparison {
    let sum = |rows: &[Row]| {
        let mut sums = Sums::default();
        for r in rows {
            let values = c.totals.values().map(|t| field_value(&r.fields, &t.field).cloned().unwrap_or(Value::Null));
            sums.add(&c.totals, &values.collect::<Vec<_>>());
        }
        sums.totals(&c.totals)
    };
    let totals = (!c.totals.is_empty()).then(|| {
        let mut after = sum(&after);
        let both = |(name, before): (String, Value)| {
            let after = after.remove(&name).unwrap_or_default();
            (name, BeforeAfter { before, after })
        };
        sum(&before).into_iter().map(both).collect()
    });
    let mut later: HashMap<String, Row> = after.into_iter().map(|r| (r.doc_id.clone(), r)).collect();
    let (mut removed, mut changed, mut unchanged) = (vec![], vec![], 0);
    for b in before {
        let Some(a) = later.remove(&b.doc_id) else {
            removed.push(b);
            continue;
        };
        let fields: Vec<String> = match &c.fields {
            Some(f) => f.clone(),
            None => b.fields.keys().chain(a.fields.keys()).collect::<BTreeSet<_>>().into_iter().cloned().collect(),
        };
        let value = |r: &Row, f: &str| field_value(&r.fields, f).map(canonical);
        let changed_fields: Vec<String> = fields.into_iter().filter(|f| value(&b, f) != value(&a, f)).collect();
        if changed_fields.is_empty() {
            unchanged += 1;
            continue;
        }
        let pick = |r: Row| match &c.fields {
            Some(paths) => paths.iter().filter_map(|p| Some((p.clone(), field_value(&r.fields, p)?.clone()))).collect(),
            None => r.fields,
        };
        changed.push(ChangedRow { doc_id: b.doc_id.clone(), before: pick(b), after: pick(a), changed_fields });
    }
    let mut added: Vec<Row> = later.into_values().collect();
    added.sort_by(|a, b| a.doc_id.cmp(&b.doc_id));
    removed.sort_by(|a, b| a.doc_id.cmp(&b.doc_id));
    changed.sort_by(|a, b| a.doc_id.cmp(&b.doc_id));
    Comparison { from, to, added, removed, changed, unchanged, totals, coverage }
}
