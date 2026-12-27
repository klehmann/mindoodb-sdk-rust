//! Documents in groups, counted and added up (reference: `executeAggregate.ts`).
use super::{check_expressions, fail, seen, Filter};
use crate::collate::Collation;
use crate::db::Db;
use crate::expr::{Expr, Op};
use crate::fulltext::TextSearch;
use crate::sort_key::value_key;
use crate::summary::extract::field_value;
use crate::summary::sql::{self, Condition};
use crate::summary::{self, Coverage, Select, Summary, SummaryConfig, UpdateOptions};
use crate::time::AsOf;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};

/// Only numbers count, except for `Count`, which takes every value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TotalOp {
    Sum,
    Avg,
    Min,
    Max,
    Count,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Total {
    pub op: TotalOp,
    pub field: String,
}
impl Total {
    pub fn of(op: TotalOp, field: &str) -> Self {
        Self { op, field: field.into() }
    }
}
/// By the name of the result.
pub type Totals = BTreeMap<String, Total>;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Aggregate {
    /// A document whose field is a list is in the group of each of its elements.
    pub group_by: Vec<String>,
    pub totals: Totals,
    pub filter: Option<Filter>,
    /// Only documents with these words.
    pub text: Option<TextSearch>,
    pub id_prefixes: Vec<String>,
    /// Largest groups first or last instead of the order of their keys.
    pub by_count: bool,
    pub descending: bool,
    pub limit: Option<usize>,
    /// The documents as they were then.
    pub as_of: Option<AsOf>,
}
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Group {
    pub key: Vec<Value>,
    pub count: usize,
    /// Null where there was no number.
    pub totals: BTreeMap<String, Value>,
}
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct AggregateResult {
    pub groups: Vec<Group>,
    /// Documents in all groups together. One may be in several, or in none.
    pub total: usize,
    pub coverage: Coverage,
}

/// The same text for values that JavaScript's `===` calls equal.
pub(super) fn identity(v: &Value) -> String {
    match v.as_f64() {
        Some(n) => crate::expr::number(n).to_string(),
        None => v.to_string(),
    }
}

#[derive(Clone, Debug, Default)]
struct Sum {
    n: usize,
    sum: f64,
    min: Option<f64>,
    max: Option<f64>,
}
#[derive(Clone, Debug, Default)]
pub(crate) struct Sums {
    pub count: usize,
    each: Vec<Sum>,
}
impl Sums {
    /// `values` are those of the totals, in their order.
    pub fn add(&mut self, totals: &Totals, values: &[Value]) {
        self.count += 1;
        self.each.resize(totals.len(), Sum::default());
        for ((s, t), v) in self.each.iter_mut().zip(totals.values()).zip(values) {
            if t.op == TotalOp::Count {
                s.n += usize::from(!matches!(v, Value::Null) && v != "");
            } else if let Some(n) = v.as_f64() {
                s.n += 1;
                s.sum += n;
                s.min = Some(s.min.map_or(n, |m| m.min(n)));
                s.max = Some(s.max.map_or(n, |m| m.max(n)));
            }
        }
    }
    /// Those of other documents.
    pub fn merge(&mut self, other: &Self) {
        self.count += other.count;
        self.each.resize(other.each.len().max(self.each.len()), Sum::default());
        for (a, b) in self.each.iter_mut().zip(&other.each) {
            (a.n, a.sum) = (a.n + b.n, a.sum + b.sum);
            a.min = a.min.into_iter().chain(b.min).reduce(f64::min);
            a.max = a.max.into_iter().chain(b.max).reduce(f64::max);
        }
    }
    pub fn totals(&self, totals: &Totals) -> BTreeMap<String, Value> {
        let none = Sum::default();
        let one = |(i, (name, t)): (usize, (&String, &Total))| {
            let s = self.each.get(i).unwrap_or(&none);
            let some = |v: f64| (s.n > 0).then_some(v);
            let v = match t.op {
                TotalOp::Count => Some(s.n as f64),
                TotalOp::Sum => some(s.sum),
                TotalOp::Avg => some(s.sum / s.n as f64),
                TotalOp::Min => s.min,
                TotalOp::Max => s.max,
            };
            (name.clone(), v.map_or(Value::Null, crate::expr::number))
        };
        totals.iter().enumerate().map(one).collect()
    }
}

pub(super) fn uncovered<'f>(c: &SummaryConfig, mut fields: impl Iterator<Item = &'f String>) -> Result<()> {
    match fields.find(|f| !c.covers(f)) {
        Some(f) => fail(format!("Field \"{f}\" is not covered by the summary configuration (check include/exclude in SummaryConfig).")),
        None => Ok(()),
    }
}

/// With their key, by a text that is the same for equal keys.
pub(super) type Groups = HashMap<String, (Vec<Value>, Sums)>;

impl Summary<'_> {
    /// Calls `f` with the id and the values of these fields for each document that
    /// matches. Null stands for what is not there. Returns how many there were.
    pub(super) fn each(
        &self,
        filter: Option<&Expr>,
        more: Vec<Condition>,
        fields: &[&String],
        c: &SummaryConfig,
        mut f: impl FnMut(&str, &[Value]) -> Result<()>,
    ) -> Result<usize> {
        let mut parts = more;
        parts.extend(filter.map(|f| sql::compile(f, c)));
        let condition = Condition::all(parts);
        let mut table = self.read();
        let columns: Option<Vec<[String; 2]>> = fields.iter().map(|f| sql::value_of(f, c)).collect();
        let mut n = 0;
        // Only these fields leave SQLite, unless the filter has to be evaluated.
        if let Some(columns) = columns.filter(|_| condition.exact && !super::by_evaluation()) {
            table.is_reading(sql::values_of(filter, c).into_iter().chain(columns.clone()).collect())?;
            table.values(&condition, &columns, |id, values| {
                n += 1;
                f(id, values)
            })?;
            return Ok(n);
        }
        let origin = self.db().origin();
        table.select(&condition, &Select::default(), |e| {
            let seen = seen(&e);
            if filter.is_none_or(|f| f.test(&seen.context(&origin))) {
                n += 1;
                let values: Vec<Value> =
                    fields.iter().map(|p| field_value(super::object(&seen.doc), p).cloned().unwrap_or(Value::Null)).collect();
                f(&e.doc_id, &values)?;
            }
            Ok(true)
        })?;
        Ok(n)
    }
    /// The groups in no order, and the number of documents.
    pub(super) fn groups(
        &self,
        group_by: &[String],
        totals: &Totals,
        filter: Option<&Expr>,
        only: Vec<Condition>,
        c: &SummaryConfig,
    ) -> Result<(Groups, usize)> {
        let fields: Vec<&String> = group_by.iter().chain(totals.values().map(|t| &t.field)).collect();
        let mut groups: Groups = HashMap::new();
        let n = self.each(filter, only, &fields, c, |_, values| {
            tally(&mut groups, group_by.len(), totals, values);
            Ok(())
        })?;
        Ok((groups, n))
    }
    pub fn aggregate(&self, a: &Aggregate, o: &UpdateOptions) -> Result<AggregateResult> {
        super::no_as_of(a.as_of)?;
        needs_groups(a)?;
        let filter = a.filter.as_ref().map(|f| f.parsed("Query filter")).transpose()?;
        check_expressions(filter.iter(), false)?;
        let scores = self.db().scores(a.text.as_ref(), o)?;
        let complete = self.update_with(o)?;
        let c = self.config()?;
        let prefixes = summary::prefixes(&a.id_prefixes);
        let used = filter.as_ref().map(|f| f.needs().fields).unwrap_or_default();
        self.check(&used, &prefixes, &c)?;
        uncovered(&c, a.group_by.iter().chain(a.totals.values().map(|t| &t.field)))?;

        let mut only = vec![Condition::id_prefixes(&prefixes)];
        only.extend(scores.iter().map(|(scores, _)| Condition::hits(scores)));
        let (groups, total) = self.groups(&a.group_by, &a.totals, filter.as_ref(), only, &c)?;
        let groups = finish(groups, a, self.db().tenant().collation());
        let coverage = if complete { self.coverage() } else { Coverage::Rebuilding };
        let coverage = scores.map_or(coverage, |(_, searched)| coverage.and(searched));
        Ok(AggregateResult { groups, total, coverage })
    }
}
impl Db<'_> {
    pub fn aggregate(&self, a: &Aggregate) -> Result<AggregateResult> {
        match &a.as_of {
            Some(at) => self.aggregate_at(a, at),
            None => self.summary()?.aggregate(a, &UpdateOptions::default()),
        }
    }
}
pub(super) fn needs_groups(a: &Aggregate) -> Result<()> {
    if a.group_by.is_empty() {
        return fail("An aggregation needs at least one groupBy field.");
    }
    Ok(())
}
/// Counts a document. `values` are those of the `n` fields of the group and of the totals.
pub(super) fn tally(groups: &mut Groups, n: usize, totals: &Totals, values: &[Value]) {
    let (keys, values) = values.split_at(n);
    for (id, key) in all_keys(keys) {
        groups.entry(id).or_insert_with(|| (key, Sums::default())).1.add(totals, values);
    }
}
/// In the order that was asked for.
pub(super) fn finish(groups: Groups, a: &Aggregate, collation: Collation) -> Vec<Group> {
    let mut groups: Vec<_> = groups
        .into_iter()
        .map(|(id, (key, sums))| (key.iter().map(|v| value_key(Some(v), collation)).collect::<Vec<_>>(), id, key, sums))
        .collect();
    groups.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
    match (a.by_count, a.descending) {
        (true, false) => groups.sort_by_key(|g| g.3.count),
        (true, true) => groups.sort_by_key(|g| std::cmp::Reverse(g.3.count)),
        (false, true) => groups.reverse(),
        (false, false) => {}
    }
    groups.truncate(a.limit.unwrap_or(usize::MAX));
    groups.into_iter().map(|(_, _, key, s)| Group { key, count: s.count, totals: s.totals(&a.totals) }).collect()
}
/// The groups a document is in: one for each combination of elements.
fn all_keys(values: &[Value]) -> Vec<(String, Vec<Value>)> {
    let mut all = vec![(String::new(), vec![])];
    for v in values {
        let mut elements: Vec<(String, &Value)> = vec![];
        for e in v.as_array().map_or(std::slice::from_ref(v), |l| l) {
            let id = identity(e);
            if !elements.iter().any(|(other, _)| *other == id) {
                elements.push((id, e));
            }
        }
        all = all
            .iter()
            .flat_map(|(id, key)| elements.iter().map(move |(e, v)| (format!("{id}{e}\n"), [&key[..], &[(*v).clone()]].concat())))
            .collect();
    }
    all
}

/// One side of a relation between documents.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Side {
    DocId,
    Field(String),
}
/// How related documents are found with a single pass over them: the value on their
/// side equals that of the other document.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Join {
    pub child: Side,
    pub parent: Side,
    /// What else they have to meet.
    pub filter: Option<Expr>,
}
impl Join {
    /// Or why the filter is none.
    pub fn of(filter: &Expr) -> Result<Self, String> {
        fn conjuncts<'e>(e: &'e Expr, out: &mut Vec<&'e Expr>) {
            match e {
                Expr::Operation { op: Op::And, args, .. } => args.iter().for_each(|a| conjuncts(a, out)),
                e => out.push(e),
            }
        }
        let mut all = vec![];
        conjuncts(filter, &mut all);
        let (related, mut rest): (Vec<&Expr>, Vec<&Expr>) = all.into_iter().partition(|e| e.needs().parent);
        let [one] = related[..] else {
            return Err(match related.len() {
                0 => "its filter does not reference the parent document. Compare a field with v.parent(…) or v.parentDocId()".into(),
                n => format!("its filter has {n} separate conditions on the parent document. Exactly one can relate them"),
            });
        };
        let Expr::Operation { op: Op::Eq, args, .. } = one else {
            return Err("its condition on the parent document is not an equality (v.eq)".into());
        };
        let child = |e: &Expr| match e {
            Expr::Field { path } => Some(Side::Field(path.clone())),
            Expr::Operation { op: Op::DocId, .. } => Some(Side::DocId),
            _ => None,
        };
        let parent = |e: &Expr| match e {
            Expr::Parent { path } => Some(Side::Field(path.clone())),
            Expr::Operation { op: Op::ParentDocId, .. } => Some(Side::DocId),
            _ => None,
        };
        let sides = match &args[..] {
            [a, b] => child(a).zip(parent(b)).or_else(|| child(b).zip(parent(a))),
            _ => None,
        };
        let Some((child, parent)) = sides else {
            return Err("One side must read the related document (v.field(…) or v.docId()), the other the parent \
                        (v.parent(…) or v.parentDocId())"
                .into());
        };
        let filter = match rest.len() {
            0 => None,
            1 => rest.pop().cloned(),
            _ => Some(crate::expr::v::and(rest.into_iter().cloned())),
        };
        Ok(Self { child, parent, filter })
    }
    /// Of an include or a related entry, as `what` names it.
    pub(super) fn plan(what: &str, local_key: Option<&String>, filter: Option<&Filter>) -> Result<Self> {
        let label = |what: &str| format!("Filter of {}{}", what[..1].to_lowercase(), &what[1..]);
        let filter = filter.map(|f| f.parsed(&label(what))).transpose()?;
        let join = match (local_key, filter) {
            (Some(_), Some(f)) if f.needs().parent => {
                return fail(format!("{what} combines localKey with a filter that references the parent. Use one of the two."));
            }
            (Some(key), filter) => Self { child: Side::DocId, parent: Side::Field(key.clone()), filter },
            (None, Some(f)) => Self::of(&f).or_else(|why| fail(format!("{what} cannot be joined because {why}.")))?,
            (None, None) => return fail(format!("{what} needs a localKey or a filter to relate documents to the parent row.")),
        };
        check_expressions(join.filter.iter(), false).or_else(|e| fail(format!("{what}: {e}")))?;
        Ok(join)
    }
}
/// The value on one side, or each element of a list. Nothing relates to null.
pub(super) fn side_values(side: &Side, doc_id: &str, doc: &Value) -> Vec<Value> {
    let v = match side {
        Side::DocId => return vec![doc_id.into()],
        Side::Field(f) => field_value(super::object(doc), f),
    };
    let mut out: Vec<Value> = vec![];
    for e in v.map_or(&[][..], |v| v.as_array().map_or(std::slice::from_ref(v), |l| l)) {
        // Two objects are never the same one.
        if !matches!(e, Value::Null | Value::Object(_) | Value::Array(_)) && !out.iter().any(|o| identity(o) == identity(e)) {
            out.push(e.clone());
        }
    }
    out
}
