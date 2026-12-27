//! Queries as other programs write them (reference: `MindooQuery` in `query/types.ts`).
//! Databases are names in there.
use super::geo::{Geo, RawGeo};
use super::{fail, Aggregate, CompareAt, Filter, Include, Includes, Query, Related, RelatedEntries, Require, SortBy, SortKey, Total};
use crate::db::Db;
use crate::fulltext::{Near, TextSearch, MAX_VECTOR};
use crate::time::{point, AsOf, Rounding, TimeBasis};
use anyhow::Result;
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Deserialize)]
#[serde(untagged)]
enum Prefix {
    One(String),
    Many(Vec<String>),
}
fn prefixes(p: Option<Prefix>) -> Vec<String> {
    match p {
        None => vec![],
        Some(Prefix::One(p)) => vec![p],
        Some(Prefix::Many(p)) => p,
    }
}
/// `true` allows one of five letters to be different.
#[derive(Deserialize)]
#[serde(untagged)]
enum Fuzzy {
    Flag(bool),
    Amount(f64),
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawText {
    query: String,
    fields: Option<Vec<String>>,
    prefix: Option<bool>,
    fuzzy: Option<Fuzzy>,
    combine_with: Option<Combine>,
}
#[derive(Deserialize)]
#[serde(rename_all = "UPPERCASE")]
enum Combine {
    And,
    Or,
}
impl From<RawText> for TextSearch {
    fn from(r: RawText) -> Self {
        let fuzzy = match r.fuzzy {
            None | Some(Fuzzy::Flag(false)) => 0.0,
            Some(Fuzzy::Flag(true)) => 0.2,
            Some(Fuzzy::Amount(n)) => n,
        };
        Self { query: r.query, fields: r.fields, prefix: r.prefix.unwrap_or(true), fuzzy, any: matches!(r.combine_with, Some(Combine::Or)) }
    }
}
/// `limit` is about the vectors, before the pages of the query.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawNear {
    field: String,
    vector: Vec<f32>,
    limit: Option<usize>,
}
fn near(r: RawNear) -> Result<Near> {
    if !(1..=MAX_VECTOR).contains(&r.vector.len()) {
        return fail(format!("near needs a vector with 1 to {MAX_VECTOR} numbers."));
    }
    Ok(Near { field: r.field, vector: r.vector, limit: r.limit.unwrap_or(Near::LIMIT) })
}
#[derive(Deserialize)]
struct Sort {
    field: Option<String>,
    expression: Option<Value>,
    special: Option<String>,
    related: Option<String>,
    total: Option<String>,
    direction: Option<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawQuery {
    filter: Option<Value>,
    text: Option<RawText>,
    near: Option<RawNear>,
    geo: Option<RawGeo>,
    id_prefix: Option<Prefix>,
    #[serde(default)]
    sort_by: Vec<Sort>,
    limit: Option<usize>,
    #[serde(default)]
    offset: usize,
    after: Option<String>,
    fields: Option<Vec<String>>,
    #[serde(default)]
    include: BTreeMap<String, RawInclude>,
    #[serde(default)]
    related: BTreeMap<String, RawRelated>,
    #[serde(flatten)]
    time: RawTime,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawTime {
    as_of: Option<Value>,
    time_basis: Option<Value>,
    round_to: Option<Value>,
}
impl RawTime {
    fn basis(&self) -> Result<Option<TimeBasis>> {
        self.time_basis.as_ref().map(TimeBasis::from_json).transpose()
    }
    fn rounding(&self) -> Result<Option<Rounding>> {
        self.round_to.as_ref().map(Rounding::from_json).transpose()
    }
    fn as_of(&self) -> Result<Option<AsOf>> {
        let Some(at) = &self.as_of else { return Ok(None) };
        Ok(Some(AsOf { at: point(at, "asOf")?, basis: self.basis()?, round_to: self.rounding()? }))
    }
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawCompare {
    from: Option<Value>,
    to: Option<Value>,
    filter: Option<Value>,
    id_prefix: Option<Prefix>,
    fields: Option<Vec<String>>,
    #[serde(default)]
    totals: BTreeMap<String, Total>,
    #[serde(flatten)]
    time: RawTime,
}
pub(super) fn compare_at(v: &Value) -> Result<CompareAt> {
    let r: RawCompare = parsed(v)?;
    let Some(from) = &r.from else { return fail("compareAt needs a from time.") };
    Ok(CompareAt {
        from: point(from, "from")?,
        to: r.to.as_ref().map(|to| point(to, "to")).transpose()?,
        basis: r.time.basis()?,
        round_to: r.time.rounding()?,
        filter: filter(r.filter)?,
        id_prefixes: prefixes(r.id_prefix),
        fields: r.fields,
        totals: r.totals,
    })
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawInclude {
    db: Option<String>,
    cardinality: Option<String>,
    local_key: Option<String>,
    filter: Option<Value>,
    fields: Option<Vec<String>>,
    #[serde(default)]
    sort_by: Vec<Sort>,
    limit: Option<usize>,
    #[serde(default)]
    include: BTreeMap<String, RawInclude>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawRelated {
    db: Option<String>,
    local_key: Option<String>,
    filter: Option<Value>,
    #[serde(default)]
    totals: BTreeMap<String, Total>,
    require: Option<String>,
    having: Option<Value>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawAggregate {
    group_by: Vec<String>,
    #[serde(default)]
    totals: BTreeMap<String, Total>,
    filter: Option<Value>,
    text: Option<RawText>,
    id_prefix: Option<Prefix>,
    order_by: Option<String>,
    direction: Option<String>,
    limit: Option<usize>,
    #[serde(flatten)]
    time: RawTime,
}

pub(crate) fn descending(direction: Option<&str>) -> Result<bool> {
    match direction {
        None | Some("ascending") => Ok(false),
        Some("descending") => Ok(true),
        Some(d) => fail(format!("Invalid sort direction \"{d}\".")),
    }
}
fn sort(all: Vec<Sort>) -> Result<Vec<SortKey>> {
    let one = |s: Sort| {
        let by = match s {
            Sort { field: Some(f), .. } => SortBy::Field(f),
            Sort { expression: Some(e), .. } => SortBy::Expr(super::expr_from_json(&e)?),
            Sort { related: Some(name), total, .. } => SortBy::Related { name, total },
            Sort { special: Some(s), .. } if s == "textScore" => SortBy::TextScore,
            Sort { special: Some(s), .. } if s == "nearness" => SortBy::Nearness,
            Sort { special: Some(s), .. } if s == "distance" => SortBy::Distance,
            _ => {
                return fail(
                    "A sort key needs a field, an expression, a related entry or special: \"textScore\", \"nearness\" or \"distance\".",
                )
            }
        };
        Ok(SortKey { by, descending: descending(s.direction.as_deref())? })
    };
    all.into_iter().map(one).collect()
}
fn filter(v: Option<Value>) -> Result<Option<Filter>> {
    v.filter(|v| !v.is_null()).map(|v| Filter::from_json(&v)).transpose()
}
pub(crate) fn parsed<T: serde::de::DeserializeOwned>(v: &Value) -> Result<T> {
    T::deserialize(v).or_else(|e| fail(format!("The query is not valid: {e}.")))
}
type Open<'o, 'a> = &'o dyn Fn(&str) -> Result<Db<'a>>;

fn includes<'a>(all: BTreeMap<String, RawInclude>, open: Open<'_, 'a>) -> Result<Includes<'a>> {
    let one = |(slot, r): (String, RawInclude)| {
        let many = match r.cardinality.as_deref() {
            Some("one") => false,
            Some("many") => true,
            _ => return fail(format!("Include \"{slot}\" needs an explicit cardinality (\"one\" or \"many\").")),
        };
        let include = Include {
            db: r.db.map(|n| open(&n)).transpose()?,
            many,
            local_key: r.local_key,
            filter: filter(r.filter)?,
            fields: r.fields,
            sort_by: sort(r.sort_by)?,
            limit: r.limit,
            include: includes(r.include, open)?,
        };
        Ok((slot, include))
    };
    all.into_iter().map(one).collect()
}
fn related<'a>(all: BTreeMap<String, RawRelated>, open: Open<'_, 'a>) -> Result<RelatedEntries<'a>> {
    let one = |(name, r): (String, RawRelated)| {
        let require = match r.require.as_deref() {
            None => None,
            Some("some") => Some(Require::Some),
            Some("none") => Some(Require::None),
            Some(r) => return fail(format!("Related \"{name}\" has an invalid require \"{r}\" (some or none).")),
        };
        let db = r.db.map(|n| open(&n)).transpose()?;
        let entry = Related { db, local_key: r.local_key, filter: filter(r.filter)?, totals: r.totals, require, having: filter(r.having)? };
        Ok((name, entry))
    };
    all.into_iter().map(one).collect()
}
impl<'a> Query<'a> {
    /// `open` gets the names of other databases.
    pub fn from_json(v: &Value, open: Open<'_, 'a>) -> Result<Self> {
        let r: RawQuery = parsed(v)?;
        Ok(Self {
            filter: filter(r.filter)?,
            text: r.text.map(TextSearch::from),
            near: r.near.map(near).transpose()?,
            geo: r.geo.map(Geo::from),
            id_prefixes: prefixes(r.id_prefix),
            sort_by: sort(r.sort_by)?,
            limit: r.limit,
            offset: r.offset,
            after: r.after,
            fields: r.fields,
            include: includes(r.include, open)?,
            related: related(r.related, open)?,
            as_of: r.time.as_of()?,
        })
    }
}
impl TextSearch {
    /// The `text` of a query.
    pub fn from_json(v: &Value) -> Result<Self> {
        parsed::<RawText>(v).map(Self::from)
    }
}
impl Aggregate {
    pub fn from_json(v: &Value) -> Result<Self> {
        let r: RawAggregate = parsed(v)?;
        Ok(Self {
            group_by: r.group_by,
            totals: r.totals,
            filter: filter(r.filter)?,
            text: r.text.map(TextSearch::from),
            id_prefixes: prefixes(r.id_prefix),
            by_count: r.order_by.as_deref() == Some("count"),
            descending: descending(r.direction.as_deref())?,
            limit: r.limit,
            as_of: r.time.as_of()?,
        })
    }
}
