//! Queries: the documents of a database that match an expression, sorted and in pages
//! (reference: `src/core/query`, `docs/adhoc-queries.md`). They are answered from the
//! summary of the database, which is brought up to date first.
mod across;
mod aggregate;
mod at;
mod cursor;
mod geo;
mod include;
mod json;
mod live;
pub(crate) mod related;

pub use across::{query_across, Source};
pub(crate) use aggregate::Sums;
pub use aggregate::{Aggregate, AggregateResult, Group, Join, Side, Total, TotalOp, Totals};
pub use at::{BeforeAfter, ChangedRow, CompareAt, Comparison};
pub use geo::{Geo, GeoBox, Point};
pub use include::{Include, Included, Includes};
pub(crate) use json::{descending, parsed};
pub use live::Live;
pub use related::{Figures, Related, RelatedEntries, Require};

use crate::db::Db;
use crate::doc::Document;
use crate::expr::{parse, Context, Expr, Op};
use crate::fulltext::{Near, Scores, TextSearch};
use crate::sort_key::value_key;
use crate::summary::extract::{evaluation_doc, field_value};
use crate::summary::sql::{self, Condition, SortColumn};
use crate::summary::{self, Coverage, Progress, Select, Summary, SummaryConfig, SummaryEntry, UpdateOptions};
use crate::time::AsOf;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::sync::Arc;

/// The query itself is wrong, or this database cannot answer it.
#[derive(Clone, Debug, PartialEq)]
pub struct QueryError {
    pub message: String,
    pub code: Option<&'static str>,
}
impl std::fmt::Display for QueryError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for QueryError {}
pub(crate) fn fail<T>(message: impl Into<String>) -> Result<T> {
    Err(QueryError { message: message.into(), code: None }.into())
}

/// The same text for values that JavaScript has no difference between.
pub(crate) fn canonical(v: &Value) -> String {
    match v {
        Value::Number(n) => n.as_f64().map_or_else(|| n.to_string(), |n| crate::expr::number(n).to_string()),
        Value::Array(l) => format!("[{}]", l.iter().map(canonical).collect::<Vec<_>>().join(",")),
        Value::Object(o) => {
            let all: Vec<String> = o.iter().map(|(k, v)| format!("{}:{}", Value::from(k.as_str()), canonical(v))).collect();
            format!("{{{}}}", all.join(","))
        }
        v => v.to_string(),
    }
}

/// An expression, or a formula like `v.eq(v.field("type"), "task")`.
#[derive(Clone, Debug, PartialEq)]
pub enum Filter {
    Expr(Expr),
    Formula(String),
}
impl From<Expr> for Filter {
    fn from(e: Expr) -> Self {
        Self::Expr(e)
    }
}
impl From<&str> for Filter {
    fn from(s: &str) -> Self {
        Self::Formula(s.into())
    }
}
impl<'de> Deserialize<'de> for Filter {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::from_json(&Value::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}
impl Filter {
    /// From another program, as an expression in JSON or a formula.
    pub fn from_json(v: &Value) -> Result<Self> {
        match v {
            Value::String(s) => Ok(Self::Formula(s.clone())),
            v => expr_from_json(v).map(Self::Expr),
        }
    }
    pub(crate) fn parsed(&self, what: &str) -> Result<Expr> {
        match self {
            Self::Expr(e) => Ok(e.clone()),
            Self::Formula(s) => parse(s).or_else(|e| fail(format!("{what} is not valid formula source: {e}"))),
        }
    }
}
/// An expression that came as JSON.
pub fn expr_from_json(v: &Value) -> Result<Expr> {
    Expr::deserialize(v).or_else(|e| {
        fail(format!(
            "Query expression contains something the expression language does not define: {e}. \
             Build expressions with the functions of `expr::v` or pass a formula."
        ))
    })
}

#[derive(Clone, Debug, PartialEq)]
pub enum SortBy {
    Field(String),
    Expr(Expr),
    /// How well the text matches.
    TextScore,
    /// How near the vector is.
    Nearness,
    /// Meters to the point of `geo`.
    Distance,
    /// How many related documents there are, or one of their totals.
    Related {
        name: String,
        total: Option<String>,
    },
}
#[derive(Clone, Debug, PartialEq)]
pub struct SortKey {
    pub by: SortBy,
    pub descending: bool,
}
impl SortKey {
    pub fn up(field: &str) -> Self {
        Self { by: SortBy::Field(field.into()), descending: false }
    }
    pub fn down(field: &str) -> Self {
        Self { by: SortBy::Field(field.into()), descending: true }
    }
    pub fn by(e: Expr) -> Self {
        Self { by: SortBy::Expr(e), descending: false }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Query<'a> {
    pub filter: Option<Filter>,
    /// Only documents with these words. The best matches come first, unless `sort_by`
    /// says otherwise.
    pub text: Option<TextSearch>,
    /// Of the documents that everything else allows, only those with the nearest vectors. They
    /// come first, unless `sort_by` says otherwise.
    pub near: Option<Near>,
    /// Only documents at these places. With a point the nearest come first, unless `sort_by`
    /// says otherwise.
    pub geo: Option<Geo>,
    /// Only documents whose ids have one of these.
    pub id_prefixes: Vec<String>,
    /// Rows that are equal in all of them come in the order of their ids.
    pub sort_by: Vec<SortKey>,
    pub limit: Option<usize>,
    pub offset: usize,
    /// The `next_cursor` of the page before.
    pub after: Option<String>,
    /// Only these fields. None means all the summary has.
    pub fields: Option<Vec<String>>,
    /// Related documents next to each row of the page.
    pub include: Includes<'a>,
    /// How many related documents there are for each row, and their totals.
    pub related: RelatedEntries<'a>,
    /// The documents as they were then. Related ones and those to include are of today.
    pub as_of: Option<AsOf>,
}
impl Query<'_> {
    pub fn as_of(self, at: impl Into<AsOf>) -> Self {
        Self { as_of: Some(at.into()), ..self }
    }
    pub fn of(filter: impl Into<Filter>) -> Self {
        Self { filter: Some(filter.into()), ..Self::default() }
    }
    pub fn text(self, text: impl Into<TextSearch>) -> Self {
        Self { text: Some(text.into()), ..self }
    }
    pub fn near(self, near: Near) -> Self {
        Self { near: Some(near), ..self }
    }
    pub fn geo(self, geo: Geo) -> Self {
        Self { geo: Some(geo), ..self }
    }
    pub fn sorted(self, sort_by: impl Into<Vec<SortKey>>) -> Self {
        Self { sort_by: sort_by.into(), ..self }
    }
    pub fn limit(self, limit: usize) -> Self {
        Self { limit: Some(limit), ..self }
    }
    pub fn fields(self, fields: &[&str]) -> Self {
        Self { fields: Some(fields.iter().map(|f| f.to_string()).collect()), ..self }
    }
}
impl<'a> Query<'a> {
    /// With the order it has if none is given.
    fn ordered(&self) -> Cow<'_, Self> {
        let by = if !self.sort_by.is_empty() {
            return Cow::Borrowed(self);
        } else if self.near.is_some() {
            SortBy::Nearness
        } else if self.geo.as_ref().is_some_and(|g| g.around.is_some()) {
            SortBy::Distance
        } else if self.text.is_some() {
            SortBy::TextScore
        } else {
            return Cow::Borrowed(self);
        };
        let descending = by != SortBy::Distance;
        Cow::Owned(self.clone().sorted([SortKey { by, descending }]))
    }
    pub fn with(mut self, slot: &str, include: Include<'a>) -> Self {
        self.include.insert(slot.into(), include);
        self
    }
    pub fn relating(mut self, name: &str, related: Related<'a>) -> Self {
        self.related.insert(name.into(), related);
        self
    }
}
#[derive(Default)]
pub struct QueryOptions<'a> {
    /// Reads the documents instead of the summary: slow, but every field is there, and
    /// encrypted ones can be decrypted.
    pub full_scan: bool,
    /// Bringing the summary up to date.
    pub update: UpdateOptions<'a>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Row {
    pub doc_id: String,
    pub fields: Map<String, Value>,
    pub last_modified: i64,
    /// How well the text matches, in a query for one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text_score: Option<f64>,
    /// How near the vector is: 1 has the same direction, 0 has nothing to do with it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nearness: Option<f64>,
    /// Meters to the point of `geo`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub distance: Option<f64>,
    /// By slot.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub includes: Option<BTreeMap<String, Included>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub related: Option<BTreeMap<String, Figures>>,
    /// In a query across databases.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
}
impl Row {
    fn new(doc_id: &str, fields: Map<String, Value>, last_modified: i64) -> Self {
        Self {
            doc_id: doc_id.into(),
            fields,
            last_modified,
            text_score: None,
            nearness: None,
            distance: None,
            includes: None,
            related: None,
            origin: None,
        }
    }
    fn marked(self, m: Marks) -> Self {
        Self { text_score: m.score, nearness: m.nearness, distance: m.distance, ..self }
    }
}
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QueryResult {
    pub rows: Vec<Row>,
    /// How many match, on all pages.
    pub total: usize,
    pub coverage: Coverage,
    /// For the next page. None on the last one and without a limit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}
impl QueryResult {
    pub fn doc_ids(&self) -> Vec<&str> {
        self.rows.iter().map(|r| r.doc_id.as_str()).collect()
    }
}

/// Checked, with formulas parsed.
struct Plan<'q> {
    filter: Option<Expr>,
    prefixes: Vec<String>,
    query: &'q Query<'q>,
}
impl Plan<'_> {
    /// The filter and the place, not the ids and words.
    fn allows(&self, c: &Context) -> bool {
        self.filter.as_ref().is_none_or(|f| f.test(c)) && self.query.geo.as_ref().is_none_or(|g| g.test(object(c.doc)).is_some())
    }
    fn expressions(&self) -> impl Iterator<Item = &Expr> {
        let sorted = self.query.sort_by.iter().filter_map(|k| match &k.by {
            SortBy::Expr(e) => Some(e),
            _ => None,
        });
        self.filter.iter().chain(sorted)
    }
}

fn no_as_of(at: Option<AsOf>) -> Result<()> {
    match at {
        None => Ok(()),
        Some(_) => fail("A summary is about one time. Ask the database itself for asOf."),
    }
}
pub(crate) fn asks_witness(e: &Expr) -> bool {
    let mut witness = false;
    e.walk(&mut |e| witness |= matches!(e, Expr::Operation { op: Op::IsWitnessed | Op::IsAwaitingWitness, .. }));
    witness
}
pub(crate) fn check_expressions<'e>(all: impl Iterator<Item = &'e Expr>, full_scan: bool) -> Result<()> {
    for e in all {
        let needs = e.needs();
        if !needs.filing.is_empty() {
            return fail(
                "Query expressions cannot use folders() / inFolder(); they need a view that joins the filing store (withFilingStore). \
                 Queries cannot evaluate them.",
            );
        }
        if !needs.counts.is_empty() {
            let names: Vec<&str> = needs.counts.iter().map(|o| o.helper()).collect();
            return fail(format!(
                "Query expressions cannot use view-tree operations ({}); these only evaluate inside a view with categories.",
                names.join(", ")
            ));
        }
        if !needs.decrypted.is_empty() && !full_scan {
            return fail(
                "Query expressions reference encrypted fields (decrypt), which the summary does not store. \
                 Re-run with allowFullScan: true to evaluate them against the documents (expensive).",
            );
        }
        if needs.parent {
            return fail(
                "Query expressions cannot use v.parent(); there is no parent document at the top level of a query. \
                 It only resolves inside the filter of an include lookup.",
            );
        }
        if asks_witness(e) && !full_scan {
            return fail(
                "Query expressions ask whether documents are witnessed, which the summary does not store. \
                 Re-run with allowFullScan: true to evaluate them against the documents (expensive).",
            );
        }
    }
    Ok(())
}

/// Orders like the values, and is `greater` further down the list.
#[derive(Debug, PartialEq, Eq)]
struct Place {
    keys: Vec<(String, bool)>,
    doc_key: String,
    doc_id: String,
}
impl Ord for Place {
    fn cmp(&self, o: &Self) -> Ordering {
        let keys = self.keys.iter().zip(&o.keys).map(|((a, down), (b, _))| if *down { b.cmp(a) } else { a.cmp(b) });
        keys.fold(Ordering::Equal, Ordering::then).then_with(|| (&self.doc_key, &self.doc_id).cmp(&(&o.doc_key, &o.doc_id)))
    }
}
impl PartialOrd for Place {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}
/// A document that matches.
struct Hit {
    place: Place,
    values: Vec<Value>,
}

/// What expressions are evaluated against.
pub(crate) struct Seen<'a> {
    pub doc: Value,
    doc_id: &'a str,
    created_at: i64,
    last_modified: i64,
    key_id: &'a str,
    witnessed: (bool, bool),
    decrypted: Option<Map<String, Value>>,
}
impl Seen<'_> {
    pub fn context<'c>(&'c self, origin: &'c str) -> Context<'c> {
        Context {
            origin,
            doc_id: Some(self.doc_id),
            created_at: Some(self.created_at),
            last_modified_at: Some(self.last_modified),
            decryption_key_id: Some(self.key_id),
            witnessed: self.witnessed.0,
            awaiting_witness: self.witnessed.1,
            decrypted: self.decrypted.as_ref(),
            ..Context::of(&self.doc)
        }
    }
}
fn object(v: &Value) -> &Map<String, Value> {
    v.as_object().expect("a document")
}
/// The fields needed to sort.
fn sort_fields(keys: &[SortKey]) -> Vec<String> {
    let one = |k: &SortKey| match &k.by {
        SortBy::Field(f) => vec![f.clone()],
        SortBy::Expr(e) => e.needs().fields,
        SortBy::TextScore | SortBy::Nearness | SortBy::Distance | SortBy::Related { .. } => vec![],
    };
    keys.iter().flat_map(one).collect()
}
/// What a row has beside its fields.
#[derive(Default)]
struct Marks {
    score: Option<f64>,
    nearness: Option<f64>,
    distance: Option<f64>,
}
fn sort_values(keys: &[SortKey], c: &Context, marks: &Marks, figures: Option<&related::RowFigures>) -> Vec<Value> {
    let one = |k: &SortKey| match &k.by {
        SortBy::Field(f) => field_value(object(c.doc), f).cloned().unwrap_or(Value::Null),
        SortBy::Expr(e) => e.eval(c).map_or(Value::Null, |v| v.into_owned()),
        SortBy::Related { name, total } => {
            let f = figures.and_then(|f| f.get(name));
            let v = f.map(|f| total.as_ref().map_or_else(|| f.count.into(), |t| f.totals[t].clone()));
            // Rows without a total come last in both directions.
            let last = if k.descending { -f64::MAX } else { f64::MAX };
            v.filter(|v| !v.is_null()).unwrap_or_else(|| last.into())
        }
        SortBy::TextScore => marks.score.unwrap_or(0.0).into(),
        SortBy::Nearness => marks.nearness.unwrap_or(0.0).into(),
        SortBy::Distance => marks.distance.unwrap_or(0.0).into(),
    };
    keys.iter().map(one).collect()
}
fn project(doc: Value, fields: Option<&[String]>) -> Map<String, Value> {
    match (fields, doc) {
        (Some(paths), doc) => paths.iter().filter_map(|p| Some((p.clone(), field_value(object(&doc), p)?.clone()))).collect(),
        (None, Value::Object(all)) => all,
        _ => Map::new(),
    }
}

/// One page of the matches.
struct Page {
    hits: Vec<Hit>,
    total: usize,
    more: bool,
}
struct Order<'q> {
    keys: &'q [SortKey],
    limit: Option<usize>,
    offset: usize,
    /// Only rows behind this one. True: also the row itself.
    after: Option<(cursor::Cursor, bool)>,
    /// Of the documents with the text.
    scores: Option<Arc<Scores>>,
    /// Of those with the nearest vectors.
    near: Option<Arc<Scores>>,
    geo: Option<&'q Geo>,
    collation: crate::collate::Collation,
}
impl<'q> Order<'q> {
    fn new(db: &Db, keys: &'q [SortKey], limit: Option<usize>, offset: usize) -> Self {
        Self { keys, limit, offset, after: None, scores: None, near: None, geo: None, collation: db.tenant().collation() }
    }
    fn of(db: &Db, query: &'q Query) -> Self {
        Self { geo: query.geo.as_ref(), ..Self::new(db, &query.sort_by, query.limit, query.offset) }
    }
    fn place(&self, values: &[Value], doc_id: &str) -> Place {
        Place {
            keys: values.iter().zip(self.keys).map(|(v, k)| (value_key(Some(v), self.collation), k.descending)).collect(),
            doc_key: sql::doc_key(doc_id, self.collation),
            doc_id: doc_id.into(),
        }
    }
    fn hit(&self, doc_id: &str, c: &Context, figures: Option<&related::RowFigures>) -> Hit {
        let values = sort_values(self.keys, c, &self.marks(doc_id, c.doc), figures);
        Hit { place: self.place(&values, doc_id), values }
    }
    fn score(&self, doc_id: &str) -> Option<f64> {
        self.scores.as_ref()?.get(doc_id)
    }
    fn marks(&self, doc_id: &str, doc: &Value) -> Marks {
        Marks {
            score: self.score(doc_id),
            nearness: self.near.as_ref().and_then(|n| n.get(doc_id)),
            distance: self.geo.filter(|g| g.around.is_some()).and_then(|g| g.test(object(doc))),
        }
    }
    fn end(&self) -> usize {
        self.limit.map_or(usize::MAX, |l| self.offset.saturating_add(l))
    }
}
/// Finds the page among all hits, without keeping them all.
struct Finder<'o, 'q> {
    order: &'o Order<'q>,
    /// The row to begin behind; true: also the row itself.
    after: Option<(Place, bool)>,
    hits: Vec<Hit>,
    total: usize,
    more: bool,
}
impl<'o, 'q> Finder<'o, 'q> {
    /// So many more than the page are kept before they are sorted out.
    const SPARE: usize = 1000;
    fn new(order: &'o Order<'q>) -> Self {
        let after = order.after.as_ref().map(|(a, itself)| (order.place(&a.s, &a.d), *itself));
        Self { order, after, hits: vec![], total: 0, more: false }
    }
    fn push(&mut self, h: Hit) {
        self.total += 1;
        if self.after.as_ref().is_some_and(|(a, itself)| h.place < *a || (!itself && h.place == *a)) {
            return;
        }
        self.hits.push(h);
        if self.hits.len() >= self.order.end().saturating_mul(2).saturating_add(Self::SPARE) {
            self.cut();
        }
    }
    fn cut(&mut self) {
        let end = self.order.end();
        if end >= self.hits.len() {
            return;
        }
        // Only the page itself needs an order.
        if end > 0 {
            self.hits.select_nth_unstable_by(end - 1, |a, b| a.place.cmp(&b.place));
        }
        self.hits.truncate(end);
        self.more = true;
    }
    fn page(mut self) -> Page {
        self.cut();
        self.hits.sort_unstable_by(|a, b| a.place.cmp(&b.place));
        self.hits.drain(..self.order.offset.min(self.hits.len()));
        Page { more: self.more && !self.hits.is_empty(), hits: self.hits, total: self.total }
    }
}
fn after(query: &Query) -> Result<Option<(cursor::Cursor, bool)>> {
    Ok(query.after.as_ref().map(|a| cursor::decode(a, &query.sort_by)).transpose()?.map(|c| (c, false)))
}
fn next_cursor(query: &Query, last: Option<&Hit>, more: bool) -> Result<Option<String>> {
    last.filter(|_| more).map(|h| cursor::encode(&query.sort_by, h.values.clone(), &h.place.doc_id)).transpose()
}
/// Rows with where they are in the order.
struct Answer {
    rows: Vec<(Hit, Row)>,
    total: usize,
    coverage: Coverage,
    more: bool,
}

impl<'a> Db<'a> {
    pub fn query(&self, query: &Query<'a>) -> Result<QueryResult> {
        self.query_with(query, &QueryOptions::default())
    }
    pub fn query_with(&self, query: &Query<'a>, o: &QueryOptions) -> Result<QueryResult> {
        if let Some(at) = query.as_of {
            return self.as_of(at).query_with(&Query { as_of: None, ..query.clone() }, o);
        }
        if o.full_scan {
            return self.scan(&query.ordered(), &o.update);
        }
        self.summary()?.query(query, &o.update)
    }
    /// The documents with the text, if one is asked for.
    fn scores(&self, text: Option<&TextSearch>, o: &UpdateOptions) -> Result<Option<(Arc<Scores>, Coverage)>> {
        let Some(text) = text else { return Ok(None) };
        self.fulltext()?.scores(text, o).map(Some)
    }
    fn plan<'q>(&self, query: &'q Query<'q>, full_scan: bool) -> Result<Plan<'q>> {
        no_as_of(query.as_of)?;
        let filter = query.filter.as_ref().map(|f| f.parsed("Query filter")).transpose()?;
        let plan = Plan { filter, prefixes: summary::prefixes(&query.id_prefixes), query };
        query.geo.as_ref().map(Geo::check).transpose()?;
        for k in &query.sort_by {
            if k.by == SortBy::Nearness && query.near.is_none() {
                return fail("Query sorts by nearness, but has no near clause.");
            }
            if k.by == SortBy::Distance && query.geo.as_ref().is_none_or(|g| g.around.is_none()) {
                return fail("Query sorts by distance, but has no geo clause with a point (around).");
            }
        }
        check_expressions(plan.expressions(), full_scan)?;
        Ok(plan)
    }
    /// With the texts of these encrypted fields.
    pub(crate) fn seen<'d>(&self, doc: &'d Document, secrets: &[(String, Option<Expr>)], origin: &str) -> Result<Seen<'d>> {
        let mut seen = Seen {
            doc: doc.to_json()?,
            doc_id: &doc.id,
            created_at: doc.created_at,
            last_modified: doc.last_modified,
            key_id: doc.key_id(),
            witnessed: (doc.is_witnessed(), doc.is_awaiting_witness()),
            decrypted: None,
        };
        if !secrets.is_empty() {
            let mut texts = Map::new();
            for (field, key) in secrets {
                let key = key.as_ref().map(|k| crate::expr::to_text(k.eval(&seen.context(origin)).as_deref()).into_owned());
                let text = self.tenant().decrypt_field(&seen.doc, field, key.as_deref().filter(|k| !k.is_empty()));
                texts.insert(field.clone(), text.map_or(Value::Null, Value::String));
            }
            seen.decrypted = Some(texts);
        }
        Ok(seen)
    }
    /// The answer from the documents themselves.
    fn scan(&self, query: &Query, o: &UpdateOptions) -> Result<QueryResult> {
        for (given, what) in [
            (!query.include.is_empty(), "include lookups"),
            (!query.related.is_empty(), "related entries"),
            (query.near.is_some(), "near vectors"),
        ] {
            if given {
                return fail(format!("Queries cannot combine allowFullScan with {what}; those are answered from the summary."));
            }
        }
        let plan = self.plan(query, true)?;
        let scores = self.scores(query.text.as_ref(), o)?.map(|(scores, _)| scores);
        let is_search = scores.is_some();
        let order = Order { after: after(query)?, scores, ..Order::of(self, query) };
        let origin = self.origin();
        let secrets: Vec<(String, Option<Expr>)> = plan.expressions().flat_map(|e| e.needs().decrypted).collect();
        let mut hits = Finder::new(&order);
        let docs = self.changes_since(0)?.with_prefixes(&plan.prefixes.iter().map(String::as_str).collect::<Vec<_>>());
        let total = docs.len();
        for (i, change) in docs.enumerate() {
            let change = change?;
            let p = Progress { processed: i + 1, total, origin: &origin, what: "query" };
            if !o.progress.is_none_or(|go| go(p)) {
                return fail("Query cancelled by progress callback during full scan.");
            }
            if change.deleted || !change.readable || (is_search && order.score(&change.doc_id).is_none()) {
                continue;
            }
            let doc = self.get(&change.doc_id)?;
            let seen = self.seen(&doc, &secrets, &origin)?;
            let c = seen.context(&origin);
            if plan.allows(&c) {
                hits.push(order.hit(&doc.id, &c, None));
            }
        }
        let page = hits.page();
        let next_cursor = next_cursor(query, page.hits.last(), page.more)?;
        let mut rows = vec![];
        for h in &page.hits {
            let doc = self.get(&h.place.doc_id)?;
            let data = doc.to_json()?;
            let marks = order.marks(&doc.id, &data);
            rows.push(Row::new(&doc.id, project(data, query.fields.as_deref()), doc.last_modified).marked(marks));
        }
        Ok(QueryResult { rows, total: page.total, coverage: Coverage::FullScan, next_cursor })
    }
}

impl<'a> Summary<'a> {
    /// Fails unless the summary has the fields and all documents that could match.
    fn check(&self, fields: &[String], prefixes: &[String], c: &SummaryConfig) -> Result<()> {
        if let Some(f) = fields.iter().find(|f| !c.covers(f)) {
            return fail(format!(
                "Field \"{f}\" is not covered by the summary configuration \
                 (check include/exclude in SummaryConfig, or re-run with allowFullScan: true)."
            ));
        }
        if !c.has_all(prefixes) {
            let scope: Vec<String> = c.id_prefixes.iter().map(|p| format!("\"{p}\"")).collect();
            return fail(format!(
                "The summary of this database only covers documents with id prefix {}: pass an idPrefix inside that scope \
                 (or re-run with allowFullScan: true).",
                scope.join(", ")
            ));
        }
        Ok(())
    }
    /// The answer from this summary, after it was brought up to date.
    pub fn query(&self, query: &Query<'a>, o: &UpdateOptions) -> Result<QueryResult> {
        let query = &*query.ordered();
        let a = self.answer(query, after(query)?, o)?;
        let next_cursor = next_cursor(query, a.rows.last().map(|(h, _)| h), a.more)?;
        Ok(QueryResult { rows: a.rows.into_iter().map(|(_, r)| r).collect(), total: a.total, coverage: a.coverage, next_cursor })
    }
    fn answer(&self, query: &Query<'a>, after: Option<(cursor::Cursor, bool)>, o: &UpdateOptions) -> Result<Answer> {
        let plan = self.db().plan(query, false)?;
        let include = include::plan(&query.include, "", 1)?;
        let scores = self.db().scores(query.text.as_ref(), o)?;
        let vectors = query.near.as_ref().map(|near| {
            let index = self.db().fulltext()?;
            index.needs_vectors(&near.field)?;
            let complete = index.update_with(o)?;
            Ok::<_, anyhow::Error>((index, near, complete))
        });
        let vectors = vectors.transpose()?;
        // Which fields there are is in a document that may be new, too.
        let complete = self.update_with(o)?;
        let config = self.config()?;
        let mut fields = sort_fields(&query.sort_by);
        fields.extend(plan.filter.iter().flat_map(|f| f.needs().fields));
        fields.extend(query.geo.iter().flat_map(|g| [g.fields.0.clone(), g.fields.1.clone()]));
        self.check(&fields, &plan.prefixes, &config)?;
        let (related, mut coverage) = self.related(&query.related, &query.sort_by, o)?;
        coverage = coverage.and(if complete { self.coverage() } else { Coverage::Rebuilding });
        let text = scores.as_ref().map(|(scores, _)| Condition::hits(scores));
        let (scores, searched) = scores.map_or((None, Coverage::Full), |(s, c)| (Some(s), c));
        coverage = coverage.and(searched);
        if let Some((index, _, complete)) = &vectors {
            coverage = coverage.and(if *complete { index.coverage() } else { Coverage::Rebuilding });
        }
        let decides = related::decide(&query.related, &query.sort_by);
        let mut order = Order { after, scores, ..Order::of(self.db(), query) };
        let origin = self.db().origin();

        let filter = plan.filter.as_ref().map(|f| sql::compile(f, &config));
        let places = query.geo.as_ref().map(|g| g.condition(&config, order.collation));
        let exact = filter.as_ref().is_none_or(|f| f.exact) && places.is_none();
        let parts = [Condition::id_prefixes(&plan.prefixes)].into_iter().chain(filter).chain(text).chain(places);
        let mut found = Condition::all(parts.collect());
        let column = |k: &SortKey| match &k.by {
            SortBy::Field(f) => SortColumn::of(f, k.descending, &config),
            _ => None,
        };
        let columns: Option<Vec<SortColumn>> = order.keys.iter().map(column).collect();
        let plain = |k: &SortKey| match &k.by {
            SortBy::Field(f) => sql::value_of(f, &config),
            _ => None,
        };
        let plain: Option<Vec<[String; 2]>> = order.keys.iter().map(plain).collect();
        // Nothing changes until the rows are read.
        let mut table = self.read();
        if let Some((index, near, _)) = vectors {
            let is_any = plan.filter.is_none() && plan.prefixes.is_empty() && query.text.is_none() && query.geo.is_none() && !decides;
            let among = || {
                Scores::collect(|add| {
                    table.select(&found, &Select::default(), |e| {
                        let allowed = exact || plan.allows(&seen(&e).context(&origin));
                        if allowed && (!decides || related::row_figures(&related, &e)?.is_some()) {
                            add(&e.doc_id, 0.0);
                        }
                        Ok(true)
                    })
                })
            };
            let among = if is_any { None } else { Some(among()?) };
            let nearest = index.near(near, among.as_deref())?;
            found = Condition::all(vec![found, Condition::hits(&nearest)]);
            order.near = Some(nearest);
        }
        let page = match columns.filter(|c| exact && !c.is_empty() && !decides && !by_evaluation()) {
            Some(columns) => {
                let total = table.count(&found)?;
                let mut hits = vec![];
                let mut parts = vec![found];
                let sorted: Option<Vec<&str>> =
                    order.keys.iter().map(|k| if let SortBy::Field(f) = &k.by { Some(f.as_str()) } else { None }).collect();
                let filter = plan.filter.as_ref().zip(sorted);
                parts.extend(filter.and_then(|(f, sorted)| sql::along(f, &sorted, &config, order.collation)));
                parts.extend(order.after.as_ref().map(|(a, itself)| sql::after(&columns, &a.s, &a.d, *itself, order.collation)));
                let one_more = query.limit.map(|l| l.saturating_add(1));
                let select = Select { order: Some(sql::order_by(&columns)), limit: one_more, offset: query.offset };
                table.select(&Condition::all(parts), &select, |e| {
                    hits.push(order.hit(&e.doc_id, &seen(&e).context(&origin), None));
                    Ok(true)
                })?;
                let more = query.limit.is_some_and(|l| hits.len() > l);
                hits.truncate(query.limit.unwrap_or(usize::MAX));
                Page { more: more && !hits.is_empty(), hits, total }
            }
            // Without an index for the order: first only what decides about the page.
            None if exact && !decides && !by_evaluation() && plain.is_some() => {
                let fields = plain.unwrap_or_default();
                table.is_reading(sql::values_of(plan.filter.as_ref(), &config).into_iter().chain(fields.clone()).collect())?;
                let mut hits = Finder::new(&order);
                table.values(&found, &fields, |id, values| {
                    hits.push(Hit { place: order.place(values, id), values: values.to_vec() });
                    Ok(())
                })?;
                hits.page()
            }
            None => {
                let early = if decides { &related[..] } else { &[] };
                let mut hits = Finder::new(&order);
                table.select(&found, &Select::default(), |e| {
                    let seen = seen(&e);
                    let c = seen.context(&origin);
                    if plan.allows(&c) {
                        let figures = related::row_figures(early, &e)?;
                        figures.into_iter().for_each(|f| hits.push(order.hit(&e.doc_id, &c, Some(&f))));
                    }
                    Ok(true)
                })?;
                hits.page()
            }
        };
        let entries: Vec<SummaryEntry> = page.hits.iter().filter_map(|h| table.get(&h.place.doc_id).transpose()).collect::<Result<_>>()?;
        // The related documents may be in the same table.
        drop(table);
        let (slots, below) = self.include(&include, &entries.iter().collect::<Vec<_>>(), o)?;
        let mut rows = vec![];
        for ((hit, e), slots) in page.hits.into_iter().zip(&entries).zip(slots) {
            let doc = seen(e).doc;
            let marks = order.marks(&e.doc_id, &doc);
            rows.push((
                hit,
                Row {
                    includes: (!include.is_empty()).then_some(slots),
                    related: related::row_figures(&related, e)?.filter(|_| !related.is_empty()),
                    ..Row::new(&e.doc_id, project(doc, query.fields.as_deref()), e.last_modified).marked(marks)
                },
            ));
        }
        Ok(Answer { rows, total: page.total, coverage: coverage.and(below), more: page.more })
    }
}
pub(crate) fn seen(e: &SummaryEntry) -> Seen<'_> {
    Seen {
        doc: evaluation_doc(e.fields.clone(), Some(e.last_modified)).into(),
        doc_id: &e.doc_id,
        created_at: e.created_at,
        last_modified: e.last_modified,
        key_id: &e.key_id,
        witnessed: (false, false),
        decrypted: None,
    }
}

thread_local! {
    static BY_EVALUATION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
fn by_evaluation() -> bool {
    BY_EVALUATION.get()
}
/// Lets this thread sort and page without SQL, to compare the results.
#[doc(hidden)]
pub fn without_sql(on: bool) {
    BY_EVALUATION.set(on);
}
