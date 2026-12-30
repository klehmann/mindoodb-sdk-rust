use crate::{Atomic, Object, Timestamp, Value};
use serde::Serialize;
use serde_json::json;
use std::ops::{BitAnd, BitOr, Not};

/// Which documents: `field("likes").gt(10) & field("state").eq("open")`.
#[derive(Clone, Debug, PartialEq)]
pub struct Filter(pub(crate) Value);
/// A field of the document, also inside of others: `address.city`; see [`Database::enable_queries`](crate::Database::enable_queries).
pub fn field(path: &str) -> Filter {
    Filter(json!({ "kind": "field", "path": path }))
}
fn literal(value: Value) -> Filter {
    Filter(json!({ "kind": "literal", "value": value }))
}
fn operation(op: &str, args: Vec<Filter>) -> Filter {
    Filter(json!({ "kind": "operation", "op": op, "args": args.into_iter().map(|a| a.0).collect::<Vec<_>>() }))
}
macro_rules! two {
    ($($(#[$doc:meta])* $name:ident = $op:literal),* $(,)?) => {
        $($(#[$doc])* pub fn $name(self, other: impl Into<Filter>) -> Filter { operation($op, vec![self, other.into()]) })*
    };
}
#[allow(clippy::should_implement_trait)]
impl Filter {
    two! {
        /// The other side is a value, or a [`field`] as well.
        eq = "eq", neq = "neq", lt = "lt", lte = "lte", gt = "gt", gte = "gte",
        /// Upper and lower case are the same.
        contains = "contains", starts_with = "startsWith", ends_with = "endsWith",
        and = "and", or = "or",
    }
    pub fn is_one_of<T: Into<Filter>>(self, values: impl IntoIterator<Item = T>) -> Filter {
        let mut any = vec![literal(false.into())];
        any.extend(values.into_iter().map(|v| self.clone().eq(v)));
        operation("or", any)
    }
    pub fn exists(self) -> Filter {
        operation("exists", vec![self])
    }
    pub fn lowercase(self) -> Filter {
        operation("lower", vec![self])
    }
}
impl BitAnd for Filter {
    type Output = Self;
    fn bitand(self, other: Self) -> Self {
        self.and(other)
    }
}
impl BitOr for Filter {
    type Output = Self;
    fn bitor(self, other: Self) -> Self {
        self.or(other)
    }
}
impl Not for Filter {
    type Output = Self;
    fn not(self) -> Self {
        operation("not", vec![self])
    }
}
macro_rules! literals {
    ($($t:ty),*) => { $(impl From<$t> for Filter { fn from(v: $t) -> Self { literal(v.into()) } })* };
}
literals!(&str, String, bool, i32, i64, u32, u64, usize, f64, Value);
impl From<&String> for Filter {
    fn from(v: &String) -> Self {
        v.as_str().into()
    }
}
/// As it is in the results.
impl From<Timestamp> for Filter {
    fn from(v: Timestamp) -> Self {
        v.to_string().into()
    }
}
/// An enum reads as its text, and as null if it has none.
impl<T: Serialize> From<Atomic<T>> for Filter {
    fn from(v: Atomic<T>) -> Self {
        literal(serde_json::to_value(v.0).unwrap_or_default())
    }
}
impl<T: Into<Filter>> From<Option<T>> for Filter {
    fn from(v: Option<T>) -> Self {
        v.map_or_else(|| literal(Value::Null), Into::into)
    }
}

/// An order of the results.
#[derive(Clone, Debug, PartialEq)]
pub struct Sort(Value);
impl Sort {
    pub fn ascending(field: &str) -> Self {
        Self(json!({ "field": field }))
    }
    pub fn descending(field: &str) -> Self {
        Self(json!({ "field": field, "direction": "descending" }))
    }
    /// The best first, for a query with [`Query::text`].
    pub fn relevance() -> Self {
        Self(json!({ "special": "textScore", "direction": "descending" }))
    }
    /// The nearest first, for a query with [`Near`]. It has this order anyway if no other one is given.
    pub fn nearness() -> Self {
        Self(json!({ "special": "nearness", "direction": "descending" }))
    }
    /// The closest first, for a query with [`Geo::around`]. It has this order anyway if no other one is given.
    pub fn distance() -> Self {
        Self(json!({ "special": "distance" }))
    }
}

/// The documents with the most similar vectors, of those that everything else in a query allows. What makes the
/// vectors is up to the program, such as a model on this device or on a server. The field has a
/// [`Vector`](crate::Vector) with as many numbers.
#[derive(Clone, Debug, PartialEq)]
pub struct Near(Value);
impl Near {
    pub fn new(field: &str, vector: &[f32], limit: usize) -> Self {
        Self(json!({ "field": field, "vector": vector, "limit": limit }))
    }
}

/// Documents by their place. They have it as two numbers in degrees, in the fields `lat` and `lng` if no others
/// are named.
#[derive(Clone, Debug, PartialEq)]
pub struct Geo(Value);
impl Geo {
    /// Within so many meters, the closest first.
    pub fn around(lat: f64, lng: f64, radius: f64) -> Self {
        Self(json!({ "around": { "lat": lat, "lng": lng, "radius": radius } }))
    }
    /// All documents with a place, the closest first.
    pub fn closest_to(lat: f64, lng: f64) -> Self {
        Self(json!({ "around": { "lat": lat, "lng": lng } }))
    }
    /// A part of the map. It may go across the 180th meridian.
    pub fn within(south: f64, west: f64, north: f64, east: f64) -> Self {
        Self(json!({ "within": { "south": south, "west": west, "north": north, "east": east } }))
    }
    /// For fields inside of others see [`Database::enable_queries`](crate::Database::enable_queries).
    pub fn fields(mut self, lat: &str, lng: &str) -> Self {
        self.0["fields"] = json!({ "lat": lat, "lng": lng });
        self
    }
}

/// What to look for. `()` is all documents, a [`Filter`] alone is enough, and so is JSON as `queryDocuments` of the
/// TypeScript variant takes it.
///
/// ```
/// # use mindoodb::{field, Query, Sort};
/// Query::new().filter(field("likes").gt(10)).sort(Sort::descending("likes")).limit(20);
/// ```
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Query(Object);
impl Query {
    pub fn new() -> Self {
        Self::default()
    }
    /// The rest that queries of MindooDB can do, such as `include` and `related`.
    pub fn with(mut self, name: &str, value: impl Into<Value>) -> Self {
        self.0.insert(name.into(), value.into());
        self
    }
    /// A second one has to be met as well.
    pub fn filter(self, filter: Filter) -> Self {
        let all = match self.0.get("filter") {
            Some(first) => Filter(first.clone()).and(filter),
            None => filter,
        };
        self.with("filter", all.0)
    }
    /// A second one is for documents that are the same by the first.
    pub fn sort(mut self, by: Sort) -> Self {
        if let Some(all) = self.0.entry("sortBy").or_insert_with(|| json!([])).as_array_mut() {
            all.push(by.0);
        }
        self
    }
    /// Words, see [`Database::enable_search`](crate::Database::enable_search).
    pub fn text(self, words: &str) -> Self {
        self.with("text", json!({ "query": words }))
    }
    pub fn near(self, near: Near) -> Self {
        self.with("near", near.0)
    }
    pub fn geo(self, geo: Geo) -> Self {
        self.with("geo", geo.0)
    }
    /// Only documents whose ids start so, see [`Creating::id_prefix`](crate::Creating::id_prefix).
    pub fn id_prefix(self, prefix: &str) -> Self {
        self.with("idPrefix", prefix)
    }
    pub fn limit(self, limit: usize) -> Self {
        self.with("limit", limit)
    }
    pub fn offset(self, offset: usize) -> Self {
        self.with("offset", offset)
    }
    pub(crate) fn json(&self) -> String {
        Value::Object(self.0.clone()).to_string()
    }
}
impl From<()> for Query {
    fn from((): ()) -> Self {
        Self::new()
    }
}
impl From<&Query> for Query {
    fn from(q: &Query) -> Self {
        q.clone()
    }
}
impl From<Filter> for Query {
    fn from(f: Filter) -> Self {
        Self::new().filter(f)
    }
}
impl From<Object> for Query {
    fn from(o: Object) -> Self {
        Self(o)
    }
}
