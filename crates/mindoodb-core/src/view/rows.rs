//! Which rows a document has in a view (reference: `viewRows.ts`).
use super::column::{Column, Order, TotalMode};
use crate::collate::Collation;
use crate::sort_key;
use anyhow::{ensure, Result};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashSet};

#[derive(Clone, Debug)]
pub(crate) struct Layout {
    /// With whether they are descending.
    pub categories: Vec<(String, bool)>,
    pub sorted: Vec<(String, bool)>,
    pub totals: Vec<(String, TotalMode)>,
    pub collation: Collation,
    pub categories_first: bool,
}
/// One of the categories a row is in.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Level {
    pub value: Value,
    pub column: String,
    /// Where in `A\B\C` it was.
    pub indent: usize,
    /// Of this category and those around it.
    pub key: String,
}
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ViewRow {
    pub levels: Vec<Level>,
    pub sort: String,
}
impl ViewRow {
    pub fn category(&self) -> &str {
        self.levels.last().map_or("", |l| &l.key)
    }
}

/// Of a list only the first counts.
pub(crate) fn first(v: Option<&Value>) -> Value {
    match v {
        Some(Value::Array(l)) => l.first().cloned().unwrap_or(Value::Null),
        v => v.cloned().unwrap_or(Value::Null),
    }
}
/// What JavaScript's `parseFloat` makes of the beginning of a text.
fn number_in(s: &str) -> Option<f64> {
    let s = s.trim_start();
    let b = s.as_bytes();
    let digits = |from: usize| b[from..].iter().take_while(|c| c.is_ascii_digit()).count();
    let mut end = usize::from(matches!(b.first(), Some(b'+' | b'-')));
    if s[end..].starts_with("Infinity") {
        return Some(if b[0] == b'-' { f64::NEG_INFINITY } else { f64::INFINITY });
    }
    let whole = digits(end);
    end += whole;
    let mut fraction = 0;
    if b.get(end) == Some(&b'.') {
        fraction = digits(end + 1);
        end += if whole + fraction > 0 { 1 + fraction } else { 0 };
    }
    if whole + fraction == 0 {
        return None;
    }
    if matches!(b.get(end), Some(b'e' | b'E')) {
        let sign = usize::from(matches!(b.get(end + 1), Some(b'+' | b'-')));
        let exponent = digits(end + 1 + sign);
        if exponent > 0 {
            end += 1 + sign + exponent;
        }
    }
    s[..end].parse().ok()
}
pub(crate) fn as_number(v: Option<&Value>) -> Option<f64> {
    match v? {
        Value::Null => None,
        Value::Number(n) => n.as_f64(),
        v => number_in(&crate::expr::to_text(Some(v))),
    }
}

impl Layout {
    pub fn new(columns: &[Column], categories_first: bool, collation: Collation) -> Result<Self> {
        ensure!(!columns.is_empty(), "At least one column is required");
        for c in columns.iter().filter(|c| c.is_category) {
            ensure!(c.order != Order::None, "Category column '{}' must have a sorting direction", c.name);
        }
        let named = |c: &Column| (c.name.clone(), c.order == Order::Descending);
        Ok(Self {
            categories: columns.iter().filter(|c| c.is_category).map(named).collect(),
            sorted: columns.iter().filter(|c| !c.is_category && c.order != Order::None).map(named).collect(),
            totals: columns.iter().filter(|c| c.total != TotalMode::None).map(|c| (c.name.clone(), c.total)).collect(),
            collation,
            categories_first,
        })
    }
    pub fn sort_key(&self, values: &Map<String, Value>, origin: &str, id: &str) -> String {
        let sorted: Vec<Value> = self.sorted.iter().map(|(name, _)| first(values.get(name))).collect();
        let descending: Vec<bool> = self.sorted.iter().map(|(_, d)| *d).collect();
        sort_key::document(&sorted, &descending, origin, id, self.collation)
    }
    pub fn rows(&self, origin: &str, id: &str, values: &Map<String, Value>) -> Vec<ViewRow> {
        let sort = self.sort_key(values, origin, id);
        let mut paths: Vec<Vec<Level>> = vec![vec![]];
        for (name, descending) in &self.categories {
            let given = match values.get(name) {
                Some(Value::Array(l)) if !l.is_empty() => l.clone(),
                None | Some(Value::Array(_)) => vec![Value::Null],
                Some(Value::String(s)) if s.is_empty() => vec![Value::Null],
                Some(v) => vec![v.clone()],
            };
            let mut next = vec![];
            for path in &paths {
                for v in &given {
                    let parts: Vec<Value> = match v {
                        Value::String(s) if s.contains('\\') => {
                            s.split('\\').map(|p| if p.is_empty() { Value::Null } else { p.into() }).collect()
                        }
                        v => vec![v.clone()],
                    };
                    let mut path = path.clone();
                    for (indent, value) in parts.into_iter().enumerate() {
                        let part = sort_key::category(std::slice::from_ref(&value), &[*descending], self.collation);
                        let key = format!("{}{part}", path.last().map_or("", |l| l.key.as_str()));
                        path.push(Level { value, column: name.clone(), indent, key });
                    }
                    next.push(path);
                }
            }
            paths = next;
        }
        let mut seen = HashSet::new();
        let rows = paths.into_iter().map(|levels| ViewRow { levels, sort: sort.clone() });
        rows.filter(|r| seen.insert(r.category().to_string())).collect()
    }
    pub fn totals_of(&self, values: &Map<String, Value>) -> BTreeMap<String, f64> {
        self.totals.iter().filter_map(|(name, _)| Some((name.clone(), as_number(values.get(name))?))).collect()
    }
}
