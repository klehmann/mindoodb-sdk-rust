//! Filters and orders as SQL over the rows of a summary (reference: `summarySql.ts`).
//! A condition never leaves out a row that the expression accepts. Whether it also lets
//! none through that is not accepted is in `exact`.
use super::config::{is_indexable, SummaryConfig};
use crate::collate::{self, Collation, Strength};
use crate::expr::{compare, to_number, Expr, Op};
use crate::fulltext::Scores;
use crate::sort_key::value_key;
use anyhow::{ensure, Result};
use rusqlite::types::Value as Sql;
use serde_json::Value;
use std::cmp::Ordering;

#[derive(Clone, Debug, PartialEq)]
pub struct Condition {
    pub sql: String,
    pub params: Vec<Sql>,
    pub exact: bool,
    /// NULL where it means no. An index only knows it that way.
    nullable: bool,
}
impl Condition {
    pub fn new(sql: impl Into<String>, params: Vec<Sql>, exact: bool) -> Self {
        Self { sql: sql.into(), params, exact, nullable: false }
    }
    fn always() -> Self {
        Self::new("1", vec![], true)
    }
    fn never() -> Self {
        Self::new("0", vec![], true)
    }
    /// Only the evaluation can tell.
    pub(crate) fn unknown() -> Self {
        Self::new("1", vec![], false)
    }
    fn strict(&self) -> String {
        if self.nullable {
            format!("IFNULL(({}),0)", self.sql)
        } else {
            self.sql.clone()
        }
    }
    fn negated(self) -> Self {
        if !self.exact {
            return Self::unknown();
        }
        Self::new(format!("NOT ({})", self.strict()), self.params, true)
    }
    /// All of them.
    pub fn all(parts: Vec<Condition>) -> Self {
        let exact = parts.iter().all(|p| p.exact);
        let useful: Vec<Condition> = parts.into_iter().filter(|p| p.sql != "1").collect();
        if useful.is_empty() {
            return Self { exact, ..Self::always() };
        }
        let nullable = useful.iter().any(|p| p.nullable);
        let sql = useful.iter().map(|p| format!("({})", p.sql)).collect::<Vec<_>>().join(" AND ");
        Self { nullable, ..Self::new(sql, useful.into_iter().flat_map(|p| p.params).collect(), exact) }
    }
    fn any(parts: Vec<Condition>) -> Self {
        let exact = parts.iter().all(|p| p.exact);
        if parts.is_empty() {
            return Self::never();
        }
        if parts.iter().any(|p| p.sql == "1") {
            return Self { exact, ..Self::always() };
        }
        let sql = parts.iter().map(|p| format!("({})", p.strict())).collect::<Vec<_>>().join(" OR ");
        Self::new(sql, parts.into_iter().flat_map(|p| p.params).collect(), exact)
    }
    /// Rows written behind this number.
    pub(crate) fn since(seq: i64) -> Self {
        Self::new("seq>?", vec![Sql::Integer(seq)], true)
    }
    /// Ids that are one of the prefixes or start with it and `_`.
    pub fn id_prefixes(prefixes: &[String]) -> Self {
        // In binary order "`" comes right after "_".
        let one = |p: &String| {
            let params = [p.clone(), format!("{p}_"), format!("{p}`")].map(Sql::Text).to_vec();
            Self::new("doc_id=? OR (doc_id>=? AND doc_id<?)", params, true)
        };
        if prefixes.is_empty() {
            return Self::always();
        }
        Self::any(prefixes.iter().map(one).collect())
    }
    pub fn ids<'s>(ids: impl Iterator<Item = &'s str>) -> Self {
        let list = Value::from(ids.collect::<Vec<_>>()).to_string();
        Self::new("doc_id IN (SELECT value FROM json_each(?))", vec![Sql::Text(list)], true)
    }
    /// Numbers in this range, for an index. None if rows have no key for the field.
    pub(crate) fn between(field: &str, from: f64, to: f64, c: &SummaryConfig, collation: Collation) -> Option<Self> {
        let column = SortColumn::of(field, false, c).filter(|c| !c.raw)?;
        let key = |n: f64| Sql::Text(value_key(Some(&n.into()), collation));
        Some(Self::new(format!("{} BETWEEN ? AND ?", column.sql), vec![key(from), key(to)], false))
    }
    /// The documents with a text.
    pub(crate) fn hits(scores: &Scores) -> Self {
        match scores.ids() {
            Some(ids) => Self::ids(ids.iter().map(String::as_str)),
            None => Self::new("is_hit(doc_id,?)", vec![Sql::Integer(scores.number())], true),
        }
    }
    /// Rows where the field has one of the values, or a list with one. May let more
    /// through. None if SQL cannot tell.
    pub fn joins(field: &str, values: &[&Value], c: &SummaryConfig) -> Option<Self> {
        let column = column(field, c)?;
        let one = |v: &&Value| {
            Some(match v {
                Value::String(s) => Sql::Text(s.clone()),
                Value::Number(n) => Sql::Real(n.as_f64().filter(|n| n.abs() < EXACT)?),
                Value::Bool(b) => Sql::Integer(i64::from(*b)),
                _ => return None,
            })
        };
        let list: Vec<Sql> = values.iter().map(one).collect::<Option<_>>()?;
        if list.is_empty() {
            return Some(Self::never());
        }
        let Column::Field(path) = column else { return None };
        let marks = vec!["?"; list.len()].join(",");
        let sql = format!(
            "json_extract(fields,{path}) IN ({marks}) OR (json_type(fields,{path})='array' AND EXISTS
             (SELECT 1 FROM json_each(fields,{path}) WHERE value IN ({marks})))"
        );
        Some(Self { nullable: true, ..Self::new(sql, [list.clone(), list].concat(), false) })
    }
}
/// Up to here integers and floating-point numbers compare the same.
const EXACT: f64 = 9_007_199_254_740_992.0;

enum Column {
    DocId,
    LastModified,
    /// As a path in quotes.
    Field(String),
}
/// The field as a JSON path in quotes, for use in a statement.
pub fn path(field: &str) -> Result<String> {
    ensure!(is_indexable(field), "Field name cannot be used in SQL: {field:?}");
    Ok(format!("'$.\"{field}\"'"))
}
/// None if rows have the field in some other way than under its name.
fn column(field: &str, c: &SummaryConfig) -> Option<Column> {
    if field == "_lastModified" {
        return Some(Column::LastModified);
    }
    let inner = format!("{field}.");
    let plain = !c.include.iter().any(|i| i.starts_with(&inner));
    path(field).ok().filter(|_| plain).map(Column::Field)
}
/// The type and the value of a field, as conditions ask for them, so that an index has both.
/// None if it takes more than SQL.
pub(crate) fn value_of(field: &str, c: &SummaryConfig) -> Option<[String; 2]> {
    match column(field, c)? {
        Column::LastModified => Some(["'integer'".into(), "last_modified".into()]),
        Column::Field(p) => Some([format!("json_type(fields,{p})"), format!("json_extract(fields,{p})")]),
        Column::DocId => None,
    }
}
/// Of all fields in an expression, where there is a column.
pub(crate) fn values_of(e: Option<&Expr>, c: &SummaryConfig) -> Vec<[String; 2]> {
    e.iter().flat_map(|e| e.needs().fields).filter_map(|f| value_of(&f, c)).collect()
}
fn operand(e: &Expr, c: &SummaryConfig) -> Option<Column> {
    match e {
        Expr::Field { path } => column(path, c),
        Expr::Operation { op: Op::DocId, args, .. } if args.is_empty() => Some(Column::DocId),
        _ => None,
    }
}

fn equals(to: &Column, v: &Value) -> Condition {
    let number = || v.as_f64().filter(|n| n.abs() < EXACT).map(Sql::Real);
    match (to, v) {
        (Column::DocId, Value::String(s)) => Condition::new("doc_id=?", vec![Sql::Text(s.clone())], true),
        (Column::LastModified, Value::Number(_)) => match number() {
            Some(n) => Condition::new("last_modified=?", vec![n], true),
            None => Condition::unknown(),
        },
        (Column::DocId | Column::LastModified, _) => Condition::never(),
        // Lists and objects come out as JSON, so only such a text could be taken for one.
        (Column::Field(p), Value::String(s)) if !s.starts_with(['[', '{']) => {
            Condition { nullable: true, ..Condition::new(format!("json_extract(fields,{p})=?"), vec![Sql::Text(s.clone())], true) }
        }
        (Column::Field(p), v) => {
            let of_type =
                |t: &str, params| Condition { nullable: true, ..Condition::new(format!("json_type(fields,{p}){t}"), params, true) };
            match v {
                Value::String(s) => of_type(&format!("='text' AND json_extract(fields,{p})=?"), vec![Sql::Text(s.clone())]),
                Value::Number(_) => match number() {
                    Some(n) => of_type(&format!(" IN ('integer','real') AND json_extract(fields,{p})=?"), vec![n]),
                    None => Condition::unknown(),
                },
                Value::Bool(b) => of_type(if *b { "='true'" } else { "='false'" }, vec![]),
                Value::Null => of_type("='null'", vec![]),
                _ => Condition::unknown(),
            }
        }
    }
}

fn holds(op: Op, o: Ordering) -> bool {
    match op {
        Op::Gt => o.is_gt(),
        Op::Gte => o.is_ge(),
        Op::Lt => o.is_lt(),
        _ => o.is_le(),
    }
}
fn ordered(column: &Column, op: Op, v: &Value) -> Condition {
    let sign = match op {
        Op::Gt => ">",
        Op::Gte => ">=",
        Op::Lt => "<",
        _ => "<=",
    };
    let (param, numeric) = match v {
        Value::Number(n) => match n.as_f64().filter(|n| n.abs() < EXACT) {
            Some(n) => (Sql::Real(n), true),
            None => return Condition::unknown(),
        },
        // SQLite compares UTF-8, JavaScript UTF-16. They agree if one side has no
        // character from the surrogates on. A text that is a number compares as one.
        Value::String(s) if to_number(Some(v)).is_none() && s.chars().all(|c| c < '\u{e000}') => (Sql::Text(s.clone()), false),
        _ => return Condition::unknown(),
    };
    match column {
        Column::LastModified if numeric => Condition::new(format!("last_modified{sign}?"), vec![param], true),
        Column::DocId if !numeric => Condition::new(format!("doc_id{sign}?"), vec![param], true),
        Column::Field(p) => {
            let fixed = |x: Option<Value>| u8::from(holds(op, compare(x.as_ref(), Some(v))));
            let types = if numeric { "IN ('integer','real')" } else { "='text'" };
            let sql = format!(
                "CASE WHEN json_type(fields,{p}) {types} THEN json_extract(fields,{p}){sign}? ELSE
                 CASE json_type(fields,{p}) WHEN 'null' THEN {} WHEN 'true' THEN {} WHEN 'false' THEN {}
                 WHEN 'text' THEN 1 WHEN 'integer' THEN 1 WHEN 'real' THEN 1 WHEN 'array' THEN 1 WHEN 'object' THEN 1 ELSE {} END END",
                fixed(Some(Value::Null)),
                fixed(Some(true.into())),
                fixed(Some(false.into())),
                fixed(None),
            );
            Condition::new(sql, vec![param], false)
        }
        _ => Condition::unknown(),
    }
}

/// The condition for rows that an expression accepts.
pub fn compile(e: &Expr, c: &SummaryConfig) -> Condition {
    let Expr::Operation { op, args, .. } = e else {
        return match e {
            Expr::Literal { value: Some(Value::Bool(b)) } => [Condition::never(), Condition::always()][usize::from(*b)].clone(),
            _ => Condition::unknown(),
        };
    };
    let literal = |e: &Expr| match e {
        Expr::Literal { value } => value.clone(),
        _ => None,
    };
    let parts = || args.iter().map(|a| compile(a, c)).collect();
    match (op, &args[..]) {
        (Op::And, _) => Condition::all(parts()),
        (Op::Or, _) => Condition::any(parts()),
        (Op::Not, [a]) => compile(a, c).negated(),
        (Op::Eq | Op::Neq, [a, b]) => {
            let known = match (operand(a, c), literal(b), operand(b, c), literal(a)) {
                (Some(o), Some(v), ..) | (_, _, Some(o), Some(v)) => equals(&o, &v),
                _ => return Condition::unknown(),
            };
            if *op == Op::Eq {
                known
            } else {
                known.negated()
            }
        }
        (Op::Gt | Op::Gte | Op::Lt | Op::Lte, [a, b]) => match (operand(a, c), literal(b), operand(b, c), literal(a)) {
            (Some(o), Some(v), ..) => ordered(&o, *op, &v),
            (_, _, Some(o), Some(v)) => {
                let mirrored = match op {
                    Op::Gt => Op::Lt,
                    Op::Lt => Op::Gt,
                    Op::Gte => Op::Lte,
                    _ => Op::Gte,
                };
                ordered(&o, mirrored, &v)
            }
            _ => Condition::unknown(),
        },
        (Op::Exists | Op::NotExists, [a]) => {
            let there = match operand(a, c) {
                Some(Column::Field(p)) => Condition {
                    nullable: true,
                    ..Condition::new(
                        format!("json_type(fields,{p})<>'null' AND NOT (json_type(fields,{p})='text' AND json_extract(fields,{p})='')"),
                        vec![],
                        true,
                    )
                },
                Some(_) => Condition::always(),
                None => return Condition::unknown(),
            };
            if *op == Op::Exists {
                there
            } else {
                there.negated()
            }
        }
        _ => Condition::unknown(),
    }
}

/// Fields that have the same text in all rows the expression accepts.
fn fixed<'e>(e: &'e Expr, c: &SummaryConfig, out: &mut Vec<(&'e str, &'e Value)>) {
    let Expr::Operation { op, args, .. } = e else { return };
    match (op, &args[..]) {
        (Op::And, all) => all.iter().for_each(|e| fixed(e, c, out)),
        (Op::Eq, [Expr::Field { path }, Expr::Literal { value: Some(v @ Value::String(_)) }])
        | (Op::Eq, [Expr::Literal { value: Some(v @ Value::String(_)) }, Expr::Field { path }])
            if matches!(column(path, c), Some(Column::Field(_))) =>
        {
            out.push((path, v));
        }
        _ => {}
    }
}
/// What the filter means for the keys of an index that then has the rows in this order:
/// without it SQLite reads all rows that match and sorts them. None if there is no such index.
pub fn along(filter: &Expr, order: &[&str], c: &SummaryConfig, collation: Collation) -> Option<Condition> {
    let mut known = vec![];
    fixed(filter, c, &mut known);
    let keys = |index: &Vec<String>| -> Option<Condition> {
        let (before, sorted) = index.split_at(index.len().checked_sub(order.len()).filter(|n| *n > 0)?);
        if !sorted.iter().map(String::as_str).eq(order.iter().copied()) {
            return None;
        }
        let one = |f: &String| {
            let (_, v) = known.iter().find(|(k, _)| k == f)?;
            let key = Sql::Text(value_key(Some(v), collation));
            Some(Condition::new(format!("{}=?", SortColumn::of(f, false, c)?.sql), vec![key], true))
        };
        before.iter().map(one).collect::<Option<Vec<_>>>().map(Condition::all)
    };
    c.indexes.iter().find_map(keys)
}

/// One of the values rows are sorted by.
#[derive(Clone, Debug)]
pub struct SortColumn {
    sql: String,
    /// The value itself, not a key for it.
    raw: bool,
    descending: bool,
}
impl SortColumn {
    /// None if rows have no key for the field.
    pub fn of(field: &str, descending: bool, c: &SummaryConfig) -> Option<Self> {
        Some(match column(field, c)? {
            Column::LastModified => Self { sql: "last_modified".into(), raw: true, descending },
            Column::Field(p) if c.sort_fields().contains(&field) => {
                Self { sql: format!("json_extract(sort_keys,{p})"), raw: false, descending }
            }
            _ => return None,
        })
    }
    pub(super) fn column(&self) -> &str {
        &self.sql
    }
}
pub fn doc_key(id: &str, c: Collation) -> String {
    collate::key(id, c, Strength::Case)
}
/// Rows that are equal in all columns come in the order of their ids.
pub fn order_by(columns: &[SortColumn]) -> String {
    let one = |c: &SortColumn| format!("{}{}", c.sql, if c.descending { " DESC" } else { "" });
    let mut all: Vec<String> = columns.iter().map(one).collect();
    all.extend(["doc_key".into(), "doc_id".into()]);
    all.join(", ")
}
/// Rows behind one with these values. With `itself` also that one.
pub fn after(columns: &[SortColumn], values: &[Value], doc_id: &str, itself: bool, c: Collation) -> Condition {
    let mut all: Vec<(&str, Sql, &str)> = columns
        .iter()
        .zip(values)
        .map(|(s, v)| {
            let value = if s.raw { Sql::Real(v.as_f64().unwrap_or(0.0)) } else { Sql::Text(value_key(Some(v), c)) };
            (s.sql.as_str(), value, if s.descending { "<" } else { ">" })
        })
        .collect();
    all.push(("doc_key", Sql::Text(doc_key(doc_id, c)), ">"));
    all.push(("doc_id", Sql::Text(doc_id.into()), if itself { ">=" } else { ">" }));
    // Tells SQLite where to begin in an index.
    let (column, value, sign) = &all[0];
    let begin = format!("{column}{}?", if all.len() > 1 { format!("{}=", &sign[..1]) } else { sign.to_string() });
    let (mut sql, mut params) = (vec![], vec![value.clone()]);
    for (i, (column, value, sign)) in all.iter().enumerate() {
        let same: String = all[..i].iter().map(|(c, ..)| format!("{c}=? AND ")).collect();
        sql.push(format!("({same}{column}{sign}?)"));
        params.extend(all[..i].iter().map(|(_, v, _)| v.clone()));
        params.push(value.clone());
    }
    Condition::new(format!("{begin} AND ({})", sql.join(" OR ")), params, true)
}
