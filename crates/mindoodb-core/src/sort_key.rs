//! Keys whose bytes compare like values: numbers, dates, texts, everything else, and
//! empty values last (reference: `summary/summarySortKey.ts`, `virtualviews/viewSortKeys.ts`,
//! same keys). SQLite sorts rows by them.
use crate::collate::{self, Collation, Strength};
use crate::expr::to_text;
use crate::value::TAG;
use serde_json::Value;

/// Of `null`, "" and what is not there.
pub const EMPTY: &str = "9";

/// Sixteen digits in the order of the numbers.
fn number(n: f64) -> String {
    let bits = (if n == 0.0 { 0.0 } else { n }).to_bits();
    format!("{:016x}", if bits >> 63 == 1 { !bits } else { bits | 1 << 63 })
}
/// Texts compare without accents and case.
pub fn value_key(v: Option<&Value>, c: Collation) -> String {
    match v {
        None | Some(Value::Null) => EMPTY.into(),
        Some(Value::String(s)) if s.is_empty() => EMPTY.into(),
        Some(Value::Number(n)) => format!("1{}", number(n.as_f64().unwrap_or(0.0))),
        Some(Value::String(s)) => format!("3{}", collate::key(s, c, Strength::Letters)),
        Some(Value::Object(m)) if m.get(TAG).is_some_and(|t| t == "timestamp") => {
            format!("2{}", number(m.get("value").and_then(Value::as_f64).unwrap_or(0.0)))
        }
        Some(v) => format!("4{}", collate::key(&to_text(Some(v)), c, Strength::Case)),
    }
}

/// Keys of several values in a row: each ends with a character below all others, and in a
/// descending column every character is mirrored.
const SHIFT: u32 = 2;
const END: u32 = 2;
const MIRROR: u32 = 0x4300;

fn part(key: &str, descending: bool, out: &mut String) {
    let units = key.chars().map(|c| u32::from(c) + SHIFT).chain([END]);
    out.extend(units.filter_map(|u| char::from_u32(if descending { MIRROR - u } else { u })));
}
pub fn column(v: Option<&Value>, descending: bool, c: Collation) -> String {
    let mut out = String::new();
    part(&value_key(v, c), descending, &mut out);
    out
}
/// The path of a category, with the direction of each level. A category without a value
/// comes after one with an empty text.
pub fn category(path: &[Value], descending: &[bool], c: Collation) -> String {
    let mut out = String::new();
    for (i, v) in path.iter().enumerate() {
        let key = if v.is_null() { format!("{EMPTY}1") } else { value_key(Some(v), c) };
        part(&key, descending.get(i).copied().unwrap_or(false), &mut out);
    }
    out
}
/// A document by its sorted columns, then where it comes from and its id.
pub fn document(values: &[Value], descending: &[bool], origin: &str, id: &str, c: Collation) -> String {
    let mut out = String::new();
    for (i, v) in values.iter().enumerate() {
        part(&value_key(Some(v), c), descending.get(i).copied().unwrap_or(false), &mut out);
    }
    for s in [origin, id] {
        out.extend(s.chars().map(|c| char::from_u32(u32::from(c) + SHIFT).unwrap_or(char::MAX)));
        out.push('\u{2}');
    }
    out
}
/// Comes after every key that starts with `prefix`, and before all others that do.
pub fn after(prefix: &str) -> String {
    format!("{prefix}{}", char::from_u32(MIRROR).expect("a character"))
}
