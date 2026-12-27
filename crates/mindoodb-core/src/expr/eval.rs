//! Evaluates expressions the way JavaScript does: a saved view must show the same
//! everywhere.
use super::{DatePart, Expr, Op};
use crate::value::{iso, parse_iso, utf16_len};
use serde_json::{json, Map, Value};
use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::HashSet;

/// None is JavaScript's `undefined`.
pub type Val<'a> = Option<Cow<'a, Value>>;

pub type Folders<'a> = &'a dyn Fn(&str) -> Vec<String>;
/// How many entries a row of a view has below or beside it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub child_categories: u64,
    pub child_documents: u64,
    pub descendant_categories: u64,
    pub descendant_documents: u64,
    pub siblings: u64,
}
#[derive(Clone, Copy, Debug)]
pub struct Parent<'a> {
    pub doc_id: &'a str,
    pub doc: &'a Value,
}
/// What an expression can read.
#[derive(Clone, Copy)]
pub struct Context<'a> {
    pub doc: &'a Value,
    /// Results of earlier columns.
    pub values: &'a Value,
    pub origin: &'a str,
    pub doc_id: Option<&'a str>,
    pub created_at: Option<i64>,
    pub last_modified_at: Option<i64>,
    pub decryption_key_id: Option<&'a str>,
    pub witnessed: bool,
    pub awaiting_witness: bool,
    pub counts: Counts,
    /// The texts of encrypted fields.
    pub decrypted: Option<&'a Map<String, Value>>,
    pub parent: Option<Parent<'a>>,
    /// In which folders of a filing store the document is.
    pub folders: Option<Folders<'a>>,
}
impl<'a> Context<'a> {
    pub fn of(doc: &'a Value) -> Self {
        Self {
            doc,
            values: &Value::Null,
            origin: "",
            doc_id: None,
            created_at: None,
            last_modified_at: None,
            decryption_key_id: None,
            witnessed: false,
            awaiting_witness: false,
            counts: Counts::default(),
            decrypted: None,
            parent: None,
            folders: None,
        }
    }
}
/// Bound names, the last one first.
struct Scope<'s, 'a> {
    name: &'s str,
    value: Val<'a>,
    outer: Option<&'s Scope<'s, 'a>>,
}

/// The value at `address.city` or `rows.0`.
pub fn field<'a>(v: &'a Value, path: &str) -> Val<'a> {
    if path.is_empty() {
        return None;
    }
    let mut at = v;
    let mut parts = path.split('.').peekable();
    while let Some(part) = parts.next() {
        at = match at {
            Value::Object(m) => m.get(part)?,
            Value::Array(l) if part == "length" && parts.peek().is_none() => return Some(Cow::Owned(l.len().into())),
            Value::Array(l) => l.get(part.parse::<usize>().ok().filter(|i| i.to_string() == part)?)?,
            _ => return None,
        };
    }
    Some(Cow::Borrowed(at))
}
fn is_space(c: char) -> bool {
    (c.is_whitespace() && c != '\u{85}') || c == '\u{feff}'
}
/// JSON has no NaN and no infinity.
pub(crate) fn number(n: f64) -> Value {
    if n.fract() == 0.0 && n.abs() < 9e15 {
        return json!(n as i64);
    }
    json!(n)
}
/// None if it is no finite number.
pub fn to_number(v: Option<&Value>) -> Option<f64> {
    match v? {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => {
            let s = s.trim_matches(is_space);
            let radix = |p: [&str; 2]| p.iter().find_map(|p| s.strip_prefix(p));
            for (prefix, base) in [(["0x", "0X"], 16), (["0b", "0B"], 2), (["0o", "0O"], 8)] {
                if let Some(digits) = radix(prefix) {
                    return digits
                        .chars()
                        .try_fold(0.0, |n, c| Some(n * f64::from(base) + f64::from(c.to_digit(base)?)))
                        .filter(|_| !digits.is_empty());
                }
            }
            let plain = s.bytes().all(|b| b.is_ascii_digit() || b"+-.eE".contains(&b));
            s.parse().ok().filter(|n: &f64| plain && n.is_finite())
        }
        _ => None,
    }
}
pub fn to_bool(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64() != Some(0.0),
        Some(Value::String(s)) => {
            let s = s.trim_matches(is_space);
            !["", "0"].contains(&s) && !s.eq_ignore_ascii_case("false") && !s.eq_ignore_ascii_case("no")
        }
        Some(_) => true,
    }
}
/// The way JavaScript writes numbers.
fn number_text(n: f64) -> String {
    if n != 0.0 && !(1e-6..1e21).contains(&n.abs()) {
        let s = format!("{n:e}");
        return if n.abs() >= 1.0 { s.replace('e', "e+") } else { s };
    }
    format!("{}", if n == 0.0 { 0.0 } else { n })
}
/// `String(v ?? "")`
pub fn to_text(v: Option<&Value>) -> Cow<'_, str> {
    match v {
        None | Some(Value::Null) => "".into(),
        Some(Value::String(s)) => s.into(),
        Some(Value::Bool(b)) => if *b { "true" } else { "false" }.into(),
        Some(Value::Number(n)) => match n.as_i64().filter(|i| i.unsigned_abs() < 1 << 53) {
            Some(i) => i.to_string().into(),
            None => number_text(n.as_f64().unwrap_or(0.0)).into(),
        },
        Some(Value::Array(l)) => l.iter().map(|v| to_text(Some(v))).collect::<Vec<_>>().join(",").into(),
        Some(Value::Object(_)) => "[object Object]".into(),
    }
}
/// `===`. Lists and objects are only the same if they are one.
pub fn strict_eq(a: Option<&Value>, b: Option<&Value>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(Value::Number(a)), Some(Value::Number(b))) => a.as_f64() == b.as_f64(),
        (Some(a @ (Value::Array(_) | Value::Object(_))), Some(b)) => std::ptr::eq(a, b),
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}
/// Numbers by value, also next to a text that is one. Everything else as text.
pub fn compare(a: Option<&Value>, b: Option<&Value>) -> Ordering {
    if matches!(a, Some(Value::Number(_))) || matches!(b, Some(Value::Number(_))) {
        if let (Some(a), Some(b)) = (to_number(a), to_number(b)) {
            return a.total_cmp(&b);
        }
    }
    let (a, b) = (to_text(a), to_text(b));
    a.encode_utf16().cmp(b.encode_utf16())
}
fn is_empty(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => s.is_empty(),
        _ => false,
    }
}
fn is_missing(v: Option<&Value>) -> bool {
    matches!(v, None | Some(Value::Null))
}
fn date(v: Option<&Value>) -> Option<i64> {
    match v? {
        Value::Number(n) => n.as_f64().map(|n| n as i64),
        Value::String(s) => parse_iso(s),
        _ => None,
    }
}
/// How many bytes the first `n` UTF-16 units have.
fn prefix(s: &str, n: usize) -> usize {
    let mut left = n;
    s.char_indices()
        .find(|(_, c)| {
            let fits = c.len_utf16() <= left;
            left = left.saturating_sub(c.len_utf16());
            !fits
        })
        .map_or(s.len(), |(i, _)| i)
}
fn parse_json<'a>(v: Val<'a>, path: Option<&str>) -> Val<'a> {
    let null = || Some(Cow::Owned(Value::Null));
    let parsed = match v {
        None => return null(),
        Some(v) if v.is_null() => return null(),
        Some(v) => match v.as_str().map(serde_json::from_str::<Value>) {
            Some(Ok(v)) => Cow::Owned(v),
            Some(Err(_)) => return null(),
            None => v,
        },
    };
    let Some(path) = path.filter(|p| !p.is_empty()) else { return Some(parsed) };
    match parsed {
        Cow::Borrowed(v) => field(v, path),
        Cow::Owned(v) => field(&v, path).map(|v| Cow::Owned(v.into_owned())),
    }
}

impl Expr {
    pub fn eval<'a>(&'a self, c: &Context<'a>) -> Val<'a> {
        self.at(c, None)
    }
    /// As a condition.
    pub fn test(&self, c: &Context) -> bool {
        to_bool(self.eval(c).as_deref())
    }
    fn at<'a>(&'a self, c: &Context<'a>, scope: Option<&Scope<'_, 'a>>) -> Val<'a> {
        match self {
            Expr::Literal { value } => value.as_ref().map(Cow::Borrowed),
            Expr::Field { path } => field(c.doc, path),
            Expr::Value { path } => field(c.values, path),
            Expr::Origin => Some(Cow::Owned(c.origin.into())),
            Expr::Parent { path } => field(c.parent?.doc, path),
            Expr::Variable { name } => {
                let mut s = scope?;
                while s.name != name {
                    s = s.outer?;
                }
                s.value.clone()
            }
            Expr::If { condition, when_true, when_false } => {
                if to_bool(condition.at(c, scope).as_deref()) { when_true } else { when_false }.at(c, scope)
            }
            Expr::Let { bindings, result } => bind(bindings, result, c, scope),
            Expr::Decrypt { field, json, path, .. } => {
                let text = Some(c.decrypted.and_then(|d| d.get(field)).map_or(Cow::Owned(Value::Null), Cow::Borrowed));
                if *json {
                    parse_json(text, path.as_deref())
                } else {
                    text
                }
            }
            Expr::Json { field: f, path } => parse_json(field(c.doc, f), path.as_deref()),
            Expr::Operation { op, args, part } => operation(*op, args, *part, c, scope),
        }
    }
}
fn bind<'a>(bindings: &'a [(String, Expr)], result: &'a Expr, c: &Context<'a>, scope: Option<&Scope<'_, 'a>>) -> Val<'a> {
    match bindings {
        [] => result.at(c, scope),
        [(name, e), rest @ ..] => bind(rest, result, c, Some(&Scope { name, value: e.at(c, scope), outer: scope })),
    }
}
fn operation<'a>(op: Op, args: &'a [Expr], part: Option<DatePart>, c: &Context<'a>, scope: Option<&Scope<'_, 'a>>) -> Val<'a> {
    let arg = |i: usize| args.get(i).and_then(|a| a.at(c, scope));
    let text = |i: usize| to_text(arg(i).as_deref()).into_owned();
    let lower = |i: usize| to_text(arg(i).as_deref()).to_lowercase();
    let num = |i: usize| to_number(arg(i).as_deref());
    let arithmetic = |f: fn(f64, f64) -> f64| number(f(num(0).unwrap_or(0.0), num(1).unwrap_or(0.0)));
    let division = |f: fn(f64, f64) -> f64| num(1).filter(|d| *d != 0.0).map_or(Value::Null, |d| number(f(num(0).unwrap_or(0.0), d)));
    let order = || compare(arg(0).as_deref(), arg(1).as_deref());
    let time = |t: Option<i64>| t.map_or(Value::Null, |t| iso(t).into());
    let attachments = |f: fn(&Value) -> Option<&Value>| match c.doc.get("_attachments") {
        Some(Value::Array(l)) => l.iter().filter_map(f).cloned().collect(),
        _ => vec![],
    };
    let folders = || c.folders.map_or(vec![], |f| f(&text(0)));
    let n = &c.counts;
    Some(Cow::Owned(match op {
        Op::DocId => c.doc_id.into(),
        Op::ParentDocId => c.parent.map(|p| p.doc_id).into(),
        Op::CreatedAt => time(c.created_at),
        Op::LastModifiedAt => time(c.last_modified_at),
        Op::DecryptionKeyId => c.decryption_key_id.into(),
        Op::IsWitnessed => c.witnessed.into(),
        Op::IsAwaitingWitness => c.awaiting_witness.into(),
        Op::AttachmentNames => attachments(|a| a.get("fileName").filter(|n| n.is_string())).into(),
        Op::AttachmentLengths => attachments(|a| a.get("size").filter(|n| n.is_number())).into(),
        Op::AttachmentCount => attachments(|a| Some(a)).len().into(),
        Op::ChildCount => (n.child_categories + n.child_documents).into(),
        Op::ChildCategoryCount => n.child_categories.into(),
        Op::ChildDocumentCount => n.child_documents.into(),
        Op::DescendantCount => (n.descendant_categories + n.descendant_documents).into(),
        Op::DescendantCategoryCount => n.descendant_categories.into(),
        Op::DescendantDocumentCount => n.descendant_documents.into(),
        Op::SiblingCount => n.siblings.into(),
        Op::Add => arithmetic(|a, b| a + b),
        Op::Sub => arithmetic(|a, b| a - b),
        Op::Mul => arithmetic(|a, b| a * b),
        Op::Div => division(|a, b| a / b),
        Op::Mod => division(|a, b| a % b),
        Op::Eq => strict_eq(arg(0).as_deref(), arg(1).as_deref()).into(),
        Op::Neq => (!strict_eq(arg(0).as_deref(), arg(1).as_deref())).into(),
        Op::Gt => order().is_gt().into(),
        Op::Gte => order().is_ge().into(),
        Op::Lt => order().is_lt().into(),
        Op::Lte => order().is_le().into(),
        Op::And => (0..args.len()).all(|i| to_bool(arg(i).as_deref())).into(),
        Op::Or => (0..args.len()).any(|i| to_bool(arg(i).as_deref())).into(),
        Op::Not => (!to_bool(arg(0).as_deref())).into(),
        Op::Concat => (0..args.len()).map(text).collect::<String>().into(),
        Op::Lower => lower(0).into(),
        Op::Upper => text(0).to_uppercase().into(),
        Op::Trim => text(0).trim_matches(is_space).into(),
        Op::Left | Op::Right => {
            let (s, by) = (text(0), arg(1));
            let count = by.as_deref().filter(|v| v.is_number()).and_then(Value::as_f64).map(|n| n.max(0.0) as usize);
            let by = to_text(by.as_deref());
            match (op, count) {
                (Op::Left, Some(n)) => &s[..prefix(&s, n)],
                (Op::Left, None) => s.split_once(&*by).map_or(&*s, |(left, _)| left),
                (_, Some(n)) => &s[prefix(&s, utf16_len(&s).saturating_sub(n))..],
                (_, None) => s.rsplit_once(&*by).map_or(&*s, |(_, right)| right),
            }
            .into()
        }
        Op::Number => num(0).map_or(Value::Null, number),
        Op::String => text(0).into(),
        Op::Boolean => to_bool(arg(0).as_deref()).into(),
        Op::Contains => lower(0).contains(&lower(1)).into(),
        Op::StartsWith => lower(0).starts_with(&lower(1)).into(),
        Op::EndsWith => lower(0).ends_with(&lower(1)).into(),
        Op::Coalesce => return (0..args.len()).map(arg).find(|v| !is_empty(v.as_deref())).flatten(),
        Op::Exists => (!is_empty(arg(0).as_deref())).into(),
        Op::NotExists => is_empty(arg(0).as_deref()).into(),
        Op::PathJoin => {
            let parts: Vec<String> =
                (0..args.len()).map(|i| text(i).trim_matches(is_space).to_string()).filter(|p| !p.is_empty()).collect();
            parts.join("\\").into()
        }
        Op::Folders => folders().into(),
        Op::InFolder => match arg(1) {
            folder if is_empty(folder.as_deref()) => !folders().is_empty(),
            folder => folders().contains(&to_text(folder.as_deref()).into_owned()),
        }
        .into(),
        Op::Union => {
            let (mut seen, mut all) = (HashSet::new(), vec![]);
            (0..args.len()).filter_map(arg).for_each(|v| collect(&v, &mut seen, &mut all));
            all.into()
        }
        Op::Split => {
            let (v, by) = (arg(0), text(1));
            let parts = |v: &Value| -> Vec<Value> {
                let s = to_text(Some(v));
                let parts: Vec<&str> = if by.is_empty() { vec![&s] } else { s.split(&*by).collect() };
                parts.into_iter().filter(|p| !p.is_empty()).map(Value::from).collect()
            };
            match v.as_deref() {
                Some(Value::Array(l)) => l.iter().filter(|v| !is_missing(Some(v))).flat_map(parts).collect(),
                Some(v) if !v.is_null() => parts(v).into(),
                _ => json!([]),
            }
        }
        Op::DatePart => match (date(arg(0).as_deref()), part) {
            (Some(ms), Some(part)) => {
                let (days, _) = iso(ms).split_once('T').map(|(d, t)| (d.to_string(), t.len())).unwrap_or_default();
                let mut parts = days.rsplitn(3, '-');
                let (day, month, year) = (parts.next(), parts.next().unwrap_or_default(), parts.next().unwrap_or_default());
                match part {
                    DatePart::Year => year.trim_start_matches('+').parse::<i64>().unwrap_or(0).into(),
                    DatePart::Month => month.into(),
                    DatePart::Day => day.into(),
                    DatePart::Quarter => format!("Q{}", month.parse::<u32>().unwrap_or(1).div_ceil(3)).into(),
                }
            }
            _ => Value::Null,
        },
    }))
}
/// Lists within lists as well. Every value once.
fn collect(v: &Value, seen: &mut HashSet<(u8, String)>, all: &mut Vec<Value>) {
    let kind = match v {
        Value::Array(l) => return l.iter().for_each(|v| collect(v, seen, all)),
        v if is_empty(Some(v)) => return,
        Value::Object(_) => return all.push(v.clone()),
        Value::Number(_) => 0,
        Value::String(_) => 1,
        _ => 2,
    };
    if seen.insert((kind, to_text(Some(v)).into_owned())) {
        all.push(v.clone());
    }
}
