//! The text of a document (reference: `extractFulltextText.ts`).
use super::config::TextConfig;
use super::html::{html_to_text, looks_like_html};
use crate::doc::Document;
use crate::value::{self, clip, As};
use anyhow::Result;
use automerge::{ReadDoc, ValueRef, ROOT};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

const DEPTH: usize = 16;
/// Of rich text, about the text and not part of it.
const ABOUT: [&str; 5] = ["type", "marks", "parents", "attr", "attrs"];

/// All texts in a value, one after the other. Blocks of rich text end words.
pub fn plain_text(v: &Value) -> String {
    let mut parts = vec![];
    collect(v, 0, &mut parts);
    parts.join(" ")
}
fn collect(v: &Value, depth: usize, out: &mut Vec<String>) {
    let mut text = |s: &str| {
        if !s.is_empty() {
            let is_marker = |c: char| c == '\u{FFFC}' || (c < ' ' && !['\t', '\n', '\r'].contains(&c));
            out.push(s.replace(is_marker, " "));
        }
    };
    match v {
        Value::String(s) => text(s),
        Value::Array(l) if depth <= DEPTH => l.iter().for_each(|v| collect(v, depth + 1, out)),
        Value::Object(o) if depth <= DEPTH => match (o.get("type").and_then(Value::as_str), o.get("value")) {
            (Some("text" | "immutableString"), Some(Value::String(s))) => text(s),
            (Some("block"), _) => {}
            _ => o.iter().filter(|(k, _)| !ABOUT.contains(&k.as_str())).for_each(|(_, v)| collect(v, depth + 1, out)),
        },
        _ => {}
    }
}
fn walk<'v>(data: &'v Map<String, Value>, path: &str) -> Option<&'v Value> {
    let mut parts = path.split('.');
    let first = data.get(parts.next()?)?;
    parts.try_fold(first, |v, p| v.as_object()?.get(p))
}
fn is_automatic(name: &str) -> bool {
    !name.starts_with('_') && !name.ends_with("_encrypted") && !name.ends_with("_encrypted_key")
}
/// By field, those with text only.
pub fn text_fields(data: &Map<String, Value>, c: &TextConfig) -> BTreeMap<String, String> {
    let text = |v: &Value, path: &str| {
        let mut text = plain_text(v);
        if c.html.iter().any(|h| h == path) && looks_like_html(&text) {
            text = html_to_text(&text);
        }
        let max = if c.max_field_bytes == 0 { usize::MAX } else { c.max_field_bytes };
        (!text.trim().is_empty()).then(|| clip(&text, max).to_string())
    };
    if c.include.is_empty() {
        let own = data.iter().filter(|(k, _)| is_automatic(k));
        return own.filter_map(|(k, v)| Some((k.clone(), text(v, k)?))).collect();
    }
    let first = |i: &String| i.split('|').find_map(|path| text(walk(data, path)?, path));
    c.include.iter().filter_map(|i| Some((i.clone(), first(i)?))).collect()
}
/// The same without reading what is not searched.
pub(super) fn of_doc(doc: &Document, c: &TextConfig) -> Result<BTreeMap<String, String>> {
    let wanted = |name: &str| match c.include.is_empty() {
        true => is_automatic(name),
        false => c.include.iter().flat_map(|i| i.split('|')).any(|p| p.split('.').next() == Some(name)),
    };
    let mut data = Map::new();
    for item in doc.am.map_range(&ROOT, ..).filter(|i| wanted(&i.key)) {
        let v = match item.value.clone() {
            ValueRef::Scalar(s) => value::read_scalar(&s.into(), As::Words),
            ValueRef::Object(kind) => value::read(&doc.am, &item.id(), kind, As::Words)?,
        };
        data.insert(item.key.to_string(), v);
    }
    Ok(text_fields(&data, c))
}
