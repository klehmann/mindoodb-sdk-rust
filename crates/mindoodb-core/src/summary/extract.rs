//! The fields a summary keeps of a document (reference: `extractSummaryFields.ts`).
use super::config::{is_automatic, SummaryConfig};
use crate::doc::Document;
use crate::value::{self, As};
use anyhow::Result;
use automerge::{ObjType, ReadDoc, ValueRef, ROOT};
use serde_json::{json, Map, Value};

/// Whether `path` is `of` or in it.
pub(super) fn is_below(path: &str, of: &str) -> bool {
    path.strip_prefix(of).is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
}
/// Objects only: `rows.0` is nothing.
fn walk<'a>(data: &'a Map<String, Value>, path: &str) -> Option<&'a Value> {
    let mut parts = path.split('.');
    let mut at = data.get(parts.next()?)?;
    for p in parts {
        at = at.as_object()?.get(p)?;
    }
    Some(at)
}
/// A field of a summary: under its whole path if the configuration names it so.
pub fn field_value<'a>(fields: &'a Map<String, Value>, path: &str) -> Option<&'a Value> {
    fields.get(path).or_else(|| walk(fields, path))
}
fn is_simple(v: &Value) -> bool {
    !v.is_array() && !v.is_object()
}
/// As JSON, in UTF-16 units.
fn size(v: &Value) -> usize {
    match v {
        Value::String(s) => s.encode_utf16().count() + 2,
        v => v.to_string().encode_utf16().count(),
    }
}
/// `from` with the fields of these kinds, others are left out.
fn pick(from: &Value, texts: &[&str], numbers: &[&str]) -> Map<String, Value> {
    let texts = texts.iter().filter(|k| from[**k].is_string());
    texts.chain(numbers.iter().filter(|k| from[**k].is_number())).map(|k| (k.to_string(), from[*k].clone())).collect()
}
/// Without the keys of who added them and where their content is.
fn attachments(v: &Value) -> Option<Value> {
    let one = |a: &Value| {
        let mut out = pick(a, &["attachmentId", "fileName", "mimeType"], &["size", "createdAt"]);
        if a["extractedText"].as_str().is_some_and(|t| !t.is_empty()) {
            out.insert("hasExtractedText".into(), true.into());
        }
        Value::Object(out)
    };
    let all: Vec<Value> = v.as_array()?.iter().filter(|a| a.is_object()).map(one).collect();
    (!all.is_empty()).then_some(Value::Array(all))
}
fn recipients(v: &Value) -> Option<Value> {
    let one = |r: &Value| {
        let mut out = pick(r, &["label"], &["addedAt", "removedAt"]);
        out.insert("kind".into(), if r["kind"] == "device" { "device" } else { "user" }.into());
        Value::Object(out)
    };
    let all: Map<String, Value> = v.as_object()?.iter().filter(|(_, r)| r.is_object()).map(|(id, r)| (id.clone(), one(r))).collect();
    (!all.is_empty()).then_some(Value::Object(all))
}

pub fn extract(data: &Map<String, Value>, c: &SummaryConfig) -> Map<String, Value> {
    let mut out = Map::new();
    for (k, v) in data.iter().filter(|(k, _)| c.auto_include && is_automatic(k) && !c.excludes(k)) {
        let fits = is_simple(v) || v.as_array().is_some_and(|l| l.iter().all(is_simple));
        if fits && size(v) <= c.max_value_bytes {
            out.insert(k.clone(), v.clone());
        }
    }
    for path in c.include.iter().filter(|p| !c.excludes(p)) {
        if let Some(v) = walk(data, path) {
            out.insert(path.clone(), v.clone());
        }
    }
    let managed = |field: &str, wanted: bool| data.get(field).filter(|_| wanted && !c.excludes(field));
    let slim = [
        ("_attachments", managed("_attachments", c.include_attachments).and_then(attachments)),
        ("_encryptFor", managed("_encryptFor", c.include_recipients).and_then(recipients)),
    ];
    out.extend(slim.into_iter().filter_map(|(field, v)| Some((field.to_string(), v?))));
    out
}
/// The same without reading what cannot be in it: a document may be large, and this
/// happens after every change.
pub(crate) fn of_doc(doc: &Document, c: &SummaryConfig) -> Result<Map<String, Value>> {
    let mut data = Map::new();
    for item in doc.am.map_range(&ROOT, ..) {
        let name: &str = &item.key;
        let named = c.include.iter().any(|i| i.split('.').next() == Some(name));
        let managed = (name == "_attachments" && c.include_attachments) || (name == "_encryptFor" && c.include_recipients);
        let v = match item.value.clone() {
            ValueRef::Scalar(s) => value::read_scalar(&s.into(), As::Plain),
            ValueRef::Object(kind) => {
                let small = match kind {
                    ObjType::Text => doc.am.length(item.id()) + 2 <= c.max_value_bytes,
                    // Each item has at least a digit and a comma.
                    ObjType::List => doc.am.length(item.id()) * 2 <= c.max_value_bytes,
                    _ => false,
                };
                if !(named || managed || (small && c.auto_include && is_automatic(name))) {
                    continue;
                }
                value::read(&doc.am, &item.id(), kind, As::Plain)?
            }
        };
        data.insert(name.into(), v);
    }
    Ok(extract(&data, c))
}
/// What expressions look at: fields under a path are where they are in the document.
pub fn evaluation_doc(fields: Map<String, Value>, last_modified: Option<i64>) -> Map<String, Value> {
    let (nested, mut out): (Map<_, _>, Map<_, _>) = fields.into_iter().partition(|(k, _)| k.contains('.'));
    if let Some(at) = last_modified {
        out.insert("_lastModified".into(), json!(at));
    }
    for (path, v) in nested {
        let mut parts: Vec<&str> = path.split('.').collect();
        let last = parts.pop().unwrap_or_default();
        let mut at = &mut out;
        for p in parts {
            let next = at.entry(p).or_insert_with(|| json!({}));
            if !next.is_object() {
                *next = json!({});
            }
            at = next.as_object_mut().expect("an object");
        }
        at.insert(last.into(), v);
    }
    out
}
