//! Where a page of a query ended (reference: `queryCursor.ts`). The next one starts
//! behind that row, whatever was added or removed before it in the meantime.
use super::{fail, SortBy, SortKey};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

const PREFIX: &str = "mq1:";

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Cursor {
    /// Of the order it was made for.
    pub k: String,
    /// The values of the last row.
    pub s: Vec<Value>,
    /// Its id.
    pub d: String,
}
/// FNV-1a over the order as JSON.
fn fingerprint(keys: &[SortKey]) -> String {
    let one = |k: &SortKey| {
        let direction = if k.descending { "descending" } else { "ascending" };
        match &k.by {
            SortBy::Field(f) => json!([f, null, null, direction]),
            SortBy::Expr(e) => json!([null, e, null, direction]),
            SortBy::TextScore => json!([null, null, "textScore", direction]),
            SortBy::Distance => json!([null, null, "distance", direction]),
            SortBy::Nearness => json!([null, null, "nearness", direction]),
            SortBy::Related { name, total } => json!([null, null, [name, total], direction]),
        }
    };
    let text = Value::Array(keys.iter().map(one).collect()).to_string();
    let mut n = text.encode_utf16().fold(0x811c_9dc5_u32, |h, u| (h ^ u32::from(u)).wrapping_mul(0x0100_0193));
    let mut out = vec![];
    while n > 0 || out.is_empty() {
        out.push(char::from_digit(n % 36, 36).expect("below 36"));
        n /= 36;
    }
    out.iter().rev().collect()
}
pub(super) fn encode(keys: &[SortKey], values: Vec<Value>, doc_id: &str) -> Result<String> {
    Ok(format!("{PREFIX}{}", serde_json::to_string(&Cursor { k: fingerprint(keys), s: values, d: doc_id.into() })?))
}
pub(super) fn decode(text: &str, keys: &[SortKey]) -> Result<Cursor> {
    let cursor = text.strip_prefix(PREFIX).and_then(|t| serde_json::from_str::<Cursor>(t).ok());
    let Some(cursor) = cursor else {
        return fail("Query cursor is not valid: pass the nextCursor of a previous result unchanged.");
    };
    if cursor.k != fingerprint(keys) || cursor.s.len() != keys.len() {
        return fail("Query cursor belongs to a different sort order: a cursor only continues a query with the same sortBy.");
    }
    Ok(cursor)
}
