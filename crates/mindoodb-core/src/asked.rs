//! What another device may ask of a store, whatever carries the question: `rpc` for programs, the app
//! itself in a browser.
use crate::crypto::{b64, unb64};
use crate::entry::{Entry, EntryMeta};
use crate::lock::Mutex;
use crate::store::{Cursor, ScanFilter, Store};
use crate::transfer::{head_of, Head, Peer};
use crate::visible::Visible;
use anyhow::{bail, ensure, Context, Result};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use std::collections::HashSet;

/// Bytes as base64 text, as they are over HTTP.
pub(crate) fn plain(v: &mut Value) {
    match v {
        Value::Array(all) => all.iter_mut().for_each(plain),
        Value::Object(o) => match o.get_mut("$bytes") {
            Some(b) => *v = b.take(),
            None => o.values_mut().for_each(plain),
        },
        _ => {}
    }
}
/// The other way for the fields of entries that are bytes.
pub(crate) fn mark_bytes(entry: &mut Value) {
    const FIELDS: [&str; 8] = [
        "signature",
        "metadataSignature",
        "receivedDateSignature",
        "encryptedData",
        "iv",
        "sessionEncryptedPayload",
        "rsaEncryptedPayload",
        "wrappedSessionKey",
    ];
    let Some(o) = entry.as_object_mut() else { return };
    for name in FIELDS {
        if let Some(v) = o.get_mut(name).filter(|v| v.is_string()) {
            *v = json!({ "$bytes": v.take() });
        }
    }
}

/// What may be asked of a store. Nothing that deletes.
pub const STORE_METHODS: [&str; 15] = [
    "getIdBloomSummary",
    "getStoreHead",
    "scanEntriesSince",
    "hasEntries",
    "findNewEntries",
    "findNewEntriesForDoc",
    "findEntries",
    "getEntries",
    "getEntryMetadata",
    "getAllIds",
    "putEntries",
    "applyWitnessReceipts",
    "resolveDependencies",
    "planDocumentMaterialization",
    "planDocumentMaterializationBatch",
];
const PAGE: usize = 1000;

pub(crate) fn entry_json(e: &Entry) -> Result<Value> {
    let mut v = serde_json::to_value(&e.meta)?;
    v["encryptedData"] = json!(b64(&e.data));
    mark_bytes(&mut v);
    Ok(v)
}
pub(crate) fn read_entry(mut v: Value) -> Result<Entry> {
    plain(&mut v);
    let data = v.as_object_mut().and_then(|o| o.remove("encryptedData")).context("an entry without content")?;
    Ok(Entry { data: unb64(data.as_str().unwrap_or_default())?, meta: serde_json::from_value(v)? })
}
pub(crate) fn metas_json(metas: &[EntryMeta]) -> Result<Value> {
    let mut v = serde_json::to_value(metas)?;
    v.as_array_mut().into_iter().flatten().for_each(mark_bytes);
    Ok(v)
}
pub(crate) fn read<T: DeserializeOwned>(mut v: Value) -> Result<T> {
    plain(&mut v);
    Ok(serde_json::from_value(v)?)
}

/// Answers a call for a store of the database `db`, see `answer_for_store`. `seen` is what the other side may see.
pub fn answer(
    method: &str,
    args: &[Value],
    db: &str,
    (store, seen): (&Mutex<Store>, &Visible),
    to: &dyn Peer,
    methods: &[&str],
) -> Result<Value> {
    // A draft is nobody else's business.
    store.identity()?;
    answer_here(method, args, db, (store, seen), to, methods)
}
/// The same for whoever may see drafts, too.
pub(crate) fn answer_here(
    method: &str,
    args: &[Value],
    db: &str,
    (store, seen): (&Mutex<Store>, &Visible),
    to: &dyn Peer,
    methods: &[&str],
) -> Result<Value> {
    let name = method.strip_prefix("store.").unwrap_or(method);
    ensure!(STORE_METHODS.contains(&name) && methods.contains(&name), "Iroh store method {method} is not allowed");
    let arg = |i: usize| args.get(i).cloned().unwrap_or_default();
    let ids = |i: usize| read::<Option<Vec<String>>>(arg(i)).map(Option::unwrap_or_default);
    let text = |i: usize| args.get(i).and_then(Value::as_str).unwrap_or_default();
    // The store is locked for each step apart: what is seen may depend on another one.
    let meta = |id: &str| {
        let found = store.lock().unwrap().get_meta(id)?;
        Ok::<_, anyhow::Error>(seen.only(store, found.into_iter().collect())?.pop())
    };
    let shown = |ids: Vec<String>| {
        if seen.is_all() {
            return Ok(ids);
        }
        ids.into_iter().filter_map(|id| meta(&id).map(|m| m.map(|m| m.id)).transpose()).collect::<Result<Vec<_>>>()
    };
    let new = |f: ScanFilter, known: Vec<String>| {
        let known: HashSet<String> = known.into_iter().collect();
        let (mut out, mut cursor) = (vec![], None);
        loop {
            let page = store.lock().unwrap().scan_filtered(cursor.as_ref(), PAGE, &f)?;
            out.extend(seen.only(store, page.entries)?.into_iter().filter(|m| !known.contains(&m.id)));
            cursor = page.next;
            if !page.more {
                return metas_json(&out);
            }
        }
    };
    let plan = |id: &str| {
        let p = if seen.is_all() {
            store.lock().unwrap().plan(id)?
        } else {
            let metas = store.lock().unwrap().doc_metas(id)?;
            crate::plan::plan(id, &seen.only(store, metas)?)
        };
        Ok::<_, anyhow::Error>(json!({ "docId": id, "snapshotEntryId": p.snapshot, "entryIdsToApply": p.apply }))
    };
    Ok(match name {
        "getIdBloomSummary" => serde_json::to_value(store.lock().unwrap().bloom()?)?,
        "getStoreHead" => {
            let head = head_of(&store.lock().unwrap())?;
            serde_json::to_value(Head { epoch: seen.epoch(&head.epoch), ..head })?
        }
        "scanEntriesSince" => {
            let (cursor, f) = (read::<Option<Cursor>>(arg(0))?, arg(2));
            let filter = ScanFilter {
                doc_id: f["docId"].as_str().map(String::from),
                entry_types: read::<Option<_>>(f["entryTypes"].clone())?.unwrap_or_default(),
                created_from: f["creationDateFrom"].as_i64(),
                created_until: f["creationDateUntil"].as_i64(),
            };
            let limit = arg(1).as_u64().map_or(PAGE, |n| (n as usize).clamp(1, PAGE));
            let (p, epoch) = {
                let s = store.lock().unwrap();
                (s.scan_filtered(cursor.as_ref(), limit, &filter)?, seen.epoch(&s.epoch))
            };
            let (entries, mut next) = (seen.only(store, p.entries)?, p.next);
            // The cursor must not name an entry that is hidden. Each place in the order belongs to one
            // entry, so anything behind all ids does as well.
            if let Some(c) = next.as_mut().filter(|c| cursor.as_ref() != Some(*c) && entries.last().is_none_or(|m| m.id != c.id)) {
                c.id = char::MAX.into();
            }
            json!({ "entries": metas_json(&entries)?, "nextCursor": next, "hasMore": p.more, "epoch": epoch })
        }
        "hasEntries" => {
            let asked = ids(0)?;
            let here = store.lock().unwrap().present(&asked)?;
            let mut known: Vec<String> = asked.into_iter().filter(|id| here.contains(id)).collect();
            if seen.has_revoked() {
                // Not whose document it is: whoever asks has the entry, and would offer it again and again.
                let metas = known.iter().map(|id| store.lock().unwrap().get_meta(id)).collect::<Result<Vec<_>>>()?;
                known = metas.into_iter().flatten().filter(|m| !seen.is_revoked(m)).map(|m| m.id).collect();
            }
            json!(known)
        }
        "findNewEntries" => new(ScanFilter::default(), ids(0)?)?,
        "findNewEntriesForDoc" => new(ScanFilter { doc_id: Some(text(1).into()), ..Default::default() }, ids(0)?)?,
        "findEntries" => {
            let (from, until) = (arg(1).as_i64(), arg(2).as_i64());
            new(ScanFilter { entry_types: vec![text(0).into()], created_from: from, created_until: until, ..Default::default() }, vec![])?
        }
        "getEntries" => {
            let asked = shown(ids(0)?)?;
            let found = store.lock().unwrap().get(&asked)?;
            Value::Array(found.iter().map(entry_json).collect::<Result<_>>()?)
        }
        "getEntryMetadata" => match meta(text(0))? {
            Some(m) => metas_json(&[m])?[0].take(),
            None => Value::Null,
        },
        "getAllIds" => {
            let all = store.lock().unwrap().all_ids()?;
            json!(shown(all)?)
        }
        "putEntries" => {
            let Value::Array(all) = arg(0) else { bail!("putEntries needs entries") };
            let ack = to.put(all.into_iter().map(read_entry).collect::<Result<_>>()?)?;
            json!({ "receipts": metas_json(&ack.receipts)?, "rejected": ack.rejected })
        }
        "applyWitnessReceipts" => {
            let mut all: Vec<EntryMeta> = read(arg(0))?;
            // Whether the witness counts is judged when a document is read.
            all.retain(|m| m.verify_witness(db));
            to.receipts(&all)?;
            Value::Null
        }
        "resolveDependencies" => {
            let o = arg(1);
            let depth = o["maxDepth"].as_u64().map(|d| d as usize);
            if !seen.is_all() && meta(text(0))?.is_none() {
                return Ok(json!([]));
            }
            let found = store.lock().unwrap().resolve(text(0), o["stopAtEntryType"].as_str(), depth)?;
            json!(shown(found)?)
        }
        "planDocumentMaterialization" => plan(text(0))?,
        _ => json!({ "plans": ids(0)?.iter().map(|id| plan(id)).collect::<Result<Vec<_>>>()? }),
    })
}
