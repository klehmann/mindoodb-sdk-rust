//! Records in `userdirectory` that are written once and never changed: device
//! certificates and what people share. Only the first entry of the document counts, and
//! deleting it takes the record back. Read straight from the store, since whom to trust
//! follows from some of them. Servers can read them.
//!
//! Tickets for guests are read here as well. They may be changed, by the same person.
use crate::crypto::KeyRing;
use crate::entry::EntryMeta;
use crate::foreign::{check_record, guarded};
use crate::trust::HEAD;
use crate::Store;
use anyhow::Result;
use automerge::{AutoCommit, AutoSerde};
use serde_json::Value;

#[derive(Clone, Debug)]
pub(crate) struct Written {
    pub doc: String,
    /// Signing key of who wrote it.
    pub by: String,
    /// When a server accepted it. [`HEAD`] as long as none has.
    pub at: i64,
    pub withdrawn_at: Option<i64>,
    pub value: Value,
    first: Vec<u8>,
    changes: Vec<Change>,
}
#[derive(Clone, Debug)]
struct Change {
    by: String,
    at: i64,
    data: Vec<u8>,
}
impl Written {
    /// With the changes of everyone whom `counts` accepts, by key and time.
    pub fn changed(&self, counts: impl Fn(&str, i64) -> bool) -> Result<Value> {
        let changes = || self.changes.iter().filter(|c| counts(&c.by, c.at)).map(|c| &c.data);
        content(std::iter::once(&self.first).chain(changes()))
    }
}

/// The content of a first entry.
pub fn first_content(plain: &[u8]) -> Result<Value> {
    content(std::iter::once(plain))
}
fn content(changes: impl Iterator<Item = impl AsRef<[u8]>>) -> Result<Value> {
    guarded(|| {
        let mut am = AutoCommit::new();
        for c in changes {
            check_record(c.as_ref())?;
            am.load_incremental(c.as_ref())?;
        }
        Ok(serde_json::to_value(AutoSerde::from(&am))?)
    })
}

/// All that can be read of those whose id starts with `prefix`, also withdrawn ones.
pub(crate) fn read_all(store: &Store, keys: &KeyRing, prefix: &str) -> Result<Vec<Written>> {
    let mut out = vec![];
    let mut after = prefix.to_string();
    loop {
        let ids = store.doc_ids(&after, 500)?;
        for id in &ids {
            if !id.starts_with(prefix) {
                return Ok(out);
            }
            let entries = store.doc_entries(id)?;
            let of = |kind: &'static str| entries.iter().filter(move |e| e.meta.entry_type == kind && e.verify().is_ok());
            let time = |m: &EntryMeta| m.trusted_time(HEAD);
            let open = |e: &crate::Entry| keys.decrypt(&e.meta.decryption_key_id, &e.data);
            let withdrawn_at = of("doc_delete").map(|e| time(&e.meta)).min();
            for e in of("doc_create") {
                let Ok((first, value)) = open(e).and_then(|p| first_content(&p).map(|v| (p, v))) else { continue };
                let change =
                    |e: &crate::Entry| Some(Change { by: e.meta.created_by_public_key.clone(), at: time(&e.meta), data: open(e).ok()? });
                out.push(Written {
                    doc: id.clone(),
                    by: e.meta.created_by_public_key.clone(),
                    at: time(&e.meta),
                    withdrawn_at,
                    value,
                    first,
                    changes: of("doc_change").filter_map(change).collect(),
                });
            }
        }
        let Some(last) = ids.last() else { return Ok(out) };
        after.clone_from(last);
    }
}
