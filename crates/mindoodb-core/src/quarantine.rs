//! What a server refused to take (docs/accesscontrol.md §10 in the TypeScript repo). A
//! device notes it in `userdirectory`, so that the change is not lost silently and can
//! be offered again once the person may write it. `guard.rs` does the other direction:
//! what this device leaves out.
use crate::crypto::{fingerprint, hex};
use crate::db::{Db, NewDoc};
use crate::doc::Document;
use crate::guard::Quarantined;
use crate::ids::parse_chunk_id;
use crate::keys::DEFAULT_KEY;
use crate::lock::Mutex;
use crate::rights::USER_DIRECTORY_DB;
use crate::store::Store;
use crate::transfer::{Class, Peer, Rejected};
use crate::trust::{norm, HEAD};
use crate::{clock, Tenant};
use anyhow::{bail, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

const PREFIX: &str = "qtn_";
/// Enough to find the entries again; an entry near the root takes all others with it.
pub const MAX_ENTRIES: usize = 200;
/// Stands for the document of an entry whose id says nothing about it.
pub const UNKNOWN_DOC: &str = "$unknown";
/// Records per call of `offer_again`: it runs on every change of the directory.
pub const MAX_OFFERS: usize = 25;

/// Entries of one document that a server refused for the same reason.
#[derive(Clone, Debug, PartialEq)]
pub struct Refusal {
    /// The document that says so.
    pub record: String,
    pub signing_public_key: String,
    pub fingerprint: String,
    pub db: String,
    pub doc: String,
    pub class: Class,
    /// The server's words.
    pub reason: String,
    pub entries: Vec<String>,
    /// How many more there were.
    pub omitted: usize,
    pub first_seen_at: i64,
    pub updated_at: i64,
}

/// One record for each device, document and class.
pub fn record_id(fingerprint: &str, db: &str, doc: &str, class: Class) -> String {
    let source = [&fingerprint.replace(':', "").to_lowercase(), db, doc, class.name()].join("\0");
    format!("{PREFIX}{}", &hex(&Sha256::digest(source))[..40])
}
/// Which document an entry belongs to, from its id.
fn doc_of(entry: &str) -> &str {
    let of_change = || {
        // `<doc>_d_<deps>_<hash>`, and the document's id may contain the same letters.
        entry.rmatch_indices("_d_").find_map(|(i, sep)| {
            let deps = entry[i + sep.len()..].split_once('_').filter(|(_, hash)| !hash.is_empty())?.0;
            (i > 0 && !deps.is_empty() && deps.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))).then(|| &entry[..i])
        })
    };
    of_change().or_else(|| parse_chunk_id(entry).map(|c| c.doc_id)).unwrap_or(UNKNOWN_DOC)
}

/// What came of `record_refusals`. It never fails as a whole: the push it reports on
/// is done.
#[derive(Debug, Default, PartialEq)]
pub struct Recorded {
    /// Document, class and number of entries.
    pub recorded: Vec<(String, Class, usize)>,
    /// Records themselves are not recorded, or a server that refuses them would make a
    /// device write new ones for ever.
    pub skipped: usize,
    pub failures: Vec<(String, Class, String)>,
}

/// What came of offering one record again.
#[derive(Debug)]
pub struct Offer {
    pub record: String,
    pub doc: String,
    pub class: Class,
    pub accepted: Vec<String>,
    pub refused: Vec<Rejected>,
    /// No longer on this device.
    pub missing: Vec<String>,
    /// The record is gone.
    pub cleared: bool,
    pub error: Option<String>,
}
#[derive(Debug, Default)]
pub struct Offers {
    pub offers: Vec<Offer>,
    /// Nothing would change for these.
    pub skipped: usize,
    /// Left for the next time.
    pub waiting: usize,
}

impl Tenant {
    /// Notes what a push to `db` left behind. Writes nothing if all of it is known: a
    /// record is a change as well and brings the next push.
    pub fn record_refusals(&self, db: &str, rejected: &[Rejected]) -> Recorded {
        let mut out = Recorded::default();
        let mut groups: Vec<(&str, Class, &str, Vec<&str>)> = vec![];
        let mut known: HashMap<(&str, Class), usize> = HashMap::new();
        for r in rejected {
            let doc = doc_of(&r.id);
            if doc.starts_with(PREFIX) {
                out.skipped += 1;
                continue;
            }
            // The first one's words stand for all: a server repeats itself.
            let i = *known.entry((doc, r.class)).or_insert_with(|| {
                groups.push((doc, r.class, &r.reason, vec![]));
                groups.len() - 1
            });
            groups[i].3.push(&r.id);
        }
        for (doc, class, reason, entries) in groups {
            match self.record_refusal(db, doc, class, reason, &entries) {
                Ok(_) => out.recorded.push((doc.into(), class, entries.len())),
                Err(e) => out.failures.push((doc.into(), class, e.to_string())),
            }
        }
        out
    }

    pub fn record_refusal(&self, db: &str, doc: &str, class: Class, reason: &str, entries: &[&str]) -> Result<Document> {
        if doc.starts_with(PREFIX) {
            bail!("Refusing to record a quarantine for {doc}: quarantine records are not themselves quarantined");
        }
        let me = &self.user().user_signing_public_key;
        let id = record_id(&fingerprint(me), db, doc, class);
        let users = self.open_db(USER_DIRECTORY_DB)?;
        let existing = users.find(&id)?;
        let old = existing.as_ref().map(Document::to_json).transpose()?.unwrap_or_default();
        let mut all: Vec<&str> = old["entryIds"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        let have: HashSet<&str> = all.iter().copied().collect();
        all.extend(entries.iter().filter(|e| !have.contains(*e)));
        let known = old["omittedEntryCount"].as_u64().unwrap_or(0) as usize;
        // Those beyond the limit may be the same as last time.
        let omitted = known.max(all.len().saturating_sub(MAX_ENTRIES));
        all.truncate(MAX_ENTRIES);
        let now = clock::now();
        let mut fields = json!({
            "form": "userdirectory", "type": "quarantine", "schemaVersion": 1, "signingPublicKey": me, "dbid": db,
            "quarantinedDocId": doc, "rejectionClass": class.name(), "reason": reason, "entryIds": all,
            "firstSeenAt": old["firstSeenAt"].as_i64().unwrap_or(now),
        });
        if omitted > 0 {
            fields["omittedEntryCount"] = json!(omitted);
        }
        let mut fields = fields.as_object().unwrap().clone();
        if let Some(d) = existing.filter(|_| fields.iter().all(|(k, v)| old[k] == *v)) {
            return Ok(d);
        }
        fields.insert("updatedAt".into(), json!(now));
        let mut d = match users.find(&id)? {
            Some(d) => d,
            None => users.create_doc(NewDoc { id: Some(&id), key_id: Some(DEFAULT_KEY), ..Default::default() })?,
        };
        let fields: Vec<(&str, Value)> = fields.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
        users.change(&mut d, &fields)?;
        Ok(d)
    }

    /// The records about one database or all, of one device or everyone's.
    pub fn refusals(&self, db: Option<&str>, device: Option<&str>) -> Result<Vec<Refusal>> {
        let users = self.open_db(USER_DIRECTORY_DB)?;
        let mut out = vec![];
        for id in users.doc_ids(&["qtn"])? {
            // One that cannot be read must not hide the others.
            let Ok(Some(d)) = users.find(&id) else { continue };
            out.extend(self.refusal(&users, &d)?);
        }
        out.retain(|r| db.is_none_or(|db| r.db == db) && device.is_none_or(|f| r.fingerprint == f));
        Ok(out)
    }

    /// Reads a record. None if it does not hold: it accuses someone, so only the
    /// device that it names can have written it.
    pub fn refusal(&self, users: &Db, doc: &Document) -> Result<Option<Refusal>> {
        let v = doc.to_json()?;
        let text = |k: &str| v[k].as_str().unwrap_or_default().to_string();
        let (key, db, about) = (text("signingPublicKey"), text("dbid"), text("quarantinedDocId"));
        let Ok(class) = serde_json::from_value::<Class>(v["rejectionClass"].clone()) else { return Ok(None) };
        if v["type"] != "quarantine" || key.is_empty() || db.is_empty() || about.is_empty() {
            return Ok(None);
        }
        let print = fingerprint(&key);
        if class.name() != v["rejectionClass"] || record_id(&print, &db, &about, class) != doc.id {
            return Ok(None);
        }
        let metas = users.store().doc_metas(&doc.id)?;
        let by_him = metas.iter().any(|m| m.entry_type == "doc_create" && norm(&m.created_by_public_key) == norm(&key));
        if !by_him || !self.directory()?.is_granted_at(&key, HEAD) {
            return Ok(None);
        }
        Ok(Some(Refusal {
            record: doc.id.clone(),
            signing_public_key: key,
            fingerprint: print,
            db,
            doc: about,
            class,
            reason: text("reason"),
            entries: v["entryIds"].as_array().into_iter().flatten().filter_map(|v| v.as_str().map(String::from)).collect(),
            omitted: v["omittedEntryCount"].as_u64().unwrap_or(0) as usize,
            first_seen_at: v["firstSeenAt"].as_i64().unwrap_or(0),
            updated_at: v["updatedAt"].as_i64().unwrap_or(0),
        }))
    }

    /// Offers refused entries once more, after the directory has changed. `local` and
    /// `remote` are the database that the records are about. Refusals that cannot change
    /// are not offered: a purged document would come back. A record goes once nothing of
    /// it is refused, and is not rewritten before.
    pub fn offer_again(&self, records: &[Refusal], local: &Mutex<Store>, remote: &dyn Peer, max: usize) -> Result<Offers> {
        let users = self.open_db(USER_DIRECTORY_DB)?;
        let (again, last): (Vec<_>, Vec<_>) = records.iter().partition(|r| r.class.may_be_offered_again());
        let mut out = Offers { skipped: last.len(), waiting: again.len().saturating_sub(max), offers: vec![] };
        for r in again.into_iter().take(max) {
            let mut o = Offer {
                record: r.record.clone(),
                doc: r.doc.clone(),
                class: r.class,
                accepted: vec![],
                refused: vec![],
                missing: vec![],
                cleared: false,
                error: None,
            };
            // Runs in the background: the next record may work.
            o.error = offer(r, &mut o, &users, local, remote).err().map(|e| format!("{e:#}"));
            out.offers.push(o);
        }
        Ok(out)
    }

    /// Everything that is left out here or was refused elsewhere, the newest first.
    pub fn quarantine(&self, db: &str) -> Result<Vec<Row>> {
        Ok(merged([inbound(&self.open_db(db)?.quarantine_log()?), outbound(&self.refusals(Some(db), None)?)]))
    }
}

fn offer(r: &Refusal, o: &mut Offer, users: &Db, local: &Mutex<Store>, remote: &dyn Peer) -> Result<()> {
    let entries = local.lock().unwrap().get(&r.entries)?;
    let sent: Vec<String> = entries.iter().map(|e| e.meta.id.clone()).collect();
    o.missing = r.entries.iter().filter(|e| !sent.contains(e)).cloned().collect();
    if !entries.is_empty() {
        let ack = remote.put(entries)?;
        if !ack.receipts.is_empty() {
            local.receipts(&ack.receipts)?;
        }
        o.refused = ack.rejected;
        o.accepted = sent.into_iter().filter(|id| o.refused.iter().all(|r| r.id != *id)).collect();
    }
    if o.refused.is_empty() {
        if users.find(&r.record)?.is_some() {
            users.delete(&r.record)?;
        }
        o.cleared = true;
    }
    Ok(())
}

/// A problem with a document, in either direction.
#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub db: String,
    pub doc: String,
    /// `Reason` or `Class` as text.
    pub reason: String,
    pub detail: String,
    pub entries: Vec<String>,
    pub omitted: usize,
    pub first_seen_at: i64,
    pub updated_at: i64,
    /// None if this device left it out; else who was refused, and the record of it.
    pub refused: Option<(String, String)>,
}

/// One row for each document and reason.
pub fn inbound(log: &[Quarantined]) -> Vec<Row> {
    let mut rows: Vec<Row> = vec![];
    let mut known: HashMap<(&str, &str, &str), usize> = HashMap::new();
    for r in log {
        let reason = r.reason.name();
        let i = *known.entry((&r.dbid, &r.doc_id, reason)).or_insert_with(|| {
            rows.push(Row {
                db: r.dbid.clone(),
                doc: r.doc_id.clone(),
                reason: reason.into(),
                detail: r.detail.clone(),
                entries: vec![],
                omitted: 0,
                first_seen_at: r.recorded_at,
                updated_at: r.recorded_at,
                refused: None,
            });
            rows.len() - 1
        });
        let row = &mut rows[i];
        if row.entries.len() < MAX_ENTRIES {
            row.entries.push(r.entry_id.clone());
        } else {
            row.omitted += 1;
        }
        row.first_seen_at = row.first_seen_at.min(r.recorded_at);
        row.updated_at = row.updated_at.max(r.recorded_at);
    }
    rows
}
pub fn outbound(records: &[Refusal]) -> Vec<Row> {
    let row = |r: &Refusal| Row {
        db: r.db.clone(),
        doc: r.doc.clone(),
        reason: r.class.name().into(),
        detail: r.reason.clone(),
        entries: r.entries.clone(),
        omitted: r.omitted,
        first_seen_at: r.first_seen_at,
        updated_at: r.updated_at,
        refused: Some((r.fingerprint.clone(), r.record.clone())),
    };
    records.iter().map(row).collect()
}
/// The newest first: people look when their last change has gone missing.
pub fn merged(groups: impl IntoIterator<Item = Vec<Row>>) -> Vec<Row> {
    let mut all: Vec<Row> = groups.into_iter().flatten().collect();
    all.sort_by(|a, b| (b.updated_at, &a.db, &a.doc, &a.reason).cmp(&(a.updated_at, &b.db, &b.doc, &b.reason)));
    all
}
