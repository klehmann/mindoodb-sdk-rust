//! How the devices of a tenant find each other: each writes down under which Iroh
//! endpoint it can be reached (reference: `PeerDeviceDocument.ts`).
//!
//! The record is encrypted for all members of the tenant, so that a server does not
//! learn who talks to whom. Any member can write any record. It counts only if its id
//! and its content name the key that created it, and that key still has access.
//!
//! Known gap, as in the TypeScript version: a member can take the id of another
//! device first. Its record is refused, but the real device cannot write its own.
use crate::crypto::fingerprint;
use crate::db::Db;
use crate::doc::Document;
use crate::keys::DEFAULT_KEY;
use crate::rights::USER_DIRECTORY_DB;
use crate::trust::norm;
use crate::{clock, Tenant};
use anyhow::Result;
use serde_json::{json, Value};

const PREFIX: &str = "dev";
const TYPE: &str = "peerdevice";
const VERSION: i64 = 1;

#[derive(Clone, Debug, PartialEq)]
pub struct PeerDevice {
    pub doc_id: String,
    pub endpoint_id: String,
    pub signing_public_key: String,
    pub label: Option<String>,
    pub updated_at: i64,
}
impl PeerDevice {
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.signing_public_key)
    }
}

/// The same after each start, so that a device has one record.
pub fn peer_device_id(signing_public_key: &str) -> String {
    format!("{PREFIX}_{}", fingerprint(signing_public_key).replace(':', ""))
}

impl Tenant {
    /// Writes nothing if it is known already: every change is synced to all others.
    pub fn publish_peer_device(&self, endpoint_id: &str, label: Option<&str>) -> Result<Document> {
        let db = self.open_db(USER_DIRECTORY_DB)?;
        let key = &self.who.signing_public_pem;
        let id = peer_device_id(key);
        let mut doc = match db.find(&id)? {
            Some(d) => d,
            None => db.create_as(&self.who, Some(&id), DEFAULT_KEY, &[])?,
        };
        let fields = [
            ("form", json!(USER_DIRECTORY_DB)),
            ("type", json!(TYPE)),
            ("schemaVersion", json!(VERSION)),
            ("irohEndpointId", json!(endpoint_id)),
            ("signingPublicKey", json!(key)),
            ("label", json!(label.unwrap_or_default())),
        ];
        let now = doc.to_json()?;
        if fields.iter().any(|(k, v)| now[*k] != *v) {
            let at = [("updatedAt", json!(clock::now()))];
            db.change(&mut doc, &[&fields[..], &at].concat())?;
        }
        Ok(doc)
    }
    pub fn remove_peer_device(&self) -> Result<()> {
        let (db, id) = (self.open_db(USER_DIRECTORY_DB)?, peer_device_id(&self.who.signing_public_pem));
        match db.find(&id)? {
            Some(_) => db.delete(&id),
            None => Ok(()),
        }
    }
    /// None if it does not count.
    pub fn check_peer_device(&self, doc: &Document) -> Result<Option<PeerDevice>> {
        self.check_peer(&self.open_db(USER_DIRECTORY_DB)?, doc)
    }
    fn check_peer(&self, db: &Db, doc: &Document) -> Result<Option<PeerDevice>> {
        let v = doc.to_json()?;
        let text = |k: &str| v[k].as_str().unwrap_or_default();
        let (key, endpoint_id) = (text("signingPublicKey"), text("irohEndpointId").trim().to_lowercase());
        let is_endpoint = endpoint_id.len() == 64 && endpoint_id.bytes().all(|b| b.is_ascii_hexdigit());
        if v["type"] != TYPE || !is_endpoint || key.is_empty() || peer_device_id(key) != doc.id {
            return Ok(None);
        }
        let made_by = db.creator(&doc.id)?;
        if made_by.is_none_or(|by| norm(&by) != norm(key)) || !self.is_trusted(key)? {
            return Ok(None);
        }
        Ok(Some(PeerDevice {
            doc_id: doc.id.clone(),
            signing_public_key: key.into(),
            label: Some(text("label")).filter(|l| !l.is_empty()).map(String::from),
            updated_at: v.get("updatedAt").and_then(Value::as_f64).unwrap_or_default() as i64,
            endpoint_id,
        }))
    }
    /// All that count, but for the one with this endpoint: a device does not offer to
    /// sync with itself.
    pub fn peer_devices(&self, except: Option<&str>) -> Result<Vec<PeerDevice>> {
        let db = self.open_db(USER_DIRECTORY_DB)?;
        let mut out = vec![];
        for d in db.list(&[PREFIX])? {
            let Some(doc) = db.find(&d.id)? else { continue };
            out.extend(self.check_peer(&db, &doc)?.filter(|p| except != Some(p.endpoint_id.as_str())));
        }
        Ok(out)
    }
}
