//! Erasing documents with their whole history, everywhere: an administrator asks for
//! it in the directory, and every server and device carries it out on its own stores
//! (docs/accesscontrol.md §13 in the TypeScript repo). See also `Db::purge`.
use crate::crypto::Identity;
use crate::keys::DEFAULT_KEY;
use crate::trust::escape;
use crate::{now_ms, uri, validate, Tenant};
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;

const KIND: &str = "dochistorypurge";

/// What to erase. Anyone can prepare it and send it to an administrator as a link.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PurgeRequest {
    pub v: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    /// Publishing the same request twice is harmless.
    pub request_id: String,
    pub db_id: String,
    pub doc_ids: Vec<String>,
    /// Encrypted in the directory; None there also if the key is not here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default)]
    pub prepared_by_public_key: String,
}
impl PurgeRequest {
    pub fn new(request: &str, db: &str, docs: &[&str]) -> Self {
        Self {
            v: 1,
            tenant_id: None,
            request_id: request.into(),
            db_id: db.into(),
            doc_ids: docs.iter().map(|d| d.to_string()).collect(),
            reason: None,
            prepared_by_public_key: String::new(),
        }
    }
    pub fn check(&self) -> Result<()> {
        ensure!(!self.request_id.is_empty(), "a purge request needs a `requestId`");
        ensure!(!self.doc_ids.is_empty(), "a purge request needs `docIds`");
        ensure!(self.doc_ids.iter().all(|d| !d.is_empty()), "the `docIds` of a purge request must not be empty");
        validate::database_id(&self.db_id)
    }
    pub fn to_uri(&self) -> Result<String> {
        uri::encode("doc-history-purge", &serde_json::to_value(self)?)
    }
    pub fn from_uri(text: &str) -> Result<Self> {
        let r: Self = serde_json::from_value(uri::decode_as("doc-history-purge", text)?.content)?;
        r.check()?;
        Ok(r)
    }
}

/// A request in the directory.
#[derive(Clone, Debug, PartialEq)]
pub struct Asked {
    /// The directory document.
    pub doc: String,
    pub request: PurgeRequest,
    pub requested_at: i64,
}

impl Tenant {
    /// Asks every server and device to erase documents. It cannot be undone.
    pub fn request_purge(&self, admin: &Identity, request: &PurgeRequest) -> Result<()> {
        request.check()?;
        let by = Some(&request.prepared_by_public_key).filter(|k| !k.is_empty());
        let mut fields = vec![
            ("requestId", json!(request.request_id)),
            ("dbId", json!(request.db_id)),
            ("docIds", json!(request.doc_ids)),
            ("preparedByPublicKey", json!(by.unwrap_or(&self.user().user_signing_public_key))),
            ("requestedAt", json!(now_ms())),
        ];
        let secret = ["reason_encrypted", "reason_encrypted_key"];
        let mut gone = &secret[..];
        if let Some(why) = request.reason.as_deref().filter(|r| !r.is_empty()) {
            fields.push((secret[0], json!(self.encrypt_field(why, Some(DEFAULT_KEY))?)));
            fields.push((secret[1], json!(DEFAULT_KEY)));
            gone = &[];
        }
        self.write_kind(admin, &id(&request.request_id), KIND, &fields, gone)
    }
    /// Takes a request back. What was erased already stays erased.
    pub fn delete_purge_request(&self, admin: &Identity, request: &str) -> Result<()> {
        self.delete_acl(admin, &id(request))
    }

    /// What administrators asked to erase.
    pub fn purge_requests(&self) -> Result<Vec<Asked>> {
        let d = self.directory()?;
        let read = |(doc, v): (&String, &Value)| {
            // Only the documents matter; whatever else is wrong must not keep them.
            let text = |k: &str| v[k].as_str().map(String::from);
            let doc_ids: Vec<String> = v["docIds"].as_array()?.iter().filter_map(|d| d.as_str().map(String::from)).collect();
            let request = PurgeRequest {
                v: 1,
                tenant_id: None,
                request_id: text("requestId").unwrap_or_else(|| doc.clone()),
                db_id: text("dbId")?,
                doc_ids,
                reason: self.decrypt_field(v, "reason_encrypted", None),
                prepared_by_public_key: text("preparedByPublicKey").unwrap_or_default(),
            };
            let asked = Asked { doc: doc.clone(), request, requested_at: v["requestedAt"].as_i64().unwrap_or(0) };
            (!asked.request.doc_ids.is_empty()).then_some(asked)
        };
        Ok(d.acl_docs(KIND).filter_map(read).collect())
    }
    /// The documents of a database that must not come back. The directory itself has
    /// none: it carries these very requests.
    pub fn purged_docs(&self, db: &str) -> Result<HashSet<String>> {
        if db == crate::trust::DIRECTORY_DB {
            return Ok(HashSet::new());
        }
        let mine = self.purge_requests()?.into_iter().filter(|a| a.request.db_id == db);
        Ok(mine.flat_map(|a| a.request.doc_ids).collect())
    }
}
fn id(request: &str) -> String {
    format!("acl_{KIND}_{}", escape(request))
}
