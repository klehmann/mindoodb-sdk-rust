//! Erasing documents for good, which databases there may be, and the servers whose word counts.
use super::admin::device_id;
use super::App;
use crate::purge::PurgeRequest;
use crate::rights::{JOIN_REQUESTS_DB, USER_DIRECTORY_DB};
use crate::trust::{DIRECTORY_DB, HEAD};
use crate::{ids, trust};
use anyhow::{ensure, Context, Result};
use serde::Serialize;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;

/// Documents that all devices and servers erase.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Purge {
    pub id: String,
    pub database: String,
    pub documents: Vec<String>,
    pub reason: Option<String>,
    /// In milliseconds since 1970.
    pub date: i64,
}
/// A server that says when it received something.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustedServer {
    pub id: String,
    /// None if nobody noted it.
    pub url: Option<String>,
}

fn is_own(db: &str) -> bool {
    [DIRECTORY_DB, USER_DIRECTORY_DB, JOIN_REQUESTS_DB].contains(&db)
}

impl App {
    /// Erases documents with their history and files, here at once, and on servers and all other devices when they sync.
    /// Nothing brings them back. Returns the id of the order.
    pub fn purge(&self, db: &str, docs: &[&str], reason: Option<&str>) -> Result<String> {
        let admin = self.need_admin()?;
        ensure!(!db.is_empty() && !db.contains([':', '/', '*']) && !is_own(db), "nothing of \"{db}\" can be erased");
        ensure!(!docs.is_empty() && docs.iter().all(|d| !d.is_empty()), "no documents to erase");
        let id = ids::object_id();
        self.tenant.request_purge(&admin, &PurgeRequest { reason: reason.map(Into::into), ..PurgeRequest::new(&id, db, docs) })?;
        self.erase_purged()?;
        Ok(id)
    }
    /// What administrators had erased, the latest first.
    pub fn purges(&self) -> Result<Vec<Purge>> {
        let one = |a: crate::purge::Asked| Purge {
            id: a.request.request_id,
            database: a.request.db_id,
            documents: a.request.doc_ids,
            reason: a.request.reason,
            date: a.requested_at,
        };
        let mut all: Vec<_> = self.tenant.purge_requests()?.into_iter().map(one).collect();
        all.sort_by_key(|p| std::cmp::Reverse(p.date));
        Ok(all)
    }
    /// For devices and servers that have not done it yet. What is erased stays erased there, but a device that still has a
    /// document brings it back.
    pub fn cancel_purge(&self, id: &str) -> Result<()> {
        self.tenant.delete_purge_request(&*self.need_admin()?, id)
    }
    /// What administrators ordered since the last time.
    pub(super) fn erase_purged(&self) -> Result<()> {
        let serial = self.tenant.directory()?.serial;
        if self.erased.load(Ordering::Relaxed) == serial {
            return Ok(());
        }
        for r in self.tenant.purge_requests()?.into_iter().map(|a| a.request) {
            if is_own(&r.db_id) || !self.tenant.db_ids()?.contains(&r.db_id) {
                continue;
            }
            let db = self.tenant.open_db(&r.db_id)?;
            for doc in &r.doc_ids {
                let is_here = db.store().has_doc(doc)?;
                if is_here {
                    db.purge(doc)?;
                }
            }
        }
        self.erased.store(serial, Ordering::Relaxed);
        Ok(())
    }

    /// None: everybody in the tenant can start a database.
    pub fn allowed_databases(&self) -> Result<Option<Vec<String>>> {
        let rules = self.tenant.directory()?.rules_for(HEAD);
        let policy = rules.default.as_ref().filter(|p| p["databaseCreationPolicy"] == "directory-restricted");
        Ok(policy.map(|p| crate::people::strings(&p["allowedDbIds"])))
    }
    /// From now on, everybody, also administrators, can only open and sync these databases. What is there already in others
    /// stays where it is. None: all.
    pub fn set_allowed_databases(&self, all: Option<&[&str]>) -> Result<()> {
        let policy = if all.is_some() { "directory-restricted" } else { "open" };
        self.set_tenant_policy(vec![("databaseCreationPolicy", json!(policy)), ("allowedDbIds", json!(all.unwrap_or_default()))])
    }
    /// Without switching on limits for what people may do, see `set_access`.
    pub(super) fn set_tenant_policy(&self, mut fields: Vec<(&str, Value)>) -> Result<()> {
        let admin = self.need_admin()?;
        let is_new = self.tenant.directory()?.rules_for(HEAD).default.is_none();
        fields.extend(is_new.then(|| ("disableAllAccessChecksAndPolicies", json!(true))));
        self.tenant.set_policy(&admin, None, &fields)
    }

    /// Those whose word counts for when something was written: see `Database::as_of` with `confirmed`. `publish` adds the
    /// server of the tenant.
    pub fn trusted_servers(&self) -> Result<Vec<TrustedServer>> {
        Ok(self.witnesses()?.into_iter().map(|(key, url)| TrustedServer { id: device_id(&key), url }).collect())
    }
    fn witnesses(&self) -> Result<Vec<(String, Option<String>)>> {
        let d = self.tenant.directory()?;
        let now = d.versions().filter(|(id, _)| id.starts_with(trust::WITNESS)).filter_map(|(_, revs)| revs.last()?.data.as_ref());
        let text = |v: &Value, k: &str| v[k].as_str().map(String::from);
        Ok(now.filter_map(|v| Some((text(v, "witnessPublicKey")?, text(v, "serverUrl")))).collect())
    }
    /// Asks the server at this address for its key. Only for whoever founded the tenant.
    pub fn trust_server(&self, url: &str) -> Result<()> {
        let admin = self.need_founder()?;
        self.tenant.trust_witness(&admin, &crate::invitations::signing_key_of(url)?, Some(url))
    }
    /// Its word does not count any more for what comes from now on.
    pub fn distrust_server(&self, id: &str) -> Result<()> {
        let admin = self.need_founder()?;
        let key = self.witnesses()?.into_iter().map(|(k, _)| k).find(|k| device_id(k) == id);
        self.tenant.distrust_witness(&admin, &key.context("there is no such server")?)
    }
}
