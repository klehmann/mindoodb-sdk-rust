//! Further administrators (docs/accesscontrol.md §6.13). The tenant's first one, the
//! root, stays the fixed anchor and appoints others: one document in the directory for
//! each key, with the time it is valid for. That is a server's time, so what somebody
//! signed before the end stays valid, and what they send afterwards with an earlier date
//! does not get in. On other devices their entries count only with a server's receipt.
use crate::crypto::Identity;
use crate::join::{JoinResponse, SharedKey};
use crate::keys::{KeyBag, DEFAULT_KEY, PUBLIC_INFOS_KEY};
use crate::people::Device;
use crate::trust::{admin_doc_id, is_acl, norm, text, Directory, Revision, States, DIRECTORY_DB, HEAD};
use crate::user::PrivateUserId;
use crate::{now_ms, uri, Tenant};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

const KIND: &str = "adminkey";
const REQUEST: &str = "admin-request";
const RESPONSE: &str = "admin-response";

/// The time a key is an administrator's, `until` excluded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    pub from: i64,
    pub until: Option<i64>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Scheduled,
    Active,
    /// Active, and the end is set.
    Ending,
    Ended,
}
impl Window {
    /// What a version of the document says that a server received at `at`. Neither end
    /// may lie before `at`: nothing changes for what was accepted or refused already.
    /// `previous` is the window up to then. If the key was active the window goes on,
    /// otherwise a new one begins.
    pub(crate) fn read(doc: &Value, at: i64, previous: Option<Self>) -> Option<Self> {
        if !is_acl(doc, KIND) || text(doc, "signingPublicKey").is_none() {
            return None;
        }
        let ms = |k: &str| doc[k].as_f64().map(|t| t as i64);
        let from = match (previous.filter(|w| w.covers(at)), ms("validFrom")) {
            (Some(w), asked) if asked.is_none_or(|a| a <= at) => w.from,
            (_, asked) => asked.unwrap_or(at).max(at),
        };
        Some(Self { from, until: ms("validUntil").map(|u| u.max(at)) })
    }
    pub fn covers(&self, at: i64) -> bool {
        self.from <= at && self.until.is_none_or(|u| at < u)
    }
    pub fn status(&self, at: i64) -> Status {
        match self.until {
            _ if at < self.from => Status::Scheduled,
            None => Status::Active,
            Some(u) if at < u => Status::Ending,
            _ => Status::Ended,
        }
    }
}

/// The window as it was known at `at`. `revisions` are of the document of one key.
fn window_at(revisions: &[Revision], at: i64) -> Option<Window> {
    let past = revisions.iter().filter(|r| r.at <= at);
    past.fold(None, |w, r| Window::read(r.data.as_ref()?, r.at, w))
}
fn time(at: i64) -> i64 {
    if at == HEAD {
        now_ms()
    } else {
        at
    }
}

impl Directory {
    /// Root always; a delegated admin while its window covers `at`.
    pub fn is_admin_at(&self, pem: &str, at: i64) -> bool {
        let key = norm(pem);
        key == self.root || self.admins.get(&key).and_then(|r| window_at(r, time(at))).is_some_and(|w| w.covers(time(at)))
    }
    /// Public keys (signing, encryption) of a delegated administrator, as long as
    /// the appointment lasts.
    pub fn delegated_admin(&self, pem: &str) -> Option<(&str, &str)> {
        let v = self.admins.get(&norm(pem)).filter(|_| self.is_admin_at(pem, HEAD))?.last()?.data.as_ref()?;
        Some((text(v, "signingPublicKey")?, text(v, "encryptionPublicKey")?))
    }
}

/// A delegated administrator's key.
#[derive(Clone, Debug)]
pub struct AdminKey {
    pub signing_public_key: String,
    pub encryption_public_key: String,
    /// None without the tenant key, for example on a server.
    pub name: Option<String>,
    pub label: Option<String>,
    pub window: Window,
    /// When the root last changed it.
    pub changed_at: i64,
    pub status: Status,
    /// No server has received the last change yet, so nobody else knows it.
    pub pending: bool,
}
impl AdminKey {
    pub fn is_active(&self) -> bool {
        matches!(self.status, Status::Active | Status::Ending)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct NewAdmin<'a> {
    pub signing_public_key: &'a str,
    pub encryption_public_key: &'a str,
    pub name: &'a str,
    pub label: Option<&'a str>,
    /// From when on, if not at once.
    pub from: Option<i64>,
}

fn clean(t: Option<&str>) -> Option<&str> {
    t.map(str::trim).filter(|t| !t.is_empty())
}

impl Tenant {
    /// Appoints an administrator, or appoints them again. Only the root can do that. On
    /// other devices it counts once a trusted server has received it.
    pub fn add_admin_key(&self, root: &Identity, new: &NewAdmin) -> Result<()> {
        self.root_only(root, "add administrators")?;
        let name = clean(Some(new.name)).context("an administrator needs a name")?;
        let whole = clean(Some(new.signing_public_key)).and(clean(Some(new.encryption_public_key)));
        ensure!(whole.is_some(), "an administrator needs a key for signing and one for encryption");
        let key = norm(new.signing_public_key);
        ensure!(key != norm(self.root_admin()), "the root admin key is always an administrator");
        let label = clean(new.label);
        let mut fields = vec![
            ("signingPublicKey", json!(new.signing_public_key)),
            ("encryptionPublicKey", json!(new.encryption_public_key)),
            ("name_encrypted", json!(self.seal(name)?)),
            ("name_encrypted_key", json!(DEFAULT_KEY)),
        ];
        fields.extend(label.map(|l| ("label", json!(l))));
        fields.extend(new.from.map(|t| ("validFrom", json!(t))));
        let gone = [("label", label.is_none()), ("validFrom", new.from.is_none()), ("validUntil", true)];
        let gone: Vec<&str> = gone.iter().filter(|(_, go)| *go).map(|(k, _)| *k).collect();
        self.write_kind(root, &admin_doc_id(&key), KIND, &fields, &gone)?;
        // For members to look up; the appointment does not depend on it.
        self.add_administrator(root, name, &[Device::new(new.signing_public_key, new.encryption_public_key, label)])
    }
    fn change_admin_key(
        &self,
        root: &Identity,
        key: &str,
        fields: &[(&str, Value)],
        gone: impl Fn(&Value) -> Vec<&'static str>,
    ) -> Result<()> {
        self.root_only(root, "change administrators")?;
        let id = admin_doc_id(&norm(key));
        let doc = self.open_db(DIRECTORY_DB)?.find(&id)?.context("this key is not a delegated administrator")?;
        self.write_acl(root, &id, fields, &gone(&doc.to_json()?))
    }
    /// The key is no administrator's from `at` on, but not before a server learns of it.
    pub fn end_admin_key(&self, root: &Identity, key: &str, at: i64) -> Result<()> {
        self.change_admin_key(root, key, &[("validUntil", json!(at))], |_| vec![])
    }
    /// Removes the end. If it has passed, a new window begins; the time between stays out.
    pub fn resume_admin_key(&self, root: &Identity, key: &str) -> Result<()> {
        self.change_admin_key(root, key, &[], |doc| {
            let ended = doc["validUntil"].as_f64().is_some_and(|u| u as i64 <= now_ms());
            if ended {
                vec!["validUntil", "validFrom"]
            } else {
                vec!["validUntil"]
            }
        })
    }
    /// Moves the beginning of a key that is not valid yet; None for at once.
    pub fn start_admin_key(&self, root: &Identity, key: &str, at: Option<i64>) -> Result<()> {
        let fields: Vec<_> = at.map(|t| ("validFrom", json!(t))).into_iter().collect();
        self.change_admin_key(root, key, &fields, |_| if at.is_none() { vec!["validFrom"] } else { vec![] })
    }

    /// Delegated administrators, also former ones, as the directory was at `at`.
    pub fn admin_keys_at(&self, at: i64) -> Result<Vec<AdminKey>> {
        let d = self.directory()?;
        let at_time = time(at);
        let read = |(key, revs): (&String, &States)| {
            let window = window_at(revs, at_time)?;
            let last = revs.iter().rfind(|r| r.at <= at_time)?;
            let v = last.data.as_ref()?;
            Some(AdminKey {
                signing_public_key: text(v, "signingPublicKey")?.into(),
                encryption_public_key: text(v, "encryptionPublicKey").unwrap_or_default().into(),
                name: self.open_text(v, "name_encrypted"),
                label: clean(v["label"].as_str()).map(String::from),
                window,
                changed_at: last.at,
                status: window.status(at_time),
                pending: at == HEAD && d.unstamped_admins.contains(key),
            })
        };
        let mut out: Vec<AdminKey> = d.admins.iter().filter_map(read).collect();
        out.sort_by(|a, b| (a.window.from, &a.signing_public_key).cmp(&(b.window.from, &b.signing_public_key)));
        Ok(out)
    }

    /// Appoints who asks, and answers with what they need to open the tenant.
    pub fn approve_admin(&self, root: &Identity, r: &AdminRequest, a: &AdminApproval) -> Result<AdminResponse> {
        r.check()?;
        if let Some(id) = clean(r.tenant_id.as_deref()) {
            ensure!(id == self.id(), "This admin request is for tenant \"{id}\", not \"{}\"", self.id());
        }
        let name =
            clean(a.name).or(clean(r.name.as_deref())).context("Cannot approve admin request: it carries no name and none was given")?;
        let label = clean(a.label).or(clean(r.label.as_deref()));
        let (signing_public_key, encryption_public_key) = (r.signing_public_key.as_str(), r.encryption_public_key.as_str());
        self.add_admin_key(root, &NewAdmin { signing_public_key, encryption_public_key, name, label, from: a.from })?;
        Ok(AdminResponse {
            v: 1,
            tenant_id: self.id().into(),
            admin_signing_public_key: self.root_admin().into(),
            admin_encryption_public_key: a.root_encryption_key.map_or_else(|| root.encryption_public_pem(), |k| Ok(k.into()))?,
            signing_public_key: signing_public_key.into(),
            name: name.into(),
            label: label.map(String::from),
            tenant_label: clean(a.tenant_label).map(String::from).or(self.label().ok().flatten()),
            server_url: clean(a.server_url).map(String::from),
            encrypted_doc_keys: [DEFAULT_KEY, PUBLIC_INFOS_KEY]
                .iter()
                .map(|k| self.share_versions(k, encryption_public_key))
                .collect::<Result<_>>()?,
        })
    }
}

/// How the root answers a request.
#[derive(Clone, Copy, Debug, Default)]
pub struct AdminApproval<'a> {
    /// Instead of the ones in the request.
    pub name: Option<&'a str>,
    pub label: Option<&'a str>,
    pub tenant_label: Option<&'a str>,
    pub server_url: Option<&'a str>,
    pub from: Option<i64>,
    /// For a root whose other key pair is not here.
    pub root_encryption_key: Option<&'a str>,
}

/// What somebody sends who is to become an administrator. Public keys only, of an
/// identity just for that.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminRequest {
    pub v: u64,
    #[serde(default)]
    pub signing_public_key: String,
    #[serde(default)]
    pub encryption_public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}
/// The answer. It names the root's key, which stays the one to open the tenant with.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminResponse {
    pub v: u64,
    #[serde(default)]
    pub tenant_id: String,
    #[serde(default)]
    pub admin_signing_public_key: String,
    #[serde(default)]
    pub admin_encryption_public_key: String,
    /// The one that was approved.
    #[serde(default)]
    pub signing_public_key: String,
    #[serde(default)]
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_url: Option<String>,
    pub encrypted_doc_keys: Vec<SharedKey>,
}

fn required(what: &str, fields: &[(&str, &str)]) -> Result<()> {
    let missing = fields.iter().find(|(_, v)| v.trim().is_empty());
    ensure!(missing.is_none(), "Invalid {what}: \"{}\" is missing", missing.map_or("", |(k, _)| k));
    Ok(())
}
fn tidy(fields: [&mut Option<String>; 3]) {
    fields.into_iter().for_each(|f| *f = clean(f.as_deref()).map(String::from));
}

impl AdminRequest {
    pub fn new(who: &PrivateUserId, tenant_id: Option<&str>, name: Option<&str>, label: Option<&str>) -> Self {
        Self {
            v: 1,
            signing_public_key: who.user_signing_key_pair.public_key.clone(),
            encryption_public_key: who.user_encryption_key_pair.public_key.clone(),
            tenant_id: clean(tenant_id).map(String::from),
            name: clean(name.or(Some(&who.username))).map(String::from),
            label: clean(label).map(String::from),
        }
    }
    fn check(&self) -> Result<()> {
        ensure!(self.v == 1, "Unsupported admin request version: {}", self.v);
        required("admin request", &[("signingPublicKey", &self.signing_public_key), ("encryptionPublicKey", &self.encryption_public_key)])
    }
    pub fn to_uri(&self) -> Result<String> {
        uri::encode(REQUEST, &serde_json::to_value(self)?)
    }
    pub fn from_uri(text: &str) -> Result<Self> {
        let mut r: Self = serde_json::from_value(uri::decode_as(REQUEST, text.trim())?.content).context("Invalid admin request")?;
        r.check()?;
        tidy([&mut r.tenant_id, &mut r.name, &mut r.label]);
        Ok(r)
    }
}
impl AdminResponse {
    pub fn to_uri(&self) -> Result<String> {
        uri::encode(RESPONSE, &serde_json::to_value(self)?)
    }
    pub fn from_uri(text: &str) -> Result<Self> {
        Self::read(uri::decode_as(RESPONSE, text.trim())?.content)
    }
    fn read(v: Value) -> Result<Self> {
        ensure!(v["v"] == 1, "Unsupported admin response version: {}", v["v"]);
        ensure!(v["encryptedDocKeys"].is_array(), "Invalid admin response: \"encryptedDocKeys\" is missing");
        let mut r: Self = serde_json::from_value(v).context("Invalid admin response")?;
        required(
            "admin response",
            &[
                ("tenantId", &r.tenant_id),
                ("adminSigningPublicKey", &r.admin_signing_public_key),
                ("adminEncryptionPublicKey", &r.admin_encryption_public_key),
                ("signingPublicKey", &r.signing_public_key),
                ("name", &r.name),
            ],
        )?;
        tidy([&mut r.label, &mut r.tenant_label, &mut r.server_url]);
        Ok(r)
    }
    /// Checks that it is for this identity. `keys` gets the tenant's keys, for a device
    /// that is not in the tenant yet.
    pub fn accept(&self, who: &PrivateUserId, password: &str, keys: Option<&mut KeyBag>) -> Result<()> {
        let mine = norm(&self.signing_public_key) == norm(&who.user_signing_key_pair.public_key);
        ensure!(mine, "This admin response approves a different admin key");
        keys.map_or(Ok(()), |keys| JoinResponse::import(&self.tenant_id, &self.encrypted_doc_keys, &who.unlock(password)?, keys))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builtin::{refuse, Write};

    fn doc(more: Value) -> Value {
        let mut v = json!({ "form": "accesscontrol", "type": "adminkey", "signingPublicKey": "JA NE", "encryptionPublicKey": "enc" });
        v.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        v
    }
    fn read(more: Value, at: i64, previous: Option<Window>) -> Window {
        Window::read(&doc(more), at, previous).unwrap()
    }
    fn on(at: i64, data: Option<Value>) -> Revision {
        Revision { at, data }
    }

    // ts: AdminKeyWindows › a missing validFrom starts at the revision's witness time
    // ts: AdminKeyWindows › validUntil before the deactivating revision is raised to it (no retroactive effect)
    // ts: AdminKeyWindows › a future validUntil schedules the end
    #[test]
    fn windows() {
        let first = read(json!({}), 1000, None);
        assert_eq!(first, Window { from: 1000, until: None });
        assert!(!first.covers(999) && first.covers(1000) && first.covers(HEAD - 1));

        let ended = read(json!({ "validUntil": 500 }), 2000, Some(first));
        assert_eq!(ended, Window { from: 1000, until: Some(2000) });
        assert_eq!(read(json!({ "validFrom": 100 }), 2000, None).from, 2000);
        assert_eq!(read(json!({}), 3000, Some(ended)).from, 3000);

        let ending = read(json!({ "validUntil": 5000 }), 1000, None);
        assert!(ending.covers(4999) && !ending.covers(5000));
        assert_eq!((ending.status(3000), ending.status(6000)), (Status::Ending, Status::Ended));
        assert_eq!((ending.status(1), first.status(3000)), (Status::Scheduled, Status::Active));
        assert!(Window::read(&json!({ "form": "group" }), 1, None).is_none());
    }

    // ts: AdminKeyWindows › the revision in effect at T decides: deactivation, gap, reactivation
    // ts: AdminKeyWindows › the directory-state chain answers isAdminAt per time
    #[test]
    fn over_time() {
        let mut revs =
            vec![on(1000, Some(doc(json!({})))), on(3000, Some(doc(json!({ "validUntil": 3000 })))), on(6000, Some(doc(json!({}))))];
        let is = |revs: &[Revision], at| window_at(revs, at).is_some_and(|w| w.covers(at));
        let all = [500, 2000, 3500, 5999, 6000].map(|at| is(&revs, at));
        assert_eq!(all, [false, true, false, false, true]);
        revs.push(on(7000, None));
        assert!(window_at(&revs, 8000).is_none() && is(&revs, 6500));

        let revs = vec![on(1000, Some(doc(json!({})))), on(2000, Some(doc(json!({ "validUntil": 2500 }))))];
        let mut d = Directory::default();
        d.root = "ROOT".into();
        d.admins.insert("JANE".into(), revs.into());
        assert_eq!([900, 1500, 2400, 2600].map(|at| d.is_admin_at("J\nANE", at)), [false, true, true, false]);
        assert!(d.is_admin_at("RO OT", 0) && !d.is_admin_at("BOB", 1500));
    }

    // ts: AdminKeyWindows › builtin directory invariant: delegated admins write, but not root-only documents
    #[test]
    fn not_the_documents_of_the_root() {
        let base = Write { db: "directory", op: "doc_change", signer: "JANE", root_admin: "ROOT", ..Default::default() };
        let ok = |doc, is_admin| refuse(&Write { doc, is_admin, ..base }).is_none();
        assert!(!ok("acl_rule_x", false) && ok("acl_rule_x", true));
        assert!(!ok("acl_adminkey_y", true) && !ok("acl_trustedwitness_y", true));
        assert!(refuse(&Write { doc: "acl_adminkey_y", signer: "ROOT", ..base }).is_none());
    }

    // ts: AdminKeyWindows › admin request and response URIs validate their payload
    #[test]
    fn requests() {
        let some = |s: &str| Some(s.to_string());
        let mut r = AdminRequest {
            v: 1,
            signing_public_key: "JANE".into(),
            encryption_public_key: "enc".into(),
            tenant_id: some("t1"),
            name: some(" Jane "),
            label: None,
        };
        let uri = r.to_uri().unwrap();
        assert!(uri.starts_with("mdb://admin-request/"));
        r.name = some("Jane");
        assert_eq!(AdminRequest::from_uri(&uri).unwrap(), r);
        assert!(AdminRequest::from_uri("mdb://join-request/eyJ2IjoxfQ").is_err());
        let bare = uri::encode(REQUEST, &json!({ "v": 1 })).unwrap();
        assert!(AdminRequest::from_uri(&bare).unwrap_err().to_string().contains("signingPublicKey"));
        let wrong = AdminResponse::read(json!({ "v": 1 })).unwrap_err().to_string();
        assert!(wrong.contains("encryptedDocKeys"));
    }
}
