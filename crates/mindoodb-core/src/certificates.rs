//! Devices a person adds without an administrator (docs/userkeys.md §9.4 and §9.6 in the
//! TypeScript repo). The administrator names a key in the person's grant, the self-grant
//! key. Whoever holds it can sign a certificate for a device, which then counts like one
//! on the grant.
//!
//! Only the first entry of the document counts, and deleting it withdraws the certificate
//! from then on. Servers can read certificates.
use crate::crypto::{fingerprint, verify_ed25519, KeyRing};
use crate::db::NewDoc;
use crate::keys::PUBLIC_INFOS_KEY;
use crate::people::Device;
use crate::person::SelfGrant;
use crate::rights::USER_DIRECTORY_DB;
use crate::trust::{norm, HEAD};
use crate::written::{read_all, Written};
use crate::{clock, Store, Tenant};
use anyhow::{anyhow, bail, ensure, Result};
use serde_json::{json, Map, Value};

const PREFIX: &str = "dcert_";

/// A device as the person vouched for it.
#[derive(Clone, Debug, PartialEq)]
pub struct Certificate {
    pub doc_id: String,
    pub username_hash: String,
    pub signing_public_key: String,
    pub encryption_public_key: String,
    pub label: Option<String>,
    pub issued_by: String,
    /// Signing key of the device that wrote the document. Unlike `issued_by`, nobody can claim another one.
    pub written_by: String,
    /// The key that signed it.
    pub self_grant_key: String,
    /// When it was accepted. [`HEAD`] as long as no server has confirmed that.
    pub issued_at: i64,
    pub withdrawn_at: Option<i64>,
    /// The whole record, as it was signed.
    pub record: Value,
}

fn message(v: &Value) -> Vec<u8> {
    let key = |k: &str| norm(v[k].as_str().unwrap_or_default());
    json!([
        "mindoodb-device-cert-v1",
        v["username_hash"],
        key("deviceSigningPublicKey"),
        key("deviceEncryptionPublicKey"),
        v["label"].as_str().unwrap_or_default(),
        v["issuedAt"].as_f64().unwrap_or_default() as i64,
        key("issuedBySigningPublicKey"),
        key("selfGrantPublicKey")
    ])
    .to_string()
    .into_bytes()
}

impl Certificate {
    /// None if it is no certificate or its signature is wrong.
    fn read(doc_id: &str, v: &Value) -> Option<Self> {
        let text = |k: &str| v[k].as_str().filter(|s| !s.is_empty()).map(String::from);
        let is_one = v["form"] == "userdirectory" && v["type"] == "devicecert" && v["issuedAt"].is_number();
        let c = Self {
            doc_id: doc_id.into(),
            username_hash: text("username_hash").filter(|_| is_one)?,
            signing_public_key: text("deviceSigningPublicKey")?,
            encryption_public_key: text("deviceEncryptionPublicKey")?,
            label: text("label"),
            issued_by: text("issuedBySigningPublicKey")?,
            written_by: String::new(),
            self_grant_key: text("selfGrantPublicKey")?,
            issued_at: HEAD,
            withdrawn_at: None,
            record: v.clone(),
        };
        let signature = crate::crypto::unb64(v["signature"].as_str()?).ok()?;
        verify_ed25519(&c.self_grant_key, &message(v), &signature).unwrap_or(false).then_some(c)
    }
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.signing_public_key)
    }
    /// Whether the key in the grant vouches for it. Not whether the device may still work.
    pub(crate) fn is_from(&self, grant: &Value) -> bool {
        grant["username_hash"] == self.username_hash.as_str()
            && SelfGrant::read(grant).is_some_and(|s| {
                norm(&s.signing_public_key) == norm(&self.self_grant_key) && s.revoked_at.is_none_or(|r| self.issued_at < r)
            })
    }
    fn device(&self) -> Device {
        let mut d = Device::new(&self.signing_public_key, &self.encryption_public_key, self.label.as_deref());
        d.added_at = Some(self.issued_at).filter(|t| *t != HEAD);
        d
    }
}

/// All certificates in the store of `userdirectory`, also withdrawn ones.
pub(crate) fn load(store: &Store, keys: &KeyRing) -> Result<Vec<Certificate>> {
    let read = |w: Written| {
        Some(Certificate { issued_at: w.at, withdrawn_at: w.withdrawn_at, written_by: w.by, ..Certificate::read(&w.doc, &w.value)? })
    };
    Ok(read_all(store, keys, PREFIX)?.into_iter().filter_map(read).collect())
}

/// The self-grant key a device made known, for the administrator to put into the grant.
#[derive(Clone, Debug, PartialEq)]
pub struct PublishedSelfGrant {
    pub doc_id: String,
    pub device: String,
    pub key: String,
    pub published_at: i64,
}

impl Tenant {
    /// Devices the person added themselves that may work in the tenant now.
    pub fn certified_devices(&self, username: &str) -> Result<Vec<Device>> {
        let d = self.directory()?;
        let mut out: Vec<Device> = vec![];
        for (_, grant) in self.grants(username)? {
            for c in d.certificates.iter().filter(|c| c.is_from(&grant) && d.is_certified_at(&c.signing_public_key, HEAD)) {
                if out.iter().all(|o| norm(&o.signing_public_key) != norm(&c.signing_public_key)) {
                    out.push(c.device());
                }
            }
        }
        Ok(out)
    }
    /// Devices the person added and took back again.
    pub fn withdrawn_devices(&self, username: &str) -> Result<Vec<Device>> {
        let (d, mut out) = (self.directory()?, vec![]);
        for (_, grant) in self.grants(username)? {
            for c in d.certificates.iter().filter(|c| c.withdrawn_at.is_some() && c.is_from(&grant)) {
                let mut device = c.device();
                (device.revoked, device.revoked_at) = (true, c.withdrawn_at.filter(|t| *t != HEAD));
                out.push(device);
            }
        }
        Ok(out)
    }
    /// Every certificate with its times, also those that do not count, oldest first.
    pub fn device_certificates(&self) -> Result<Vec<Certificate>> {
        let mut out = self.directory()?.certificates.clone();
        out.sort_by_key(|c| c.issued_at);
        Ok(out)
    }
    /// Those of this person that are not withdrawn.
    pub fn own_device_certificates(&self) -> Result<Vec<Certificate>> {
        let Some(own) = self.own_user_key()? else { return Ok(vec![]) };
        let all = self.device_certificates()?.into_iter();
        Ok(all.filter(|c| c.withdrawn_at.is_none() && c.username_hash == own.keys.username_hash).collect())
    }

    /// Vouches for another device of this person and gives it the person's keys. It can
    /// work as soon as `userdirectory` was synced.
    pub fn certify_device(&self, signing_key: &str, encryption_key: &str, label: Option<&str>) -> Result<Certificate> {
        let granted = self.granted_self_grant()?;
        let granted = granted
            .ok_or_else(|| anyhow!("Cannot certify a device: the administrator has not granted device self-grant to this person."))?;
        let signer = self.self_grant_signer()?.filter(|k| norm(&k.public_key) == norm(&granted));
        let Some(signer) = signer else {
            bail!("Cannot certify a device: this device does not hold the self-grant key named in the grant.");
        };
        let own = self.own_user_key()?;
        let hash = match &own {
            Some(own) => own.keys.username_hash.clone(),
            None => self.my_hash()?.ok_or_else(|| anyhow!("Cannot certify a device: no grant for this person"))?,
        };
        let label = label.map(str::trim).filter(|l| !l.is_empty());
        let mut v = json!({
            "form": "userdirectory",
            "type": "devicecert",
            "schemaVersion": 1,
            "username_hash": hash,
            "deviceSigningPublicKey": signing_key,
            "deviceEncryptionPublicKey": encryption_key,
            "issuedAt": clock::now(),
            "issuedBySigningPublicKey": self.who.signing_public_pem,
            "selfGrantPublicKey": signer.public_key,
        });
        if let Some(l) = label {
            v["label"] = json!(l);
        }
        v["signature"] = json!(signer.sign(&message(&v)));
        let db = self.open_db(USER_DIRECTORY_DB)?;
        let id = format!("{PREFIX}{}", fingerprint(signing_key).replace(':', ""));
        // An earlier one that was withdrawn keeps its id: only a first entry counts.
        let free = db.store().doc_entries(&id)?.is_empty();
        let new = NewDoc {
            id: free.then_some(id.as_str()),
            assume_unique_id: free,
            id_prefix: (!free).then_some("dcert"),
            key_id: Some(PUBLIC_INFOS_KEY),
            values: v.as_object().cloned().unwrap_or_default(),
            ..Default::default()
        };
        let doc = db.create_docs(&[new])?.remove(0);
        if let Some(own) = own {
            self.give_user_key(own, encryption_key, label)?;
        }
        Certificate::read(&doc.id, &v).ok_or_else(|| anyhow!("Cannot certify a device: its keys are not usable"))
    }
    /// Withdraws certificates of this person, by document or by fingerprint of the
    /// device's signing key. Returns how many. Against a stolen device the administrator
    /// has to revoke it: it could withdraw the others as well.
    pub fn withdraw_certificate(&self, device: &str) -> Result<usize> {
        let mut found = self.own_device_certificates()?;
        found.retain(|c| c.doc_id == device || c.fingerprint() == device);
        ensure!(!found.is_empty(), "No device certificate of this person matches \"{device}\"");
        let db = self.open_db(USER_DIRECTORY_DB)?;
        found.iter().try_for_each(|c| db.delete(&c.doc_id))?;
        Ok(found.len())
    }

    // ---- making the key known

    fn self_grant_message(&self, device: &str, key: &str) -> Vec<u8> {
        json!(["mindoodb-self-grant-key-v1", self.id(), norm(device), norm(key)]).to_string().into_bytes()
    }
    fn published_self_grants(&self) -> Result<Vec<PublishedSelfGrant>> {
        let db = self.open_db(USER_DIRECTORY_DB)?;
        let mut out = vec![];
        for id in db.doc_ids(&["sgk"])? {
            let Some(doc) = db.find(&id)? else { continue };
            let v = doc.to_json()?;
            let (Some(device), Some(key), Some(at), Some(signature)) = (
                v["deviceSigningPublicKey"].as_str(),
                v["selfGrantPublicKey"].as_str(),
                v["publishedAt"].as_f64(),
                v["signature"].as_str().and_then(|s| crate::crypto::unb64(s).ok()),
            ) else {
                continue;
            };
            let author = db.valid_metas(&id)?.into_iter().find(|m| m.entry_type == "doc_create").map(|m| m.created_by_public_key);
            let good = v["form"] == "userdirectory"
                && v["type"] == "selfgrantkey"
                && author.is_some_and(|a| norm(&a) == norm(device))
                && verify_ed25519(key, &self.self_grant_message(device, key), &signature).unwrap_or(false);
            if good {
                out.push(PublishedSelfGrant { doc_id: id, device: device.into(), key: key.into(), published_at: at as i64 });
            }
        }
        Ok(out)
    }
    /// The newest key that a device on the person's grant made known. The administrator
    /// allows it with `set_device_self_grant`.
    pub fn published_self_grant(&self, username: &str) -> Result<Option<PublishedSelfGrant>> {
        let devices: Vec<String> = self.user_devices(username)?.iter().map(|d| norm(&d.signing_public_key)).collect();
        let all = self.published_self_grants()?.into_iter();
        Ok(all.filter(|p| devices.contains(&norm(&p.device))).max_by_key(|p| p.published_at))
    }
    /// Makes the key of this device known as long as the grant names none.
    pub(crate) fn publish_self_grant(&self) -> Result<()> {
        let me = &self.who.signing_public_pem;
        let listed = self.user_devices(&self.my_name()?)?.iter().any(|d| norm(&d.signing_public_key) == norm(me));
        if !listed || self.granted_self_grant()?.is_some() {
            return Ok(());
        }
        let Some(signer) = self.self_grant_signer()? else { return Ok(()) };
        let mut mine = self.published_self_grants()?;
        mine.retain(|p| norm(&p.device) == norm(me));
        if mine.iter().any(|p| norm(&p.key) == norm(&signer.public_key)) {
            return Ok(());
        }
        let db = self.open_db(USER_DIRECTORY_DB)?;
        mine.iter().try_for_each(|p| db.delete(&p.doc_id))?;
        let values: Map<String, Value> = json!({
            "form": "userdirectory",
            "type": "selfgrantkey",
            "schemaVersion": 1,
            "deviceSigningPublicKey": me,
            "selfGrantPublicKey": signer.public_key,
            "publishedAt": clock::now(),
            "signature": signer.sign(&self.self_grant_message(me, &signer.public_key)),
        })
        .as_object()
        .cloned()
        .unwrap_or_default();
        db.create_docs(&[NewDoc { id_prefix: Some("sgk"), key_id: Some(PUBLIC_INFOS_KEY), values, ..Default::default() }])?;
        Ok(())
    }
}
