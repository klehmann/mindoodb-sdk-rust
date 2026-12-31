//! Ways back for a person who loses all devices (docs/userkeys.md §12 in the TypeScript
//! repo): contacts of whom any two can help together, and a sheet of paper. Behind both is
//! a [`RescueDevice`]. The person certifies it like any device of theirs, or, without that
//! permission, an administrator puts it on the grant.
//!
//! An administrator could plant a device there and write documents with it in the person's
//! name. So a document with such a device counts only with a signature by the person's key.
use crate::certificates::Certificate;
use crate::crypto::{b64, fingerprint, open_sealed_with, random, seal_for, unb64};
use crate::db::NewDoc;
use crate::error::{self, ErrorKind};
use crate::join::{discover, Delivery, JoinRequest, Welcome};
use crate::keys::{KeyBag, DEFAULT_KEY};
use crate::people::Device;
use crate::person::DeviceStatus;
use crate::rescue::{whole, HelperPackage, Problem, Recovery, RecoveryError, RescueDevice};
use crate::rights::USER_DIRECTORY_DB;
use crate::store::Location;
use crate::sync::HttpClient;
use crate::transfer::SignInRefused;
use crate::trust::{norm, DIRECTORY_DB, HEAD};
use crate::user::PrivateUserId;
use crate::{clock, shamir, Tenant};
use anyhow::{anyhow, ensure, Context, Result};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashSet;

const CONTACTS: (&str, &str) = ("rcv", "recoverycontacts");
const PAPER: (&str, &str) = ("rpp", "paperrescue");
const VERSION: i64 = 1;
/// So many contacts are needed. One alone never suffices.
pub const THRESHOLD: usize = 2;

/// Who let a rescue device in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Admission {
    /// The person certified it.
    #[default]
    Certificate,
    Admin,
}
/// By the person's key over the keys of a rescue device.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Attestation {
    /// Generation of the key.
    pub epoch: String,
    pub signature: String,
}
/// The public half of a rescue device.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RescueRef {
    pub signing_public_key: String,
    pub encryption_public_key: String,
    pub signing_key_fingerprint: String,
    #[serde(default, rename = "approval")]
    pub admission: Admission,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_doc_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<Attestation>,
}
impl RescueRef {
    fn is_whole(&self) -> bool {
        let keys = [&self.signing_public_key, &self.encryption_public_key, &self.signing_key_fingerprint];
        let vouched = match self.admission {
            Admission::Admin => self.attestation.is_some(),
            Admission::Certificate => self.certificate_doc_id.as_ref().is_some_and(|d| !d.is_empty()),
        };
        vouched && keys.iter().all(|k| !k.is_empty())
    }
    fn message(&self, hash: &str) -> Vec<u8> {
        let keys = (norm(&self.signing_public_key), norm(&self.encryption_public_key));
        json!(["mindoodb-rescue-device-attestation-v1", hash, keys.0, keys.1]).to_string().into_bytes()
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Contact {
    pub username: String,
    /// Which key of the contact the share is encrypted with.
    pub user_key_fingerprint: String,
    pub sealed_share: String,
}
/// What both kinds of documents have.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Owner {
    pub username: String,
    #[serde(rename = "username_hash")]
    pub username_hash: String,
    #[serde(deserialize_with = "whole")]
    pub created_at: i64,
    pub rescue_device: RescueRef,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Contacts {
    #[serde(flatten)]
    pub owner: Owner,
    #[serde(deserialize_with = "whole")]
    pub threshold: i64,
    /// The rescue device's private keys, encrypted.
    pub rescue_blob: String,
    pub contacts: Vec<Contact>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Paper {
    #[serde(flatten)]
    pub owner: Owner,
}
trait Owned {
    fn owner(&self) -> &Owner;
}
impl Owned for Contacts {
    fn owner(&self) -> &Owner {
        &self.owner
    }
}
impl Owned for Paper {
    fn owner(&self) -> &Owner {
        &self.owner
    }
}
/// A document that was checked.
#[derive(Clone, Debug, PartialEq)]
pub struct Setup<T> {
    pub doc_id: String,
    pub content: T,
}

/// What the administrator has to do about rescue devices.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ForAdmin {
    /// To let the new one in, under the person's name.
    pub join_request_uri: Option<String>,
    /// Fingerprints of earlier ones that only an administrator can remove.
    pub remove: Vec<String>,
}
/// What to print. Whoever has it can come in: encrypt it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Sheet {
    pub tenant_id: String,
    pub username: String,
    pub secret: String,
    pub rescue_blob: String,
    pub rescue_signing_key_fingerprint: String,
    #[serde(default, rename = "approval", skip_serializing_if = "is_certified")]
    pub admission: Admission,
    pub doc_id: String,
}
fn is_certified(a: &Admission) -> bool {
    *a == Admission::Certificate
}
impl Sheet {
    pub fn open(&self, server: Option<&str>) -> Result<Recovery> {
        let device = RescueDevice::open(&unb64(&self.secret)?, &self.rescue_blob)?;
        ensure!(device.fingerprint() == self.rescue_signing_key_fingerprint, "The paper rescue device does not match its fingerprint.");
        Ok(Recovery {
            tenant_id: self.tenant_id.clone(),
            server_url: server.map(String::from),
            username: self.username.clone(),
            setup_doc_id: self.doc_id.clone(),
            helpers: vec![],
            by_admin: self.admission == Admission::Admin,
            device,
        })
    }
}

/// How to set up a way back.
#[derive(Clone, Copy, Debug, Default)]
pub struct Options<'a> {
    /// Name of the rescue device.
    pub label: Option<&'a str>,
    /// Fail instead of asking an administrator.
    pub without_admin: bool,
    /// Fingerprints of more rescue devices to withdraw, such as the one that was just used:
    /// its document may not be here.
    pub withdraw: &'a [&'a str],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Status {
    Active,
    WaitingForAdmin,
    /// On the grant, but without the person's key.
    WaitingForKey,
    Withdrawn,
}

/// Someone who named this person as a contact.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContactRequest {
    pub doc_id: String,
    pub username: String,
    pub created_at: i64,
    pub threshold: i64,
    /// With this person.
    pub contacts: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContactsState {
    pub status: Status,
    pub contacts: usize,
    /// Those with a device that may still work.
    pub reachable_contacts: usize,
}
/// How well the person's key is protected against losing devices.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Protection {
    /// With the key, without rescue devices.
    pub own_devices: usize,
    /// This device can add more.
    pub self_grant: bool,
    pub recovery_contacts: Option<ContactsState>,
    pub paper_rescue: Option<Status>,
    /// Losing this device would not lose the key.
    pub protected: bool,
}
impl Protection {
    pub fn new(own_devices: usize, self_grant: bool, contacts: Option<(ContactsState, usize)>, paper_rescue: Option<Status>) -> Self {
        let helps = |(c, needed): &(ContactsState, usize)| c.status == Status::Active && c.reachable_contacts >= *needed;
        let protected = own_devices >= 2 || contacts.as_ref().is_some_and(helps) || paper_rescue == Some(Status::Active);
        Self { own_devices, self_grant, recovery_contacts: contacts.map(|(c, _)| c), paper_rescue, protected }
    }
}

/// The rescue device let the new one in.
#[derive(Clone, Debug, PartialEq)]
pub struct Recovered {
    pub tenant_id: String,
    pub server_url: String,
    pub username: String,
    /// None if an administrator had added the device.
    pub certificate: Option<Certificate>,
    /// Of the rescue device, to withdraw it.
    pub rescue_fingerprint: String,
}

impl Tenant {
    // ---- rescue devices

    fn admit_rescue(&self, device: &RescueDevice, label: &str, hash: &str, o: &Options) -> Result<(RescueRef, Option<String>)> {
        let mut r = RescueRef {
            signing_public_key: device.signing_public_key().into(),
            encryption_public_key: device.encryption_public_key().into(),
            signing_key_fingerprint: device.fingerprint(),
            admission: Admission::Certificate,
            certificate_doc_id: None,
            attestation: None,
        };
        if self.can_certify_devices()? {
            r.certificate_doc_id = Some(self.certify_device(&r.signing_public_key, &r.encryption_public_key, Some(label))?.doc_id);
            return Ok((r, None));
        }
        self.needs_no_admin(o)?;
        let signed = self.sign_as_person(&r.message(hash))?;
        let locked = || RecoveryError::new(Problem::NoUserKey, "This device cannot open the person's User-Key.");
        let (epoch, signature) = signed.ok_or_else(locked)?;
        r.admission = Admission::Admin;
        r.attestation = Some(Attestation { epoch: epoch.to_string(), signature });
        Ok((r.clone(), Some(rescue_join_request(device, label).to_uri()?)))
    }
    fn needs_no_admin(&self, o: &Options) -> Result<()> {
        let text = "A rescue device needs device self-grant: the administrator must allow this person to add own devices.";
        ensure!(!o.without_admin || self.can_certify_devices()?, RecoveryError::new(Problem::SelfGrantRequired, text));
        Ok(())
    }
    /// Whether the person let the device in that a document names.
    fn is_genuine_rescue(&self, o: &Owner) -> Result<bool> {
        let r = &o.rescue_device;
        if let (Admission::Admin, Some(a)) = (r.admission, &r.attestation) {
            let Ok(epoch) = a.epoch.parse() else { return Ok(false) };
            return self.verify_person(&o.username, epoch, &r.message(&o.username_hash), &a.signature);
        }
        let d = self.directory()?;
        let key = &r.signing_public_key;
        Ok(r.admission == Admission::Certificate
            && d.is_certified_at(key, HEAD)
            && d.user_hash_at(key, HEAD) == Some(&o.username_hash)
            && !self.is_on_grant(o)?)
    }
    fn is_on_grant(&self, o: &Owner) -> Result<bool> {
        let key = norm(&o.rescue_device.signing_public_key);
        Ok(self.user_devices(&o.username_hash)?.iter().any(|d| norm(&d.signing_public_key) == key))
    }
    fn rescue_status(&self, o: &Owner) -> Result<Status> {
        let r = &o.rescue_device;
        if self.is_on_grant(o)? {
            let print = fingerprint(&r.encryption_public_key);
            let has_key = |d: &crate::person::DeviceRow| d.fingerprint == print && d.status == DeviceStatus::Approved;
            return Ok(if self.user_key_devices()?.iter().any(has_key) { Status::Active } else { Status::WaitingForKey });
        }
        Ok(match (self.directory()?.is_certified_at(&r.signing_public_key, HEAD), r.admission) {
            (true, _) => Status::Active,
            (_, Admission::Admin) => Status::WaitingForAdmin,
            _ => Status::Withdrawn,
        })
    }
    /// Gives the person's key to rescue devices that an administrator let in. There is
    /// nothing to ask: the person signed them. Returns how many.
    pub fn approve_own_rescue_devices(&self) -> Result<usize> {
        let owners = self.own_contacts()?.into_iter().map(|s| s.content.owner);
        let owners: Vec<Owner> = owners.chain(self.own_papers()?.into_iter().map(|s| s.content.owner)).collect();
        if owners.iter().all(|o| o.rescue_device.admission != Admission::Admin) {
            return Ok(0);
        }
        let mut approved = 0;
        for d in self.pending_user_key_devices()? {
            // Those in `owners` were checked to be genuine.
            let is_it = |o: &Owner| {
                let r = &o.rescue_device;
                r.admission == Admission::Admin && fingerprint(&r.encryption_public_key) == d.fingerprint
            };
            if owners.iter().any(is_it) {
                self.approve_device(&d.fingerprint)?;
                approved += 1;
            }
        }
        Ok(approved)
    }
    /// Signing keys of all rescue devices with their person. A certificate made by one of
    /// them means that someone came back.
    pub fn rescue_signing_keys(&self) -> Result<Vec<(String, String)>> {
        let contacts = self.setups::<Contacts>(CONTACTS)?.into_iter().map(|s| s.content.owner);
        let papers = self.setups::<Paper>(PAPER)?.into_iter().map(|s| s.content.owner);
        Ok(contacts.chain(papers).map(|o| (o.username, o.rescue_device.signing_public_key)).collect())
    }

    // ---- the documents

    /// All that count, newest first.
    fn setups<T: DeserializeOwned + Owned>(&self, (prefix, kind): (&str, &str)) -> Result<Vec<Setup<T>>> {
        let db = self.open_db(USER_DIRECTORY_DB)?;
        let mut out: Vec<Setup<T>> = vec![];
        for doc_id in db.doc_ids(&[prefix])? {
            // Unreadable ones are no setup.
            let Some(v) = db.find(&doc_id)?.and_then(|d| d.to_json().ok()) else { continue };
            if v["form"] != USER_DIRECTORY_DB || v["type"] != kind {
                continue;
            }
            let Ok(content) = serde_json::from_value::<T>(v) else { continue };
            let o = content.owner();
            if o.rescue_device.is_whole() && self.is_by_owner(&db, &doc_id, o)? && self.is_genuine_rescue(o)? {
                out.push(Setup { doc_id, content });
            }
        }
        out.sort_by(|a, b| {
            let at = |s: &Setup<T>| s.content.owner().created_at;
            at(b).cmp(&at(a)).then_with(|| b.doc_id.cmp(&a.doc_id))
        });
        Ok(out)
    }
    /// The person whom it names has created it. Nobody else can change it then.
    fn is_by_owner(&self, db: &crate::db::Db, doc_id: &str, o: &Owner) -> Result<bool> {
        let made = db.valid_metas(doc_id)?.into_iter().find(|m| m.entry_type == "doc_create");
        let d = self.directory()?;
        // The person may have lost the device since. The sheet or the contacts still work until they are taken back.
        let is_his = |m: crate::entry::EntryMeta| {
            let was = |at| d.user_hash_at(&m.created_by_public_key, at) == Some(&o.username_hash);
            was(HEAD) || was(m.trusted_time(HEAD))
        };
        let is_his = made.is_some_and(is_his);
        Ok(is_his && self.name_hashes(&o.username).contains(&o.username_hash))
    }
    fn write_setup<T: Serialize>(&self, (prefix, kind): (&'static str, &str), content: &T) -> Result<String> {
        let mut v = json!(content);
        for (k, value) in [("form", json!(USER_DIRECTORY_DB)), ("type", json!(kind)), ("schemaVersion", json!(VERSION))] {
            v[k] = value;
        }
        let values = v.as_object().cloned().unwrap_or_default();
        let new = NewDoc { id_prefix: Some(prefix), key_id: Some(DEFAULT_KEY), values, ..Default::default() };
        Ok(self.open_db(USER_DIRECTORY_DB)?.create_docs(&[new])?.remove(0).id)
    }
    fn own<T: Owned>(&self, all: Vec<Setup<T>>) -> Result<Vec<Setup<T>>> {
        let Some(hash) = self.own_user_key()?.map(|k| k.keys.username_hash) else { return Ok(vec![]) };
        Ok(all.into_iter().filter(|s| s.content.owner().username_hash == hash).collect())
    }
    fn own_contacts(&self) -> Result<Vec<Setup<Contacts>>> {
        self.own(self.setups(CONTACTS)?)
    }
    fn own_papers(&self) -> Result<Vec<Setup<Paper>>> {
        self.own(self.setups(PAPER)?)
    }
    /// The name hash if this device can set up a way back.
    fn ready_for_setup(&self) -> Result<String> {
        let own = self.own_user_key()?;
        let own = own.ok_or_else(|| RecoveryError::new(Problem::NoUserKey, "This person has no published User-Key yet."))?;
        let has_key = self.keys().get(self.id(), DEFAULT_KEY).is_some();
        ensure!(has_key, RecoveryError::new(Problem::NoDefaultKey, "This device does not hold the tenant key yet."));
        Ok(own.keys.username_hash)
    }
    /// Withdraws rescue devices and deletes their documents.
    fn retire<T: Owned>(&self, all: &[Setup<T>], more: &[&str]) -> Result<()> {
        let withdraw = |print: &str| -> Result<()> {
            let is_there = self.own_device_certificates()?.iter().any(|c| c.fingerprint() == print);
            if is_there {
                self.withdraw_certificate(print)?;
            }
            Ok(())
        };
        let db = self.open_db(USER_DIRECTORY_DB)?;
        for s in all {
            withdraw(&s.content.owner().rescue_device.signing_key_fingerprint)?;
            db.delete(&s.doc_id)?;
        }
        more.iter().try_for_each(|print| withdraw(print))
    }
    fn left_on_grant<T: Owned>(&self, all: &[Setup<T>]) -> Result<Vec<String>> {
        let mut out = vec![];
        for o in all.iter().map(|s| s.content.owner()).filter(|o| o.rescue_device.admission == Admission::Admin) {
            if matches!(self.rescue_status(o)?, Status::Active | Status::WaitingForKey) {
                out.push(o.rescue_device.signing_key_fingerprint.clone());
            }
        }
        Ok(out)
    }

    // ---- contacts

    /// Names people of whom any two can bring this person back. Replaces an earlier choice.
    pub fn setup_recovery_contacts(&self, usernames: &[&str], o: &Options) -> Result<(Setup<Contacts>, ForAdmin)> {
        let hash = self.ready_for_setup()?;
        let mut names: Vec<&str> = vec![];
        for name in usernames.iter().map(|n| n.trim()).filter(|n| !n.is_empty()) {
            if names.iter().all(|n| n.to_lowercase() != name.to_lowercase()) {
                names.push(name);
            }
        }
        let me: Vec<String> = names.iter().filter(|n| self.name_hashes(n).contains(&hash)).map(|n| n.to_string()).collect();
        ensure!(me.is_empty(), RecoveryError::about(Problem::ContactIsSelf, "You cannot be your own recovery contact.", me));
        let few = || RecoveryError::new(Problem::TooFewContacts, format!("Name at least {THRESHOLD} recovery contacts."));
        ensure!(names.len() >= THRESHOLD, few());
        self.needs_no_admin(o)?;
        let (mut found, mut missing) = (vec![], vec![]);
        for name in names {
            match self.published_user_key(name)?.filter(|k| !k.pending) {
                Some(key) => found.push((name, key)),
                None => missing.push(name.to_string()),
            }
        }
        let text = format!("These people cannot be recovery contacts yet (no published User-Key): {}", missing.join(", "));
        ensure!(missing.is_empty(), RecoveryError::about(Problem::ContactWithoutKey, text, missing));

        let before = self.own_contacts()?;
        let (device, secret, rescue_blob) = RescueDevice::generate()?;
        let (rescue_device, join_request_uri) = self.admit_rescue(&device, label(o, "Rescue device"), &hash, o)?;
        let shares = shamir::split(&secret, found.len(), THRESHOLD)?;
        let contact = |((name, key), share): (&(&str, crate::person::PublicUserKey), &Vec<u8>)| -> Result<Contact> {
            let sealed_share = b64(&seal_for(&key.public_key, share)?);
            Ok(Contact { username: name.to_string(), user_key_fingerprint: key.fingerprint.clone(), sealed_share })
        };
        let contacts = found.iter().zip(&shares).map(contact).collect::<Result<_>>()?;
        let owner = Owner { username: self.my_name()?, username_hash: hash, created_at: clock::now(), rescue_device };
        let content = Contacts { owner, threshold: THRESHOLD as i64, rescue_blob, contacts };
        let doc_id = self.write_setup(CONTACTS, &content)?;
        // Not sooner: after a failure above the earlier ones still work.
        self.retire(&before, o.withdraw)?;
        let remove = self.left_on_grant(&before)?;
        Ok((Setup { doc_id, content }, ForAdmin { join_request_uri, remove }))
    }
    pub fn recovery_contacts(&self) -> Result<Option<Setup<Contacts>>> {
        Ok(self.own_contacts()?.into_iter().next())
    }
    pub fn recovery_contacts_status(&self) -> Result<Option<Status>> {
        self.recovery_contacts()?.map(|s| self.rescue_status(&s.content.owner)).transpose()
    }
    /// Returns how many documents there were. `withdraw` as in [`Options`].
    pub fn remove_recovery_contacts(&self, withdraw: &[&str]) -> Result<usize> {
        let all = self.own_contacts()?;
        self.retire(&all, withdraw)?;
        Ok(all.len())
    }
    /// The newest setup of everyone else.
    fn others_contacts(&self) -> Result<Vec<Setup<Contacts>>> {
        let own = self.own_user_key()?.map(|k| k.keys.username_hash);
        let mut seen: HashSet<String> = own.into_iter().collect();
        let all = self.setups::<Contacts>(CONTACTS)?.into_iter();
        Ok(all.filter(|s| seen.insert(s.content.owner.username_hash.clone())).collect())
    }
    /// Who named this person as a contact.
    pub fn recovery_contact_requests(&self) -> Result<Vec<ContactRequest>> {
        let mine: Vec<String> = self.user_key_openers()?.into_iter().map(|(print, _)| print).collect();
        let is_for_me = |s: &Setup<Contacts>| s.content.contacts.iter().any(|c| mine.contains(&c.user_key_fingerprint));
        let request = |s: Setup<Contacts>| ContactRequest {
            doc_id: s.doc_id,
            username: s.content.owner.username,
            created_at: s.content.owner.created_at,
            threshold: s.content.threshold,
            contacts: s.content.contacts.into_iter().map(|c| c.username).collect(),
        };
        Ok(self.others_contacts()?.into_iter().filter(is_for_me).map(request).collect())
    }
    /// Helps a person to come back, given by name or by the document. Lock the package
    /// before you hand it over, and only to this person.
    pub fn recovery_helper_package(&self, person: &str, server: Option<&str>) -> Result<HelperPackage> {
        let hashes = self.name_hashes(person);
        let found = |s: &Setup<Contacts>| s.doc_id == person || hashes.contains(&s.content.owner.username_hash);
        let setup = self.others_contacts()?.into_iter().find(found);
        let s = setup.ok_or_else(|| RecoveryError::new(Problem::NoSetup, "This person has no recovery contacts set up."))?;
        let keys = self.user_key_openers()?;
        let share = s.content.contacts.iter().find_map(|c| {
            let sealed = unb64(&c.sealed_share).ok()?;
            keys.iter().filter(|(print, _)| *print == c.user_key_fingerprint).find_map(|(_, k)| open_sealed_with(k, &sealed).ok())
        });
        let share = share.ok_or_else(|| RecoveryError::new(Problem::NotAContact, "You are not a recovery contact of this person."))?;
        let Contacts { owner, threshold, rescue_blob, .. } = s.content;
        let server = server.map(|u| u.trim().trim_end_matches('/')).filter(|u| !u.is_empty());
        Ok(HelperPackage {
            v: 1,
            kind: HelperPackage::KIND.into(),
            tenant_id: self.id().into(),
            server_url: server.map(String::from),
            username: owner.username,
            setup_doc_id: s.doc_id,
            threshold,
            rescue_signing_key_fingerprint: owner.rescue_device.signing_key_fingerprint,
            rescue_approval: (owner.rescue_device.admission == Admission::Admin).then(|| "admin".into()),
            rescue_blob,
            share: b64(&share),
            helper: self.my_name()?,
            created_at: clock::now(),
        })
    }

    // ---- paper

    /// A new sheet. Earlier ones stop working.
    pub fn create_paper_rescue(&self, o: &Options) -> Result<(Sheet, ForAdmin)> {
        let hash = self.ready_for_setup()?;
        let before = self.own_papers()?;
        let (device, secret, rescue_blob) = RescueDevice::generate()?;
        let (rescue_device, join_request_uri) = self.admit_rescue(&device, label(o, "Paper rescue device"), &hash, o)?;
        let (admission, username) = (rescue_device.admission, self.my_name()?);
        let owner = Owner { username: username.clone(), username_hash: hash, created_at: clock::now(), rescue_device };
        let doc_id = self.write_setup(PAPER, &Paper { owner })?;
        self.retire(&before, o.withdraw)?;
        let sheet = Sheet {
            tenant_id: self.id().into(),
            username,
            secret: b64(&secret),
            rescue_blob,
            rescue_signing_key_fingerprint: device.fingerprint(),
            admission,
            doc_id,
        };
        Ok((sheet, ForAdmin { join_request_uri, remove: self.left_on_grant(&before)? }))
    }
    /// Newest first.
    pub fn paper_rescues(&self) -> Result<Vec<Setup<Paper>>> {
        self.own_papers()
    }
    pub fn paper_rescue_status(&self) -> Result<Option<Status>> {
        self.own_papers()?.first().map(|s| self.rescue_status(&s.content.owner)).transpose()
    }
    /// No printed sheet works any more. Returns how many there were.
    pub fn remove_paper_rescues(&self) -> Result<usize> {
        let all = self.own_papers()?;
        self.retire(&all, &[])?;
        Ok(all.len())
    }

    // ---- how well this person is protected

    pub fn recovery_protection(&self) -> Result<Protection> {
        let (contacts, papers) = (self.recovery_contacts()?, self.own_papers()?);
        let rescue = contacts.iter().map(|s| &s.content.owner).chain(papers.iter().map(|s| &s.content.owner));
        let rescue: Vec<String> = rescue.map(|o| norm(&o.rescue_device.signing_public_key)).collect();
        let is_own = |d: &&Device| !rescue.contains(&norm(&d.signing_public_key));
        let own_devices = self.devices_with_user_key()?.iter().filter(is_own).count();
        let state = |s: Setup<Contacts>| -> Result<(ContactsState, usize)> {
            let all = &s.content.contacts;
            let mut reachable_contacts = 0;
            for c in all {
                reachable_contacts += usize::from(!self.user_devices(&c.username)?.is_empty());
            }
            let status = self.rescue_status(&s.content.owner)?;
            Ok((ContactsState { status, contacts: all.len(), reachable_contacts }, s.content.threshold.max(0) as usize))
        };
        let contacts = contacts.map(state).transpose()?;
        Ok(Protection::new(own_devices, self.can_certify_devices()?, contacts, self.paper_rescue_status()?))
    }

    // ---- coming back

    /// [`Tenant::from_delivery`], and then what the server has of the directories with the
    /// keys for this device.
    pub fn enter(
        server: &str,
        d: &Delivery,
        user: &PrivateUserId,
        password: &str,
        keys: KeyBag,
        at: impl Into<Location>,
    ) -> Result<(Self, Option<Welcome>)> {
        let (t, welcome) = Self::from_delivery(d, user, password, keys, at)?;
        for db in [DIRECTORY_DB, USER_DIRECTORY_DB] {
            let http = HttpClient::login(server, t.id(), db, &t.who)?;
            t.open_db(db)?.pull_from(&http, &Default::default())?;
        }
        t.note_user_directory_fetched();
        t.reconcile_user_keys(false)?;
        t.reconcile_keys()?;
        Ok((t, welcome))
    }
    fn send_user_directory(&self, server: &str, what: &str) -> Result<()> {
        let http = HttpClient::login(server, self.id(), USER_DIRECTORY_DB, &self.who)?;
        let sent = self.open_db(USER_DIRECTORY_DB)?.push_to(&http, &Default::default())?;
        let text = || format!("The server did not take {what}: {:?}", sent.rejected);
        ensure!(sent.rejected.is_empty(), RecoveryError::new(Problem::SyncFailed, text()));
        Ok(())
    }
}

fn label<'a>(o: &Options<'a>, other: &'a str) -> &'a str {
    o.label.map(str::trim).filter(|l| !l.is_empty()).unwrap_or(other)
}
/// For an administrator. It names nobody: they know whose device it is.
pub fn rescue_join_request(device: &RescueDevice, label: &str) -> JoinRequest {
    JoinRequest {
        v: 2,
        username: None,
        signing_public_key: device.signing_public_key().into(),
        encryption_public_key: device.encryption_public_key().into(),
        label: Some(label.into()),
        user_public_key: None,
        device_self_grant_public_key: None,
        requested_doc_key_ids: None,
    }
}

impl Recovery {
    /// Signs in as the rescue device, with everything in memory only.
    fn sign_in(&self, server: Option<&str>) -> Result<(Tenant, String)> {
        let server = server.or(self.server_url.as_deref()).unwrap_or_default().trim().trim_end_matches('/').to_string();
        ensure!(!server.is_empty(), RecoveryError::new(Problem::NoServer, "No server address to recover from."));
        let password = b64(&random::<32>());
        let user = self.device.user(&self.username, &password)?;
        let refused = |e: anyhow::Error| {
            // It may well accept it, a little later.
            if matches!(error::kind(&e), ErrorKind::RateLimited | ErrorKind::Network | ErrorKind::Server) {
                return e;
            }
            let text = format!("The server does not accept the rescue device ({e:#}). It may have been replaced by a newer setup.");
            anyhow!(RecoveryError::new(Problem::NotCertified, text))
        };
        let who = user.unlock(&password)?;
        let found = discover(&server, &who).map_err(refused)?;
        let Some(d) = found.iter().find(|d| d.tenant_id == self.tenant_id) else {
            // Servers written in Rust do not name the tenant to a device that was withdrawn.
            // Signing in tells whether they have it.
            if let Err(e) = HttpClient::login(&server, &self.tenant_id, DIRECTORY_DB, &who) {
                if e.is::<SignInRefused>() {
                    return Err(refused(e));
                }
            }
            let text = format!("The rescue device has no access to tenant \"{}\" on {server}.", self.tenant_id);
            return Err(RecoveryError::new(Problem::TenantNotFound, text).into());
        };
        // Others do, but it may not sync.
        let (t, _) = Tenant::enter(&server, d, &user, &password, user.new_key_bag(&password)?, None).map_err(refused)?;
        Ok((t, server))
    }
    fn done(&self, t: &Tenant, server_url: String, certificate: Option<Certificate>) -> Result<Recovered> {
        let rescue_fingerprint = self.device.fingerprint();
        Ok(Recovered { tenant_id: self.tenant_id.clone(), server_url, username: t.my_name()?, certificate, rescue_fingerprint })
    }
    /// Lets the rescue device certify the new one. That one finds the tenant then.
    pub fn certify(&self, signing_key: &str, encryption_key: &str, label: Option<&str>, server: Option<&str>) -> Result<Recovered> {
        let (t, server) = self.sign_in(server)?;
        let certificate = t.certify_device(signing_key, encryption_key, label)?;
        t.send_user_directory(&server, "the new device certificate")?;
        self.done(&t, server, Some(certificate))
    }
    /// Gives the person's key to a device that an administrator added
    /// ([`Recovery::by_admin`]). As long as they have not, it fails: try again later.
    pub fn approve(&self, encryption_key: &str, server: Option<&str>) -> Result<Recovered> {
        let (t, server) = self.sign_in(server)?;
        let print = fingerprint(encryption_key);
        let row = t.user_key_devices()?.into_iter().find(|d| d.fingerprint == print);
        let absent = || RecoveryError::new(Problem::DeviceNotOnGrant, "The administrator has not added this device to the person yet.");
        if row.ok_or_else(absent)?.status != DeviceStatus::Approved {
            t.approve_device(&print).context("giving the User-Key to the new device")?;
            t.send_user_directory(&server, "the User-Key for the new device")?;
        }
        self.done(&t, server, None)
    }
}
