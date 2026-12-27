//! The key pair of a person that all their devices share (docs/userkeys.md in the
//! TypeScript repo). Document keys and messages are encrypted for it, so a new device
//! only needs this one key to read them all.
//!
//! The public half is in a document of `userdirectory` that the person writes. For each
//! device they approved it also holds the private half, encrypted for that device.
//! Replacing the key adds a generation; the older ones stay, for what was encrypted
//! before. Everybody on the person's grant may write the document, so a generation
//! counts only if it is signed by someone who held the person's keys (§9.3).
use crate::crypto::{b64, fingerprint, hkdf, open_sealed_with, seal_for, unb64, verify_ed25519, Identity, SignKey};
use crate::db::{Db, NewDoc};
use crate::doc::Document;
use crate::keys::{DEFAULT_KEY, PUBLIC_INFOS_KEY};
use crate::people::{devices, Device};
use crate::rights::USER_DIRECTORY_DB;
use crate::trust::{escape, norm, HEAD};
use crate::user::{OpenPair, PrivateUserId};
use crate::{clock, plan, EntryMeta, Tenant};
use anyhow::{anyhow, ensure, Result};
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;

/// Why this device cannot work with the person's key.
#[derive(Debug, PartialEq, Eq)]
pub enum KeyProblem {
    /// The identity has a key that its password does not open.
    Locked,
    /// This device made a key of its own, but the published one is another.
    Mismatch,
}
impl fmt::Display for KeyProblem {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(match self {
            KeyProblem::Locked => {
                "Local User-Key exists but cannot be decrypted with the current password. Refusing to generate a second pair"
            }
            KeyProblem::Mismatch => "Published user public key does not match the key this device generated",
        })
    }
}
impl std::error::Error for KeyProblem {}

/// A key of the person on this device. The private half is missing while it is locked.
#[derive(Clone)]
pub(crate) struct Half {
    pub public_key: String,
    pub private: Option<Vec<u8>>,
}
impl From<OpenPair> for Half {
    fn from(p: OpenPair) -> Self {
        Self { public_key: p.public_key, private: Some(p.private) }
    }
}
/// What this device holds of the person's keys.
#[derive(Default)]
pub(crate) struct Held {
    pub user_key: Option<Half>,
    pub self_grant: Option<Half>,
    /// The user directory was synced, so what is missing there does not exist.
    pub fetched: bool,
    /// It is open, so what this device has of it can be read.
    pub opened: bool,
}

/// One key pair of the person. Kept as it is stored: fields of newer versions survive
/// writing it again.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Generation(Map<String, Value>);
impl Generation {
    fn text(&self, key: &str) -> &str {
        self.0.get(key).and_then(Value::as_str).unwrap_or_default()
    }
    pub fn public_key(&self) -> &str {
        self.text("publicKey")
    }
    pub fn fingerprint(&self) -> &str {
        self.text("fingerprint")
    }
    /// Signs for this generation; derived from its private key.
    pub fn signing_key(&self) -> Option<&str> {
        Some(self.text("signingPublicKey")).filter(|k| !k.is_empty())
    }
    pub fn signatures(&self) -> usize {
        self.0.get("signatures").and_then(Value::as_array).map_or(0, Vec::len)
    }
    pub fn retired_at(&self) -> Option<i64> {
        self.0.get("retiredAt")?.as_f64().map(|t| t as i64)
    }
    fn created_at(&self) -> i64 {
        self.0.get("createdAt").and_then(Value::as_f64).unwrap_or_default() as i64
    }
    /// By fingerprint of the device's encryption key.
    pub fn wraps(&self) -> impl Iterator<Item = (&String, &Value)> {
        self.0.get("deviceWraps").and_then(Value::as_object).into_iter().flatten()
    }
    pub fn wrap(&self, device: &str) -> Option<&Value> {
        self.0.get("deviceWraps")?.get(device).filter(|w| w.is_object())
    }
    fn wraps_mut(&mut self) -> &mut Map<String, Value> {
        let w = self.0.entry("deviceWraps").or_insert_with(|| json!({}));
        if !w.is_object() {
            *w = json!({});
        }
        w.as_object_mut().expect("just made one")
    }
    /// What a signature binds: the same key with other wraps is the same generation.
    fn is_same_key(&self, other: &Self) -> bool {
        norm(self.public_key()) == norm(other.public_key()) && norm(self.text("signingPublicKey")) == norm(other.text("signingPublicKey"))
    }
    fn message(&self, hash: &str, epoch: u64) -> Vec<u8> {
        json!([
            "mindoodb-userkey-generation-v1",
            hash,
            epoch.to_string(),
            norm(self.public_key()),
            self.fingerprint(),
            norm(self.text("signingPublicKey")),
            self.created_at()
        ])
        .to_string()
        .into_bytes()
    }
    fn is_signed_by(&self, hash: &str, epoch: u64, signers: &[&str]) -> bool {
        let message = self.message(hash, epoch);
        let signers: Vec<String> = signers.iter().map(|s| norm(s)).collect();
        self.0.get("signatures").and_then(Value::as_array).into_iter().flatten().any(|s| {
            let (Some(by), Some(signature)) = (s["signerPublicKey"].as_str(), s["signature"].as_str()) else { return false };
            let ok = || verify_ed25519(by, &message, &unb64(signature)?);
            signers.contains(&norm(by)) && ok().unwrap_or(false)
        })
    }
}

/// Content of the document.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct UserKeys {
    pub username_hash: String,
    /// The highest one is current.
    pub generations: BTreeMap<u64, Generation>,
    /// Devices the person turned away, by fingerprint.
    pub rejected: Map<String, Value>,
}
const KNOWN_PERSONS: usize = 64;
/// What a document of a person said after each of its changes.
pub(crate) struct Known {
    is_whole: bool,
    /// Of the entries that counted.
    ids: HashSet<String>,
    states: HashMap<Vec<String>, Option<UserKeys>>,
}
/// Whether every change is here on its own, not only as part of a snapshot. Then the
/// document can be read once, as of each of them.
fn is_whole(metas: &[EntryMeta]) -> bool {
    let changes: HashSet<&str> = metas.iter().filter(|m| m.is_replay()).map(|m| m.id.as_str()).collect();
    !changes.is_empty() && metas.iter().filter(|m| m.is_replay()).all(|m| m.dependency_ids.iter().all(|d| changes.contains(d.as_str())))
}

fn builds_on(metas: &[EntryMeta], id: &str, ancestor: &str) -> bool {
    let by_id: HashMap<&str, &EntryMeta> = metas.iter().map(|m| (m.id.as_str(), m)).collect();
    let (mut seen, mut open) = (HashSet::new(), vec![id]);
    while let Some(id) = open.pop() {
        for d in by_id.get(id).into_iter().flat_map(|m| &m.dependency_ids) {
            if d == ancestor {
                return true;
            }
            if seen.insert(d.as_str()) {
                open.push(d);
            }
        }
    }
    false
}

impl UserKeys {
    fn read(v: &Value) -> Option<Self> {
        let hash = v["username_hash"].as_str().filter(|h| !h.is_empty() && v["form"] == "userdirectory" && v["type"] == "userkey")?;
        let one = |(k, v): (&String, &Value)| {
            let epoch: u64 = k.parse().ok().filter(|e: &u64| e.to_string() == *k)?;
            Some((epoch, Generation(v.as_object()?.clone())))
        };
        Some(Self {
            username_hash: hash.into(),
            generations: v["userKeys"].as_object()?.iter().filter_map(one).collect(),
            rejected: v["rejectedDevices"].as_object().cloned().unwrap_or_default(),
        })
    }
    pub fn current(&self) -> Option<(u64, &Generation)> {
        self.generations.last_key_value().map(|(e, g)| (*e, g))
    }
    /// No device has the private key from here yet.
    pub fn is_pending(&self) -> bool {
        self.generations.values().all(|g| g.wraps().next().is_none())
    }
    pub fn has_wrap(&self, device: &str) -> bool {
        self.generations.values().any(|g| g.wrap(device).is_some())
    }
    fn newest_first(&self) -> impl Iterator<Item = (u64, &Generation)> {
        self.generations.iter().rev().map(|(e, g)| (*e, g))
    }
}

/// The document of a person.
#[derive(Clone)]
pub struct Published {
    pub doc: Document,
    /// Only the generations that count. They decide what is current.
    pub keys: UserKeys,
    /// All stored ones.
    pub raw: UserKeys,
    /// Those that do not count.
    pub refused: Vec<u64>,
}

/// The current key of a person, to encrypt for.
#[derive(Clone, Debug, PartialEq)]
pub struct PublicUserKey {
    pub public_key: String,
    pub fingerprint: String,
    /// Nobody has confirmed it with a device yet.
    pub pending: bool,
}

/// Whether this device has the person's key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum State {
    Approved,
    /// Another device of the person has to approve this one.
    Waiting,
    /// The user directory has not been synced.
    Unknown,
}
/// Why this device made no key for the person.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Blocked {
    UserDirectoryNotFetched,
    WaitingForPublishedUserKey,
    LocalUserKeyLocked,
    NoGrantForUsername,
    SigningKeyNotOnGrant,
}
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Enrollment {
    pub state: State,
    pub pending: bool,
    pub missing_keys: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub self_create_blocked: Option<Blocked>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum DeviceStatus {
    Approved,
    Declined,
    Pending,
}
/// A device of the person. Those that are no longer on the grant have no keys here.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceRow {
    pub fingerprint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signing_public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encryption_public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub added_at: Option<i64>,
    pub status: DeviceStatus,
}

/// The administrator's permission for a person to add devices without them. Only the
/// holder of this key can.
#[derive(Clone, Debug, PartialEq)]
pub struct SelfGrant {
    pub signing_public_key: String,
    pub granted_at: i64,
    pub revoked_at: Option<i64>,
}
impl SelfGrant {
    pub(crate) fn read(grant: &Value) -> Option<Self> {
        let v = &grant["deviceSelfGrant"];
        let ms = |k: &str| v[k].as_f64().map(|t| t as i64);
        let key = v["signingPublicKey"].as_str().filter(|k| !k.trim().is_empty())?;
        Some(Self { signing_public_key: key.into(), granted_at: ms("grantedAt")?, revoked_at: ms("revokedAt") })
    }
}

/// A key as it came into the document.
struct Version {
    generation: Generation,
    at: i64,
    in_create: bool,
    /// No device had a wrap right before, neither in what the change builds on nor in a
    /// parallel change that came first.
    pending_before: bool,
}
type Versions = HashMap<u64, Vec<Version>>;

struct Policy {
    /// From then on unsigned generations do not count.
    signed_since: Option<i64>,
    self_grant: Option<SelfGrant>,
}

/// Leaves out what does not count. Where a stored key does not, the last one before it
/// that does takes its place, so nobody can push a person's key aside.
fn filter(raw: &UserKeys, versions: &Versions, policy: &Policy) -> (UserKeys, Vec<u64>) {
    let (mut keys, mut refused) = (UserKeys { generations: BTreeMap::new(), ..raw.clone() }, vec![]);
    let mut previous: Option<Generation> = None;
    for (epoch, live) in &raw.generations {
        let known = versions.get(epoch).map(Vec::as_slice).unwrap_or_default();
        let now = known.iter().find(|v| v.generation.is_same_key(live));
        let counts = |g: &Generation, v: Option<&Version>| {
            if g.public_key().is_empty() {
                return false;
            }
            if v.is_some_and(|v| v.in_create) {
                return true;
            }
            let at = v.map_or(HEAD, |v| v.at);
            let granted = policy.self_grant.as_ref().filter(|s| s.revoked_at.is_none_or(|r| at < r));
            let mut signers: Vec<&str> = granted.map(|s| s.signing_public_key.as_str()).into_iter().collect();
            signers.extend(previous.as_ref().and_then(Generation::signing_key));
            // Taking over a key that an administrator put there for the person.
            if previous.is_none() && v.is_some_and(|v| v.pending_before) {
                signers.extend(g.signing_key());
            }
            g.is_signed_by(&raw.username_hash, *epoch, &signers) || policy.signed_since.is_none_or(|since| at < since)
        };
        let older = known.iter().rev().filter(|v| !v.generation.is_same_key(live));
        let chosen = if counts(live, now) {
            Some(live.clone())
        } else {
            older.into_iter().find(|v| counts(&v.generation, Some(v))).map(|v| {
                let mut g = v.generation.clone();
                // Devices approved since then.
                if norm(g.public_key()) == norm(live.public_key()) {
                    let wraps: Vec<_> = live.wraps().map(|(k, v)| (k.clone(), v.clone())).collect();
                    g.wraps_mut().extend(wraps);
                }
                g
            })
        };
        match chosen {
            Some(g) => {
                previous = Some(g.clone());
                keys.generations.insert(*epoch, g);
            }
            None => refused.push(*epoch),
        }
    }
    (keys, refused)
}

fn generation_signer(private: &[u8]) -> Result<SignKey> {
    SignKey::from_seed(&hkdf(private, "mindoodb-userkey-generation-signing-v1"))
}

impl Tenant {
    // ---- keys on this device

    /// The user's name. A device that joined without one learns it from its grant.
    pub(crate) fn my_name(&self) -> Result<String> {
        let name = self.user().username.trim();
        if !name.is_empty() {
            return Ok(name.into());
        }
        Ok(self.user_of_device(&self.who.signing_public_pem)?.unwrap_or_default())
    }
    pub(crate) fn my_fingerprint(&self) -> String {
        fingerprint(&self.user().user_encryption_public_key)
    }
    /// Makes the keys of the person if this identity has none. Returns the public key.
    pub fn ensure_user_key(&self) -> Result<String> {
        let known = self.held().user_key.as_ref().map(|h| h.public_key.clone());
        if let Some(public) = known {
            ensure!(self.user_key_bytes()?.is_some(), KeyProblem::Locked);
            return Ok(public);
        }
        let pair = OpenPair::rsa()?;
        let mut held = self.held();
        held.user_key = Some(pair.clone().into());
        if held.self_grant.is_none() {
            held.self_grant = Some(OpenPair::ed25519()?.into());
        }
        Ok(pair.public_key)
    }
    pub fn local_user_key(&self) -> Option<String> {
        self.held().user_key.as_ref().map(|h| h.public_key.clone())
    }
    /// The identity with the keys of the person as they are now, for saving it. Their
    /// keys change when a device joins or the key is replaced.
    pub fn private_user(&self, password: &str) -> Result<PrivateUserId> {
        let mut user = self.identity.clone();
        let held = self.held();
        let lock = |h: &Half, purpose| {
            let open = h.private.clone().map(|private| OpenPair { public_key: h.public_key.clone(), private });
            open.map(|p| p.lock(password, purpose)).transpose()
        };
        // What is locked stays as it is.
        if let Some(pair) = held.user_key.as_ref().map(|h| lock(h, crate::user::USER_KEY)).transpose()?.flatten() {
            user.user_key_pair = Some(pair);
        }
        if let Some(pair) = held.self_grant.as_ref().map(|h| lock(h, crate::user::SELF_GRANT)).transpose()?.flatten() {
            user.device_self_grant_key_pair = Some(pair);
        }
        user.username = self.my_name()?;
        Ok(user)
    }
    fn user_key_bytes(&self) -> Result<Option<Vec<u8>>> {
        let Some(key) = self.held().user_key.clone() else { return Ok(None) };
        if key.private.is_some() || !self.has_user_directory() {
            return Ok(key.private);
        }
        // The identity was saved with another password; this device may still have a wrap.
        let me = self.my_fingerprint();
        let Some(own) = self.own_user_key()? else { return Ok(None) };
        let mut mine = own.keys.newest_first().filter(|(_, g)| g.public_key() == key.public_key);
        let bytes = mine.find_map(|(_, g)| self.open_wrap(g.wrap(&me)?, "wrappedKey"));
        if let (Some(b), Some(h)) = (&bytes, &mut self.held().user_key) {
            h.private = Some(b.clone());
        }
        Ok(bytes)
    }
    fn open_wrap(&self, wrap: &Value, field: &str) -> Option<Vec<u8>> {
        self.who.open_sealed(&unb64(wrap[field].as_str()?).ok()?).ok()
    }
    /// The private key of a generation, if this device has it.
    fn generation_bytes(&self, keys: &UserKeys, epoch: u64) -> Result<Option<Vec<u8>>> {
        let Some(g) = keys.generations.get(&epoch) else { return Ok(None) };
        if self.local_user_key().is_some_and(|k| k == g.public_key()) {
            if let Some(b) = self.user_key_bytes()? {
                return Ok(Some(b));
            }
        }
        Ok(g.wrap(&self.my_fingerprint()).and_then(|w| self.open_wrap(w, "wrappedKey")))
    }
    /// All private keys to open what is encrypted for the person, newest first.
    /// With the fingerprint of the public half.
    pub(crate) fn user_key_openers(&self) -> Result<Vec<(String, Vec<u8>)>> {
        let mut out = vec![];
        if self.has_user_directory() {
            if let Some(own) = self.own_user_key()? {
                for (epoch, g) in own.keys.newest_first() {
                    out.extend(self.generation_bytes(&own.keys, epoch)?.map(|b| (fingerprint(g.public_key()), b)));
                }
                // Normal for a device that waits to be approved.
                let is_given = own.keys.has_wrap(&self.my_fingerprint());
                if out.is_empty() && is_given {
                    crate::log!(Warn, "the person's key is published, but this device can open none of its generations");
                }
            }
        }
        if out.is_empty() {
            let public = self.local_user_key().unwrap_or_default();
            out.extend(self.user_key_bytes()?.map(|b| (fingerprint(&public), b)));
        }
        Ok(out)
    }
    /// Opens what was encrypted for the person with [`seal_for`].
    pub fn open_as_person(&self, sealed: &[u8]) -> Result<Vec<u8>> {
        let keys = self.user_key_openers()?;
        keys.iter().find_map(|(_, k)| open_sealed_with(k, sealed).ok()).ok_or_else(|| anyhow!("not encrypted for this person"))
    }

    // ---- the key to add devices with

    /// The one in the grant, as long as the permission lasts.
    pub(crate) fn granted_self_grant(&self) -> Result<Option<String>> {
        Ok(self.device_self_grant(&self.my_name()?)?.filter(|s| s.revoked_at.is_none()).map(|s| s.signing_public_key))
    }
    pub(crate) fn self_grant_key(&self) -> Result<Option<Vec<u8>>> {
        let own = self.held().self_grant.clone();
        // A device that made its own before it joined has one nobody else knows. The
        // person's comes from another device.
        let other = self.granted_self_grant()?.is_some_and(|g| own.as_ref().is_some_and(|o| norm(&o.public_key) != norm(&g)));
        if other {
            if let Some(b) = self.fetch_self_grant()? {
                return Ok(Some(b));
            }
        }
        match own.and_then(|o| o.private) {
            Some(b) => Ok(Some(b)),
            None => self.fetch_self_grant(),
        }
    }
    pub(crate) fn self_grant_signer(&self) -> Result<Option<SignKey>> {
        self.self_grant_key()?.map(|b| SignKey::from_pkcs8(&b)).transpose()
    }
    /// Public half of what this device adds devices with.
    pub fn device_self_grant_key(&self) -> Result<Option<String>> {
        Ok(self.self_grant_key()?.and_then(|_| self.held().self_grant.as_ref().map(|h| h.public_key.clone())))
    }
    fn fetch_self_grant(&self) -> Result<Option<Vec<u8>>> {
        if !self.has_user_directory() {
            return Ok(None);
        }
        let Some(own) = self.own_user_key()? else { return Ok(None) };
        let (me, granted) = (self.my_fingerprint(), self.granted_self_grant()?);
        let found: Vec<(Vec<u8>, String)> = own
            .keys
            .newest_first()
            .filter_map(|(_, g)| self.open_wrap(g.wrap(&me)?, "wrappedSelfGrantKey"))
            .filter_map(|b| SignKey::from_pkcs8(&b).ok().map(|k| (b, k.public_key)))
            .collect();
        let right = found.iter().find(|(_, public)| granted.as_ref().is_none_or(|g| norm(g) == norm(public))).or(found.first());
        let Some((bytes, public)) = right else { return Ok(None) };
        self.held().self_grant = Some(Half { public_key: public.clone(), private: Some(bytes.clone()) });
        Ok(Some(bytes.clone()))
    }

    // ---- reading

    /// Call after `userdirectory` was synced. Only then can this device tell that the
    /// person has no key yet.
    pub fn note_user_directory_fetched(&self) {
        self.held().fetched = true;
    }
    fn has_user_directory(&self) -> bool {
        let held = self.held();
        held.fetched || held.opened
    }

    /// The document of a person, if it is theirs. A name hash works in place of the name.
    pub fn user_key_doc(&self, username: &str) -> Result<Option<Published>> {
        let grants = self.grants(username)?;
        let mut hashes = self.name_hashes(username);
        hashes.extend(grants.iter().filter_map(|(_, g)| g["username_hash"].as_str().map(String::from)));
        let db = self.open_db(USER_DIRECTORY_DB)?;
        let check = |id: &str| -> Result<Option<Published>> {
            // Reading a sealed one takes the very key that is looked for.
            let first = db.store().doc_metas(id)?.into_iter().find(|m| m.entry_type == "doc_create");
            if first.is_none_or(|m| m.decryption_key_id.starts_with(crate::copy::SEALED)) {
                return Ok(None);
            }
            let Some(doc) = db.find(id)? else { return Ok(None) };
            let Some(keys) = UserKeys::read(&doc.to_json()?).filter(|k| hashes.contains(&k.username_hash)) else { return Ok(None) };
            let metas = db.valid_metas(id)?;
            let Some(create) = metas.iter().find(|m| m.entry_type == "doc_create") else { return Ok(None) };
            if !self.may_make_user_key(create, &keys.username_hash)? {
                return Ok(None);
            }
            self.validated(&db, doc)
        };
        let mut found = vec![];
        for (id, _) in &grants {
            found.extend(check(&doc_id(id))?);
        }
        if found.is_empty() {
            let all = db.store().doc_ids("", usize::MAX >> 1)?;
            for id in all {
                found.extend(check(&id)?);
            }
        }
        // Devices must agree on one.
        let rank = |p: &Published| {
            let (epoch, print) = p.keys.current().map_or((0, String::new()), |(e, g)| (e, g.fingerprint().into()));
            (std::cmp::Reverse(epoch), print, p.doc.id.clone())
        };
        Ok(found.into_iter().min_by_key(rank))
    }
    /// The person themselves or an administrator. The device may have been revoked since a
    /// witness received the entry.
    fn may_make_user_key(&self, create: &EntryMeta, hash: &str) -> Result<bool> {
        let d = self.directory()?;
        let by = &create.created_by_public_key;
        if d.is_signed_by_admin(create, USER_DIRECTORY_DB)? || d.user_hash_at(by, HEAD) == Some(hash) {
            return Ok(true);
        }
        Ok(d.proven_time(create, USER_DIRECTORY_DB)?.is_some_and(|at| d.user_hash_at(by, at) == Some(hash)))
    }
    pub fn own_user_key(&self) -> Result<Option<Published>> {
        self.user_key_doc(&self.my_name()?)
    }
    /// The key to encrypt for a person.
    pub fn published_user_key(&self, username: &str) -> Result<Option<PublicUserKey>> {
        let Some(p) = self.user_key_doc(username)? else { return Ok(None) };
        let pending = p.keys.is_pending();
        Ok(p.keys.current().map(|(_, g)| PublicUserKey { public_key: g.public_key().into(), fingerprint: g.fingerprint().into(), pending }))
    }
    /// The document with only what counts, whoever made it.
    fn validated(&self, db: &Db, doc: Document) -> Result<Option<Published>> {
        let Some(raw) = UserKeys::read(&doc.to_json()?) else { return Ok(None) };
        let policy = self.generation_policy(&raw.username_hash)?;
        let (keys, refused) = filter(&raw, &self.generation_versions(db, &doc.id)?, &policy);
        Ok(Some(Published { doc, keys, raw, refused }))
    }
    fn generation_policy(&self, hash: &str) -> Result<Policy> {
        let self_grant = self.device_self_grant(hash)?;
        let tenant = self.directory()?.generation_signature_since();
        Ok(Policy { signed_since: tenant.into_iter().chain(self_grant.as_ref().map(|s| s.granted_at)).min(), self_grant })
    }
    fn generation_versions(&self, db: &Db, doc_id: &str) -> Result<Versions> {
        let metas = db.valid_metas(doc_id)?;
        let ids: HashSet<String> = metas.iter().map(|m| m.id.clone()).collect();
        let is_whole = is_whole(&metas);
        let known = self.person_states.lock().unwrap().remove(doc_id);
        // What a change led to never changes, as long as nothing it builds on is missing
        // or no longer counts.
        let known = known.filter(|k| if is_whole { k.is_whole && k.ids.is_subset(&ids) } else { k.ids == ids });
        let mut states = known.map(|k| k.states).unwrap_or_default();
        // Read once, and only if there is something new.
        let mut whole: Option<Option<Document>> = None;
        let mut state = |heads: &[String]| -> Result<Option<UserKeys>> {
            if heads.is_empty() {
                return Ok(None);
            }
            if let Some(s) = states.get(heads) {
                return Ok(s.clone());
            }
            if whole.is_none() {
                let changes = |all: Vec<EntryMeta>| all.into_iter().filter(|m| m.is_replay() && ids.contains(&m.id)).collect();
                whole = Some(if is_whole { db.load_some(doc_id, changes)? } else { None });
            }
            let then = match whole.as_mut().and_then(Option::as_mut).map(|d| d.json_at(heads)).transpose()?.flatten() {
                Some(then) => Some(then),
                None => {
                    let wanted: Vec<&str> = heads.iter().map(String::as_str).collect();
                    let doc = db.load_some(doc_id, |all| plan::up_to(all, &wanted))?;
                    doc.map(|d| d.to_json()).transpose()?
                }
            };
            let keys = then.as_ref().and_then(UserKeys::read);
            states.insert(heads.into(), keys.clone());
            Ok(keys)
        };
        let (now, mut out) = (clock::now(), Versions::new());
        // At equal times (no receipts yet) a wrap of the created key goes first; two
        // adoptions then both count, until receipts tell which was the earlier one.
        let first_key = |k: &UserKeys| k.generations.values().next().map(|g| norm(g.public_key()));
        let changes = || metas.iter().filter(|m| m.entry_type == "doc_create" || m.entry_type == "doc_change");
        let created = match metas.iter().find(|m| m.entry_type == "doc_create") {
            Some(m) => state(std::slice::from_ref(&m.id))?.as_ref().and_then(first_key),
            None => None,
        };
        let mut with_wraps: Vec<(&str, i64, bool)> = vec![];
        for m in changes() {
            if let Some(keys) = state(std::slice::from_ref(&m.id))?.filter(|k| !k.is_pending()) {
                with_wraps.push((&m.id, m.trusted_time(now), created.is_some() && first_key(&keys) == created));
            }
        }
        let is_used = |m: &EntryMeta, at: i64| {
            let first = |(id, t, of_created): &&(&str, i64, bool)| *id != m.id && (*t < at || *t == at && *of_created);
            with_wraps.iter().filter(first).any(|(id, ..)| !builds_on(&metas, id, &m.id))
        };
        for m in changes() {
            let in_create = m.entry_type == "doc_create";
            let Some(after) = state(std::slice::from_ref(&m.id))? else { continue };
            let before = if in_create { None } else { state(&m.dependency_ids)? }.unwrap_or_default();
            let (at, pending_before) = (m.trusted_time(now), before.is_pending() && !is_used(m, m.trusted_time(now)));
            for (epoch, generation) in after.generations {
                if before.generations.get(&epoch).is_some_and(|b| b.is_same_key(&generation)) {
                    continue;
                }
                let list = out.entry(epoch).or_default();
                let new = Version { generation, at, in_create, pending_before };
                match list.iter_mut().find(|v| v.generation.is_same_key(&new.generation)) {
                    None => list.push(new),
                    Some(v) if in_create || (!v.in_create && at < v.at) => *v = new,
                    Some(_) => {}
                }
            }
        }
        out.values_mut().for_each(|l| l.sort_by_key(|v| v.at));
        let mut all = self.person_states.lock().unwrap();
        if all.len() >= KNOWN_PERSONS {
            all.clear();
        }
        all.insert(doc_id.into(), Known { is_whole, ids, states });
        Ok(out)
    }

    // ---- writing

    fn write_generations(&self, db: &Db, doc: &mut Document, new: &[(u64, Generation)]) -> Result<()> {
        db.refresh(doc)?;
        let mut all = doc.get("userKeys")?.and_then(|v| v.as_object().cloned()).unwrap_or_default();
        all.extend(new.iter().map(|(e, g)| (e.to_string(), Value::Object(g.0.clone()))));
        db.change(doc, &[("userKeys", Value::Object(all))])
    }
    fn stored(&self, db: &Db, doc: &mut Document) -> Result<UserKeys> {
        db.refresh(doc)?;
        UserKeys::read(&doc.to_json()?).ok_or_else(|| anyhow!("document {} is no user key", doc.id))
    }
    fn new_wrap(&self, bytes: &[u8], device_key: &str, label: Option<&str>) -> Result<Value> {
        let mut w = json!({
            "wrappedKey": b64(&seal_for(device_key, bytes)?),
            "approvedAt": clock::now(),
            "approvedBySigningPublicKey": self.who.signing_public_pem,
        });
        if let Some(l) = label {
            w["label"] = json!(l);
        }
        if let Some(key) = self.self_grant_key()? {
            w["wrappedSelfGrantKey"] = json!(b64(&seal_for(device_key, &key)?));
        }
        Ok(w)
    }
    /// An existing wrap stays and only gets what it lacks.
    fn add_wrap(&self, db: &Db, doc: &mut Document, epoch: u64, device: &str, wrap: Value) -> Result<()> {
        let mut g = self.stored(db, doc)?.generations.remove(&epoch).unwrap_or_default();
        let wraps = g.wraps_mut();
        match wraps.get_mut(device).filter(|w| w["wrappedKey"].as_str().is_some_and(|k| !k.is_empty())) {
            Some(old) => {
                let lacks = ["label", "wrappedSelfGrantKey"].into_iter().filter(|k| old[*k].is_null() && !wrap[*k].is_null());
                let lacks: Vec<&str> = lacks.collect();
                if lacks.is_empty() {
                    return Ok(());
                }
                lacks.into_iter().for_each(|k| old[k] = wrap[k].clone());
            }
            None => _ = wraps.insert(device.into(), wrap),
        }
        self.write_generations(db, doc, &[(epoch, g)])
    }

    /// Signs with the generation before, the key to add devices with and, for the first
    /// generation, with itself. Returns the number of signatures.
    fn sign_generation(
        &self,
        hash: &str,
        epoch: u64,
        g: &mut Generation,
        own: &[u8],
        previous: Option<(&Generation, &[u8])>,
        itself: bool,
    ) -> Result<usize> {
        let own = generation_signer(own)?;
        g.0.insert("signingPublicKey".into(), json!(own.public_key));
        let mut signers = vec![];
        if let Some((old, bytes)) = previous {
            let key = generation_signer(bytes)?;
            signers.extend(old.signing_key().is_some_and(|k| norm(k) == norm(&key.public_key)).then_some(key));
        }
        signers.extend(self.self_grant_signer()?);
        if itself {
            signers.push(own);
        }
        let message = g.message(hash, epoch);
        let signed: Vec<Value> =
            signers.iter().map(|k| json!({ "signerPublicKey": k.public_key, "signature": k.sign(&message) })).collect();
        let n = signed.len();
        g.0.insert("signatures".into(), Value::Array(signed));
        Ok(n)
    }
    fn first_generation(&self, hash: &str, epoch: u64, created_at: i64) -> Result<Generation> {
        let public = self.ensure_user_key()?;
        let bytes = self.user_key_bytes()?.ok_or(KeyProblem::Locked)?;
        let mut g = new_generation(&public, created_at);
        self.sign_generation(hash, epoch, &mut g, &bytes, None, true)?;
        Ok(g)
    }

    /// The devices on the grant, with whether they are to be erased.
    fn active_devices(&self, username: &str) -> Result<Vec<(Device, bool)>> {
        let wipe: HashSet<String> = self.device_keys(username)?.wipe.iter().map(|k| norm(k)).collect();
        Ok(self.user_devices(username)?.into_iter().map(|d| (d.clone(), wipe.contains(&norm(&d.signing_public_key)))).collect())
    }
    /// Those that may hold the person's key: on the grant or certified by the person.
    fn wrap_devices(&self, username: &str) -> Result<Vec<Device>> {
        let mut out = self.user_devices(username)?;
        let certified = self.certified_devices(username)?;
        out.extend(certified.into_iter().filter(|c| !lists(&out, c)).collect::<Vec<_>>());
        Ok(out)
    }
    /// Devices of this person with the person's key that are not to be erased.
    pub fn devices_with_user_key(&self) -> Result<Vec<Device>> {
        let Some(own) = self.own_user_key()? else { return Ok(vec![]) };
        let name = self.my_name()?;
        let wipe: Vec<String> = self.device_keys(&name)?.wipe.iter().map(|k| norm(k)).collect();
        let mut out = self.wrap_devices(&name)?;
        out.retain(|d| own.keys.has_wrap(&fingerprint(&d.encryption_public_key)) && !wipe.contains(&norm(&d.signing_public_key)));
        Ok(out)
    }
    /// Gives the current key to the devices on the grant. Called when this device made
    /// the key; from then on the person approves each new one.
    fn wrap_for_devices(&self, db: &Db, doc: &mut Document, only_undated: bool) -> Result<()> {
        let Some((epoch, valid)) = self.validated(db, doc.clone())?.and_then(|p| p.keys.current().map(|(e, g)| (e, g.clone()))) else {
            return Ok(());
        };
        let mut g = self.stored(db, doc)?.generations.remove(&epoch).unwrap_or(valid);
        if self.local_user_key().is_none_or(|k| k != g.public_key()) {
            return Ok(());
        }
        let bytes = self.user_key_bytes()?.ok_or(KeyProblem::Locked)?;
        let mut devices = self.active_devices(&self.my_name()?)?;
        let me = self.user();
        if devices.iter().all(|(d, _)| d.encryption_public_key != me.user_encryption_public_key) {
            let mut own = Device::new(&me.user_signing_public_key, &me.user_encryption_public_key, None);
            own.added_at = None;
            devices.push((own, false));
        }
        let mut changed = false;
        for (d, wipe) in devices {
            if wipe || d.encryption_public_key.is_empty() || (only_undated && d.added_at.is_some()) {
                continue;
            }
            let print = fingerprint(&d.encryption_public_key);
            match g.wraps_mut().get_mut(&print) {
                Some(w) if w["label"].is_null() && d.label.is_some() => w["label"] = json!(d.label),
                Some(_) => continue,
                None => {
                    let wrap = self.new_wrap(&bytes, &d.encryption_public_key, d.label.as_deref())?;
                    g.wraps_mut().insert(print, wrap);
                }
            }
            changed = true;
        }
        if changed {
            self.write_generations(db, doc, &[(epoch, g)])?;
        }
        Ok(())
    }
    fn write_own_wrap(&self, db: &Db, doc: &mut Document) -> Result<()> {
        let Some(p) = self.validated(db, doc.clone())? else { return Ok(()) };
        let local = self.local_user_key().ok_or(KeyProblem::Mismatch)?;
        ensure!(p.keys.current().is_some_and(|(_, g)| g.public_key() == local), KeyProblem::Mismatch);
        let me = self.user().user_encryption_public_key.clone();
        let label = self.user_devices(&self.my_name()?)?.into_iter().find(|d| d.encryption_public_key == me).and_then(|d| d.label);
        for (epoch, g) in p.keys.generations.iter().filter(|(_, g)| g.public_key() == local) {
            if g.wrap(&fingerprint(&me)).is_some_and(|w| !w["label"].is_null() || label.is_none()) {
                continue;
            }
            let bytes = self.generation_bytes(&p.keys, *epoch)?.ok_or(KeyProblem::Locked)?;
            let wrap = self.new_wrap(&bytes, &me, label.as_deref())?;
            self.add_wrap(db, doc, *epoch, &fingerprint(&me), wrap)?;
        }
        Ok(())
    }

    /// The hash of this person's name as their grant has it.
    pub(crate) fn my_hash(&self) -> Result<Option<String>> {
        Ok(self.binding(&self.my_name()?, Some(&self.who.signing_public_pem))?.ok().map(|(_, hash, _)| hash))
    }
    /// Grant, name hash and its version to write the document for.
    fn binding(&self, username: &str, signing_key: Option<&str>) -> Result<std::result::Result<(String, String, Value), Blocked>> {
        let grants = self.grants(username)?;
        if grants.is_empty() {
            return Ok(Err(Blocked::NoGrantForUsername));
        }
        let d = self.directory()?;
        let owner = signing_key.map(|k| d.user_hash_at(k, HEAD).map(String::from));
        if owner == Some(None) {
            return Ok(Err(Blocked::SigningKeyNotOnGrant));
        }
        let owner = owner.flatten();
        let (id, grant) =
            grants.iter().find(|(_, g)| owner.is_none() || g["username_hash"].as_str() == owner.as_deref()).unwrap_or(&grants[0]);
        let version = Some(&grant["username_hash_v"]).filter(|v| v.as_i64().is_some()).cloned().unwrap_or(json!(1));
        let hash = owner.or_else(|| grant["username_hash"].as_str().map(String::from));
        Ok(hash.map(|h| (id.clone(), h, version)).ok_or(Blocked::NoGrantForUsername))
    }
    fn create_user_key(&self, who: &Identity, grant: &str, hash: &str, version: Value, g: Generation) -> Result<Document> {
        let db = self.open_db(USER_DIRECTORY_DB)?;
        let id = doc_id(grant);
        // Something else may be there that is no user key.
        let free = db.find(&id)?.is_none();
        let values = json!({
            "form": "userdirectory",
            "type": "userkey",
            "schemaVersion": 1,
            "username_hash": hash,
            "username_hash_v": version,
            "userKeys": { "1": g.0 },
        });
        let new = NewDoc {
            id: free.then_some(id.as_str()),
            // The key must be in the first entry: that one counts unconditionally.
            assume_unique_id: free,
            id_prefix: (!free).then_some("userkey"),
            key_id: Some(PUBLIC_INFOS_KEY),
            values: values.as_object().cloned().unwrap_or_default(),
            signer: Some(who),
            ..Default::default()
        };
        db.create_docs(&[new]).map(|mut d| d.remove(0))
    }
    /// The document of the user, made if there is none and this device may.
    fn ensure_own_doc(&self, db: &Db, allow_create: bool) -> Result<std::result::Result<Document, Blocked>> {
        if !allow_create && !self.held().fetched {
            return Ok(Err(Blocked::UserDirectoryNotFetched));
        }
        let name = self.my_name()?;
        // The tenant's key was encrypted for a user key already. A second one could not
        // open it. Unlike with people from before there were user keys.
        let from_before = self.keys().get(self.id(), DEFAULT_KEY).is_some() && !self.is_key_for_user_key(DEFAULT_KEY, &name)?;
        if self.managed_keys(&name)?.iter().any(|k| k == DEFAULT_KEY) && !from_before {
            return Ok(Err(Blocked::WaitingForPublishedUserKey));
        }
        match self.ensure_user_key() {
            Err(e) if e.downcast_ref() == Some(&KeyProblem::Locked) => return Ok(Err(Blocked::LocalUserKeyLocked)),
            other => other?,
        };
        let (grant, hash, version) = match self.binding(&name, Some(&self.who.signing_public_pem))? {
            Ok(b) => b,
            Err(why) => return Ok(Err(why)),
        };
        if let Some(doc) = db.find(&doc_id(&grant))? {
            // Another device was faster. It approves the others.
            if UserKeys::read(&doc.to_json()?).is_some() {
                return Ok(Ok(doc));
            }
        }
        let g = self.first_generation(&hash, 1, clock::now())?;
        let mut doc = self.create_user_key(&self.who, &grant, &hash, version, g)?;
        self.wrap_for_devices(db, &mut doc, false)?;
        self.write_own_wrap(db, &mut doc)?;
        Ok(Ok(doc))
    }
    /// For a person who asked to join and sent the key along. They take it over with
    /// their first device.
    pub fn create_pending_user_key(&self, admin: &Identity, username: &str, public_key: &str) -> Result<Document> {
        let (grant, hash, version) =
            self.binding(username, None)?.map_err(|_| anyhow!("Cannot create user key: no grant for \"{username}\""))?;
        if let Some(doc) = self.open_db(USER_DIRECTORY_DB)?.find(&doc_id(&grant))? {
            return Ok(doc);
        }
        self.create_user_key(admin, &grant, &hash, version, new_generation(public_key, clock::now()))
    }

    // ---- keeping this device up to date

    /// Whether this device has the person's key, without changing anything.
    pub fn enrollment(&self) -> Result<Enrollment> {
        match self.own_user_key()? {
            Some(own) => Ok(self.enrollment_of(&own.keys)),
            None => self.without_user_key(None),
        }
    }
    fn enrollment_of(&self, keys: &UserKeys) -> Enrollment {
        let state = match keys.has_wrap(&self.my_fingerprint()) {
            true => State::Approved,
            false => self.wait_state(),
        };
        let missing_keys = if state == State::Approved { vec![] } else { vec![DEFAULT_KEY.into()] };
        Enrollment { state, pending: keys.is_pending(), missing_keys, self_create_blocked: None }
    }
    fn wait_state(&self) -> State {
        if self.held().fetched {
            State::Waiting
        } else {
            State::Unknown
        }
    }
    fn without_user_key(&self, self_create_blocked: Option<Blocked>) -> Result<Enrollment> {
        // A first device can read the tenant with its own key alone.
        let has_all = self.managed_keys(&self.my_name()?)?.iter().any(|k| k == DEFAULT_KEY);
        let (state, missing_keys) = if has_all { (State::Approved, vec![]) } else { (self.wait_state(), vec![DEFAULT_KEY.to_string()]) };
        Ok(Enrollment { state, pending: !has_all, missing_keys, self_create_blocked })
    }

    /// Brings this device and the person's document together: makes the key for a new
    /// person, takes it from the document if another device approved this one, and keeps
    /// signatures and wraps complete. Call it after `userdirectory` was synced.
    /// `allow_create` permits a new key although nothing was synced yet; the database must
    /// be open at least.
    pub fn reconcile_user_keys(&self, allow_create: bool) -> Result<Enrollment> {
        // Two at a time could make two keys.
        let _one = self.reconciling.lock().unwrap();
        if !self.has_user_directory() {
            let missing_keys = vec![DEFAULT_KEY.into()];
            return Ok(Enrollment { state: State::Unknown, pending: true, missing_keys, self_create_blocked: None });
        }
        let state = self.reconcile(allow_create)?;
        self.publish_self_grant()?;
        if state.state == State::Approved {
            // What fails here is tried again the next time.
            _ = self.approve_own_rescue_devices();
        }
        Ok(state)
    }
    fn reconcile(&self, allow_create: bool) -> Result<Enrollment> {
        let db = self.open_db(USER_DIRECTORY_DB)?;
        let mut p = match self.own_user_key()? {
            Some(p) => p,
            None => match self.ensure_own_doc(&db, allow_create)? {
                Err(why) => return self.without_user_key(Some(why)),
                Ok(doc) => self.validated(&db, doc)?.ok_or_else(|| anyhow!("the user key document cannot be read"))?,
            },
        };
        let again = |mut p: Published| -> Result<Published> {
            db.refresh(&mut p.doc)?;
            Ok(self.own_user_key()?.or(self.validated(&db, p.doc.clone())?).unwrap_or(p))
        };
        if p.keys.is_pending() {
            self.take_over(&db, &mut p)?;
            p = again(p)?;
        }
        let published = p.keys.current().map(|(_, g)| g.public_key().to_string());
        if self.local_user_key() != published {
            self.import_user_key(&p.keys);
        }
        if let (Some(local), Some(published)) = (self.local_user_key(), published) {
            let approved = p.keys.has_wrap(&self.my_fingerprint());
            if local != published && p.keys.generations.values().all(|g| g.public_key() != local) {
                ensure!(!approved, KeyProblem::Mismatch);
                self.drop_revoked_wraps(&db, &mut p.doc)?;
                return Ok(self.enrollment_of(&p.keys));
            }
            if local == published && self.user_key_bytes()?.is_some() {
                if !approved {
                    self.write_own_wrap(&db, &mut p.doc)?;
                }
                self.wrap_for_devices(&db, &mut p.doc, true)?;
                p = again(p)?;
            }
        }
        self.drop_revoked_wraps(&db, &mut p.doc)?;
        p = again(p)?;
        self.complete_signing_key(&db, &mut p)?;
        p = again(p)?;
        self.spread_self_grant(&db, &mut p)?;
        p = again(p)?;
        Ok(self.enrollment_of(&p.keys))
    }

    /// A document without wraps came from an administrator, or from a device whose next
    /// changes are not here yet.
    fn take_over(&self, db: &Db, p: &mut Published) -> Result<()> {
        self.ensure_user_key()?;
        let Some((epoch, g)) = p.keys.current().map(|(e, g)| (e, g.clone())) else { return Ok(()) };
        if self.local_user_key().as_deref() == Some(g.public_key()) && self.user_key_bytes()?.is_some() {
            // Signed while there are no wraps, so that it counts as taking over.
            self.complete_signing_key(db, p)?;
            self.write_own_wrap(db, &mut p.doc)?;
            return self.wrap_for_devices(db, &mut p.doc, true);
        }
        // Only a device that has the private key can have signed with it. Its wrap for
        // this device will come; replacing the key would split the person in two.
        if g.signing_key().is_some_and(|k| g.is_signed_by(&p.keys.username_hash, epoch, &[k])) {
            return Ok(());
        }
        let own = self.first_generation(&p.keys.username_hash, epoch, g.created_at())?;
        self.write_generations(db, &mut p.doc, &[(epoch, own)])?;
        self.wrap_for_devices(db, &mut p.doc, false)?;
        self.write_own_wrap(db, &mut p.doc)
    }
    /// From the wrap for this device.
    fn import_user_key(&self, keys: &UserKeys) {
        let me = self.my_fingerprint();
        for (_, g) in keys.newest_first() {
            let Some(wrap) = g.wrap(&me) else { continue };
            let Some(bytes) = self.open_wrap(wrap, "wrappedKey") else { continue };
            let mut held = self.held();
            held.user_key = Some(Half { public_key: g.public_key().into(), private: Some(bytes) });
            // The key to add devices with travels along.
            if let Some(b) = self.open_wrap(wrap, "wrappedSelfGrantKey") {
                if let Ok(k) = SignKey::from_pkcs8(&b) {
                    held.self_grant = Some(Half { public_key: k.public_key, private: Some(b) });
                }
            }
            return;
        }
    }
    fn drop_revoked_wraps(&self, db: &Db, doc: &mut Document) -> Result<()> {
        let grants = self.grants(&self.my_name()?)?;
        let revoked = grants.iter().flat_map(|(_, g)| devices(g)).filter(|d| d.revoked && !d.encryption_public_key.is_empty());
        let revoked: HashSet<String> = revoked.map(|d| fingerprint(&d.encryption_public_key)).collect();
        let mut changed = vec![];
        for (epoch, mut g) in self.stored(db, doc)?.generations {
            let before = g.wraps().count();
            g.wraps_mut().retain(|k, _| !revoked.contains(k));
            if g.wraps().count() != before {
                changed.push((epoch, g));
            }
        }
        if changed.is_empty() {
            return Ok(());
        }
        self.write_generations(db, doc, &changed)
    }
    /// Gives the current generation its signing key where an older version left it out,
    /// if it will still count then.
    fn complete_signing_key(&self, db: &Db, p: &mut Published) -> Result<()> {
        let Some((epoch, g)) = p.keys.current().map(|(e, g)| (e, g.clone())) else { return Ok(()) };
        let Some(bytes) = self.generation_bytes(&p.keys, epoch)? else { return Ok(()) };
        let own = generation_signer(&bytes)?;
        if g.signing_key().is_some_and(|k| norm(k) == norm(&own.public_key)) {
            return Ok(());
        }
        let first = p.raw.is_pending() && p.keys.generations.len() == 1;
        let since = self.generation_policy(&p.keys.username_hash)?.signed_since;
        if !first && since.is_some_and(|s| clock::now() >= s) && !self.can_certify_devices()? {
            return Ok(());
        }
        let mut g = self.stored(db, &mut p.doc)?.generations.remove(&epoch).unwrap_or(g);
        self.sign_generation(&p.keys.username_hash, epoch, &mut g, &bytes, None, first)?;
        self.write_generations(db, &mut p.doc, &[(epoch, g)])
    }
    /// Whether this device holds the key that the administrator granted.
    pub fn can_certify_devices(&self) -> Result<bool> {
        let Some(granted) = self.granted_self_grant()? else { return Ok(false) };
        Ok(self.self_grant_signer()?.is_some_and(|k| norm(&k.public_key) == norm(&granted)))
    }
    /// Gives the key to add devices with to all that have the person's key.
    fn spread_self_grant(&self, db: &Db, p: &mut Published) -> Result<()> {
        let Some((epoch, g)) = p.keys.current().map(|(e, g)| (e, g.clone())) else { return Ok(()) };
        if self.generation_bytes(&p.keys, epoch)?.is_none() {
            return Ok(());
        }
        let mut key = self.self_grant_key()?;
        // Only for a person who has none: one that is merely locked must stay.
        if key.is_none() && self.held().self_grant.is_none() && g.wraps().all(|(_, w)| w["wrappedSelfGrantKey"].is_null()) {
            let pair = OpenPair::ed25519()?;
            key = Some(pair.private.clone());
            self.held().self_grant = Some(pair.into());
        }
        let Some(key) = key else { return Ok(()) };
        let own = self.user().user_encryption_public_key.clone();
        let devices = self.wrap_devices(&self.my_name()?)?.into_iter().map(|d| d.encryption_public_key);
        let mut g = self.stored(db, &mut p.doc)?.generations.remove(&epoch).unwrap_or(g);
        let mut changed = false;
        for device in devices.chain([own]) {
            let Some(w) = g.wraps_mut().get_mut(&fingerprint(&device)) else { continue };
            if w["wrappedKey"].is_string() && w["wrappedSelfGrantKey"].is_null() {
                w["wrappedSelfGrantKey"] = json!(b64(&seal_for(&device, &key)?));
                changed = true;
            }
        }
        if changed {
            self.write_generations(db, &mut p.doc, &[(epoch, g)])?;
        }
        Ok(())
    }

    // ---- what the person decides

    /// All devices of the person with what was decided about them.
    pub fn user_key_devices(&self) -> Result<Vec<DeviceRow>> {
        let Some(own) = self.own_user_key()? else { return Ok(vec![]) };
        let name = self.my_name()?;
        let mut since = None;
        for (id, _) in self.grants(&name)? {
            let at = self.open_db(crate::trust::DIRECTORY_DB)?.get(&id)?.created_at;
            since = Some(since.map_or(at, |s: i64| s.min(at)));
        }
        let mut out: Vec<DeviceRow> = vec![];
        for (d, _) in self.active_devices(&name)? {
            let print = fingerprint(&d.encryption_public_key);
            let status = match () {
                _ if own.keys.has_wrap(&print) => DeviceStatus::Approved,
                _ if own.keys.rejected.contains_key(&print) => DeviceStatus::Declined,
                _ => DeviceStatus::Pending,
            };
            out.push(DeviceRow {
                fingerprint: print,
                signing_public_key: Some(d.signing_public_key),
                encryption_public_key: Some(d.encryption_public_key),
                label: d.label,
                added_at: d.added_at.or(since),
                status,
            });
        }
        let gone = |print: &String, w: &Value, status| DeviceRow {
            fingerprint: print.clone(),
            signing_public_key: None,
            encryption_public_key: None,
            label: w["label"].as_str().map(String::from),
            added_at: w["approvedAt"].as_f64().map(|t| t as i64),
            status,
        };
        let wrapped = own.keys.newest_first().flat_map(|(_, g)| g.wraps()).map(|(k, w)| gone(k, w, DeviceStatus::Approved));
        let declined = own.keys.rejected.keys().map(|k| gone(k, &Value::Null, DeviceStatus::Declined));
        for row in wrapped.chain(declined) {
            if out.iter().all(|r| r.fingerprint != row.fingerprint) {
                out.push(row);
            }
        }
        Ok(out)
    }
    /// Devices on the grant that wait for the person.
    pub fn pending_user_key_devices(&self) -> Result<Vec<DeviceRow>> {
        Ok(self.user_key_devices()?.into_iter().filter(|r| r.status == DeviceStatus::Pending).collect())
    }
    /// Gives every generation this device can open to a device. `fingerprint` is that of
    /// its encryption key.
    pub fn approve_device(&self, device: &str) -> Result<()> {
        let own = self.own_user_key()?.ok_or_else(|| anyhow!("Cannot approve a device: no user-key document"))?;
        let mut active = self.user_devices(&self.my_name()?)?.into_iter();
        let found = active.find(|d| fingerprint(&d.encryption_public_key) == device);
        let d = found.ok_or_else(|| anyhow!("Cannot approve device \"{device}\": not an active grant device"))?;
        let mut doc = self.give_user_key(own.clone(), &d.encryption_public_key, d.label.as_deref())?;
        if own.keys.rejected.contains_key(device) {
            self.set_rejected(&mut doc, |r| _ = r.remove(device))?;
        }
        Ok(())
    }
    pub(crate) fn give_user_key(&self, own: Published, device_key: &str, label: Option<&str>) -> Result<Document> {
        let db = self.open_db(USER_DIRECTORY_DB)?;
        let (mut doc, mut gave) = (own.doc, false);
        for epoch in own.keys.generations.keys() {
            let Some(bytes) = self.generation_bytes(&own.keys, *epoch)? else { continue };
            let wrap = self.new_wrap(&bytes, device_key, label)?;
            self.add_wrap(&db, &mut doc, *epoch, &fingerprint(device_key), wrap)?;
            gave = true;
        }
        ensure!(gave, "Cannot approve a device: local User-Key is locked");
        Ok(doc)
    }
    pub fn decline_device(&self, device: &str) -> Result<()> {
        let mut own = self.own_user_key()?.ok_or_else(|| anyhow!("Cannot decline a device: no user-key document"))?;
        let by = json!({ "rejectedAt": clock::now(), "rejectedBySigningPublicKey": self.who.signing_public_pem });
        self.set_rejected(&mut own.doc, |r| _ = r.insert(device.into(), by))
    }
    pub fn undo_decline_device(&self, device: &str) -> Result<()> {
        match self.own_user_key()? {
            Some(mut own) if own.keys.rejected.contains_key(device) => self.set_rejected(&mut own.doc, |r| _ = r.remove(device)),
            _ => Ok(()),
        }
    }
    fn set_rejected(&self, doc: &mut Document, edit: impl FnOnce(&mut Map<String, Value>)) -> Result<()> {
        let db = self.open_db(USER_DIRECTORY_DB)?;
        let mut all = self.stored(&db, doc)?.rejected;
        edit(&mut all);
        db.change(doc, &[("rejectedDevices", Value::Object(all))])
    }

    /// Replaces the person's key, for example after a device was lost. The devices that
    /// had the old one get the new one, unless they were revoked. What was encrypted
    /// before stays readable with the old one. Save `private_user` afterwards.
    pub fn rotate_user_key(&self) -> Result<()> {
        let _one = self.reconciling.lock().unwrap();
        let own = self.own_user_key()?.ok_or_else(|| anyhow!("Cannot rotate: no user-key document"))?;
        let (current, old) = own.keys.current().ok_or_else(|| anyhow!("Cannot rotate: user-key document has no generations"))?;
        // Above every stored one, also those that do not count.
        let next = own.raw.generations.keys().last().copied().unwrap_or(0).max(current) + 1;
        let old_bytes = self.generation_bytes(&own.keys, current)?;
        let (pair, now) = (OpenPair::rsa()?, clock::now());
        let mut g = new_generation(&pair.public_key, now);
        let hash = own.keys.username_hash.as_str();
        let signatures = self.sign_generation(hash, next, &mut g, &pair.private, old_bytes.as_deref().map(|b| (old, b)), false)?;
        ensure!(
            signatures > 0 || self.generation_policy(hash)?.signed_since.is_none_or(|s| now < s),
            "Cannot rotate: this device can sign the new User-Key generation neither with the previous generation nor with a granted \
             device self-grant key, so it would not count."
        );
        for d in self.wrap_devices(&self.my_name()?)? {
            let print = fingerprint(&d.encryption_public_key);
            if old.wrap(&print).is_some() {
                let wrap = self.new_wrap(&pair.private, &d.encryption_public_key, d.label.as_deref())?;
                g.wraps_mut().insert(print, wrap);
            }
        }
        let db = self.open_db(USER_DIRECTORY_DB)?;
        let mut doc = own.doc.clone();
        let mut retired = self.stored(&db, &mut doc)?.generations.remove(&current).unwrap_or_else(|| old.clone());
        retired.0.insert("retiredAt".into(), json!(now));
        self.write_generations(&db, &mut doc, &[(current, retired), (next, g)])?;
        self.held().user_key = Some(pair.into());
        Ok(())
    }
    /// For starting over when nobody has the key any more. Only an administrator can.
    pub fn delete_user_key(&self, admin: &Identity, username: &str) -> Result<()> {
        let p = self.user_key_doc(username)?.ok_or_else(|| anyhow!("No published personal key document for \"{username}\"."))?;
        self.open_db(USER_DIRECTORY_DB)?.delete_as(admin, &p.doc.id)
    }

    // ---- signing for the person

    /// The generation and the signature in base64. None if this device lacks the key.
    pub fn sign_as_person(&self, message: &[u8]) -> Result<Option<(u64, String)>> {
        let Some(own) = self.own_user_key()? else { return Ok(None) };
        let Some((epoch, g)) = own.keys.current() else { return Ok(None) };
        let Some(bytes) = self.generation_bytes(&own.keys, epoch)? else { return Ok(None) };
        let key = generation_signer(&bytes)?;
        let is_it = g.signing_key().is_some_and(|k| norm(k) == norm(&key.public_key));
        Ok(is_it.then(|| (epoch, key.sign(message))))
    }
    pub fn verify_person(&self, username: &str, epoch: u64, message: &[u8], signature: &str) -> Result<bool> {
        let doc = self.user_key_doc(username)?;
        let key = doc.as_ref().and_then(|p| p.keys.generations.get(&epoch)?.signing_key());
        let (Some(key), Ok(signature)) = (key, unb64(signature)) else { return Ok(false) };
        Ok(verify_ed25519(key, message, &signature).unwrap_or(false))
    }

    /// From when on entries must be signed as a whole in this tenant, for one that was made
    /// without that. Asking again changes nothing. Returns the time and whether it is new.
    pub fn require_signed_metadata(&self, admin: &Identity) -> Result<(i64, bool)> {
        let known = self.directory()?.metadata_signature_since();
        self.require_since(admin, "requireMetadataSignatureSince", known)
    }
    /// From when on generations must be signed in this tenant. Asking again changes
    /// nothing. Returns the time and whether it is new.
    pub fn require_signed_user_keys(&self, admin: &Identity) -> Result<(i64, bool)> {
        let known = self.directory()?.generation_signature_since();
        self.require_since(admin, "requireUserKeyGenerationSignatureSince", known)
    }
    fn require_since(&self, admin: &Identity, field: &str, known: Option<i64>) -> Result<(i64, bool)> {
        if let Some(since) = known {
            return Ok((since, false));
        }
        let now = clock::now();
        let mut fields = vec![(field, json!(now))];
        if self.directory()?.rules_at(HEAD).default.is_none() {
            // A first policy must not switch access control on by the way.
            fields.push(("disableAllAccessChecksAndPolicies", json!(true)));
        }
        self.set_policy(admin, None, &fields)?;
        Ok((now, true))
    }
    /// A name hash works in place of the name.
    pub fn device_self_grant(&self, username: &str) -> Result<Option<SelfGrant>> {
        Ok(self.grants(username)?.iter().filter_map(|(_, g)| SelfGrant::read(g)).max_by_key(|s| s.granted_at))
    }
}

fn lists(list: &[Device], d: &Device) -> bool {
    list.iter().any(|o| norm(&o.signing_public_key) == norm(&d.signing_public_key))
}

/// Id of the document of a person with this grant.
pub fn doc_id(grant: &str) -> String {
    format!("userkey_{}", escape(grant))
}

fn new_generation(public_key: &str, created_at: i64) -> Generation {
    let v = json!({ "publicKey": public_key, "fingerprint": fingerprint(public_key), "createdAt": created_at, "deviceWraps": {} });
    Generation(v.as_object().cloned().unwrap_or_default())
}

/// A first or later generation for which only its own key vouches. For tests.
#[doc(hidden)]
pub fn self_signed_generation(public_key: &str, private: &[u8], hash: &str, epoch: u64) -> Result<Value> {
    let own = generation_signer(private)?;
    let mut g = new_generation(public_key, clock::now());
    g.0.insert("signingPublicKey".into(), json!(own.public_key));
    let signature = own.sign(&g.message(hash, epoch));
    g.0.insert("signatures".into(), json!([{ "signerPublicKey": own.public_key, "signature": signature }]));
    Ok(Value::Object(g.0))
}
