//! Users, their devices and groups in the directory (docs/accesscontrol.md §6.5
//! in the TypeScript repo). Every change needs an administrator's identity.
//!
//! Servers read the directory without the tenant key, so names are stored as
//! hashes, and in clear only encrypted for members of the tenant.
use crate::access::{group_name, Who};
use crate::crypto::{b64, sha256_hex, unb64, Identity};
use crate::keys::{DEFAULT_KEY, PUBLIC_INFOS_KEY};
use crate::person::SelfGrant;
use crate::trust::{norm, DIRECTORY_DB, HEAD};
use crate::user::PublicUserId;
use crate::{clock, names, now_ms, Tenant};
use anyhow::{ensure, Result};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use unicode_normalization::UnicodeNormalization;

/// One device in a grant.
#[derive(Clone, Debug, PartialEq)]
pub struct Device {
    pub signing_public_key: String,
    pub encryption_public_key: String,
    pub label: Option<String>,
    pub added_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub revoked: bool,
    /// Fields this version does not know, kept when the grant is written again.
    extra: Map<String, Value>,
}

/// Signing keys of a user's devices as a login sees them.
#[derive(Default, Debug)]
pub struct DeviceKeys {
    pub active: Vec<String>,
    /// To be erased. Such a device may still log in to learn that.
    pub wipe: Vec<String>,
    pub revoked: Vec<String>,
}

/// What to change about a user. Devices are named by their signing key.
#[derive(Clone, Copy, Debug, Default)]
pub struct UserChange<'a> {
    /// An empty label removes it.
    pub labels: &'a [(&'a str, &'a str)],
    pub revoke: &'a [&'a str],
    pub restore: &'a [&'a str],
    /// All devices to erase. None leaves it as it is.
    pub wipe: Option<&'a [&'a str]>,
    /// The key the person may add devices with; `Some(None)` ends the permission.
    pub self_grant: Option<Option<&'a str>>,
    /// Texts about the person, such as `email`. Only members can read them.
    pub details: Option<&'a [(&'a str, &'a str)]>,
}

/// All about a user in one place.
#[derive(Clone, Debug, Default)]
pub struct Profile {
    /// None if this user cannot read them. Contains the name.
    pub details: Option<BTreeMap<String, String>>,
    pub active: Vec<Device>,
    pub revoked: Vec<Device>,
    /// Signing keys of the devices that shall erase the tenant.
    pub wipe: Vec<String>,
}

/// The person behind a device.
#[derive(Clone, Debug)]
pub struct Holder {
    /// The hash of the name if this user cannot read it.
    pub username: String,
    pub device: Device,
    pub details: Option<BTreeMap<String, String>>,
    pub identity_hashes: Vec<String>,
    /// 0: a grant from before these hashes were stored.
    pub identity_hashes_version: i64,
}

const MAIL: &str = "mail_encrypted";
pub(crate) const WIPE: &str = "wipeRequestedForSigningKeys";
const KNOWN: [&str; 6] = ["signingPublicKey", "encryptionPublicKey", "label", "addedAt", "revokedAt", "revoked"];

const WELCOME: &str = "joinResponseWrapped";

impl Device {
    /// Fields this version does not know.
    pub(crate) fn more(&self) -> impl Iterator<Item = (&String, &Value)> {
        self.extra.iter()
    }
    /// For the device when it looks for its tenants on a server.
    pub fn welcome(&self) -> Option<&str> {
        self.extra.get(WELCOME)?.as_str().filter(|s| !s.is_empty())
    }
    pub fn new(signing_public_key: &str, encryption_public_key: &str, label: Option<&str>) -> Self {
        Self {
            signing_public_key: signing_public_key.into(),
            encryption_public_key: encryption_public_key.into(),
            label: label.map(str::trim).filter(|l| !l.is_empty()).map(String::from),
            added_at: None,
            revoked_at: None,
            revoked: false,
            extra: Map::new(),
        }
    }
    pub(crate) fn read(v: &Value, revoked: bool) -> Option<Self> {
        let text = |k: &str| v[k].as_str().filter(|s| !s.is_empty()).map(String::from);
        let time = |k: &str| v[k].as_f64().map(|t| t as i64);
        Some(Self {
            signing_public_key: text("signingPublicKey")?,
            encryption_public_key: text("encryptionPublicKey").unwrap_or_default(),
            label: text("label"),
            added_at: time("addedAt"),
            revoked_at: time("revokedAt").filter(|_| revoked),
            revoked,
            extra: v.as_object()?.iter().filter(|(k, _)| !KNOWN.contains(&k.as_str())).map(|(k, v)| (k.clone(), v.clone())).collect(),
        })
    }
    pub(crate) fn write(&self) -> Value {
        let mut m = self.extra.clone();
        m.insert(KNOWN[0].into(), json!(self.signing_public_key));
        m.insert(KNOWN[1].into(), json!(self.encryption_public_key));
        if let Some(l) = &self.label {
            m.insert("label".into(), json!(l));
        }
        m.insert("addedAt".into(), json!(self.added_at.unwrap_or_else(now_ms)));
        if let Some(t) = self.revoked_at {
            m.insert("revokedAt".into(), json!(t));
        }
        Value::Object(m)
    }
}

pub(crate) fn strings(v: &Value) -> Vec<String> {
    v.as_array().into_iter().flatten().filter_map(Value::as_str).filter(|s| !s.is_empty()).map(String::from).collect()
}

/// All devices of a grant, also from the older forms without pairs.
pub(crate) fn devices(grant: &Value) -> Vec<Device> {
    let mut out: Vec<Device> = vec![];
    let mut add = |d: Option<Device>| {
        if let Some(d) = d.filter(|d| out.iter().all(|o| o.signing_public_key != d.signing_public_key || o.revoked != d.revoked)) {
            out.push(d);
        }
    };
    let (active, revoked) = (&grant["userKeyPairs"], &grant["revokedUserKeyPairs"]);
    if active.is_array() || revoked.is_array() {
        active.as_array().into_iter().flatten().for_each(|v| add(Device::read(v, false)));
        revoked.as_array().into_iter().flatten().for_each(|v| add(Device::read(v, true)));
        return out;
    }
    let keys = |list: &str, one: &str| if grant[list].is_array() { strings(&grant[list]) } else { strings(&json!([grant[one]])) };
    let encryption = keys("userEncryptionPublicKeys", "userEncryptionPublicKey");
    for (i, s) in keys("userSigningPublicKeys", "userSigningPublicKey").iter().enumerate() {
        add(Device::read(&json!({ "signingPublicKey": s, "encryptionPublicKey": encryption.get(i) }), false));
    }
    out
}

/// Adds devices to a grant or replaces what it says about them.
fn merge(all: &mut Vec<Device>, more: &[Device]) {
    for d in more {
        let Some(old) = all.iter_mut().find(|o| o.signing_public_key == d.signing_public_key) else {
            all.push(d.clone());
            continue;
        };
        let mut new = d.clone();
        new.added_at = d.added_at.or(old.added_at);
        for (k, v) in &old.extra {
            new.extra.entry(k.clone()).or_insert_with(|| v.clone());
        }
        *old = new;
    }
}

/// The current form plus the older ones for older clients.
fn device_fields(all: &[Device]) -> Vec<(&'static str, Value)> {
    let of = |revoked| all.iter().filter(move |d| d.revoked == revoked);
    let list = |f: fn(&Device) -> &String| of(false).map(f).filter(|k| !k.is_empty()).cloned().collect::<Vec<_>>();
    let mut out = vec![
        ("userKeyPairs", of(false).map(Device::write).collect()),
        ("revokedUserKeyPairs", of(true).map(Device::write).collect()),
        ("userSigningPublicKeys", json!(list(|d| &d.signing_public_key))),
        ("userEncryptionPublicKeys", json!(list(|d| &d.encryption_public_key))),
    ];
    if let Some(d) = of(false).next() {
        out.push(("userSigningPublicKey", json!(d.signing_public_key)));
        out.push(("userEncryptionPublicKey", json!(d.encryption_public_key)));
    }
    out
}

/// The name and `*/O=…` for each level above it, up to `*`.
pub(crate) fn with_wildcards(name: &str) -> Vec<String> {
    let above = name.match_indices('/').map(|(i, _)| format!("*{}", &name[i..]));
    [name.to_string()].into_iter().chain(above).chain(["*".to_string()]).collect()
}

impl Tenant {
    pub(crate) fn name_hash(&self, name: &str) -> String {
        sha256_hex(format!("{}/{}", self.id(), name.nfkc().collect::<String>().to_lowercase()).as_bytes())
    }
    /// Every form under which a name may be stored, oldest first.
    pub(crate) fn name_hashes(&self, name: &str) -> Vec<String> {
        let lower = name.to_lowercase();
        let mut out = vec![sha256_hex(lower.as_bytes()), sha256_hex(format!("{}/{lower}", self.id()).as_bytes()), self.name_hash(name)];
        out.dedup();
        out
    }
    /// Hashes of the name and of `*/O=…` for each level above it. Servers match
    /// rules with wildcards against them.
    fn identity_hashes(&self, name: &str) -> Vec<String> {
        let mut out: Vec<String> = vec![];
        for h in with_wildcards(name).iter().flat_map(|v| self.name_hashes(v)) {
            if !out.contains(&h) {
                out.push(h);
            }
        }
        out
    }
    pub(crate) fn seal(&self, text: &str) -> Result<String> {
        Ok(b64(&self.encrypt(text.as_bytes(), DEFAULT_KEY)?))
    }
    pub(crate) fn unseal(&self, text: &str) -> Option<String> {
        String::from_utf8(self.decrypt(&unb64(text).ok()?, DEFAULT_KEY).ok()?).ok()
    }

    /// Current grants of a user by document id, oldest first; also those without
    /// an active device. A name hash works in place of the name.
    pub fn grants(&self, username: &str) -> Result<Vec<(String, Value)>> {
        let mut hashes = self.name_hashes(username);
        hashes.push(username.into());
        let is_his = |v: &Value| v["type"] == "grantaccess" && v["username_hash"].as_str().is_some_and(|h| hashes.iter().any(|x| x == h));
        Ok(self.directory()?.records.iter().filter(|(_, v)| v["form"] == "useroperation" && is_his(v)).cloned().collect())
    }
    /// Of everybody with a grant. The hash of a name that this user cannot read.
    pub fn usernames(&self) -> Result<Vec<String>> {
        let mut out: BTreeMap<String, String> = BTreeMap::new();
        for (_, v) in self.directory()?.records.iter().filter(|(_, v)| v["form"] == "useroperation" && v["type"] == "grantaccess") {
            let Some(hash) = v["username_hash"].as_str() else { continue };
            let name = self.details(v).and_then(|mut d| d.remove("username")).unwrap_or(hash.into());
            out.insert(names::comparison_key(&name), name);
        }
        Ok(out.into_values().collect())
    }
    /// Devices that may work in the tenant.
    pub fn user_devices(&self, username: &str) -> Result<Vec<Device>> {
        let mut out: Vec<Device> = vec![];
        for d in self.grants(username)?.iter().flat_map(|(_, v)| devices(v)).filter(|d| !d.revoked) {
            match out.iter_mut().find(|o| o.signing_public_key == d.signing_public_key) {
                Some(o) => *o = d,
                None => out.push(d),
            }
        }
        Ok(out)
    }
    /// Of all devices that may work in the tenant.
    pub fn signing_keys(&self) -> Result<Vec<String>> {
        let d = self.directory()?;
        let grants = d.records.iter().filter(|(_, v)| v["form"] == "useroperation" && v["type"] == "grantaccess");
        let mut out: Vec<String> = grants.flat_map(|(_, v)| devices(v)).filter(|d| !d.revoked).map(|d| d.signing_public_key).collect();
        let certified = d.certificates.iter().map(|c| &c.signing_public_key);
        out.extend(certified.filter(|k| d.is_certified_at(k, HEAD)).cloned());
        Ok(out)
    }
    /// The device with this signing key, however the PEM is wrapped.
    pub fn device_by_signing_key(&self, pem: &str) -> Result<Option<Device>> {
        let key = norm(pem);
        let d = self.directory()?;
        let grants = d.records.iter().filter(|(_, v)| v["form"] == "useroperation" && v["type"] == "grantaccess");
        if let Some(found) = grants.flat_map(|(_, v)| devices(v)).find(|d| !d.revoked && norm(&d.signing_public_key) == key) {
            return Ok(Some(found));
        }
        let Some(hash) = d.user_hash_at(pem, HEAD).filter(|_| d.is_certified_at(pem, HEAD)) else { return Ok(None) };
        Ok(self.certified_devices(hash)?.into_iter().find(|d| norm(&d.signing_public_key) == key))
    }

    /// Lets a device work in the tenant. A user with other devices gets one more.
    pub fn register_user(&self, admin: &Identity, user: &PublicUserId, label: Option<&str>) -> Result<()> {
        self.register_user_with(admin, user, label, None)
    }
    /// The same with the document keys the user shall get; without a choice a new user
    /// gets the tenant's. Needs the published key of the user, see `person.rs`.
    pub fn register_user_with(&self, admin: &Identity, user: &PublicUserId, label: Option<&str>, keys: Option<&[&str]>) -> Result<()> {
        let device = Device::new(&user.user_signing_public_key, &user.user_encryption_public_key, label);
        let db = self.open_db(DIRECTORY_DB)?;
        let grants = self.grants(&user.username)?;
        let active = grants.iter().rev().find(|(_, v)| devices(v).iter().any(|d| !d.revoked));
        if let Some((_, grant)) = active {
            let known = devices(grant)
                .into_iter()
                .filter(|d| !d.revoked)
                .any(|d| d.signing_public_key == device.signing_public_key && d.encryption_public_key == device.encryption_public_key);
            if known {
                return Ok(());
            }
            self.edit_grants(admin, &user.username, |all| {
                // Registering a revoked device again makes it active.
                all.retain(|d| d.signing_public_key != device.signing_public_key);
                all.push(device.clone());
            })?;
            // The other devices give the person's key to the new one.
            return self.share_keys_with(admin, &user.username, keys.unwrap_or_default());
        }
        let mut fields = vec![
            ("form", json!("useroperation")),
            ("type", json!("grantaccess")),
            ("username_hash", json!(self.name_hash(&user.username))),
            ("username_hash_v", json!(3)),
            ("user_details_encrypted", json!(self.seal(&json!({ "username": user.username }).to_string())?)),
            ("user_details_encrypted_key", json!(DEFAULT_KEY)),
            ("identity_hashes", json!(self.identity_hashes(&user.username))),
            ("identity_hashes_v", json!(1)),
        ];
        fields.extend(device_fields(&[device]));
        db.create_as(admin, None, PUBLIC_INFOS_KEY, &fields)?;
        self.share_keys_with(admin, &user.username, keys.unwrap_or(&[DEFAULT_KEY]))
    }

    /// Several devices, each with its label.
    pub fn register_users(&self, admin: &Identity, users: &[(PublicUserId, Option<&str>)]) -> Result<()> {
        users.iter().try_for_each(|(user, label)| self.register_user(admin, user, *label))
    }

    /// Several changes to a user and their devices at once.
    pub fn update_user(&self, admin: &Identity, username: &str, c: &UserChange) -> Result<()> {
        let grants = self.grants(username)?;
        ensure!(!grants.is_empty(), "No active grant found for user \"{username}\"");
        let (now, has) = (clock::now(), |list: &[&str], d: &Device| list.contains(&d.signing_public_key.as_str()));
        let db = self.open_db(DIRECTORY_DB)?;
        let directory = self.directory()?;
        for (id, grant) in grants {
            let mut all = devices(&grant);
            let certified: Vec<_> = directory.certificates.iter().filter(|c| c.is_from(&grant)).collect();
            let is_certified = |k: &str| certified.iter().any(|c| c.signing_public_key == k);
            // Lifting a revocation does not put a device on the grant.
            all.retain(|d| !(d.revoked && has(c.restore, d) && is_certified(&d.signing_public_key)));
            for d in &mut all {
                if let Some((_, label)) = c.labels.iter().find(|(k, _)| *k == d.signing_public_key) {
                    d.label = Some(label.trim().to_string()).filter(|l| !l.is_empty());
                }
                if has(c.restore, d) {
                    (d.revoked, d.revoked_at) = (false, None);
                } else if has(c.revoke, d) && !d.revoked {
                    (d.revoked, d.revoked_at) = (true, Some(now));
                }
            }
            for cert in &certified {
                let key = cert.signing_public_key.as_str();
                if c.revoke.contains(&key) && all.iter().all(|d| d.signing_public_key != key) {
                    let mut d = Device::new(key, &cert.encryption_public_key, cert.label.as_deref());
                    (d.revoked, d.revoked_at) = (true, Some(now));
                    all.push(d);
                }
            }
            let mut fields = device_fields(&all);
            fields.extend([("identity_hashes", json!(self.identity_hashes(username))), ("identity_hashes_v", json!(1))]);
            let mut wipe = c.wipe.map_or_else(|| strings(&grant[WIPE]), |w| w.iter().map(|k| k.to_string()).collect());
            wipe.retain(|k| (all.iter().any(|d| d.signing_public_key == *k) || is_certified(k)) && !c.restore.contains(&k.as_str()));
            wipe.sort();
            wipe.dedup();
            fields.push((WIPE, json!(wipe)));
            if let Some(d) = c.details {
                let more = d.iter().filter(|(k, v)| *k != "username" && !v.trim().is_empty()).map(|(k, v)| (*k, *v));
                let all: BTreeMap<&str, &str> = more.chain([("username", username)]).collect();
                fields.push(("user_details_encrypted", json!(self.seal(&json!(all).to_string())?)));
                fields.push(("user_details_encrypted_key", json!(DEFAULT_KEY)));
            }
            let old = SelfGrant::read(&grant);
            let entry = |s: &SelfGrant| json!({ "signingPublicKey": s.signing_public_key, "grantedAt": s.granted_at });
            match c.self_grant {
                Some(Some(key)) => {
                    ensure!(!key.trim().is_empty(), "deviceSelfGrant must be a PEM public key or null");
                    if old.is_none_or(|o| o.revoked_at.is_some() || norm(&o.signing_public_key) != norm(key)) {
                        fields.push(("deviceSelfGrant", json!({ "signingPublicKey": key.trim(), "grantedAt": now })));
                    }
                }
                Some(None) => {
                    if let Some(old) = old.filter(|o| o.revoked_at.is_none()) {
                        let mut v = entry(&old);
                        v["revokedAt"] = json!(now);
                        fields.push(("deviceSelfGrant", v));
                    }
                }
                None => {}
            }
            db.change_as(admin, &mut db.get(&id)?, &fields)?;
        }
        Ok(())
    }
    /// Permits a person to add devices with this key, or no longer.
    pub fn set_device_self_grant(&self, admin: &Identity, username: &str, key: Option<&str>) -> Result<()> {
        self.update_user(admin, username, &UserChange { self_grant: Some(key), ..Default::default() })
    }

    /// Adds devices to a user, or replaces what is known about them.
    pub fn add_devices(&self, admin: &Identity, username: &str, more: &[Device]) -> Result<()> {
        self.edit_grants(admin, username, |all| merge(all, more))
    }
    pub fn profile(&self, username: &str) -> Result<Profile> {
        let mut out = Profile::default();
        for (_, g) in self.grants(username)? {
            for d in devices(&g) {
                let known = |list: &[Device]| list.iter().any(|o| o.signing_public_key == d.signing_public_key);
                if d.revoked && known(&out.active) {
                    continue;
                }
                out.revoked.retain(|o| o.signing_public_key != d.signing_public_key);
                out.active.retain(|o| o.signing_public_key != d.signing_public_key);
                if d.revoked { &mut out.revoked } else { &mut out.active }.push(d);
            }
            out.wipe.extend(strings(&g[WIPE]));
            out.details = self.details(&g).or(out.details);
        }
        Ok(out)
    }
    fn details(&self, grant: &Value) -> Option<BTreeMap<String, String>> {
        let all: Value = serde_json::from_str(&self.unseal(grant["user_details_encrypted"].as_str()?)?).ok()?;
        let texts =
            all.as_object()?.iter().filter_map(|(k, v)| Some((k.clone(), v.as_str().filter(|v| !v.trim().is_empty())?.to_string())));
        Some(texts.collect::<BTreeMap<_, _>>()).filter(|t| !t.is_empty())
    }
    /// Who a device belongs to, however the PEM is wrapped.
    pub fn holder(&self, signing_key: &str) -> Result<Option<Holder>> {
        let Some(device) = self.device_by_signing_key(signing_key)? else { return Ok(None) };
        let (d, key) = (self.directory()?, norm(signing_key));
        let lists = |v: &Value| devices(v).iter().any(|d| !d.revoked && norm(&d.signing_public_key) == key);
        let of_person = |v: &Value| v["username_hash"].as_str().is_some_and(|h| d.user_hash_at(signing_key, HEAD) == Some(h));
        let mut grants = d.records.iter().rev().map(|(_, v)| v).filter(|v| v["type"] == "grantaccess");
        let Some(g) = grants.clone().find(|v| lists(v)).or_else(|| grants.find(|v| of_person(v))) else { return Ok(None) };
        let details = self.details(g);
        let hash = g["username_hash"].as_str().unwrap_or_default();
        let (identity_hashes, identity_hashes_version) = match g["identity_hashes"].is_array() {
            true => (strings(&g["identity_hashes"]), g["identity_hashes_v"].as_f64().unwrap_or_default() as i64),
            false => (vec![hash.to_string()], 0),
        };
        let username = details.as_ref().and_then(|d| d.get("username")).map_or(hash, String::as_str).to_string();
        Ok(Some(Holder { username, device, details, identity_hashes, identity_hashes_version }))
    }

    /// Takes devices away from a user: those with the given signing keys, or all.
    /// What they wrote before still counts.
    pub fn revoke_user(&self, admin: &Identity, username: &str, signing_keys: Option<&[&str]>) -> Result<()> {
        if self.grants(username)?.is_empty() {
            return Ok(());
        }
        let now = now_ms();
        self.edit_grants(admin, username, |all| {
            for d in all.iter_mut().filter(|d| !d.revoked && signing_keys.is_none_or(|k| k.contains(&d.signing_public_key.as_str()))) {
                (d.revoked, d.revoked_at) = (true, Some(now));
            }
        })
    }

    /// Asks devices to erase the tenant when they connect next. Independent of
    /// revoking them.
    pub fn request_wipe(&self, admin: &Identity, username: &str, signing_keys: &[&str]) -> Result<()> {
        self.edit_wipe(admin, username, |k| k.extend(signing_keys.iter().map(|s| s.to_string())))
    }
    pub fn cancel_wipe(&self, admin: &Identity, username: &str, signing_keys: &[&str]) -> Result<()> {
        self.edit_wipe(admin, username, |k| k.retain(|k| !signing_keys.contains(&k.as_str())))
    }
    fn edit_wipe(&self, admin: &Identity, username: &str, edit: impl Fn(&mut Vec<String>)) -> Result<()> {
        let grants = self.grants(username)?;
        ensure!(!grants.is_empty(), "No active grant found for user \"{username}\"");
        let db = self.open_db(DIRECTORY_DB)?;
        for (id, grant) in grants {
            let mut keys = strings(&grant[WIPE]);
            edit(&mut keys);
            keys.sort();
            keys.dedup();
            db.change_as(admin, &mut db.get(&id)?, &[(WIPE, json!(keys))])?;
        }
        Ok(())
    }
    pub fn device_keys(&self, username: &str) -> Result<DeviceKeys> {
        let mut out = DeviceKeys::default();
        for (_, g) in self.grants(username)? {
            for d in devices(&g) {
                if d.revoked { &mut out.revoked } else { &mut out.active }.push(d.signing_public_key);
            }
            out.wipe.extend(strings(&g[WIPE]));
        }
        let mut active: Vec<String> = out.active.iter().map(|k| norm(k)).collect();
        for d in self.certified_devices(username)? {
            if !active.contains(&norm(&d.signing_public_key)) {
                active.push(norm(&d.signing_public_key));
                out.active.push(d.signing_public_key);
            }
        }
        out.revoked.retain(|k| !active.contains(&norm(k)));
        Ok(out)
    }
    /// The user a device belongs to: the name, or its hash for a server, which
    /// cannot read names. `grants` takes both.
    pub fn user_of_device(&self, signing_key: &str) -> Result<Option<String>> {
        let (d, key) = (self.directory()?, norm(signing_key));
        let grants = || d.records.iter().rev().filter(|(_, v)| v["type"] == "grantaccess");
        let listed = grants().find(|(_, v)| devices(v).iter().any(|d| !d.revoked && norm(&d.signing_public_key) == key));
        // Also after an administrator revoked a device the person had added: it may have
        // to be told to erase itself.
        let certified = || {
            let mut mine = d.certificates.iter().filter(|c| norm(&c.signing_public_key) == key);
            mine.find_map(|c| grants().find(|(_, v)| c.is_from(v)))
        };
        let Some((_, g)) = listed.or_else(certified) else { return Ok(None) };
        let open = |s: &str| serde_json::from_str::<Value>(&self.unseal(s)?).ok();
        let details = g["user_details_encrypted"].as_str().and_then(open);
        let name = details.as_ref().and_then(|d| d["username"].as_str()).or(g["username_hash"].as_str());
        Ok(name.map(String::from))
    }

    fn edit_grants(&self, admin: &Identity, username: &str, edit: impl Fn(&mut Vec<Device>)) -> Result<()> {
        let grants = self.grants(username)?;
        ensure!(!grants.is_empty(), "No active grant found for user \"{username}\"");
        let db = self.open_db(DIRECTORY_DB)?;
        for (id, grant) in grants {
            let mut all = devices(&grant);
            edit(&mut all);
            db.change_as(admin, &mut db.get(&id)?, &device_fields(&all))?;
        }
        Ok(())
    }

    /// What the device learns when it finds the tenant on a server, encrypted for it.
    pub(crate) fn attach_welcome(&self, admin: &Identity, username: &str, signing_key: &str, sealed: &str) -> Result<()> {
        self.edit_grants(admin, username, |all| {
            for d in all.iter_mut().filter(|d| norm(&d.signing_public_key) == norm(signing_key)) {
                d.extra.insert(WELCOME.into(), json!(sealed));
            }
        })
    }

    /// The documents of a group, oldest first. Devices that created it while offline
    /// made one each; all of them count.
    pub(crate) fn group(&self, name: &str) -> Result<Vec<(String, Value)>> {
        let name = group_name(name);
        let is_it =
            |v: &Value| v["form"] == "group" && v["type"] == "group" && v["groupName"].as_str().is_some_and(|n| group_name(n) == name);
        Ok(self.directory()?.records.iter().filter(|(_, v)| is_it(v)).cloned().collect())
    }
    pub fn groups(&self) -> Result<Vec<String>> {
        let d = self.directory()?;
        let mut out: Vec<String> =
            d.records.iter().filter(|(_, v)| v["form"] == "group").filter_map(|(_, v)| v["groupName"].as_str()).map(group_name).collect();
        out.sort();
        out.dedup();
        Ok(out)
    }
    /// Members whose names this user can read.
    pub fn group_members(&self, group: &str) -> Result<Vec<String>> {
        let mut out: Vec<String> = vec![];
        for (_, g) in self.group(group)? {
            for name in strings(&g["members_encrypted"]).iter().filter_map(|s| self.unseal(s)).map(|n| n.trim().to_string()) {
                if !name.is_empty() && !out.contains(&name) {
                    out.push(name);
                }
            }
        }
        Ok(out)
    }
    /// The names under which rules can mean a person: their own, those with a wildcard
    /// and their groups, also those that have one of their groups as a member.
    pub fn names_of(&self, username: &str) -> Result<Vec<String>> {
        let mut who = Who { usernames: with_wildcards(username), ..Default::default() };
        who.hashes.extend(who.usernames.iter().flat_map(|v| self.name_hashes(v)));
        self.add_groups(&mut who, HEAD)?;
        Ok(who.usernames.into_iter().chain(who.groups).collect())
    }
    /// Creates the group if it is new.
    pub fn add_to_group(&self, admin: &Identity, group: &str, usernames: &[&str]) -> Result<()> {
        let mut old = self.group(group)?;
        let known: Vec<String> = old.iter().flat_map(|(_, g)| strings(&g["members_hashes"])).collect();
        let last = old.pop();
        let (mut hashes, mut sealed) =
            last.as_ref().map_or_else(Default::default, |(_, g)| (strings(&g["members_hashes"]), strings(&g["members_encrypted"])));
        for u in usernames {
            if !self.name_hashes(u).iter().any(|h| known.contains(h) || hashes.contains(h)) {
                hashes.push(self.name_hash(u));
                sealed.push(self.seal(u)?);
            }
        }
        self.write_group(admin, group, last.map(|(id, _)| id), hashes, sealed)
    }
    pub fn remove_from_group(&self, admin: &Identity, group: &str, usernames: &[&str]) -> Result<()> {
        let gone: Vec<String> = usernames.iter().flat_map(|u| self.name_hashes(u)).collect();
        for (id, g) in self.group(group)? {
            // Hash and name of a member have the same position.
            let members = strings(&g["members_hashes"]);
            if members.iter().any(|h| gone.contains(h)) {
                let left = members.into_iter().zip(strings(&g["members_encrypted"])).filter(|(h, _)| !gone.contains(h));
                let (hashes, sealed) = left.unzip();
                self.write_group(admin, group, Some(id), hashes, sealed)?;
            }
        }
        Ok(())
    }
    /// All of its documents. Rules that name the group stay.
    pub fn delete_group(&self, admin: &Identity, group: &str) -> Result<()> {
        let db = self.open_db(DIRECTORY_DB)?;
        self.group(group)?.iter().try_for_each(|(id, _)| db.delete_as(admin, id))
    }
    /// Where mail for all members goes. It is encrypted for the tenant.
    pub fn group_mail(&self, group: &str) -> Result<Option<String>> {
        Ok(self.group(group)?.iter().rev().find_map(|(_, g)| self.unseal(g[MAIL].as_str()?)))
    }
    /// All groups that have one, with it.
    pub fn group_mails(&self) -> Result<Vec<(String, String)>> {
        let mut out = vec![];
        for g in self.groups()? {
            out.extend(self.group_mail(&g)?.map(|mail| (g, mail)));
        }
        Ok(out)
    }
    /// None removes it.
    pub fn set_group_mail(&self, admin: &Identity, group: &str, address: Option<&str>) -> Result<()> {
        let mail = address.unwrap_or_default().trim().to_lowercase();
        ensure!(mail.is_empty() || is_mail_address(&mail), "\"{}\" is not a mail address", address.unwrap_or_default());
        let all = self.group(group)?;
        ensure!(!all.is_empty(), "Group \"{}\" does not exist", group_name(group));
        let db = self.open_db(DIRECTORY_DB)?;
        // The last one gets it. An older document must not bring back what was removed.
        for (i, (id, g)) in all.iter().enumerate() {
            let mut doc = db.get(id)?;
            if i + 1 == all.len() && !mail.is_empty() {
                db.change_as(admin, &mut doc, &[(MAIL, json!(self.seal(&mail)?))])?;
            } else if !g[MAIL].is_null() {
                db.edit_as(admin, &mut doc, &[], &[MAIL])?;
            }
        }
        Ok(())
    }
    fn write_group(&self, admin: &Identity, group: &str, old: Option<String>, hashes: Vec<String>, sealed: Vec<String>) -> Result<()> {
        let fields = [
            ("form", json!("group")),
            ("type", json!("group")),
            ("groupName", json!(group_name(group))),
            ("members_hashes", json!(hashes)),
            ("members_encrypted", json!(sealed)),
        ];
        let db = self.open_db(DIRECTORY_DB)?;
        match old {
            Some(id) => db.change_as(admin, &mut db.get(&id)?, &fields),
            None => db.create_as(admin, None, PUBLIC_INFOS_KEY, &fields).map(|_| ()),
        }
    }
}

fn is_mail_address(s: &str) -> bool {
    let Some((name, host)) = s.split_once('@') else { return false };
    let dot = host.char_indices().any(|(i, c)| c == '.' && i > 0 && i + 1 < host.len());
    !name.is_empty() && dot && !host.contains('@') && !s.contains(char::is_whitespace)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(all: &[Device]) -> Value {
        Value::Object(device_fields(all).into_iter().map(|(k, v)| (k.to_string(), v)).collect())
    }
    fn device(n: &str, label: Option<&str>) -> Device {
        Device::new(&format!("sign{n}"), &format!("enc{n}"), label)
    }
    fn revoked(mut d: Device, at: i64) -> Device {
        (d.revoked, d.revoked_at) = (true, Some(at));
        d
    }
    /// Signing key, key for encryption and whether it was taken away.
    fn brief(v: &Value) -> Vec<(String, String, bool)> {
        devices(v).into_iter().map(|d| (d.signing_public_key, d.encryption_public_key, d.revoked)).collect()
    }
    fn on(n: &str, revoked: bool) -> (String, String, bool) {
        (format!("sign{n}"), format!("enc{n}"), revoked)
    }

    // ts: AccessControlSchema › reads the array form when present
    // ts: AccessControlSchema › falls back to the legacy scalar form
    // ts: AccessControlSchema › prefers the array form over the scalar form
    // ts: AccessControlSchema › returns empty when all keys are removed (fully revoked)
    // ts: AccessControlSchema › does not resurrect access from a stale scalar after revocation
    // ts: AccessControlSchema › extracts wipe-requested signing keys
    // ts: AccessControlSchema › reads paired keys and labels from userKeyPairs
    // ts: AccessControlSchema › treats userKeyPairs as authoritative over legacy fields, even when empty
    // ts: AccessControlSchema › reconstructs pairs from legacy parallel arrays by index
    // ts: AccessControlSchema › treats userKeyPairs as authoritative for active keys even when only revokedUserKeyPairs has entries
    #[test]
    fn devices_of_all_forms() {
        let old = json!({ "userSigningPublicKeys": ["sign1", "sign2"], "userEncryptionPublicKeys": ["enc1", "enc2"], "userSigningPublicKey": "x" });
        assert_eq!(brief(&old), [on("1", false), on("2", false)]);
        let shorter = json!({ "userSigningPublicKeys": ["sign1", "sign2"], "userEncryptionPublicKeys": ["enc1"] });
        assert_eq!(brief(&shorter), [on("1", false), ("sign2".into(), String::new(), false)]);
        assert_eq!(brief(&json!({ "userSigningPublicKey": "sign1", "userEncryptionPublicKey": "enc1" })), [on("1", false)]);
        assert_eq!(brief(&json!({})), []);
        let mut gone = json!({ "userSigningPublicKeys": [], "userSigningPublicKey": "x", "userEncryptionPublicKeys": [], "userEncryptionPublicKey": "y" });
        assert_eq!(brief(&gone), []);
        gone["userSigningPublicKeys"] = json!(["stale"]);
        gone["userKeyPairs"] = json!([]);
        assert_eq!(brief(&gone), []);
        gone["revokedUserKeyPairs"] = json!([{ "signingPublicKey": "sign1", "encryptionPublicKey": "enc1", "revokedAt": 5 }]);
        assert_eq!(brief(&gone), [on("1", true)]);
        assert_eq!(devices(&gone)[0].revoked_at, Some(5));

        let pairs = json!({ "userKeyPairs": [
            { "signingPublicKey": "sign1", "encryptionPublicKey": "enc1", "label": "Phone" },
            { "signingPublicKey": "sign2", "encryptionPublicKey": "enc2" },
        ] });
        assert_eq!(brief(&pairs), [on("1", false), on("2", false)]);
        assert_eq!(devices(&pairs).iter().map(|d| d.label.as_deref()).collect::<Vec<_>>(), [Some("Phone"), None]);
        assert_eq!(strings(&json!(["k1", "k2"])), ["k1", "k2"]);
        assert!(strings(&json!({})[WIPE]).is_empty());
    }

    // ts: AccessControlSchema › applyKeyPairFields mirrors all three representations
    // ts: AccessControlSchema › applyKeyPairFields writes empty arrays for a fully-revoked grant
    // ts: AccessControlSchema › round-trips addedAt on active and revoked key pairs
    // ts: AccessControlSchema › applyKeyPairFields partitions pairs into userKeyPairs (active) and revokedUserKeyPairs
    // ts: AccessControlSchema › round-trips active and revoked pairs through the extractors
    #[test]
    fn devices_as_they_are_stored() {
        let mut all = [device("1", Some("Phone")), device("2", None), revoked(device("3", Some("Old laptop")), 333)];
        for (d, at) in all.iter_mut().zip([111, 112, 222]) {
            d.added_at = Some(at);
        }
        let v = fields(&all);
        let of =
            |n: &str, at: i64| json!({ "signingPublicKey": format!("sign{n}"), "encryptionPublicKey": format!("enc{n}"), "addedAt": at });
        let (mut one, mut three) = (of("1", 111), of("3", 222));
        one["label"] = json!("Phone");
        three["label"] = json!("Old laptop");
        three["revokedAt"] = json!(333);
        assert_eq!(v["userKeyPairs"], json!([one, of("2", 112)]));
        assert_eq!(v["revokedUserKeyPairs"], json!([three]));
        // For older clients only what is active.
        assert_eq!(v["userSigningPublicKeys"], json!(["sign1", "sign2"]));
        assert_eq!(v["userEncryptionPublicKeys"], json!(["enc1", "enc2"]));
        assert_eq!((&v["userSigningPublicKey"], &v["userEncryptionPublicKey"]), (&json!("sign1"), &json!("enc1")));
        assert_eq!(devices(&v), all);

        assert!(fields(&[device("1", None)])["userKeyPairs"][0]["addedAt"].is_number());
        let none = fields(&[]);
        assert_eq!((&none["userKeyPairs"], &none["userSigningPublicKeys"], brief(&none).len()), (&json!([]), &json!([]), 0));
    }

    // ts: AccessControlSchema › mergeKeyPairs updates an existing pair by signing key
    // ts: AccessControlSchema › mergeKeyPairs keeps an existing addedAt when the update omits it
    // ts: AccessControlSchema › round-trips joinResponseWrapped on active pairs and preserves it on merge
    #[test]
    fn devices_added_again() {
        let mut first = device("1", None);
        first.added_at = Some(42);
        first.extra.insert(WELCOME.into(), json!("wrapped-blob"));
        let mut all = devices(&fields(&[first]));
        assert_eq!(all[0].welcome(), Some("wrapped-blob"));
        merge(&mut all, &[device("1", Some("Phone")), device("2", None)]);
        assert_eq!(all.iter().map(|d| d.signing_public_key.as_str()).collect::<Vec<_>>(), ["sign1", "sign2"]);
        let d = &all[0];
        assert_eq!((d.label.as_deref(), d.added_at, d.welcome()), (Some("Phone"), Some(42), Some("wrapped-blob")));
    }
}
