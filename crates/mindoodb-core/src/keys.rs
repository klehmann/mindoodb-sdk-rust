//! A user's document keys of all tenants, saved encrypted with a key that is
//! derived from the password (reference: `keys/KeyBag.ts`, same file format).
use crate::crypto::{
    aes_open, aes_seal, b64, derive_key, lock_key, random, unb64, unlock_key, EncryptedPrivateKey, KeyRing, PBKDF2_ITERATIONS,
};
use crate::now_ms;
use anyhow::{bail, ensure, Result};
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;

pub const DEFAULT_KEY: &str = "default";
pub const PUBLIC_INFOS_KEY: &str = "$publicinfos";
/// Keys of single guest shares.
pub const GUEST_SHARE_PREFIX: &str = "gshare_";
const PURPOSE: &str = "key-bag-encryption";

/// Encrypts a key bag. Deriving it is slow on purpose, so it is kept instead of
/// the password.
#[derive(Clone)]
pub struct WrappingKey([u8; 32]);
impl WrappingKey {
    pub(crate) fn of(key: [u8; 32]) -> Self {
        Self(key)
    }
    /// `user_key` is the user's encryption key; its salt goes in.
    pub fn derive(user_key: &EncryptedPrivateKey, password: &str) -> Result<Self> {
        let salt = [unb64(&user_key.salt)?, PURPOSE.into()].concat();
        Ok(Self(derive_key(&format!("{password}:{PURPOSE}"), &salt, PBKDF2_ITERATIONS)))
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Version {
    pub key: Vec<u8>,
    pub created_at: Option<i64>,
    /// When it came into this bag; unknown for old bags.
    pub added_at: Option<i64>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Saved {
    key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    created_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    added_at: Option<i64>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct KeyDetail {
    pub scoped_id: String,
    pub created_at: Option<i64>,
    pub added_at: Option<i64>,
    pub bits: usize,
    /// 0 is the newest.
    pub version: usize,
}

/// One change of the bag since it was opened.
#[derive(Clone, Debug, PartialEq)]
pub struct Change {
    pub seq: u64,
    pub tenant: String,
    pub key_id: String,
    pub added: bool,
    pub versions_left: usize,
}

#[derive(Clone)]
pub struct KeyBag {
    wrapping: WrappingKey,
    /// `doc:<tenant>:<key id>` with its versions, both in the order they came.
    keys: Vec<(String, Vec<Version>)>,
    changes: Vec<Change>,
}

fn scoped(tenant: &str, id: &str) -> String {
    format!("doc:{tenant}:{id}")
}
/// Salt for a single exported key: the export opens only as the same key.
fn export_salt(tenant: &str, id: &str) -> String {
    format!("doc:v2:{tenant}:{id}")
}

impl KeyBag {
    pub fn new(wrapping: WrappingKey) -> Self {
        Self { wrapping, keys: vec![], changes: vec![] }
    }

    fn slot(&self, scoped_id: &str) -> Option<usize> {
        self.keys.iter().position(|(k, _)| k == scoped_id)
    }
    fn record(&mut self, tenant: &str, key_id: &str, added: bool, versions_left: usize) {
        let seq = self.cursor() + 1;
        self.changes.push(Change { seq, tenant: tenant.into(), key_id: key_id.into(), added, versions_left });
    }
    /// Position of the last change; 0 at the start.
    pub fn cursor(&self) -> u64 {
        self.changes.last().map_or(0, |c| c.seq)
    }
    pub fn changes_since(&self, cursor: u64) -> &[Change] {
        &self.changes[self.changes.partition_point(|c| c.seq <= cursor)..]
    }

    /// Newest first; versions without a time last, in the order they came.
    pub fn versions(&self, tenant: &str, id: &str) -> Vec<&Version> {
        let mut v: Vec<&Version> = self.slot(&scoped(tenant, id)).map(|i| self.keys[i].1.iter().collect()).unwrap_or_default();
        v.sort_by_key(|k| Reverse(k.created_at.unwrap_or(0)));
        v
    }
    pub fn get(&self, tenant: &str, id: &str) -> Option<&[u8]> {
        self.versions(tenant, id).first().map(|v| v.key.as_slice())
    }

    /// Adds a version. A key that is there already changes nothing.
    pub fn set(&mut self, tenant: &str, id: &str, key: Vec<u8>, created_at: Option<i64>) -> Result<()> {
        self.set_added(tenant, id, Version { key, created_at, added_at: Some(now_ms()) })
    }
    /// For copies from another bag, which keep the date.
    pub fn set_added(&mut self, tenant: &str, id: &str, version: Version) -> Result<()> {
        ensure!(!id.is_empty(), "a key needs an id");
        let name = scoped(tenant, id);
        let i = self.slot(&name).unwrap_or_else(|| {
            self.keys.push((name, vec![]));
            self.keys.len() - 1
        });
        let list = &mut self.keys[i].1;
        if list.iter().all(|v| v.key != version.key) {
            list.push(version);
            let n = list.len();
            self.record(tenant, id, true, n);
        }
        Ok(())
    }
    pub fn create(&mut self, tenant: &str, id: &str, created_at: Option<i64>) -> Result<()> {
        self.set(tenant, id, random::<32>().to_vec(), created_at)
    }

    pub fn delete(&mut self, tenant: &str, id: &str) {
        if let Some(i) = self.slot(&scoped(tenant, id)) {
            self.keys.remove(i);
            self.record(tenant, id, false, 0);
        }
    }
    /// `version` counts from the newest.
    pub fn delete_version(&mut self, tenant: &str, id: &str, version: usize) {
        let Some(key) = self.versions(tenant, id).get(version).map(|v| v.key.clone()) else { return };
        let i = self.slot(&scoped(tenant, id)).expect("versions come from it");
        self.keys[i].1.retain(|v| v.key != key);
        let left = self.keys[i].1.len();
        if left == 0 {
            self.keys.remove(i);
        }
        self.record(tenant, id, false, left);
    }
    pub fn delete_tenant(&mut self, tenant: &str) {
        for id in self.key_ids(tenant) {
            self.delete(tenant, &id);
        }
    }

    pub fn key_ids(&self, tenant: &str) -> Vec<String> {
        let prefix = scoped(tenant, "");
        self.keys.iter().filter_map(|(k, _)| k.strip_prefix(&prefix)).map(String::from).collect()
    }
    pub fn scoped_ids(&self) -> Vec<&str> {
        self.keys.iter().map(|(k, _)| k.as_str()).collect()
    }
    pub fn details(&self) -> Vec<KeyDetail> {
        let mut out = vec![];
        for (scoped_id, list) in &self.keys {
            let mut list: Vec<&Version> = list.iter().collect();
            list.sort_by_key(|k| Reverse(k.created_at.unwrap_or(0)));
            out.extend(list.iter().enumerate().map(|(version, v)| KeyDetail {
                scoped_id: scoped_id.clone(),
                created_at: v.created_at,
                added_at: v.added_at,
                bits: v.key.len() * 8,
                version,
            }));
        }
        out
    }
    /// Which keys of a tenant are there. Caches compare it to see whether they may
    /// have missed documents; guest shares do not matter for that.
    pub fn fingerprint(&self, tenant: &str) -> String {
        let shares = scoped(tenant, GUEST_SHARE_PREFIX);
        let mut ids: Vec<&str> = self.scoped_ids();
        ids.retain(|k| k.starts_with(&scoped(tenant, "")) && !k.starts_with(&shares));
        ids.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
        format!("v1:{}", ids.join("|"))
    }
    /// The keys of one tenant for reading and writing its documents.
    pub fn ring(&self, tenant: &str) -> KeyRing {
        let mut ring = KeyRing::default();
        for id in self.key_ids(tenant) {
            // `add` puts the last one first.
            for v in self.versions(tenant, &id).iter().rev() {
                ring.add(&id, v.key.clone());
            }
        }
        ring
    }

    /// One version, encrypted with a password for handing it over.
    pub fn export(&self, tenant: &str, id: &str, version: usize, password: &str) -> Result<Option<EncryptedPrivateKey>> {
        let versions = self.versions(tenant, id);
        let Some(v) = versions.get(version) else { return Ok(None) };
        let mut out = lock_key(&v.key, password, &export_salt(tenant, id))?;
        out.created_at = v.created_at;
        Ok(Some(out))
    }
    pub fn import(&mut self, tenant: &str, id: &str, key: &EncryptedPrivateKey, password: &str) -> Result<()> {
        let plain = unlock_key(key, password, &export_salt(tenant, id))?;
        self.set(tenant, id, plain, key.created_at)
    }

    /// From now on it is saved for another password.
    pub fn set_wrapping(&mut self, wrapping: WrappingKey) {
        self.wrapping = wrapping;
    }
    /// `IV(12) || tag(16) || ciphertext` of the JSON.
    pub fn save(&self) -> Result<Vec<u8>> {
        let saved = |v: &Version| Saved { key: b64(&v.key), created_at: v.created_at, added_at: v.added_at };
        let list: Vec<(&str, Vec<Saved>)> = self.keys.iter().map(|(k, l)| (k.as_str(), l.iter().map(saved).collect())).collect();
        let iv = random::<12>();
        let sealed = aes_seal(&self.wrapping.0, &iv, &serde_json::to_vec(&list)?)?;
        let (data, tag) = sealed.split_at(sealed.len() - 16);
        Ok([&iv[..], tag, data].concat())
    }

    pub fn load(wrapping: WrappingKey, saved: &[u8]) -> Result<Self> {
        if saved.len() < 28 {
            bail!("Encrypted data too short (missing IV and tag)");
        }
        let plain = aes_open(&wrapping.0, &saved[..12], &[&saved[28..], &saved[12..28]].concat())?;
        let mut bag = Self::new(wrapping);
        for (name, list) in serde_json::from_slice::<Vec<(String, Vec<Saved>)>>(&plain)? {
            // Very old bags had one key per tenant.
            let name = match name.strip_prefix("tenant:") {
                Some(t) if !t.is_empty() => scoped(t, DEFAULT_KEY),
                _ => name,
            };
            let i = bag.slot(&name).unwrap_or_else(|| {
                bag.keys.push((name, vec![]));
                bag.keys.len() - 1
            });
            for s in list {
                merge(&mut bag.keys[i].1, Version { key: unb64(&s.key)?, created_at: s.created_at, added_at: s.added_at });
            }
        }
        Ok(bag)
    }
}

/// Repeated imports used to store a key several times: keep one, with the latest
/// creation and the first arrival.
fn merge(list: &mut Vec<Version>, new: Version) {
    let Some(old) = list.iter_mut().find(|v| v.key == new.key) else { return list.push(new) };
    if new.created_at.unwrap_or(0) > old.created_at.unwrap_or(0) {
        old.created_at = new.created_at;
    }
    old.added_at = [old.added_at, new.added_at].into_iter().flatten().min();
}
