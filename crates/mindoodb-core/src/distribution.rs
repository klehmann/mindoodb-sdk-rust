//! Document keys that administrators hand out through the directory
//! (docs/accesscontrol.md §13 in the TypeScript repo). One document per key holds it
//! encrypted for each recipient. Being taken off means the key is deleted from the
//! person's devices.
use crate::crypto::{b64, fingerprint, open_sealed_with, seal_for, sha256_hex, unb64, Identity};
use crate::keys::{DEFAULT_KEY, PUBLIC_INFOS_KEY};
use crate::people::strings;
use crate::trust::{escape, HEAD};
use crate::Tenant;
use anyhow::{ensure, Result};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashSet};

/// Someone who gets the key.
#[derive(Clone, Debug, PartialEq)]
pub struct Recipient {
    pub username: String,
    /// Fingerprint of the person's key, or of a device's, to the encrypted versions of
    /// the document key by their fingerprint.
    pub wraps: BTreeMap<String, BTreeMap<String, String>>,
}

/// What to hand out.
#[derive(Clone, Debug, Default)]
pub struct Share<'a> {
    pub key_id: &'a str,
    pub versions: Vec<KeyVersion>,
    pub title: Option<&'a str>,
    pub comment: Option<&'a str>,
    pub push: Vec<Recipient>,
    /// Who loses the key.
    pub pull: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct KeyVersion {
    /// 0 if unknown
    pub created_at: i64,
    /// SHA-256 of the key
    pub fingerprint: String,
}

/// A distribution as it is stored. Texts and names are missing without the tenant's key.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Distribution {
    pub key_id: String,
    pub title: Option<String>,
    pub comment: Option<String>,
    pub versions: Vec<KeyVersion>,
    pub prepared_by: String,
    pub push_hashes: Vec<String>,
    /// `<name hash>|<fingerprint>` to the encrypted versions.
    pub push_keys: Map<String, Value>,
    pub pull_hashes: Vec<String>,
    pub push_names: Option<Vec<String>>,
    pub pull_names: Option<Vec<String>>,
}

/// What handing out keys changed on this device.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Delivered {
    pub imported: Vec<String>,
    pub removed: Vec<String>,
    /// Keys meant for this user that no key of this device opens.
    pub unopened: Vec<String>,
}

fn doc_id(key_id: &str) -> String {
    format!("acl_keydistribution_{}", escape(key_id))
}

impl Tenant {
    /// Versions of a key in this bag, newest first, as others can check them.
    pub fn key_versions(&self, key_id: &str) -> Vec<KeyVersion> {
        self.raw_versions(key_id).into_iter().map(|(v, _)| v).collect()
    }
    fn raw_versions(&self, key_id: &str) -> Vec<(KeyVersion, Vec<u8>)> {
        let keys = self.keys();
        let one = |v: &crate::keys::Version| {
            (KeyVersion { created_at: v.created_at.unwrap_or(0), fingerprint: sha256_hex(&v.key) }, v.key.clone())
        };
        keys.versions(self.id(), key_id).into_iter().map(one).collect()
    }
    fn wrap_versions(&self, key_id: &str, public_key: &str) -> Result<BTreeMap<String, String>> {
        let versions = self.raw_versions(key_id);
        ensure!(!versions.is_empty(), "Cannot wrap key: key \"{key_id}\" is not in your KeyBag");
        versions.into_iter().map(|(v, key)| Ok((v.fingerprint, b64(&seal_for(public_key, &key)?)))).collect()
    }
    /// Encrypts a key for a person. None if they have not published theirs.
    pub fn wrap_key_for_user(&self, key_id: &str, username: &str) -> Result<Option<Recipient>> {
        ensure!(!self.raw_versions(key_id).is_empty(), "Cannot wrap key: key \"{key_id}\" is not in your KeyBag");
        let Some(key) = self.published_user_key(username)? else { return Ok(None) };
        // By the key it is encrypted with, whatever the document says about it.
        let wraps = [(fingerprint(&key.public_key), self.wrap_versions(key_id, &key.public_key)?)].into();
        Ok(Some(Recipient { username: username.into(), wraps }))
    }
    /// Encrypts a key for each device, for users without a key of their own.
    pub fn wrap_key_for_devices(&self, key_id: &str, username: &str) -> Result<Recipient> {
        ensure!(!self.raw_versions(key_id).is_empty(), "Cannot wrap key: key \"{key_id}\" is not in your KeyBag");
        let devices = self.encryption_keys(username)?;
        ensure!(!devices.is_empty(), "Cannot wrap key: recipient \"{username}\" has no active encryption device");
        let wraps = devices.iter().map(|d| Ok((fingerprint(d), self.wrap_versions(key_id, d)?))).collect::<Result<_>>()?;
        Ok(Recipient { username: username.into(), wraps })
    }
    pub(crate) fn encryption_keys(&self, username: &str) -> Result<Vec<String>> {
        let keys = self.user_devices(username)?.into_iter().map(|d| d.encryption_public_key);
        Ok(keys.filter(|k| !k.is_empty()).collect())
    }

    /// Hands out a key as described; replaces what was said about it before.
    pub fn publish_key(&self, admin: &Identity, s: &Share) -> Result<()> {
        ensure!(!s.key_id.is_empty(), "key distribution requires a non-empty `keyId`");
        ensure!(s.key_id != PUBLIC_INFOS_KEY, "key distribution cannot govern the protected key id \"{}\"", s.key_id);
        ensure!(!s.versions.is_empty(), "key distribution requires a non-empty `keyVersions` manifest");
        ensure!(
            s.versions.iter().all(|v| !v.fingerprint.is_empty()),
            "key distribution `keyVersions` entries require a non-empty `fingerprint`"
        );
        let all: HashSet<&str> = s.versions.iter().map(|v| v.fingerprint.as_str()).collect();
        ensure!(all.len() == s.versions.len(), "key distribution `keyVersions` contains duplicate fingerprints");
        let push: Vec<String> = s.push.iter().map(|r| self.name_hash(&r.username)).collect();
        let pull: Vec<String> = s.pull.iter().map(|n| self.name_hash(n)).collect();
        ensure!(!pull.iter().any(|h| push.contains(h)), "key distribution `pushto` and `pullfrom` user sets must be disjoint");
        let covers = |w: &BTreeMap<String, String>| w.len() == all.len() && w.keys().all(|k| all.contains(k.as_str()));
        let mut keys = Map::new();
        for (r, hash) in s.push.iter().zip(&push) {
            for (print, w) in &r.wraps {
                ensure!(
                    covers(w),
                    "key distribution device entry \"{hash}|{print}\" must cover exactly the manifest versions ({} fingerprint(s)); got {}",
                    all.len(),
                    w.len()
                );
                keys.insert(format!("{hash}|{print}"), json!(w));
            }
        }
        for r in &s.push {
            self.check_recipient(r)?;
        }
        let names = |n: Vec<&str>| self.seal(&json!(n).to_string());
        let mut fields = vec![
            ("form", json!("accesscontrol")),
            ("type", json!("keydistribution")),
            ("keyId", json!(s.key_id)),
            ("keyVersions", s.versions.iter().map(|v| json!({ "createdAt": v.created_at, "fingerprint": v.fingerprint })).collect()),
            ("preparedByPublicKey", json!(admin.signing_public_pem)),
            ("title_encrypted", json!(self.seal(s.title.unwrap_or(s.key_id))?)),
            ("title_encrypted_key", json!(DEFAULT_KEY)),
            ("pushto_users_hashes", json!(push)),
            ("pushto_users_encrypted", json!(names(s.push.iter().map(|r| r.username.as_str()).collect())?)),
            ("pushto_users_encrypted_key", json!(DEFAULT_KEY)),
            ("pushto_users_keys", Value::Object(keys)),
            ("pullfrom_users_hashes", json!(pull)),
            ("pullfrom_users_encrypted", json!(names(s.pull.iter().map(String::as_str).collect())?)),
            ("pullfrom_users_encrypted_key", json!(DEFAULT_KEY)),
        ];
        let mut gone = vec![];
        match s.comment.filter(|c| !c.is_empty()) {
            Some(c) => fields.extend([("comment_encrypted", json!(self.seal(c)?)), ("comment_encrypted_key", json!(DEFAULT_KEY))]),
            None => gone.extend(["comment_encrypted", "comment_encrypted_key"]),
        }
        self.write_acl(admin, &doc_id(s.key_id), &fields, &gone)
    }
    /// A person needs a wrap for their key; without one, every device needs its own.
    fn check_recipient(&self, r: &Recipient) -> Result<()> {
        let name = &r.username;
        ensure!(!self.user_devices(name)?.is_empty(), "Cannot publish: pushto user \"{name}\" has no active grant");
        if let Some(key) = self.published_user_key(name)? {
            let has = r.wraps.contains_key(&key.fingerprint);
            ensure!(has, "Cannot publish: pushto user \"{name}\" has no wrap for their User-Key");
            return Ok(());
        }
        ensure!(
            self.encryption_keys(name)?.iter().all(|d| r.wraps.contains_key(&fingerprint(d))),
            "Cannot publish: pushto user \"{name}\" has an active device without wrapped key material (re-wrap required)"
        );
        Ok(())
    }

    pub fn key_distributions(&self) -> Result<Vec<Distribution>> {
        let d = self.directory()?;
        let text = |v: &Value, k: &str| v[k].as_str().and_then(|s| self.unseal(s));
        let names = |v: &Value, k: &str| text(v, k).and_then(|s| Some(strings(&serde_json::from_str(&s).ok()?)));
        let version = |v: &Value| {
            let fingerprint = v["fingerprint"].as_str()?.to_string();
            Some(KeyVersion { created_at: v["createdAt"].as_f64().unwrap_or_default() as i64, fingerprint })
        };
        let read = |(_, v): (&String, &Value)| {
            Some(Distribution {
                key_id: v["keyId"].as_str()?.into(),
                title: text(v, "title_encrypted"),
                comment: text(v, "comment_encrypted"),
                versions: v["keyVersions"].as_array().into_iter().flatten().filter_map(version).collect(),
                prepared_by: v["preparedByPublicKey"].as_str().unwrap_or_default().into(),
                push_hashes: strings(&v["pushto_users_hashes"]),
                push_keys: v["pushto_users_keys"].as_object().cloned().unwrap_or_default(),
                pull_hashes: strings(&v["pullfrom_users_hashes"]),
                push_names: names(v, "pushto_users_encrypted"),
                pull_names: names(v, "pullfrom_users_encrypted"),
            })
        };
        Ok(d.acl_docs("keydistribution").filter_map(read).collect())
    }
    pub fn delete_key_distribution(&self, admin: &Identity, key_id: &str) -> Result<()> {
        let db = self.open_db(crate::trust::DIRECTORY_DB)?;
        match db.find(&doc_id(key_id))? {
            Some(d) => db.delete_as(admin, &d.id),
            None => Ok(()),
        }
    }
    /// Keys that are handed out to a person.
    pub fn managed_keys(&self, username: &str) -> Result<Vec<String>> {
        let mine = self.name_hashes(username);
        let all = self.key_distributions()?.into_iter();
        Ok(all.filter(|d| d.push_hashes.iter().any(|h| mine.contains(h))).map(|d| d.key_id).collect())
    }
    /// Whether a key was encrypted for the person's key and not only for their devices.
    pub fn is_key_for_user_key(&self, key_id: &str, username: &str) -> Result<bool> {
        let Some(d) = self.key_distributions()?.into_iter().find(|d| d.key_id == key_id) else { return Ok(false) };
        let mine = self.name_hashes(username);
        let devices: Vec<String> = self.encryption_keys(username)?.iter().map(|k| fingerprint(k)).collect();
        let mut prints = d.push_keys.keys().filter_map(|k| k.split_once('|')).filter(|(h, _)| mine.iter().any(|m| m == h)).map(|(_, p)| p);
        Ok(prints.any(|p| !devices.iter().any(|d| d == p)))
    }

    /// Adds a person to those who get the keys. Skips keys that this bag lacks, and does
    /// nothing as long as the person has not published theirs.
    pub fn share_keys_with(&self, admin: &Identity, username: &str, key_ids: &[&str]) -> Result<()> {
        let name = username.trim();
        let same = |a: &str| a.trim().to_lowercase() == name.to_lowercase();
        let mut done: Vec<&str> = vec!["", PUBLIC_INFOS_KEY];
        for key_id in key_ids.iter().map(|k| k.trim()) {
            if done.contains(&key_id) || self.raw_versions(key_id).is_empty() {
                continue;
            }
            done.push(key_id);
            let Some(new) = self.wrap_key_for_user(key_id, name)? else { continue };
            let old = self.key_distributions()?.into_iter().find(|d| d.key_id == key_id);
            // Writing without the names would take the key from everyone else.
            if let Some(d) = &old {
                ensure!(
                    (d.push_names.is_some() || d.push_hashes.is_empty()) && (d.pull_names.is_some() || d.pull_hashes.is_empty()),
                    "the names in the distribution of key \"{key_id}\" cannot be read"
                );
            }
            let names = |n: Option<&Vec<String>>| -> Vec<String> { n.into_iter().flatten().filter(|n| !same(n)).cloned().collect() };
            let mut push = vec![];
            for other in names(old.as_ref().and_then(|d| d.push_names.as_ref())) {
                let wrapped = match self.wrap_key_for_user(key_id, &other)? {
                    None if self.encryption_keys(&other)?.is_empty() => continue,
                    None => self.wrap_key_for_devices(key_id, &other)?,
                    Some(w) => w,
                };
                push.push(wrapped);
            }
            push.push(new);
            self.publish_key(
                admin,
                &Share {
                    key_id,
                    versions: self.key_versions(key_id),
                    title: old.as_ref().and_then(|d| d.title.as_deref()).map(str::trim).filter(|t| !t.is_empty()),
                    comment: old.as_ref().and_then(|d| d.comment.as_deref()).map(str::trim),
                    push,
                    pull: names(old.as_ref().and_then(|d| d.pull_names.as_ref())),
                },
            )?;
        }
        Ok(())
    }

    /// Takes over the keys that administrators handed out to this user, and deletes those
    /// they took away.
    pub fn reconcile_keys(&self) -> Result<Delivered> {
        let mut out = Delivered::default();
        let pem = &self.who.signing_public_pem;
        let mut mine: HashSet<String> = self.name_hashes(&self.my_name()?).into_iter().collect();
        // Also a device that does not know its name yet.
        mine.extend(self.who(pem, HEAD, false)?.hashes.into_iter().filter(|h| h.len() == 64));
        let all = self.key_distributions()?;
        let is_mine = |h: &Vec<String>| h.iter().any(|h| mine.contains(h));
        let mut openers = None;
        for d in all.iter().filter(|d| d.key_id != PUBLIC_INFOS_KEY) {
            // Losing a key wins over getting it.
            if is_mine(&d.pull_hashes) {
                let mut keys = self.keys();
                if keys.get(self.id(), &d.key_id).is_some() {
                    keys.delete(self.id(), &d.key_id);
                    out.removed.push(d.key_id.clone());
                }
                continue;
            }
            if !is_mine(&d.push_hashes) {
                continue;
            }
            let known: Vec<i64> = self.key_versions(&d.key_id).iter().map(|v| v.created_at).collect();
            let wraps = d.push_keys.iter().filter(|(k, _)| k.split_once('|').is_some_and(|(h, _)| mine.contains(h)));
            let wraps: Vec<&Value> = wraps.map(|(_, w)| w).collect();
            if openers.is_none() {
                openers = Some(self.user_key_openers()?);
            }
            let (mut opened, mut got) = (known.len(), 0);
            for v in d.versions.iter().filter(|v| !known.contains(&v.created_at)) {
                let sealed = wraps.iter().filter_map(|w| unb64(w[&v.fingerprint].as_str()?).ok());
                let open = |s: Vec<u8>| {
                    let as_person = openers.iter().flatten().find_map(|(_, k)| open_sealed_with(k, &s).ok());
                    // Whoever wrote the document may not give out another key.
                    as_person.or_else(|| self.who.open_sealed(&s).ok()).filter(|k| sha256_hex(k) == v.fingerprint)
                };
                let Some(key) = sealed.into_iter().find_map(open) else { continue };
                self.keys().set(self.id(), &d.key_id, key, Some(v.created_at).filter(|t| *t != 0))?;
                (opened, got) = (opened + 1, got + 1);
            }
            if got > 0 {
                out.imported.push(d.key_id.clone());
            } else if opened == 0 {
                out.unopened.push(d.key_id.clone());
            }
        }
        Ok(out)
    }
}
