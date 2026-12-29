//! Keys with a name, which only some people of the tenant have. See `crate::distribution`.
use super::App;
use crate::distribution::{Distribution, Recipient, Share};
use crate::keys::DEFAULT_KEY;
use crate::trust::HEAD;
use crate::{clock, names};
use anyhow::{bail, ensure, Context, Result};
use serde::Serialize;
use serde_json::json;

/// Documents that are created with it can only be read by these people.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NamedKey {
    pub id: String,
    pub title: String,
    pub comment: Option<String>,
    /// Who has it.
    pub people: Vec<String>,
    /// Whether this device has it.
    pub is_here: bool,
}

impl App {
    /// Without the keys that everybody gets.
    fn named_keys(&self) -> Result<Vec<Distribution>> {
        let mut all = self.tenant.key_distributions()?;
        all.retain(|d| d.key_id != DEFAULT_KEY && !d.key_id.starts_with('$'));
        Ok(all)
    }
    fn distribution(&self, id: &str) -> Result<Distribution> {
        let found = self.named_keys()?.into_iter().find(|d| d.key_id == id);
        found.with_context(|| format!("there is no key \"{id}\""))
    }
    fn has_key(&self, id: &str) -> bool {
        self.tenant.keys().get(self.tenant.id(), id).is_some()
    }
    /// The people of a key as they shall be from now on.
    fn write_key(&self, d: &Distribution, people: &[String], gone: &[String]) -> Result<()> {
        let admin = self.need_admin()?;
        let mut push: Vec<Recipient> = vec![];
        for name in people {
            // Whoever was removed from the tenant has no device that could open it.
            if self.tenant.user_devices(name)?.is_empty() {
                continue;
            }
            push.push(match self.tenant.wrap_key_for_user(&d.key_id, name)? {
                Some(r) => r,
                None => self.tenant.wrap_key_for_devices(&d.key_id, name)?,
            });
        }
        let versions = self.tenant.key_versions(&d.key_id);
        let (title, comment) = (d.title.as_deref(), d.comment.as_deref());
        self.tenant.publish_key(&admin, &Share { key_id: &d.key_id, versions, title, comment, push, pull: gone.to_vec() })
    }
    fn names_of_key(d: &Distribution) -> Result<(Vec<String>, Vec<String>)> {
        let names = |hashes: &[String], names: &Option<Vec<String>>| match names {
            None if !hashes.is_empty() => bail!("the names of those with the key \"{}\" cannot be read", d.key_id),
            names => Ok(names.clone().unwrap_or_default()),
        };
        Ok((names(&d.push_hashes, &d.push_names)?, names(&d.pull_hashes, &d.pull_names)?))
    }

    /// Those that administrators made for some people.
    pub fn keys(&self) -> Result<Vec<NamedKey>> {
        let one = |d: Distribution| NamedKey {
            title: d.title.unwrap_or_else(|| d.key_id.clone()),
            comment: d.comment,
            people: d.push_names.unwrap_or_default(),
            is_here: self.has_key(&d.key_id),
            id: d.key_id,
        };
        Ok(self.named_keys()?.into_iter().map(one).collect())
    }
    /// Makes a key for these people and the one at this device. The others get it with the next `sync` on both sides.
    pub fn create_key(&self, id: &str, title: Option<&str>, comment: Option<&str>, people: &[&str]) -> Result<()> {
        self.need_admin()?;
        let id = id.trim();
        ensure!(!id.is_empty() && !id.starts_with('$') && id != DEFAULT_KEY, "\"{id}\" cannot be the name of a key");
        let is_there = self.has_key(id) || self.named_keys()?.iter().any(|d| d.key_id == id);
        ensure!(!is_there, "there is a key \"{id}\" already");
        let mut all = vec![self.tenant.my_name()?];
        for name in people {
            let name = self.known(name)?;
            ensure!(!self.tenant.user_devices(&name)?.is_empty(), "{name} is not in the tenant any more");
            if !all.iter().any(|n| names::equal(n, &name)) {
                all.push(name);
            }
        }
        self.tenant.keys().create(self.tenant.id(), id, Some(clock::now()))?;
        let d = Distribution { key_id: id.into(), title: title.map(Into::into), comment: comment.map(Into::into), ..Default::default() };
        let done = self.write_key(&d, &all, &[]);
        if done.is_err() {
            self.tenant.keys().delete(self.tenant.id(), id);
        }
        done?;
        self.save_keys()
    }
    /// They can read all that was written with it, also before.
    pub fn share_key(&self, id: &str, people: &[&str]) -> Result<()> {
        self.need_admin()?;
        ensure!(self.has_key(id), "this device does not have the key \"{id}\"");
        let d = self.distribution(id)?;
        let (mut all, mut gone) = Self::names_of_key(&d)?;
        for name in people {
            let name = self.known(name)?;
            ensure!(!self.tenant.user_devices(&name)?.is_empty(), "{name} is not in the tenant any more");
            gone.retain(|n| !names::equal(n, &name));
            if !all.iter().any(|n| names::equal(n, &name)) {
                all.push(name);
            }
        }
        self.write_key(&d, &all, &gone)
    }
    /// Their devices delete the key, and the others get a new one: what is written from then on stays closed even to
    /// somebody who kept a copy of the old one.
    pub fn unshare_key(&self, id: &str, people: &[&str]) -> Result<()> {
        self.need_admin()?;
        ensure!(self.has_key(id), "this device does not have the key \"{id}\"");
        let d = self.distribution(id)?;
        let (mut all, mut gone) = Self::names_of_key(&d)?;
        let me = self.tenant.my_name()?;
        for name in people {
            let name = self.known(name)?;
            ensure!(!names::equal(&name, &me), "the key would be gone from this device: let another administrator do it");
            all.retain(|n| !names::equal(n, &name));
            if !gone.iter().any(|n| names::equal(n, &name)) {
                gone.push(name);
            }
        }
        self.tenant.keys().create(self.tenant.id(), id, Some(clock::now()))?;
        let done = self.write_key(&d, &all, &gone);
        if done.is_err() {
            self.tenant.keys().delete_version(self.tenant.id(), id, 0);
        }
        done?;
        self.save_keys()
    }
    /// Nobody gets it any more. Whoever has it keeps it, and with it the documents.
    pub fn delete_key(&self, id: &str) -> Result<()> {
        self.tenant.delete_key_distribution(&*self.need_admin()?, &self.distribution(id)?.key_id)
    }
    /// The key of new documents in a database. None: everybody in the tenant can read them.
    pub fn database_key(&self, db: &str) -> Result<Option<String>> {
        Ok(self.tenant.directory()?.rules_for(HEAD).default_key(db).filter(|k| k != DEFAULT_KEY))
    }
    /// From the next `sync` on, all devices create documents in this database with the key, unless they name another one or
    /// readers. Those that are there stay as they are. Only counts while the tenant has limits, see `set_access`.
    pub fn set_database_key(&self, db: &str, key: Option<&str>) -> Result<()> {
        let admin = self.need_admin()?;
        ensure!(!db.is_empty() && !db.contains('*'), "a key is for one database");
        if let Some(key) = key {
            self.distribution(key)?;
            ensure!(self.access(Some(db))?.is_some(), "the tenant has no limits yet: say with `set_access` what people may do");
        }
        self.tenant.set_policy(&admin, Some(db), &[("defaultCreateKeyId", json!(key.unwrap_or(DEFAULT_KEY)))])
    }
}
