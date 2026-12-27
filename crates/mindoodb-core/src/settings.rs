//! Settings of a tenant and its databases, its display name and the list of its
//! administrators (reference: `tenantSetup.ts`).
use crate::crypto::{unb64, Identity};
use crate::keys::{DEFAULT_KEY, PUBLIC_INFOS_KEY};
use crate::people::{devices, Device};
use crate::trust::{norm, DIRECTORY_DB};
use crate::{names, now_ms, Tenant};
use anyhow::{ensure, Result};
use serde_json::{json, Value};

const SETUP_DOC: &str = "tenantsetup";

#[derive(Clone, Debug)]
pub struct Administrator {
    /// None without the tenant key, for example on a server.
    pub username: Option<String>,
    pub devices: Vec<Device>,
    pub added_at: Option<i64>,
}

impl Tenant {
    /// The document with the settings of the tenant, or of a database.
    pub(crate) fn settings_doc(&self, db_id: Option<&str>) -> Result<Option<String>> {
        let found = match db_id {
            Some(id) => self.setting(|v| v["form"] == "dbsettings" && v["dbid"] == id)?,
            None => self.setting(|v| v["form"] == "tenantsettings")?,
        };
        Ok(found.map(|(id, _)| id))
    }
    fn setting(&self, is_it: impl Fn(&Value) -> bool) -> Result<Option<(String, Value)>> {
        Ok(self.directory()?.records.iter().rev().find(|(_, v)| is_it(v)).cloned())
    }
    pub fn settings(&self) -> Result<Option<Value>> {
        Ok(self.setting(|v| v["form"] == "tenantsettings")?.map(|(_, v)| v))
    }
    pub fn db_settings(&self, db_id: &str) -> Result<Option<Value>> {
        Ok(self.setting(|v| v["form"] == "dbsettings" && v["dbid"] == db_id)?.map(|(_, v)| v))
    }
    pub fn change_settings(&self, admin: &Identity, fields: &[(&str, Value)]) -> Result<()> {
        self.edit_settings(admin, None, fields, &[])
    }
    /// `None`: those of the tenant.
    pub fn edit_settings(&self, admin: &Identity, db_id: Option<&str>, fields: &[(&str, Value)], remove: &[&str]) -> Result<()> {
        let old = self.settings_doc(db_id)?;
        match db_id {
            Some(id) => self.write_setting(admin, old, fields, &[("form", json!("dbsettings")), ("dbid", json!(id))], remove),
            None => self.write_setting(admin, old, fields, &[("form", json!("tenantsettings"))], remove),
        }
    }
    pub fn change_db_settings(&self, admin: &Identity, db_id: &str, fields: &[(&str, Value)]) -> Result<()> {
        self.edit_settings(admin, Some(db_id), fields, &[])
    }
    /// `fixed` wins over a field of the same name.
    fn write_setting(
        &self,
        admin: &Identity,
        old: Option<String>,
        fields: &[(&str, Value)],
        fixed: &[(&str, Value)],
        remove: &[&str],
    ) -> Result<()> {
        let free = fields.iter().filter(|(k, _)| fixed.iter().all(|(f, _)| f != k));
        let all: Vec<_> = free.chain(fixed).cloned().collect();
        let db = self.open_db(DIRECTORY_DB)?;
        match old {
            Some(id) => {
                let remove: Vec<&str> = remove.iter().filter(|k| fixed.iter().all(|(f, _)| f != *k)).copied().collect();
                db.edit_as(admin, &mut db.get(&id)?, &all, &remove)
            }
            // Not readable for servers, as in the TypeScript version.
            None => db.create_as(admin, None, DEFAULT_KEY, &all).map(|_| ()),
        }
    }
    /// The directories and every database with settings.
    pub fn known_databases(&self) -> Result<Vec<String>> {
        let mut out = vec![DIRECTORY_DB.to_string(), "userdirectory".into()];
        let d = self.directory()?;
        out.extend(d.records.iter().filter(|(_, v)| v["form"] == "dbsettings").filter_map(|(_, v)| v["dbid"].as_str()).map(String::from));
        out.sort();
        out.dedup();
        Ok(out)
    }

    fn setup(&self) -> Result<Value> {
        let doc = self.open_db(DIRECTORY_DB)?.find(SETUP_DOC)?;
        doc.map_or(Ok(Value::Null), |d| d.to_json())
    }
    fn change_setup(&self, admin: &Identity, fields: &[(&str, Value)], remove: &[&str]) -> Result<()> {
        let db = self.open_db(DIRECTORY_DB)?;
        match db.find(SETUP_DOC)? {
            Some(mut doc) => db.edit_as(admin, &mut doc, fields, remove),
            None => db.create_as(admin, Some(SETUP_DOC), PUBLIC_INFOS_KEY, fields).map(|_| ()),
        }
    }
    pub(crate) fn open_text(&self, v: &Value, field: &str) -> Option<String> {
        let key = v[format!("{field}_key")].as_str().unwrap_or(DEFAULT_KEY);
        let text = String::from_utf8(self.decrypt(&unb64(v[field].as_str()?).ok()?, key).ok()?).ok()?;
        Some(text.trim().to_string()).filter(|t| !t.is_empty())
    }
    /// The display name, if there is one and this user can read it.
    pub fn label(&self) -> Result<Option<String>> {
        let v = self.setup()?;
        let old_form = || v["label"].as_str().map(str::trim).filter(|l| !l.is_empty()).map(String::from);
        Ok(self.open_text(&v, "label_encrypted").or_else(old_form))
    }
    pub fn set_label(&self, admin: &Identity, label: &str) -> Result<()> {
        let label = label.trim();
        ensure!(!label.is_empty(), "Tenant label must be a non-empty string");
        self.change_setup(admin, &[("label_encrypted", json!(self.seal(label)?)), ("label_encrypted_key", json!(DEFAULT_KEY))], &["label"])
    }

    /// Who administers the tenant. Information for members, not a permission.
    pub fn administrators(&self) -> Result<Vec<Administrator>> {
        let v = self.setup()?;
        let read = |a: &Value| Administrator {
            username: self.open_text(a, "username_encrypted"),
            devices: devices(a).into_iter().filter(|d| !d.revoked).collect(),
            added_at: a["addedAt"].as_f64().map(|t| t as i64),
        };
        Ok(v["administrators"].as_array().into_iter().flatten().map(read).filter(|a| !a.devices.is_empty()).collect())
    }
    /// Adds an administrator, or devices to the one with this name.
    pub fn add_administrator(&self, admin: &Identity, username: &str, new: &[Device]) -> Result<()> {
        let username = username.trim();
        ensure!(!username.is_empty(), "Administrator username must be a non-empty string");
        ensure!(new.iter().any(|d| !d.signing_public_key.trim().is_empty()), "Administrator must have at least one signing key");
        let has = |a: &Administrator, d: &Device| a.devices.iter().any(|o| norm(&o.signing_public_key) == norm(&d.signing_public_key));
        let is_it = |a: &Administrator| a.username.as_ref().map_or_else(|| new.iter().any(|d| has(a, d)), |n| names::equal(n, username));
        let mut all = self.setup()?["administrators"].as_array().cloned().unwrap_or_default();
        all.retain(|a| devices(a).iter().any(|d| !d.revoked));
        let known = self.administrators()?;
        let at = known.iter().position(is_it);
        let (mut list, added_at) = at.map_or_else(|| (vec![], None), |i| (known[i].devices.clone(), known[i].added_at));
        for d in new {
            match list.iter_mut().find(|o| o.signing_public_key == d.signing_public_key) {
                Some(o) => *o = d.clone(),
                None => list.push(d.clone()),
            }
        }
        let entry = json!({
            "username_encrypted": self.seal(username)?,
            "username_encrypted_key": DEFAULT_KEY,
            "userKeyPairs": list.iter().map(Device::write).collect::<Vec<_>>(),
            "addedAt": added_at.unwrap_or_else(now_ms),
        });
        match at {
            Some(i) => all[i] = entry,
            None => all.push(entry),
        }
        self.change_setup(admin, &[("administrators", json!(all))], &[])
    }
}
