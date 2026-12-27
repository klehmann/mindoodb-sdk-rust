//! Apps and synced databases that administrators set up for people and groups
//! (docs/accesscontrol.md §13 in the TypeScript repo). Clients follow them after they
//! synced the directory; no server enforces them.
use crate::access::{group_name, Who};
use crate::crypto::Identity;
use crate::keys::DEFAULT_KEY;
use crate::people::strings;
use crate::trust::escape;
use crate::trust::HEAD;
use crate::Tenant;
use anyhow::{ensure, Result};
use serde_json::{json, Value};
use std::collections::HashSet;

const APP: &str = "appdistribution";
const SYNC: &str = "syncsetuppolicy";

/// Who something is for, and who is excepted.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Audience {
    pub users: Vec<String>,
    pub groups: Vec<String>,
    pub not_users: Vec<String>,
    pub not_groups: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct App {
    pub id: String,
    pub version: String,
    /// Empty: the id.
    pub title: String,
    pub comment: Option<String>,
    /// How the app is registered.
    pub data: Value,
    /// Signing key of who prepared it.
    pub prepared_by: String,
    /// Empty if this user cannot read the names.
    pub audience: Audience,
}

/// Databases that clients shall sync.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SyncSetup {
    pub id: String,
    /// The user cannot change it, else it is only a start.
    pub permanent: bool,
    pub title: String,
    pub comment: Option<String>,
    pub databases: Vec<String>,
    pub prepared_by: String,
    pub audience: Audience,
}

/// What a person should have of the apps that administrators hand out.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Apps {
    pub have: Vec<App>,
    pub not_have: Vec<String>,
}

const LISTS: [&str; 4] = ["pushto_users", "pushto_groups", "pullfrom_users", "pullfrom_groups"];

impl Audience {
    fn lists(&self) -> [&Vec<String>; 4] {
        [&self.users, &self.groups, &self.not_users, &self.not_groups]
    }
}

impl Tenant {
    pub fn publish_app(&self, admin: &Identity, app: &App) -> Result<()> {
        ensure!(!app.id.is_empty(), "app distribution requires a non-empty `appId`");
        let texts = [("appid", app.id.clone()), ("version", app.version.clone()), ("appdata", app.data.to_string())];
        self.publish(admin, APP, "appId", &app.id, &app.title, app.comment.as_deref(), &app.prepared_by, &app.audience, &texts, &[])
    }
    pub fn apps(&self) -> Result<Vec<App>> {
        Ok(self.published(APP)?.iter().filter_map(|v| self.read_app(v)).collect())
    }
    pub fn withdraw_app(&self, admin: &Identity, id: &str) -> Result<()> {
        self.delete_acl(admin, &doc_id(APP, id))
    }
    pub fn apps_for(&self, username: &str) -> Result<Apps> {
        let (mine, mut out) = (self.targets_of(username)?, Apps::default());
        for v in self.published(APP)? {
            let Some(app) = self.read_app(&v) else { continue };
            match reached(&v, &mine) {
                (true, false) => out.have.push(app),
                _ => out.not_have.push(app.id),
            }
        }
        Ok(out)
    }

    pub fn publish_sync_setup(&self, admin: &Identity, s: &SyncSetup) -> Result<()> {
        ensure!(!s.id.is_empty(), "sync setup policy requires a non-empty `policyId`");
        let dbs: Vec<&str> = s.databases.iter().map(|d| d.trim()).filter(|d| !d.is_empty()).collect();
        ensure!(!dbs.is_empty(), "sync setup policy requires at least one database id");
        let texts = [("policyid", s.id.clone()), ("databaseids", json!(dbs).to_string())];
        let mode = [("mode", json!(if s.permanent { "permanent" } else { "initial" }))];
        self.publish(admin, SYNC, "policyId", &s.id, &s.title, s.comment.as_deref(), &s.prepared_by, &s.audience, &texts, &mode)
    }
    pub fn sync_setups(&self) -> Result<Vec<SyncSetup>> {
        Ok(self.published(SYNC)?.iter().filter_map(|v| self.read_sync_setup(v)).collect())
    }
    pub fn withdraw_sync_setup(&self, admin: &Identity, id: &str) -> Result<()> {
        self.delete_acl(admin, &doc_id(SYNC, id))
    }
    /// Databases a person shall sync, and whether they must.
    pub fn sync_setup_for(&self, username: &str) -> Result<Vec<(String, bool)>> {
        let (mine, mut out) = (self.targets_of(username)?, Vec::<(String, bool)>::new());
        for v in self.published(SYNC)? {
            let (Some(s), (true, excepted)) = (self.read_sync_setup(&v), reached(&v, &mine)) else { continue };
            for db in s.databases {
                let must = s.permanent && !excepted;
                match out.iter_mut().find(|(d, _)| *d == db) {
                    Some((_, locked)) => *locked |= must,
                    None => out.push((db, must)),
                }
            }
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn publish(
        &self,
        admin: &Identity,
        kind: &str,
        id_field: &str,
        id: &str,
        title: &str,
        comment: Option<&str>,
        prepared_by: &str,
        audience: &Audience,
        texts: &[(&str, String)],
        more: &[(&str, Value)],
    ) -> Result<()> {
        let hash = |(i, names): (usize, &Vec<String>)| -> Vec<String> {
            names.iter().map(|n| if i % 2 == 0 { self.name_hash(n) } else { self.name_hash(&group_name(n)) }).collect()
        };
        let hashes: Vec<Vec<String>> = audience.lists().into_iter().enumerate().map(hash).collect();
        for (i, what) in ["user", "group"].iter().enumerate() {
            let both = hashes[i].iter().any(|h| hashes[i + 2].contains(h));
            ensure!(!both, "{kind}: `pushto` and `pullfrom` {what} sets must be disjoint");
        }
        for name in &audience.users {
            ensure!(!self.user_devices(name)?.is_empty(), "Cannot publish: pushto user \"{name}\" has no active grant");
        }
        let mut sealed = vec![("title".to_string(), if title.is_empty() { id.to_string() } else { title.into() })];
        sealed.extend(texts.iter().map(|(k, v)| (k.to_string(), v.clone())));
        sealed.extend(LISTS.iter().zip(audience.lists()).map(|(k, names)| (k.to_string(), json!(names).to_string())));
        let comment = comment.filter(|c| !c.is_empty());
        sealed.extend(comment.map(|c| ("comment".to_string(), c.to_string())));
        let mut fields = vec![(id_field.to_string(), json!(id)), ("preparedByPublicKey".into(), json!(prepared_by))];
        fields.extend(more.iter().map(|(k, v)| (k.to_string(), v.clone())));
        fields.extend(LISTS.iter().zip(&hashes).map(|(k, h)| (format!("{k}_hashes"), json!(h))));
        for (k, text) in sealed {
            fields.push((format!("{k}_encrypted"), json!(self.seal(&text)?)));
            fields.push((format!("{k}_encrypted_key"), json!(DEFAULT_KEY)));
        }
        let fields: Vec<(&str, Value)> = fields.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
        let gone: &[&str] = if comment.is_none() { &["comment_encrypted", "comment_encrypted_key"] } else { &[] };
        self.write_kind(admin, &doc_id(kind, id), kind, &fields, gone)
    }
    fn published(&self, kind: &str) -> Result<Vec<Value>> {
        Ok(self.directory()?.acl_docs(kind).map(|(_, v)| v.clone()).collect())
    }
    fn sealed_text(&self, v: &Value, key: &str) -> Option<String> {
        self.unseal(v[format!("{key}_encrypted")].as_str()?)
    }
    fn audience(&self, v: &Value) -> Audience {
        let names = |k: &str| self.sealed_text(v, k).and_then(|s| serde_json::from_str(&s).ok()).map_or(vec![], |v| strings(&v));
        let [users, groups, not_users, not_groups] = LISTS.map(names);
        Audience { users, groups, not_users, not_groups }
    }
    fn read_app(&self, v: &Value) -> Option<App> {
        let text = |k: &str| self.sealed_text(v, k);
        Some(App {
            id: v["appId"].as_str()?.into(),
            version: text("version").unwrap_or_default(),
            title: text("title").unwrap_or_default(),
            comment: text("comment"),
            data: text("appdata").and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default(),
            prepared_by: v["preparedByPublicKey"].as_str().unwrap_or_default().into(),
            audience: self.audience(v),
        })
    }
    fn read_sync_setup(&self, v: &Value) -> Option<SyncSetup> {
        let text = |k: &str| self.sealed_text(v, k);
        Some(SyncSetup {
            id: v["policyId"].as_str()?.into(),
            permanent: v["mode"] == "permanent",
            title: text("title").unwrap_or_default(),
            comment: text("comment"),
            databases: text("databaseids").and_then(|s| serde_json::from_str(&s).ok()).map_or(vec![], |v| strings(&v)),
            prepared_by: v["preparedByPublicKey"].as_str().unwrap_or_default().into(),
            audience: self.audience(v),
        })
    }
    /// Hashes of a person and of their groups.
    fn targets_of(&self, username: &str) -> Result<HashSet<String>> {
        let mut who = Who { hashes: self.name_hashes(username).into_iter().collect(), ..Default::default() };
        self.add_groups(&mut who, HEAD)?;
        Ok(who.hashes)
    }
}

fn doc_id(kind: &str, id: &str) -> String {
    format!("acl_{kind}_{}", escape(id))
}
/// Whether something is for the person, and whether they are excepted.
fn reached(v: &Value, mine: &HashSet<String>) -> (bool, bool) {
    let any = |k: &str| ["users", "groups"].iter().any(|t| strings(&v[format!("{k}_{t}_hashes")]).iter().any(|h| mine.contains(h)));
    (any("pushto"), any("pullfrom"))
}
