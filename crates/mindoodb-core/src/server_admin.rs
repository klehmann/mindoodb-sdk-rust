//! Administration of a server over HTTP (reference: `MindooDBServerAdmin.ts`), and
//! putting a tenant on one.
use crate::clock::now;
use crate::crypto::{b64, challenge_bytes, seal_for, Identity};
use crate::invitations::escape;
use crate::keys::PUBLIC_INFOS_KEY;
use crate::lock::Mutex;
use crate::login::same_key;
use crate::transport::Transport;
use crate::user::PublicUserId;
use crate::Tenant;
use anyhow::{anyhow, ensure, Context, Result};
use serde_json::{json, Map, Value};

/// Tokens last an hour.
const TOKEN_MS: i64 = 55 * 60_000;

/// The server did not do it.
#[derive(Clone, Debug, PartialEq)]
pub struct AdminRefused {
    pub status: u16,
    pub message: String,
}
impl std::fmt::Display for AdminRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for AdminRefused {}

/// Someone whom a server lets do something: name and signing key.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Principal<'a> {
    pub username: &'a str,
    pub key: &'a str,
}
impl Principal<'_> {
    fn is(&self, v: &Value) -> bool {
        let same_name = v["username"].as_str().is_some_and(|n| n.to_lowercase() == self.username.to_lowercase());
        same_name && v["publicsignkey"] == self.key
    }
}
/// What changing the rights of someone did.
#[derive(Clone, Debug, PartialEq)]
pub struct AccessChange {
    /// Rules where something changed.
    pub changed: Vec<String>,
    /// Rules where it was like that already.
    pub unchanged: Vec<String>,
    /// The copy of the configuration from before.
    pub backup: Option<String>,
}

/// A tenant to be made on a server.
#[derive(Clone, Copy, Debug)]
pub struct NewTenant<'a> {
    /// Who administers it. An empty name stays unknown to the server.
    pub admin: &'a PublicUserId,
    /// The key for `$publicinfos`; it travels encrypted for the server.
    pub public_infos_key: &'a [u8],
}
/// What an action of a cluster is about; everything by default.
#[derive(Clone, Copy, Debug, Default)]
pub struct Scope<'a> {
    pub peer: Option<&'a str>,
    pub tenant: Option<&'a str>,
    pub db: Option<&'a str>,
}

/// Signs in when needed. Everything counts for this one server; in a cluster each server
/// is asked for itself.
pub struct ServerAdmin {
    http: Transport,
    base: String,
    who: Identity,
    token: Mutex<Option<(String, i64)>>,
}
impl ServerAdmin {
    pub fn new(server: &str, who: &Identity) -> Self {
        Self { http: Transport::default(), base: server.trim_end_matches('/').into(), who: who.clone(), token: Mutex::default() }
    }
    fn request(&self, method: &str, path: &str, token: Option<&str>, body: Option<&Value>) -> Result<Value> {
        let auth = token.map(|t| format!("Bearer {t}"));
        let body = body.map(serde_json::to_vec).transpose()?;
        let a = self.http.call(method, &format!("{}{path}", self.base), auth.as_deref(), body.as_deref())?;
        if !a.is_ok() {
            let text = String::from_utf8_lossy(&a.body[..a.body.len().min(2000)]);
            let message = format!("{method} {path} failed (HTTP {}): {text}", a.status);
            return Err(AdminRefused { status: a.status, message }.into());
        }
        Ok(serde_json::from_slice(&a.body)?)
    }
    fn sign_in(&self) -> Result<String> {
        let mut known = self.token.lock().unwrap();
        if let Some((t, _)) = known.as_ref().filter(|(_, until)| *until > now()) {
            return Ok(t.clone());
        }
        let who = json!({ "username": self.who.username, "publicsignkey": self.who.signing_public_pem });
        let r = self.request("POST", "/system/auth/challenge", None, Some(&who))?;
        let challenge = r["challenge"].as_str().ok_or_else(|| anyhow!("no challenge"))?;
        let signature = b64(&self.who.sign(&challenge_bytes(challenge)?));
        let r =
            self.request("POST", "/system/auth/authenticate", None, Some(&json!({ "challenge": challenge, "signature": signature })))?;
        let token = r["token"].as_str().ok_or_else(|| anyhow!("no token"))?;
        Ok(known.insert((token.into(), now() + TOKEN_MS)).0.clone())
    }
    /// Any request to `/system/…`.
    pub fn call(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
        let r = self.request(method, path, Some(&self.sign_in()?), body);
        if r.as_ref().is_err_and(|e| e.downcast_ref::<AdminRefused>().is_some_and(|r| r.status == 401)) {
            // The server was started again, for example.
            *self.token.lock().unwrap() = None;
            return self.request(method, path, Some(&self.sign_in()?), body);
        }
        r
    }
    fn get(&self, path: &str) -> Result<Value> {
        self.call("GET", path, None)
    }

    pub fn tenants(&self) -> Result<Vec<String>> {
        Ok(serde_json::from_value(self.get("/system/tenants")?["tenants"].take())?)
    }
    /// False if it was there already, with the same key.
    pub fn register_tenant(&self, id: &str, t: &NewTenant) -> Result<bool> {
        let a = t.admin;
        let mut body =
            json!({ "adminSigningPublicKey": a.user_signing_public_key, "adminEncryptionPublicKey": a.user_encryption_public_key });
        if !a.username.is_empty() {
            body["adminUsername"] = json!(a.username);
        }
        match self.info()?["encryptionPublicKey"].as_str() {
            Some(key) => body["encryptedPublicInfosKey"] = json!(b64(&seal_for(key, t.public_infos_key)?)),
            // An old server has no key to encrypt it with.
            None => body["publicInfosKey"] = json!(b64(t.public_infos_key)),
        }
        Ok(self.call("POST", &format!("/system/tenants/{}", escape(id)), Some(&body))?["created"] != false)
    }
    /// What the server tells everybody about itself.
    pub fn info(&self) -> Result<Value> {
        self.request("GET", "/.well-known/mindoodb-server-info", None, None)
    }
    pub fn update_tenant(&self, id: &str, changes: &Value) -> Result<()> {
        self.call("PUT", &format!("/system/tenants/{}", escape(id)), Some(changes)).map(|_| ())
    }
    /// With all its data.
    pub fn remove_tenant(&self, id: &str) -> Result<()> {
        self.call("DELETE", &format!("/system/tenants/{}", escape(id)), None).map(|_| ())
    }

    /// Servers that may sign in there, as `{ name, signingPublicKey, encryptionPublicKey, … }`.
    pub fn trusted_servers(&self) -> Result<Vec<Value>> {
        Ok(serde_json::from_value(self.get("/system/trusted-servers")?["servers"].take())?)
    }
    pub fn trust_server(&self, server: &Value) -> Result<()> {
        self.call("POST", "/system/trusted-servers", Some(server)).map(|_| ())
    }
    pub fn distrust_server(&self, name: &str) -> Result<()> {
        self.call("DELETE", &format!("/system/trusted-servers/{}", escape(name)), None).map(|_| ())
    }

    /// The servers this one copies from and to, and how.
    pub fn cluster_topology(&self) -> Result<Value> {
        self.get("/system/cluster/topology")
    }
    pub fn cluster_status(&self) -> Result<Value> {
        self.get("/system/cluster/status")
    }
    pub fn cluster_tenant_status(&self, tenant: &str) -> Result<Value> {
        self.get(&format!("/system/cluster/status/tenants/{}", escape(tenant)))
    }
    /// `sync`, `retry-rejected`, `refresh-intersection`, `pause` or `resume`. Returns the
    /// id of the job that does it, see `cluster_job`.
    pub fn cluster_action(&self, action: &str, s: &Scope) -> Result<String> {
        let mut body = json!({});
        for (name, v) in [("peer", s.peer), ("tenantId", s.tenant), ("dbId", s.db)] {
            if let Some(v) = v {
                body[name] = v.into();
            }
        }
        let r = self.call("POST", &format!("/system/cluster/actions/{}", escape(action)), Some(&body))?;
        r["jobId"].as_str().map(String::from).context("the server named no job")
    }
    pub fn cluster_job(&self, id: &str) -> Result<Value> {
        self.get(&format!("/system/cluster/jobs/{}", escape(id)))
    }
    pub fn cluster_jobs(&self, limit: usize) -> Result<Vec<Value>> {
        Ok(serde_json::from_value(self.get(&format!("/system/cluster/jobs?limit={limit}"))?["jobs"].take())?)
    }
    /// Who did what, newest first, and where the next page starts.
    pub fn cluster_audit(&self, limit: usize, before: Option<&str>) -> Result<(Vec<Value>, Option<String>)> {
        let before = before.map(|b| format!("&before={}", escape(b))).unwrap_or_default();
        let mut r = self.get(&format!("/system/cluster/audit?limit={limit}{before}"))?;
        Ok((serde_json::from_value(r["records"].take())?, r["nextCursor"].as_str().map(String::from)))
    }
    /// Returns the server as it is remembered now.
    pub fn create_peer(&self, name: &str, peer: &Value) -> Result<Value> {
        self.save_peer("POST", name, peer)
    }
    /// What is not named stays.
    pub fn update_peer(&self, name: &str, changes: &Value) -> Result<Value> {
        self.save_peer("PATCH", name, changes)
    }
    fn save_peer(&self, method: &str, name: &str, peer: &Value) -> Result<Value> {
        Ok(self.call(method, &format!("/system/cluster/peers/{}", escape(name)), Some(peer))?["peer"].take())
    }
    pub fn delete_peer(&self, name: &str) -> Result<()> {
        self.call("DELETE", &format!("/system/cluster/peers/{}", escape(name)), None).map(|_| ())
    }

    pub fn config(&self) -> Result<Value> {
        self.get("/system/config")
    }
    /// Returns the name of the copy of what it was before.
    pub fn set_config(&self, config: &Value) -> Result<Option<String>> {
        Ok(self.call("PUT", "/system/config", Some(config))?["backupFile"].as_str().map(String::from))
    }
    /// `{ file, createdAt }`, newest first.
    pub fn config_backups(&self) -> Result<Vec<Value>> {
        Ok(serde_json::from_value(self.get("/system/config/backups")?["backups"].take())?)
    }
    /// The configuration in one of them.
    pub fn config_backup(&self, file: &str) -> Result<Value> {
        Ok(self.get(&format!("/system/config/backups/{}", escape(file)))?["config"].take())
    }

    /// The rules that name someone, sorted.
    pub fn access_of(&self, who: &Principal) -> Result<Vec<String>> {
        let config = self.config()?;
        let rules = config["capabilities"].as_object().into_iter().flatten();
        let mut found: Vec<String> = rules.filter(|(_, l)| named(l, who)).map(|(rule, _)| rule.clone()).collect();
        found.sort();
        Ok(found)
    }
    /// Lets someone do what the rules say, such as `POST:/system/tenants/*`.
    pub fn grant_access(&self, who: &Principal, rules: &[&str]) -> Result<AccessChange> {
        ensure!(!rules.is_empty(), "granting access requires at least one rule");
        self.change_access(|all| {
            let (mut changed, mut unchanged) = (vec![], vec![]);
            for rule in rules {
                let list = all.entry(*rule).or_insert_with(|| json!([]));
                if named(list, who) {
                    unchanged.push(rule.to_string());
                } else if let Some(l) = list.as_array_mut() {
                    l.push(json!({ "username": who.username, "publicsignkey": who.key }));
                    changed.push(rule.to_string());
                }
            }
            (changed, unchanged)
        })
    }
    /// None: in all rules.
    pub fn revoke_access(&self, who: &Principal, rules: Option<&[&str]>) -> Result<AccessChange> {
        self.change_access(|all| {
            let asked: Vec<String> = rules.map_or_else(|| all.keys().cloned().collect(), |r| r.iter().map(|r| r.to_string()).collect());
            let (changed, unchanged): (Vec<_>, Vec<_>) = asked.into_iter().partition(|rule| all.get(rule).is_some_and(|l| named(l, who)));
            for rule in &changed {
                if let Some(l) = all.get_mut(rule).and_then(Value::as_array_mut) {
                    l.retain(|p| !who.is(p));
                }
            }
            all.retain(|rule, l| !changed.contains(rule) || l.as_array().is_none_or(|l| !l.is_empty()));
            (changed, unchanged)
        })
    }
    /// Everything else in the configuration stays as it is.
    fn change_access(&self, change: impl FnOnce(&mut Map<String, Value>) -> (Vec<String>, Vec<String>)) -> Result<AccessChange> {
        let mut config = self.config()?;
        let rules = config["capabilities"].as_object_mut().context("the configuration has no rules")?;
        let (changed, unchanged) = change(rules);
        let backup = if changed.is_empty() { None } else { self.set_config(&config)? };
        Ok(AccessChange { changed, unchanged, backup })
    }
}
fn named(list: &Value, who: &Principal) -> bool {
    list.as_array().is_some_and(|l| l.iter().any(|p| who.is(p)))
}

impl Tenant {
    /// Puts the tenant on a server; its databases follow with the next push. `as_admin` may
    /// create tenants there. `admin` administers this one.
    ///
    /// The server signs when it got what. That counts only if the tenant trusts it, which
    /// has to be written before anything is pushed: `admin_key` is for that. False if the
    /// server is not trusted, because the key is missing.
    pub fn publish_to_server(&self, as_admin: &ServerAdmin, admin: &PublicUserId, admin_key: Option<&Identity>) -> Result<bool> {
        ensure!(same_key(&admin.user_signing_public_key, self.root_admin()), "this is not the administrator of the tenant");
        let key = self.keys().get(self.id(), PUBLIC_INFOS_KEY).map(|k| k.to_vec());
        let key = key.context("Cannot publish to server: $publicinfos key not found in KeyBag")?;
        as_admin.register_tenant(self.id(), &NewTenant { admin, public_infos_key: &key })?;
        let info = as_admin.info()?;
        let Some(witness) = info["signingPublicKey"].as_str().filter(|k| !k.is_empty()) else { return Ok(false) };
        if self.directory()?.is_witness_at(witness, i64::MAX) {
            return Ok(true);
        }
        let own = Some(&as_admin.who).filter(|w| same_key(&w.signing_public_pem, self.root_admin()));
        let Some(key) = admin_key.or(own) else { return Ok(false) };
        self.trust_witness(key, witness, Some(&as_admin.base))?;
        Ok(true)
    }
}
