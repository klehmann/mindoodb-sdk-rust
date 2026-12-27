//! What the directory said, change by change, for whoever wants to show how people, groups and
//! rights came to be (reference: `DirectoryStateNode.ts`).
//!
//! Each step names one thing and what it is from then on. The steps up to a time together are the
//! directory at that time, as verdicts see it.
use crate::access::{group_name, is_rule_type};
use crate::admins::Window;
use crate::people::{devices, strings, WIPE};
use crate::person::SelfGrant;
use crate::policy::{read_policy, read_rule};
use crate::trust::{is_acl, is_group, norm, text, unescape, Directory, Revision, DB_POLICY, DEFAULT_POLICY, HEAD};
use crate::{now_ms, Tenant};
use anyhow::Result;
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap};

/// The kinds of things. The names are those of the maps of the TypeScript variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum What {
    DefaultPolicy,
    /// By the name of the database.
    DbPolicies,
    /// All rules of one type.
    RulesByType,
    /// By name, lower-case.
    GroupsByName,
    /// By the hash of the name.
    UsersByHash,
    /// By key.
    TrustedWitnessKeys,
    /// By key, without whitespace.
    AdminKeys,
}
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Step {
    /// A server's time. For a change that none has received yet it is now.
    pub at: i64,
    pub what: What,
    pub name: String,
    /// None: it is gone.
    pub now: Option<Value>,
}

/// What one document says about a person.
struct Grant {
    user: String,
    /// Keys for signing and encryption.
    active: Vec<(String, String)>,
    revoked: Vec<String>,
    wipe: Vec<String>,
    self_grant: Option<SelfGrant>,
}
impl Grant {
    fn read(v: &Value) -> Option<Self> {
        let user = v["username_hash"].as_str()?.to_string();
        let (revoked, active): (Vec<_>, Vec<_>) = devices(v).into_iter().partition(|d| d.revoked);
        Some(Self {
            user,
            active: active.into_iter().map(|d| (d.signing_public_key, d.encryption_public_key)).collect(),
            revoked: revoked.into_iter().map(|d| d.signing_public_key).collect(),
            wipe: strings(&v[WIPE]),
            self_grant: SelfGrant::read(v),
        })
    }
}

fn add_new(all: &mut Vec<String>, more: &[String]) {
    more.iter().for_each(|m| {
        if !all.contains(m) {
            all.push(m.clone());
        }
    });
}

/// Several documents may be about the same person or group, so each says only its part.
#[derive(Default)]
struct Walk {
    steps: Vec<Step>,
    grants: BTreeMap<String, Grant>,
    groups: BTreeMap<String, (String, Vec<String>)>,
    rules: HashMap<String, Vec<Value>>,
    admins: HashMap<String, Window>,
}
impl Walk {
    fn step(&mut self, at: i64, what: What, name: &str, now: Option<Value>) {
        self.steps.push(Step { at, what, name: name.into(), now });
    }
    fn person(&mut self, at: i64, user: &str) {
        let (mut active, mut revoked, mut wipe): (Vec<(String, String)>, Vec<String>, Vec<String>) = Default::default();
        let mut self_grant: Option<&SelfGrant> = None;
        let mut any = false;
        for g in self.grants.values().filter(|g| g.user == user) {
            any = true;
            let new: Vec<_> = g.active.iter().filter(|(k, _)| active.iter().all(|(o, _)| o != k)).cloned().collect();
            active.extend(new);
            add_new(&mut revoked, &g.revoked);
            add_new(&mut wipe, &g.wipe);
            self_grant = self_grant.into_iter().chain(&g.self_grant).reduce(|a, b| if b.granted_at > a.granted_at { b } else { a });
        }
        let mut now = json!({
            "usernameHash": user, "active": !active.is_empty(), "wipeRequestedSigningKeys": wipe,
            "signingKeys": active.iter().map(|(k, _)| k).collect::<Vec<_>>(),
            "encryptionKeys": active.iter().map(|(_, k)| k).collect::<Vec<_>>(),
        });
        if let Some(s) = self_grant {
            now["deviceSelfGrant"] = json!({ "signingPublicKey": s.signing_public_key, "grantedAt": s.granted_at });
            if let Some(t) = s.revoked_at {
                now["deviceSelfGrant"]["revokedAt"] = json!(t);
            }
        }
        if !revoked.is_empty() {
            revoked.retain(|k| active.iter().all(|(a, _)| a != k));
            now["revokedSigningKeys"] = json!(revoked);
        }
        self.step(at, What::UsersByHash, user, any.then_some(now));
    }
    fn group(&mut self, at: i64, name: &str) {
        let (mut members, mut any) = (vec![], false);
        for (_, more) in self.groups.values().filter(|(n, _)| n == name) {
            any = true;
            add_new(&mut members, more);
        }
        self.step(at, What::GroupsByName, name, any.then(|| json!({ "name": name, "memberHashes": members })));
    }

    /// `v` is what the document said last, if it is deleted now.
    fn take(&mut self, at: i64, id: &str, v: &Value, deleted: bool) {
        if v["form"] == "useroperation" && v["type"] == "grantaccess" {
            let new = Grant::read(v).filter(|_| !deleted);
            let user = new.as_ref().map(|g| g.user.clone());
            let old = match new {
                Some(g) => self.grants.insert(id.into(), g),
                None if deleted => self.grants.remove(id),
                None => return,
            };
            if let Some(o) = old.filter(|o| Some(&o.user) != user.as_ref()) {
                self.person(at, &o.user);
            }
            return user.iter().for_each(|u| self.person(at, u));
        }
        let new = text(v, "groupName").filter(|_| is_group(v) && !deleted).map(group_name);
        let old = match &new {
            Some(name) => self.groups.insert(id.into(), (name.clone(), strings(&v["members_hashes"]))),
            None => self.groups.remove(id),
        };
        if let Some((name, _)) = old.filter(|(name, _)| Some(name) != new.as_ref()) {
            self.group(at, &name);
        }
        if let Some(name) = new {
            return self.group(at, &name);
        }
        if v["form"] == "accesscontrol" {
            self.take_right(at, id, v, deleted);
        }
    }
    fn take_right(&mut self, at: i64, id: &str, v: &Value, deleted: bool) {
        let kind = v["type"].as_str().unwrap_or_default();
        if is_acl(v, "defaultpolicy") {
            // Deleting a policy does not lift it.
            match id.strip_prefix(DB_POLICY).and_then(unescape) {
                _ if deleted => {}
                Some(db) => self.step(at, What::DbPolicies, &db, Some(read_policy(v))),
                None if id == DEFAULT_POLICY => self.step(at, What::DefaultPolicy, "", Some(read_policy(v))),
                None => {}
            }
        } else if let Some(key) = text(v, "witnessPublicKey").filter(|_| kind == "trustedwitness") {
            let mut now = json!({ "form": "accesscontrol", "type": kind, "witnessPublicKey": key });
            if let Some(url) = v["serverUrl"].as_str() {
                now["serverUrl"] = json!(url);
            }
            self.step(at, What::TrustedWitnessKeys, key, (!deleted).then_some(now));
        } else if let Some(key) = text(v, "signingPublicKey").filter(|_| kind == "adminkey") {
            let name = norm(key);
            let window = if deleted { None } else { Window::read(v, at, self.admins.get(&name).copied()) };
            let Some(w) = window else {
                self.admins.remove(&name);
                return self.step(at, What::AdminKeys, &name, None);
            };
            self.admins.insert(name.clone(), w);
            let encryption = v["encryptionPublicKey"].as_str().unwrap_or_default();
            let mut now = json!({ "signingPublicKey": key, "encryptionPublicKey": encryption, "validFrom": w.from, "revisionTime": at });
            if let Some(l) = text(v, "label") {
                now["label"] = json!(l.trim());
            }
            if let Some(t) = w.until {
                now["validUntil"] = json!(t);
            }
            self.step(at, What::AdminKeys, &name, Some(now));
        } else if let Some(rule) = v["ruleId"].as_str().filter(|_| is_rule_type(kind)) {
            let all = self.rules.entry(kind.into()).or_default();
            all.retain(|r| r["ruleId"] != rule);
            all.extend((!deleted).then(|| read_rule(v)));
            let now = json!(all);
            self.step(at, What::RulesByType, kind, Some(now));
        }
    }
}

impl Directory {
    /// All steps, oldest first.
    pub fn past(&self) -> Vec<Step> {
        let mut all: Vec<(i64, &str, &Value, bool)> = vec![];
        for (id, revs) in self.versions() {
            let mut last = None;
            for Revision { at, data } in revs.iter() {
                last = data.as_ref().or(last);
                all.extend(last.map(|v| (*at, id, v, data.is_none())));
            }
        }
        // Stable, so the versions of a document stay in their order.
        all.sort_by_key(|(at, ..)| *at);
        let (now, mut walk) = (now_ms(), Walk::default());
        for (at, id, v, deleted) in all {
            walk.take(if at == HEAD { now } else { at }, id, v, deleted);
        }
        walk.steps
    }
}

impl Tenant {
    /// How people, groups and rights came to be what they are.
    pub fn directory_past(&self) -> Result<Vec<Step>> {
        Ok(self.directory()?.past())
    }
}

/// Puts steps together. For tests, and to see how it is meant.
pub fn at_time(steps: &[Step], at: i64) -> Map<String, Value> {
    let mut out = Map::new();
    for s in steps.iter().filter(|s| s.at <= at) {
        let what = json!(s.what).as_str().unwrap_or_default().to_string();
        let all = out.entry(what).or_insert_with(|| json!({}));
        match &s.now {
            Some(v) => all[&s.name] = v.clone(),
            None => _ = all.as_object_mut().map(|a| a.remove(&s.name)),
        }
    }
    out
}
