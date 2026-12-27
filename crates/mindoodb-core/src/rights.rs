//! What a device may do in an open tenant: the rules of `access` applied to the
//! person the directory knows behind a signing key.
//!
//! These are the questions a server asks. It cannot read names or documents, so
//! it matches people by their hashes and leaves rules about fields to clients.
use crate::access::{group_name, Content, Decision, Rules, Who, ADMIN, AUTHOR, EVERYONE};
use crate::crypto::sha256_hex;
use crate::keys::PUBLIC_INFOS_KEY;
use crate::people::{devices, strings, with_wildcards, WIPE};
use crate::trust::{escape, norm, Directory, DIRECTORY_DB, HEAD, WITNESS};
use crate::{now_ms, policy, Entry, Identity, Tenant};
use anyhow::{ensure, Result};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, HashSet};

/// Personal keys of the members, written by themselves.
pub const USER_DIRECTORY_DB: &str = "userdirectory";
pub const JOIN_REQUESTS_DB: &str = "joinrequests";

/// A rule to write. It names people, groups or pseudo names such as `$author`.
#[derive(Clone, Copy, Debug, Default)]
pub struct Rule<'a> {
    pub id: &'a str,
    /// What it is about: `doc_create`, `doc_read` and so on.
    pub op: &'a str,
    /// Empty: all databases.
    pub db: &'a str,
    pub deny: bool,
    pub users: &'a [&'a str],
    pub groups: &'a [&'a str],
    pub pseudo: &'a [&'a str],
    /// Conditions on fields of the document (`withfields`).
    pub fields: Option<&'a Value>,
    pub description: Option<&'a str>,
    /// Only for `doc_deposit`: how many people a deposited document may be for.
    pub max_recipients: Option<i64>,
    /// Only for `doc_deposit`: how the ids of such documents must start.
    pub doc_id_prefixes: Option<&'a [&'a str]>,
}

/// A rule as it is stored, with the names it is about if this user can read them.
#[derive(Clone, Debug)]
pub struct StoredRule {
    pub id: String,
    pub op: String,
    pub db: String,
    pub rule: Value,
    pub users: Option<Vec<String>>,
    pub groups: Option<Vec<String>>,
}

fn rule_doc(id: &str) -> String {
    format!("acl_rule_{}", escape(id))
}
fn witness_doc(public_key: &str) -> String {
    format!("{WITNESS}{}", sha256_hex(public_key.as_bytes()))
}

impl Tenant {
    /// Changes the tenant's access policy, or that of one database. The first
    /// policy switches access control on.
    pub fn set_policy(&self, admin: &Identity, db: Option<&str>, fields: &[(&str, Value)]) -> Result<()> {
        let all: serde_json::Map<String, Value> = fields.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
        policy::check_policy(&all.into(), db.is_some())?;
        let id = db.map_or("acl_defaultpolicy".into(), |db| format!("acl_dbpolicy_{}", escape(db)));
        self.write_kind(admin, &id, "defaultpolicy", fields, &[])
    }
    /// Takes settings of a database away, so that those of the tenant count.
    pub(crate) fn clear_policy(&self, admin: &Identity, db: &str, keys: &[&str]) -> Result<()> {
        let id = format!("acl_dbpolicy_{}", escape(db));
        if self.open_db(DIRECTORY_DB)?.find(&id)?.is_none() {
            return Ok(());
        }
        self.write_kind(admin, &id, "defaultpolicy", &[], keys)
    }
    /// Replaces the rule with the same id.
    pub fn set_rule(&self, admin: &Identity, r: &Rule) -> Result<()> {
        ensure!(!r.id.is_empty(), "rule requires a non-empty id");
        let groups = r.groups.iter().map(|g| self.name_hash(&group_name(g)));
        let mut hashes: Vec<String> = r.users.iter().map(|n| self.name_hash(n)).chain(groups).collect();
        hashes.extend(r.pseudo.iter().map(|p| p.to_string()));
        let mut seen = HashSet::new();
        hashes.retain(|h| seen.insert(h.clone()));
        let named = !r.users.is_empty() || !r.groups.is_empty();
        let sealed = if named { self.seal(&json!({ "usernames": r.users, "groups": r.groups }).to_string())? } else { String::new() };
        let mut fields = vec![
            ("ruleId", json!(r.id)),
            ("dbid", json!(if r.db.is_empty() { "*" } else { r.db })),
            ("action", json!(if r.deny { "deny" } else { "allow" })),
            ("users_hashes", json!(hashes)),
            ("users_encrypted", json!(sealed)),
            ("withfields", r.fields.cloned().unwrap_or(json!([]))),
        ];
        let some = [
            ("description", r.description.map(|d| json!(d))),
            ("maxRecipients", r.max_recipients.map(|n| json!(n))),
            ("docIdPrefixes", r.doc_id_prefixes.map(|p| json!(p))),
        ];
        let gone: Vec<&str> = some.iter().filter(|(_, v)| v.is_none()).map(|(k, _)| *k).collect();
        fields.extend(some.into_iter().filter_map(|(k, v)| Some((k, v?))));
        let mut all: serde_json::Map<String, Value> = fields.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
        all.insert("type".into(), json!(r.op));
        policy::check_rule(&all.into())?;
        self.write_kind(admin, &rule_doc(r.id), r.op, &fields, &gone)
    }
    pub fn delete_rule(&self, admin: &Identity, id: &str) -> Result<()> {
        self.delete_acl(admin, &rule_doc(id))
    }
    /// Rules in force, those for all databases too when asked for one.
    pub fn list_rules(&self, op: Option<&str>, db: Option<&str>) -> Result<Vec<StoredRule>> {
        let read = |rule: Value| {
            let text = |k: &str| rule[k].as_str().map(String::from);
            let named = text("users_encrypted").and_then(|s| serde_json::from_str::<Value>(&self.unseal(&s)?).ok());
            let names = |k: &str| named.as_ref().map(|n| strings(&n[k]));
            let (users, groups) = (names("usernames"), names("groups"));
            Some(StoredRule { id: text("ruleId")?, op: text("type")?, db: text("dbid").unwrap_or("*".into()), users, groups, rule })
        };
        let all = self.directory()?.rules_at(HEAD).rules.into_iter().filter_map(read);
        Ok(all.filter(|r| op.is_none_or(|op| r.op == op) && db.is_none_or(|db| r.db == db || r.db == "*")).collect())
    }

    /// Servers whose receipts count. Only the first administrator decides that.
    pub fn trust_witness(&self, admin: &Identity, public_key: &str, url: Option<&str>) -> Result<()> {
        let mut fields = vec![("witnessPublicKey", json!(public_key))];
        fields.extend(url.map(|u| ("serverUrl", json!(u))));
        self.root_only(admin, "add trusted witnesses")?;
        self.write_kind(admin, &witness_doc(public_key), "trustedwitness", &fields, &[])
    }
    pub fn distrust_witness(&self, admin: &Identity, public_key: &str) -> Result<()> {
        self.root_only(admin, "remove trusted witnesses")?;
        self.delete_acl(admin, &witness_doc(public_key))
    }
    pub(crate) fn root_only(&self, admin: &Identity, what: &str) -> Result<()> {
        ensure!(norm(&admin.signing_public_pem) == norm(self.root_admin()), "Only the root admin key may {what}");
        Ok(())
    }

    /// What the current user could do right now. `doc` is what a document looks like
    /// before and after; without it no condition on fields can be met.
    pub fn can_do(&self, op: &str, db: &str, doc: Option<&Value>) -> Result<Decision> {
        let who = self.who(&self.user().user_signing_public_key, HEAD, true)?;
        Ok(self.directory()?.rules_at(HEAD).decide(op, db, &who, Content::Known { before: doc, after: doc }))
    }
    /// Whether the rules of an earlier time allowed something to a person.
    pub fn was_allowed_at(&self, op: &str, username: &str, db: &str, at: i64, doc: Option<&Value>) -> Result<Decision> {
        let mut who = Who { username: username.into(), usernames: with_wildcards(username), ..Default::default() };
        who.hashes.extend(who.usernames.iter().flat_map(|v| self.name_hashes(v)));
        // Rules no server has stamped yet count from now on.
        let at = if at >= now_ms() { HEAD } else { at };
        self.add_groups(&mut who, at)?;
        who.hashes.insert(EVERYONE.into());
        who.hashes.extend((op == "doc_create").then(|| AUTHOR.to_string()));
        Ok(self.directory()?.rules_at(at).decide(op, db, &who, Content::Known { before: doc, after: doc }))
    }

    /// Which language models may get data of the tenant. None: no limits.
    pub fn llm_policy(&self) -> Result<Option<Value>> {
        Ok(self.directory()?.rules_at(HEAD).default.and_then(|p| policy::read_llm(&p["llm"])))
    }
    /// The gateway for calls. Addresses that are not allowed are left out.
    pub fn media_policy(&self) -> Result<Option<Value>> {
        let Some(mut m) = self.directory()?.rules_at(HEAD).default.and_then(|p| policy::read_media(&p["media"])) else { return Ok(None) };
        if !m["gatewayUrl"].as_str().is_some_and(policy::is_media_gateway) {
            return Ok(None);
        }
        if let Some(urls) = m["mediaUrls"].as_array_mut() {
            urls.retain(|u| u.as_str().is_some_and(policy::is_media_server));
        }
        let empty = m["mediaUrls"].as_array().is_none_or(Vec::is_empty);
        m.as_object_mut().filter(|_| empty).map(|m| m.remove("mediaUrls"));
        Ok(Some(m))
    }
    /// The gateway for event and booking websites.
    pub fn events_policy(&self) -> Result<Option<Value>> {
        let Some(mut e) = self.directory()?.rules_at(HEAD).default.and_then(|p| policy::read_events(&p["events"])) else { return Ok(None) };
        if let Some(e) = e.as_object_mut() {
            e.retain(|_, u| u.as_str().is_some_and(policy::is_event_gateway));
        }
        Ok(Some(e).filter(|e| e["gatewayUrl"].is_string()))
    }
    /// Whether the assistant may work with the tenant's data for the current user.
    pub fn can_use_llm(&self) -> Result<Decision> {
        self.assistant(Rules::decide_llm_use)
    }
    pub fn can_use_voice(&self) -> Result<Decision> {
        self.assistant(Rules::decide_llm_voice)
    }
    fn assistant(&self, decide: impl Fn(&Rules, &Who) -> Decision) -> Result<Decision> {
        let (d, me) = (self.directory()?, &self.user().user_signing_public_key);
        if d.is_admin_at(me, HEAD) {
            return Ok(Decision { allowed: true, reason: "tenant admin".into(), rule: None, by_fields: false });
        }
        Ok(decide(&d.rules_at(HEAD), &self.who(me, HEAD, false)?))
    }

    pub(crate) fn delete_acl(&self, admin: &Identity, id: &str) -> Result<()> {
        let db = self.open_db(DIRECTORY_DB)?;
        db.find(id)?.map_or(Ok(()), |d| db.delete_as(admin, &d.id))
    }
    pub(crate) fn write_kind(&self, admin: &Identity, id: &str, kind: &str, fields: &[(&str, Value)], gone: &[&str]) -> Result<()> {
        let mut all = vec![("form", json!("accesscontrol")), ("type", json!(kind))];
        all.extend(fields.iter().cloned());
        self.write_acl(admin, id, &all, gone)
    }
    pub(crate) fn write_acl(&self, admin: &Identity, id: &str, fields: &[(&str, Value)], remove: &[&str]) -> Result<()> {
        let db = self.open_db(DIRECTORY_DB)?;
        match db.find(id)? {
            Some(mut doc) => {
                let has: Vec<&str> = remove.iter().filter(|k| matches!(doc.get(**k), Ok(Some(_)))).copied().collect();
                db.edit_as(admin, &mut doc, fields, &has)
            }
            None => db.create_as(admin, Some(id), PUBLIC_INFOS_KEY, fields).map(|_| ()),
        }
    }

    /// The person behind a key as rules see them at `at`.
    pub fn who(&self, pem: &str, at: i64, is_author: bool) -> Result<Who> {
        Ok(self.who_in(&*self.directory()?, pem, at, is_author))
    }
    /// The same for a directory that is just being read.
    pub(crate) fn who_in(&self, d: &Directory, pem: &str, at: i64, is_author: bool) -> Who {
        self.who_with(d, pem, at, at, is_author)
    }
    /// For what somebody may do now because of something from `at`: with the groups of today.
    pub(crate) fn who_today(&self, d: &Directory, pem: &str, at: i64) -> Who {
        self.who_with(d, pem, at, HEAD, false)
    }
    fn who_with(&self, d: &Directory, pem: &str, at: i64, groups_at: i64, is_author: bool) -> Who {
        let mut who = self.person(d, pem, at);
        self.add_groups_in(d, &mut who, groups_at);
        who.hashes.insert(EVERYONE.into());
        who.hashes.extend(d.is_admin_at(pem, at).then(|| ADMIN.to_string()));
        who.hashes.extend(is_author.then(|| AUTHOR.to_string()));
        who
    }
    /// The groups at `at` of the person whose hashes are known already.
    pub(crate) fn add_groups(&self, who: &mut Who, at: i64) -> Result<()> {
        self.add_groups_in(&*self.directory()?, who, at);
        Ok(())
    }
    fn add_groups_in(&self, d: &Directory, who: &mut Who, at: i64) {
        let groups = d.groups_for(at);
        // Groups can be members of groups.
        while let Some((name, _)) =
            groups.iter().find(|(name, members)| !who.groups.contains(name) && members.iter().any(|m| who.hashes.contains(m)))
        {
            who.groups.push(name.clone());
            who.hashes.extend(self.name_hashes(name));
        }
    }
    /// Without groups. Empty for an administrator, who is no person of the
    /// tenant, and for a device without a grant.
    fn person(&self, d: &Directory, pem: &str, at: i64) -> Who {
        let key = norm(pem);
        let mut who = Who::default();
        if d.is_admin_at(pem, at) || !d.is_granted_at(pem, at) {
            return who;
        }
        let holds = |v: &Value| v["type"] == "grantaccess" && devices(v).iter().any(|d| !d.revoked && norm(&d.signing_public_key) == key);
        let certified =
            |v: &Value| d.is_certified_at(pem, at) && v["type"] == "grantaccess" && v["username_hash"].as_str() == d.user_hash_at(pem, at);
        let mut grants = d.records.iter().rev();
        let Some((_, grant)) = grants.clone().find(|(_, v)| holds(v)).or_else(|| grants.find(|(_, v)| certified(v))) else {
            return who;
        };
        who.hashes.extend(strings(&grant["identity_hashes"]));
        who.hashes.extend(grant["username_hash"].as_str().map(String::from));
        let details = grant["user_details_encrypted"].as_str().and_then(|s| self.unseal(s));
        if let Some(name) = details.and_then(|d| Some(serde_json::from_str::<Value>(&d).ok()?["username"].as_str()?.to_string())) {
            who.usernames = with_wildcards(&name);
            who.hashes.extend(who.usernames.iter().flat_map(|v| self.name_hashes(v)));
            who.username = name;
        }
        who
    }

    /// What verdicts read about signers whatever the time of the entry: their names, and what
    /// guests may do. As checksums; another one means that any entry of theirs may be judged
    /// differently.
    pub(crate) fn signers(&self, d: &Directory, keys: &[String]) -> Vec<String> {
        let mut by_key: HashMap<String, Vec<usize>> = HashMap::new();
        let mut by_owner: HashMap<&str, Vec<usize>> = HashMap::new();
        for (i, (_, v)) in d.records.iter().enumerate().filter(|(_, (_, v))| v["type"] == "grantaccess") {
            for device in devices(v) {
                by_key.entry(norm(&device.signing_public_key)).or_default().push(i);
            }
            if let Some(hash) = v["username_hash"].as_str() {
                by_owner.entry(hash).or_default().push(i);
            }
        }
        let of = |pem: &String| {
            let key = norm(pem);
            let mut grants: BTreeSet<usize> = by_key.get(&key).into_iter().flatten().copied().collect();
            grants.extend(d.owners_of(&key).filter_map(|hash| by_owner.get(hash)).flatten());
            let of_grant = |i: usize| {
                let (id, v) = &d.records[i];
                let holds = devices(v).iter().any(|d| !d.revoked && norm(&d.signing_public_key) == key);
                let name = v["user_details_encrypted"].as_str().and_then(|s| self.unseal(s));
                format!("{id} {holds} {} {} {name:?}\n", v["username_hash"], v["identity_hashes"])
            };
            let grants: String = grants.into_iter().map(of_grant).collect();
            sha256_hex(format!("{grants}{}{}", d.guests.about(pem), d.is_admin_at(pem, HEAD)).as_bytes())
        };
        keys.iter().map(of).collect()
    }

    /// Whether an entry that arrives now may be stored. `created` is the author of
    /// the document's first entry with the time it counts from.
    pub fn may_write(&self, rules: &Rules, entry: &Entry, db: &str, created: Option<(&str, i64)>) -> Result<Decision> {
        let (op, key) = (entry.meta.entry_type.as_str(), entry.meta.created_by_public_key.as_str());
        let d = self.directory()?;
        let is_author = op == "doc_create" || created.is_some_and(|c| d.is_same_person(c, (key, HEAD)));
        Ok(rules.decide(op, db, &self.who(key, HEAD, is_author)?, Content::Unknown))
    }

    /// Whether a device may only read and write the documents that its user created.
    pub fn is_limited_to_own(&self, pem: &str, db: &str) -> Result<bool> {
        let d = self.directory()?;
        if db == DIRECTORY_DB || db == USER_DIRECTORY_DB || d.is_admin_at(pem, HEAD) {
            return Ok(false);
        }
        Ok(!d.rules_at(HEAD).decide_read_all(db, &self.who(pem, HEAD, false)?).allowed)
    }

    /// Document keys that were taken away from the user: a server neither sends
    /// them entries under these keys nor takes any.
    pub fn revoked_keys(&self, pem: &str) -> Result<HashSet<String>> {
        let d = self.directory()?;
        let who = self.person(&d, pem, HEAD);
        let is_his = |(_, v): &(&String, &Value)| strings(&v["pullfrom_users_hashes"]).iter().any(|h| who.hashes.contains(h));
        let keys = d.acl_docs("keydistribution").filter(is_his).filter_map(|(_, v)| v["keyId"].as_str());
        Ok(keys.filter(|k| *k != PUBLIC_INFOS_KEY).map(String::from).collect())
    }

    /// The directory document that asks a device to erase the tenant.
    pub fn wipe_doc(&self, pem: &str) -> Result<Option<String>> {
        let key = norm(pem);
        let asks = |v: &Value| strings(&v[WIPE]).iter().any(|k| norm(k) == key);
        Ok(self.directory()?.records.iter().find(|(_, v)| asks(v)).map(|(id, _)| id.clone()))
    }
    /// The encryption key of a device that shall erase the tenant, to send it that document. It
    /// may be revoked by now, or its person took the certificate back.
    pub(crate) fn encryption_key_to_wipe(&self, pem: &str) -> Result<Option<String>> {
        let (key, d) = (norm(pem), self.directory()?);
        if self.wipe_doc(pem)?.is_none() {
            return Ok(None);
        }
        let grants = d.records.iter().filter(|(_, v)| v["type"] == "grantaccess");
        let listed = grants.flat_map(|(_, v)| devices(v)).map(|d| (d.signing_public_key, d.encryption_public_key));
        let certified = d.certificates.iter().map(|c| (c.signing_public_key.clone(), c.encryption_public_key.clone()));
        Ok(listed.chain(certified).find(|(s, e)| norm(s) == key && !e.is_empty()).map(|(_, e)| e))
    }
}
