//! The directory for a client that has its own idea of it, such as Haven: the calls and answers of
//! `MindooTenantDirectory` in the TypeScript variant, as JSON. Apps use `admin.rs` instead.
use super::App;
use crate::access::{Content, Decision};
use crate::admins::{AdminKey, NewAdmin, Status};
use crate::admissions::{AdmissionInfo, GuestRight, NewAdmission, NewChat};
use crate::attribution::Attribution;
use crate::audience::{self, Audience, SyncSetup};
use crate::certificates::Certificate;
use crate::crypto::{unlock_key, EncryptedPrivateKey, Identity};
use crate::db::Db;
use crate::distribution::{Distribution, KeyVersion, Recipient, Share};
use crate::guests::{NewTicket, PinKind, TicketInfo, TicketMode};
use crate::people::{Device, UserChange};
use crate::person::SelfGrant;
use crate::personal::{Access, Mode, PersonalRights};
use crate::pin::Cost;
use crate::policy::read_policy;
use crate::purge::PurgeRequest;
use crate::rights::{Rule, StoredRule, USER_DIRECTORY_DB};
use crate::trust::{DIRECTORY_DB, HEAD};
use crate::user::{PublicUserId, SIGNING};
use crate::Tenant;
use anyhow::{Context, Result};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

#[derive(Deserialize)]
pub(super) struct Call {
    pub call: String,
    #[serde(default)]
    pub args: Vec<Value>,
    /// Who signs a change.
    #[serde(default)]
    admin: Option<AdminKeyFile>,
}
#[derive(Deserialize)]
struct AdminKeyFile {
    key: EncryptedPrivateKey,
    password: String,
}

impl AdminKeyFile {
    fn open(&self, t: &Tenant) -> Result<Identity> {
        t.who.signing_with(&unlock_key(&self.key, &self.password, SIGNING).context("the key of the administrator cannot be opened")?)
    }
}
impl Call {
    pub fn admin(&self, t: &Tenant) -> Result<Option<Identity>> {
        self.admin.as_ref().map(|a| a.open(t)).transpose()
    }
}
/// What applies to a change of a document.
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(super) struct Writing {
    attribution: Option<Attribution>,
    bypass_access_control_precheck: bool,
    signer: Option<AdminKeyFile>,
}
impl Writing {
    pub fn to<'d>(&self, db: Db<'d>) -> Result<Db<'d>> {
        let db = if self.bypass_access_control_precheck { db.without_precheck() } else { db };
        self.attribution.as_ref().map_or(Ok(db.clone()), |a| db.attributed(a))
    }
    pub fn signer(&self, t: &Tenant) -> Result<Option<Identity>> {
        self.signer.as_ref().map(|a| a.open(t)).transpose()
    }
}

type Texts = BTreeMap<String, String>;
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
struct GrantChange {
    details: Option<Texts>,
    device_labels: Texts,
    revoke_signing_keys: Vec<String>,
    restore_signing_keys: Vec<String>,
    wipe_signing_keys: Option<Vec<String>>,
    /// Null ends the permission.
    #[serde(deserialize_with = "given")]
    device_self_grant: Option<Option<String>>,
}
fn given<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Option<Option<String>>, D::Error> {
    Option::deserialize(d).map(Some)
}
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
struct Revoke {
    signing_keys: Vec<String>,
    encryption_keys: Vec<String>,
    request_data_wipe: bool,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NewUser {
    user_id: Value,
    #[serde(default)]
    user_details: Value,
    #[serde(default)]
    label: Value,
    #[serde(default)]
    options: Value,
}
/// Who wants to do what.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Asked {
    #[serde(default)]
    op: String,
    dbid: String,
    signing_key: String,
    #[serde(default)]
    trusted_time: i64,
    #[serde(default)]
    is_author: bool,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct NewRule {
    rule_id: String,
    #[serde(rename = "type")]
    op: String,
    #[serde(default)]
    dbid: String,
    action: Option<String>,
    #[serde(default, rename = "users_hashes")]
    hashes: Vec<String>,
    #[serde(default)]
    usernames: Vec<String>,
    #[serde(default)]
    groups: Vec<String>,
    withfields: Option<Value>,
    description: Option<String>,
    max_recipients: Option<i64>,
    doc_id_prefixes: Option<Vec<String>>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NewKeys {
    key_id: String,
    #[serde(default)]
    key_versions: Vec<Version>,
    title: Option<String>,
    comment: Option<String>,
    #[serde(default)]
    pushto: Vec<Pushed>,
    #[serde(default)]
    pullfrom: Vec<Named>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Version {
    #[serde(default)]
    created_at: i64,
    fingerprint: String,
}
#[derive(Deserialize)]
struct Pushed {
    username: String,
    devices: BTreeMap<String, Texts>,
}
#[derive(Deserialize)]
struct Named {
    username: String,
}
/// Of an app or a list of databases.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NewPolicy {
    #[serde(alias = "appId", alias = "policyId")]
    id: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    mode: String,
    #[serde(default)]
    title: String,
    comment: Option<String>,
    #[serde(default)]
    app_data: Value,
    #[serde(default)]
    database_ids: Vec<String>,
    #[serde(default)]
    prepared_by_public_key: String,
    #[serde(default)]
    pushto_usernames: Vec<String>,
    #[serde(default)]
    pushto_groups: Vec<String>,
    #[serde(default)]
    pullfrom_usernames: Vec<String>,
    #[serde(default)]
    pullfrom_groups: Vec<String>,
}
impl NewPolicy {
    fn audience(&self) -> Audience {
        Audience {
            users: self.pushto_usernames.clone(),
            groups: self.pushto_groups.clone(),
            not_users: self.pullfrom_usernames.clone(),
            not_groups: self.pullfrom_groups.clone(),
        }
    }
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NewAdminKey {
    signing_public_key: String,
    encryption_public_key: String,
    name: String,
    label: Option<String>,
    valid_from: Option<i64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GuestTicket {
    mode: TicketMode,
    db_id: String,
    doc_id: Option<String>,
    display_name: String,
    expires_at: i64,
    valid_from: Option<i64>,
    max_call_ms: Option<i64>,
    purpose: Option<String>,
    max_docs: Option<i64>,
    max_uses: Option<i64>,
    max_bytes: Option<i64>,
    remember_days: Option<i64>,
    public_key: Option<String>,
    pin: Option<String>,
    #[serde(flatten)]
    more: PinOptions,
}
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct PinOptions {
    pin_kind: Option<PinKind>,
    pin_hint: Option<String>,
    pin_params: PinCost,
}
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct PinCost {
    #[serde(alias = "memoryKiB", alias = "m")]
    memory_kib: Option<u32>,
    #[serde(alias = "t")]
    iterations: Option<u32>,
    #[serde(alias = "p")]
    parallelism: Option<u32>,
}
impl PinCost {
    fn cost(&self) -> Cost {
        let usual = Cost::default();
        Cost {
            memory_kib: self.memory_kib.unwrap_or(usual.memory_kib),
            iterations: self.iterations.unwrap_or(usual.iterations),
            parallelism: self.parallelism.unwrap_or(usual.parallelism),
        }
    }
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GuestIn {
    ticket_id: String,
    guest_signing_key: String,
    guest_encryption_key: String,
    #[serde(default)]
    rights: Vec<GuestRight>,
    read_from: Option<i64>,
    chat: Option<ChatIn>,
    expires_at: Option<i64>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ChatIn {
    group_doc_id: String,
    #[serde(default)]
    read_prefixes: Vec<String>,
    write_prefix: Option<String>,
}
type Lists = BTreeMap<String, Vec<String>>;
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
struct Personal {
    deposit_prefixes: Option<Vec<String>>,
    access_prefixes: Option<Vec<String>>,
    deposit_doc_id_prefixes: Lists,
    deposit_databases: Lists,
}

fn ticket(t: &Tenant, i: &TicketInfo) -> Result<Value> {
    // A call belongs to nobody; its database stands for it.
    let owner = t.owner_of(&i.ticket.db_id)?.map_or((String::new(), i.ticket.db_id.clone()), |o| (o.prefix, o.id));
    Ok(json!({
        "ticketId": i.ticket.ticket_id, "docId": i.doc, "record": i.ticket.to_value(), "creatorSigningKey": i.by, "createdAtTrusted": i.at,
        "owner": { "prefix": owner.0, "grantDocId": owner.1 }, "deleted": i.deleted,
    }))
}
fn admission(i: &AdmissionInfo) -> Value {
    let mut v = json!({
        "admissionId": i.admission.admission_id, "docId": i.doc, "record": i.admission.to_value(), "admittedBySigningKey": i.by,
        "createdAtTrusted": i.at, "revoked": i.ended, "validSince": i.valid_since, "maxLifetimeMs": i.max_lifetime,
    });
    if i.invited {
        v["chatInvitation"] = json!(true);
    }
    v
}
fn formed(v: impl serde::Serialize, form: &str) -> Value {
    let mut v = json!(v);
    if v.is_object() {
        v["form"] = json!(form);
    }
    v
}

fn refs(all: &[String]) -> Vec<&str> {
    all.iter().map(String::as_str).collect()
}
fn pairs(all: &Texts) -> Vec<(&str, &str)> {
    all.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect()
}
fn fields(all: &Map<String, Value>) -> Vec<(&str, Value)> {
    all.iter().map(|(k, v)| (k.as_str(), v.clone())).collect()
}
/// Without what is not known.
fn some(v: Value) -> Value {
    match v {
        Value::Object(all) => all.into_iter().filter(|(_, v)| !v.is_null()).collect::<Map<_, _>>().into(),
        v => v,
    }
}
fn device(d: &Device) -> Value {
    let mut v = some(json!({
        "signingPublicKey": d.signing_public_key,
        "encryptionPublicKey": d.encryption_public_key,
        "label": d.label,
        "addedAt": d.added_at,
        "revoked": d.revoked.then_some(true),
        "revokedAt": d.revoked_at,
    }));
    for (k, more) in d.more() {
        v[k] = more.clone();
    }
    v
}
fn decision(d: Decision) -> Value {
    some(json!({ "allowed": d.allowed, "reason": d.reason, "matchedRuleId": d.rule, "tier": if d.by_fields { "tier2" } else { "tier1" } }))
}
fn access(a: &Access) -> Value {
    let mut v = json!({ "mode": if a.reads() { "read" } else { "none" }, "reason": a.reason });
    match &a.mode {
        Mode::None | Mode::Read => {}
        Mode::WriteOnly(all) if all.is_empty() => v["readOnly"] = json!(true),
        Mode::WriteOnly(all) => v["writeDocIdPrefixes"] = json!(all),
        Mode::WriteExcept(all) => v["denyWriteDocIdPrefixes"] = json!(all),
        Mode::Deposit(d) => {
            (v["mode"], v["maxRecipients"]) = (json!("deposit"), json!(d.max_recipients));
            if !d.doc_ids.is_empty() {
                v["docIdPrefixes"] = json!(d.doc_ids);
            }
            if let Some(l) = d.limits {
                v["internalMail"] = json!({ "maxBytesPerMail": l.bytes, "maxMailsPerHour": l.per_hour });
            }
        }
    }
    v
}
fn version(v: &KeyVersion) -> Value {
    json!({ "createdAt": v.created_at, "fingerprint": v.fingerprint })
}
fn recipient(t: &Tenant, r: &Recipient) -> Value {
    json!({ "username": r.username, "username_hash": t.name_hash(&r.username), "devices": r.wraps })
}
fn distribution(d: Distribution) -> Value {
    json!({
        "keyId": d.key_id, "title": d.title, "comment": d.comment, "keyVersions": d.versions.iter().map(version).collect::<Vec<_>>(),
        "preparedByPublicKey": d.prepared_by, "pushto_users_hashes": d.push_hashes, "pushto_users_keys": d.push_keys,
        "pullfrom_users_hashes": d.pull_hashes, "pushtoUsernames": d.push_names, "pullfromUsernames": d.pull_names,
    })
}
fn rule(r: StoredRule) -> Value {
    let mut v = r.rule;
    // What every document has.
    if let Some(all) = v.as_object_mut() {
        all.retain(|k, _| !k.starts_with('_'));
    }
    if let (Some(users), Some(groups)) = (r.users, r.groups) {
        v["targets"] = json!({ "usernames": users, "groups": groups });
    }
    v
}
fn admin_key(k: &AdminKey) -> Value {
    let status = match k.status {
        Status::Scheduled => "scheduled",
        Status::Active => "active",
        Status::Ending => "ending",
        Status::Ended => "ended",
    };
    some(json!({
        "signingPublicKey": k.signing_public_key, "encryptionPublicKey": k.encryption_public_key, "name": k.name, "label": k.label,
        "validFrom": k.window.from, "validUntil": k.window.until, "revisionTime": k.changed_at, "status": status, "active": k.is_active(), "pending": k.pending,
    }))
}

impl App {
    /// Answers one call of the directory. `None`: this one does not exist here.
    pub fn directory(&self, request: &str) -> Result<Option<String>> {
        let c: Call = serde_json::from_str(request).context("the request is not valid")?;
        let out = answer(&self.tenant, &c.call, &c.args, c.admin(&self.tenant)?.as_ref())?;
        Ok(out.map(|v| v.to_string()))
    }
}

pub(super) fn answer(t: &Tenant, call: &str, args: &[Value], admin: Option<&Identity>) -> Result<Option<Value>> {
    fn arg<T: DeserializeOwned>(args: &[Value], i: usize) -> Result<T> {
        serde_json::from_value(args.get(i).cloned().unwrap_or_default()).with_context(|| format!("argument {} is not valid", i + 1))
    }
    let text = |i: usize| arg::<String>(args, i);
    let maybe = |i: usize| arg::<Option<Value>>(args, i);
    // Whoever asks about now took the time a moment ago. What no server has seen yet shall count then.
    let at = |at: i64| if at > crate::now_ms() - 2_000 { HEAD } else { at };
    let time = |i: usize| arg::<i64>(args, i).map(at);
    let signer = || admin.context("this needs the key of an administrator");
    let done = |_: ()| Value::Null;
    let hashes = |names: &[String]| -> Vec<String> { names.iter().map(|n| t.name_hash(n)).collect() };
    let group_hashes = |names: &[String]| -> Vec<String> { names.iter().map(|n| t.name_hash(&crate::access::group_name(n))).collect() };
    let for_whom = |mut v: Value, a: &Audience| -> Value {
        v["pushto_users_hashes"] = json!(hashes(&a.users));
        v["pushto_groups_hashes"] = json!(group_hashes(&a.groups));
        v["pullfrom_users_hashes"] = json!(hashes(&a.not_users));
        v["pullfrom_groups_hashes"] = json!(group_hashes(&a.not_groups));
        v["pushtoUsernames"] = json!(a.users);
        v["pushtoGroups"] = json!(a.groups);
        v["pullfromUsernames"] = json!(a.not_users);
        v["pullfromGroups"] = json!(a.not_groups);
        v
    };
    Ok(Some(match call {
        // ---- people
        "registerUser" => {
            let user: PublicUserId = arg(args, 0)?;
            let (details, label): (Option<Texts>, Option<String>) = (arg(args, 1)?, arg(args, 2)?);
            let keys: Option<Vec<String>> = match maybe(3)? {
                Some(o) => serde_json::from_value(o["distributeKeyIds"].clone())?,
                None => None,
            };
            let admin = signer()?;
            t.register_user_with(admin, &user, label.as_deref(), keys.as_deref().map(refs).as_deref())?;
            if let Some(d) = details {
                t.update_user(admin, &user.username, &UserChange { details: Some(&pairs(&d)), ..Default::default() })?;
            }
            Value::Null
        }
        "revokeUser" => {
            let (name, o): (String, Revoke) = (text(0)?, arg(args, 1)?);
            let admin = signer()?;
            let all = t.profile(&name)?;
            let is_meant = |d: &&Device| {
                let is_all = o.signing_keys.is_empty() && o.encryption_keys.is_empty();
                is_all || o.signing_keys.contains(&d.signing_public_key) || o.encryption_keys.contains(&d.encryption_public_key)
            };
            let certified = t.certified_devices(&name)?;
            let keys: Vec<&str> = all.active.iter().chain(&certified).filter(is_meant).map(|d| d.signing_public_key.as_str()).collect();
            t.update_user(admin, &name, &UserChange { revoke: &keys, ..Default::default() })?;
            if o.request_data_wipe {
                t.request_wipe(admin, &name, &keys)?;
            }
            Value::Null
        }
        "registerUsers" => {
            let all: Vec<NewUser> = arg(args, 0)?;
            for u in all {
                answer(t, "registerUser", &[u.user_id, u.user_details, u.label, u.options], admin)?;
            }
            Value::Null
        }
        "removeUserKeys" => {
            let how = json!({ "signingKeys": arg::<Vec<String>>(args, 1)?, "encryptionKeys": arg::<Vec<String>>(args, 2)? });
            if how["signingKeys"] == json!([]) && how["encryptionKeys"] == json!([]) {
                return Ok(Some(Value::Null));
            }
            return answer(t, "revokeUser", &[json!(text(0)?), how], admin);
        }
        "isUserRevoked" => json!(t.profile(&text(0)?)?.active.is_empty()),
        "listCertifiedDevices" => {
            let (d, hash) = (t.directory()?, text(0)?);
            let mut seen = std::collections::HashSet::new();
            let his = d.certificates.iter().filter(|c| c.username_hash == hash && d.user_hash_at(&c.signing_public_key, HEAD) == Some(&hash));
            let now = his.filter(|c| c.withdrawn_at.is_none() && d.is_certified_at(&c.signing_public_key, HEAD));
            now.filter(|c| seen.insert(&c.signing_public_key)).map(|c| c.record.clone()).collect()
        }
        "listDeviceCertificates" => {
            let known = |at: i64| if at == HEAD { crate::now_ms() } else { at };
            let one = |c: &Certificate| {
                some(json!({ "certificate": c.record, "issuedAt": known(c.issued_at), "deletedAt": c.withdrawn_at.map(known) }))
            };
            t.device_certificates()?.iter().map(one).collect()
        }
        "addUserKeys" => {
            let all: Vec<Value> = arg(args, 1)?;
            let one = |v: &Value| {
                let key = |k: &str| v[k].as_str().with_context(|| format!("{k} is missing"));
                Ok(Device::new(key("signingPublicKey")?, key("encryptionPublicKey")?, v["label"].as_str()))
            };
            let all: Vec<Device> = all.iter().map(one).collect::<Result<_>>()?;
            done(t.add_devices(signer()?, &text(0)?, &all)?)
        }
        "setKeyPairLabel" => {
            let (key, label) = (text(1)?, text(2)?);
            done(t.update_user(signer()?, &text(0)?, &UserChange { labels: &[(&key, &label)], ..Default::default() })?)
        }
        "updateUserGrant" => {
            let c: GrantChange = arg(args, 1)?;
            let (labels, details) = (pairs(&c.device_labels), c.details.as_ref().map(pairs));
            let wipe = c.wipe_signing_keys.as_deref().map(refs);
            let change = UserChange {
                labels: &labels,
                revoke: &refs(&c.revoke_signing_keys),
                restore: &refs(&c.restore_signing_keys),
                wipe: wipe.as_deref(),
                self_grant: c.device_self_grant.as_ref().map(Option::as_deref),
                details: details.as_deref(),
            };
            done(t.update_user(signer()?, &text(0)?, &change)?)
        }
        "requestDeviceWipe" => done(t.request_wipe(signer()?, &text(0)?, &refs(&arg::<Vec<String>>(args, 1)?))?),
        "cancelDeviceWipe" => done(t.cancel_wipe(signer()?, &text(0)?, &refs(&arg::<Vec<String>>(args, 1)?))?),
        "getUserGrantOverview" => {
            let p = t.profile(&text(0)?)?;
            let one = |d: &Device| {
                let mut v = device(d);
                v["wipeRequested"] = json!(p.wipe.contains(&d.signing_public_key));
                v
            };
            let all = |list: &[Device]| list.iter().map(one).collect::<Vec<_>>();
            json!({ "details": p.details, "activeDevices": all(&p.active), "revokedDevices": all(&p.revoked) })
        }
        "getUserSigningKeyUniverse" => {
            let k = t.device_keys(&text(0)?)?;
            json!({ "active": k.active, "wipeRequested": k.wipe, "revoked": k.revoked })
        }
        "getUserBySigningPublicKey" => t.holder(&text(0)?)?.map_or(Value::Null, |h| {
            let welcome = h.device.more().find(|(k, _)| *k == "joinResponseWrapped").map(|(_, v)| v.clone());
            let mut v = json!({
                "username": h.username, "signingPublicKey": h.device.signing_public_key, "encryptionPublicKey": h.device.encryption_public_key,
                "details": h.details, "identityHashes": h.identity_hashes, "identityHashesV": h.identity_hashes_version,
            });
            if let Some(w) = welcome {
                v["joinResponseWrapped"] = w;
            }
            v
        }),
        "listDiscoverySigningKeys" => {
            let mut all = t.signing_keys()?;
            let admins = t.admin_keys_at(HEAD)?.into_iter().map(|k| k.signing_public_key);
            let more: Vec<String> = admins.filter(|k| !all.contains(k)).collect();
            all.extend(more);
            json!(all)
        }
        "validatePublicSigningKey" => json!(t.is_trusted(&text(0)?)?),
        "getUserEncryptionPublicKeys" => json!(t.encryption_keys(&text(0)?)?),
        "getUsernameHash" => json!(t.name_hash(&text(0)?)),
        "getUsernameHashCandidates" => json!(t.name_hashes(&text(0)?)),
        "resolveUsernameHashForSigningKey" => json!(t.directory()?.user_hash_at(&text(0)?, arg(args, 1)?)),

        "findGrantAccessDocuments" => t.grants(&text(0)?)?.into_iter().map(|(id, _)| id).collect(),
        "getEffectiveDefaultCreateKeyId" => json!(t.directory()?.rules_for(HEAD).default_key(&text(0)?)),

        // ---- groups
        "getGroups" => json!(t.groups()?),
        "getGroupMembers" => json!(t.group_members(&text(0)?)?),
        "getUserNamesList" => json!(t.names_of(&text(0)?)?),
        "addUsersToGroup" => done(t.add_to_group(signer()?, &text(0)?, &refs(&arg::<Vec<String>>(args, 1)?))?),
        "removeUsersFromGroup" => done(t.remove_from_group(signer()?, &text(0)?, &refs(&arg::<Vec<String>>(args, 1)?))?),
        "deleteGroup" => done(t.delete_group(signer()?, &text(0)?)?),
        "getGroupMailAddress" => json!(t.group_mail(&text(0)?)?),
        "listGroupMailAddresses" => t.group_mails()?.into_iter().map(|(g, a)| json!({ "groupName": g, "address": a })).collect(),
        "setGroupMailAddress" => done(t.set_group_mail(signer()?, &text(0)?, arg::<Option<String>>(args, 1)?.as_deref())?),
        "listTeamMailboxes" => t.team_mailboxes()?.into_iter().map(|(g, id)| json!({ "groupName": g, "mailboxId": id })).collect(),
        "setGroupTeamMailboxId" => done(t.set_team_mailbox(signer()?, &text(0)?, arg::<Option<String>>(args, 1)?.as_deref())?),

        // ---- rights
        "setDefaultAccessPolicy" => done(t.set_policy(signer()?, None, &fields(&arg(args, 0)?))?),
        "setDatabaseAccessPolicy" => done(t.set_policy(signer()?, Some(&text(0)?), &fields(&arg(args, 1)?))?),
        "listRules" => {
            let f: Map<String, Value> = arg::<Option<_>>(args, 0)?.unwrap_or_default();
            let given = |k: &str| f.get(k).and_then(Value::as_str);
            t.list_rules(given("type"), given("dbid"))?.into_iter().map(rule).collect()
        }
        "createAccessRule" => {
            let r: NewRule = arg(args, 0)?;
            let pseudo: Vec<&str> = r.hashes.iter().map(String::as_str).collect();
            let prefixes = r.doc_id_prefixes.as_deref().map(refs);
            let rule = Rule {
                id: &r.rule_id,
                op: &r.op,
                db: &r.dbid,
                deny: r.action.as_deref() == Some("deny"),
                users: &refs(&r.usernames),
                groups: &refs(&r.groups),
                pseudo: &pseudo,
                fields: r.withfields.as_ref(),
                description: r.description.as_deref(),
                max_recipients: r.max_recipients,
                doc_id_prefixes: prefixes.as_deref(),
            };
            done(t.set_rule(signer()?, &rule)?)
        }
        "deleteRule" => done(t.delete_rule(signer()?, &text(0)?)?),
        "evaluateAccessForSigningKey" => {
            let a: Asked = arg(args, 0)?;
            let (d, at) = (t.directory()?, at(a.trusted_time));
            let mut who = t.who_today(&d, &a.signing_key, at);
            who.hashes.extend((a.is_author || a.op == "doc_create").then(|| crate::access::AUTHOR.to_string()));
            decision(d.rules_for(at).decide(&a.op, &a.dbid, &who, Content::Unknown))
        }
        "evaluateDbAccessModeForSigningKey" => {
            let a: Asked = arg(args, 0)?;
            if t.ticket_of(&a.signing_key)?.is_some() {
                return Ok(None);
            }
            access(&t.db_access(&a.signing_key, &a.dbid)?)
        }
        "getDatabaseCreationPolicy" => {
            let policy = t.directory()?.rules_for(HEAD).default.as_ref().map(read_policy).unwrap_or_default();
            let limited = policy["databaseCreationPolicy"] == "directory-restricted";
            let all = if limited { policy["allowedDbIds"].as_array().cloned().unwrap_or_default() } else { vec![] };
            json!({ "mode": if limited { "directory-restricted" } else { "open" }, "allowedDbIds": all })
        }
        "isDatabaseAllowed" => {
            let (d, db) = (t.directory()?, text(0)?);
            let key = maybe(1)?.and_then(|o| o["signingKey"].as_str().map(String::from));
            let is_directory = db == DIRECTORY_DB || db == USER_DIRECTORY_DB;
            json!(is_directory || d.rules_for(HEAD).is_listed(&db) || key.is_some_and(|k| d.is_admin_at(&k, HEAD)))
        }
        "isAccessControlActive" => json!(t.directory()?.is_enforced()),
        "canDo" => decision(t.can_do(&text(0)?, &text(1)?, maybe(2)?.as_ref())?),
        "wasAllowedAt" => {
            decision(t.was_allowed_at(&text(0)?, &text(1)?, &text(2)?, time(3)?, maybe(4)?.as_ref())?)
        }
        "canUseLlm" => decision(t.can_use_llm()?),
        "canUseVoice" => decision(t.can_use_voice()?),
        "getLlmEndpointPolicy" => json!(t.llm_policy()?),
        "getMediaGatewayPolicy" => json!(t.media_policy()?),
        "getEventGatewayPolicy" => json!(t.events_policy()?),
        "getRequireMetadataSignatureSince" => json!(t.directory()?.metadata_signature_since()),
        "getReadScope" => json!(if t.is_limited_to_own(&t.user().user_signing_public_key, &text(0)?)? { "own" } else { "all" }),

        // ---- witnesses and administrators
        "addTrustedWitness" => {
            let w: Map<String, Value> = arg(args, 0)?;
            let given = |k: &str| w.get(k).and_then(Value::as_str);
            done(t.trust_witness(signer()?, given("witnessPublicKey").context("the key is missing")?, given("serverUrl"))?)
        }
        "removeTrustedWitness" => done(t.distrust_witness(signer()?, &text(0)?)?),
        "isAdminAt" => json!(t.directory()?.is_admin_at(&text(0)?, arg(args, 1)?)),
        "listAdminKeys" => t.admin_keys_at(HEAD)?.iter().map(admin_key).collect(),
        "getAdminKeysAt" => t.admin_keys_at(arg(args, 0)?)?.iter().map(admin_key).collect(),
        "addAdminKey" => {
            let a: NewAdminKey = arg(args, 0)?;
            let new = NewAdmin {
                signing_public_key: &a.signing_public_key,
                encryption_public_key: &a.encryption_public_key,
                name: &a.name,
                label: a.label.as_deref(),
                from: a.valid_from,
            };
            done(t.add_admin_key(signer()?, &new)?)
        }

        "setAdminKeyValidity" => {
            let (key, v, admin) = (text(0)?, arg::<Map<String, Value>>(args, 1)?, signer()?);
            let time = |k: &str| v.get(k).and_then(Value::as_f64).map(|t| t as i64);
            match v.get("validUntil") {
                Some(Value::Null) => t.resume_admin_key(admin, &key)?,
                Some(_) => time("validUntil").map_or(Ok(()), |at| t.end_admin_key(admin, &key, at))?,
                None => {}
            }
            match v.get("validFrom") {
                Some(Value::Null) => t.start_admin_key(admin, &key, None)?,
                Some(_) => time("validFrom").map_or(Ok(()), |at| t.start_admin_key(admin, &key, Some(at)))?,
                None => {}
            }
            Value::Null
        }
        // Not a call of the other variant: `directory.ts` makes the nodes of the history from it.
        "past" => {
            let d = t.directory()?;
            let steps = (arg::<Option<u64>>(args, 0)? != Some(d.serial)).then(|| d.past());
            json!({ "serial": d.serial, "steps": steps })
        }
        // These two are about documents there, so here they give the id and take the fields.
        "getTenantSettings" => json!(t.settings_doc(None)?),
        "getDBSettings" => json!(t.settings_doc(Some(&text(0)?))?),
        "changeTenantSettings" => {
            done(t.edit_settings(signer()?, None, &fields(&arg(args, 0)?), &refs(&arg::<Vec<String>>(args, 1)?))?)
        }
        "changeDBSettings" => {
            done(t.edit_settings(signer()?, Some(&text(0)?), &fields(&arg(args, 1)?), &refs(&arg::<Vec<String>>(args, 2)?))?)
        }
        "getTrustedWitnessKeysAt" => json!(t.directory()?.witness_keys_at(time(0)?)),
        "getDeviceSelfGrant" => {
            let all = t.grants(&text(0)?)?;
            let newest = all.iter().filter_map(|(_, g)| SelfGrant::read(g)).max_by_key(|g| g.granted_at);
            newest.map_or(Value::Null, |g| {
                some(json!({ "signingPublicKey": g.signing_public_key, "grantedAt": g.granted_at, "revokedAt": g.revoked_at }))
            })
        }
        "setDeviceSelfGrant" => done(t.set_device_self_grant(signer()?, &text(0)?, arg::<Option<String>>(args, 1)?.as_deref())?),

        // ---- databases of one person, and guests
        "canReadDatabase" => json!(t.db_access(&t.user().user_signing_public_key, &text(0)?)?.reads()),
        "canDepositDatabase" => json!(t.db_access(&t.user().user_signing_public_key, &text(0)?)?.deposit().is_some()),
        "setGrantPersonalDatabaseRights" => {
            let r: Personal = arg(args, 1)?;
            let (deposit, access) = (r.deposit_prefixes.as_deref().map(refs), r.access_prefixes.as_deref().map(refs));
            let lists = |all: &'_ Lists| -> Vec<(String, Vec<String>)> { all.iter().map(|(k, v)| (k.clone(), v.clone())).collect() };
            let (ids, dbs) = (lists(&r.deposit_doc_id_prefixes), lists(&r.deposit_databases));
            let (id_refs, db_refs): (Vec<_>, Vec<_>) =
                (ids.iter().map(|(k, v)| (k.as_str(), refs(v))).collect(), dbs.iter().map(|(k, v)| (k.as_str(), refs(v))).collect());
            let (deposit_ids, deposit_dbs): (Vec<_>, Vec<_>) =
                (id_refs.iter().map(|(k, v)| (*k, &v[..])).collect(), db_refs.iter().map(|(k, v)| (*k, &v[..])).collect());
            let rights = PersonalRights {
                deposit: deposit.as_deref(),
                access: access.as_deref(),
                deposit_ids: &deposit_ids,
                deposit_dbs: &deposit_dbs,
            };
            done(t.set_personal_rights(signer()?, &text(0)?, &rights)?)
        }
        "getPersonalShares" => formed(t.personal_shares(&text(0)?)?, "personalshares"),
        "listPersonalSharesDelegatedTo" => t.shares_for(&text(0)?)?.into_iter().map(|s| formed(s, "personalshares")).collect(),
        "getTeamShares" => formed(t.team_shares(&text(0)?)?, "teamshares"),
        "createGuestTicket" => {
            let g: GuestTicket = arg(args, 0)?;
            let new = NewTicket {
                doc_id: g.doc_id.as_deref(),
                pin: g.pin.as_deref(),
                pin_kind: g.more.pin_kind,
                pin_hint: g.more.pin_hint.as_deref(),
                pin_cost: g.more.pin_params.cost(),
                valid_from: g.valid_from,
                max_call_ms: g.max_call_ms,
                chat: g.purpose.as_deref() == Some("chat"),
                max_docs: g.max_docs,
                max_uses: g.max_uses,
                max_bytes: g.max_bytes,
                remember_days: g.remember_days,
                public_key: g.public_key.as_deref(),
                ..NewTicket::new(g.mode, &g.db_id, &g.display_name, g.expires_at)
            };
            let made = t.create_ticket(&new)?;
            some(json!({
                "ticketId": made.ticket.ticket_id, "docId": format!("ptkt_{}", made.ticket.ticket_id), "record": made.ticket.to_value(),
                "publicKey": made.ticket.public_key, "privateKeyPkcs8": made.private_key,
            }))
        }
        "revokeGuestTicket" => done(t.revoke_ticket(&text(0)?)?),
        "setGuestTicketPin" => {
            let o: PinOptions = arg::<Option<_>>(args, 2)?.unwrap_or_default();
            done(t.set_ticket_pin(&text(0)?, &text(1)?, o.pin_kind, o.pin_hint.as_deref(), o.pin_params.cost())?)
        }
        "listGuestTickets" => {
            let db = maybe(0)?.and_then(|o| o["dbId"].as_str().map(String::from));
            t.tickets(db.as_deref())?.iter().map(|i| ticket(t, i)).collect::<Result<_>>()?
        }
        "getGuestTicket" => t.ticket(&text(0)?)?.map_or(Ok(Value::Null), |i| ticket(t, &i))?,
        "getGuestTicketForSigningKey" => t.ticket_of(&text(0)?)?.map_or(Ok(Value::Null), |i| ticket(t, &i))?,
        "createGuestAdmission" => {
            let g: GuestIn = arg(args, 0)?;
            let prefixes = g.chat.as_ref().map(|c| refs(&c.read_prefixes)).unwrap_or_default();
            let chat = g.chat.as_ref().map(|c| NewChat {
                group_doc_id: &c.group_doc_id,
                read_prefixes: &prefixes,
                write_prefix: c.write_prefix.as_deref(),
            });
            let a = t.admit_guest(&NewAdmission {
                ticket_id: &g.ticket_id,
                signing_key: &g.guest_signing_key,
                encryption_key: &g.guest_encryption_key,
                rights: &g.rights,
                read_from: g.read_from,
                chat,
                expires_at: g.expires_at,
            })?;
            json!({ "admissionId": a.admission_id, "docId": format!("pgst_{}", a.admission_id), "record": a.to_value() })
        }
        "revokeGuestAdmission" => done(t.end_admission(&text(0)?)?),
        "extendGuestAdmission" => json!(t.extend_admission(&text(0)?, arg(args, 1)?)?),
        "listGuestAdmissions" => t.admissions(&text(0)?)?.iter().map(admission).collect(),
        "getGuestAdmission" => t.admission(&text(0)?)?.as_ref().map_or(Value::Null, admission),

        // ---- keys, apps and databases that are handed out
        "getKeyVersionManifest" => t.key_versions(&text(0)?).iter().map(version).collect(),
        "wrapKeyForUserDevices" => recipient(t, &t.wrap_key_for_devices(&text(0)?, &text(1)?)?),
        "wrapKeyForUser" if maybe(2)?.is_none() => t.wrap_key_for_user(&text(0)?, &text(1)?)?.map_or(Value::Null, |r| recipient(t, &r)),
        "publishKeyDistribution" => {
            let r: NewKeys = arg(args, 0)?;
            let share = Share {
                key_id: &r.key_id,
                versions: r.key_versions.into_iter().map(|v| KeyVersion { created_at: v.created_at, fingerprint: v.fingerprint }).collect(),
                title: r.title.as_deref(),
                comment: r.comment.as_deref(),
                push: r.pushto.into_iter().map(|p| Recipient { username: p.username, wraps: p.devices }).collect(),
                pull: r.pullfrom.into_iter().map(|p| p.username).collect(),
            };
            done(t.publish_key(signer()?, &share)?)
        }
        "listKeyDistributions" => t.key_distributions()?.into_iter().map(distribution).collect(),
        "deleteKeyDistribution" => done(t.delete_key_distribution(signer()?, &text(0)?)?),
        "getManagedKeyIds" => json!(t.managed_keys(&text(0)?)?),
        "autoDistributeKeysToUser" if maybe(2)?.is_none() => {
            done(t.share_keys_with(signer()?, &text(0)?, &refs(&arg::<Vec<String>>(args, 1)?))?)
        }
        "publishAppDistribution" => {
            let r: NewPolicy = arg(args, 0)?;
            let audience = r.audience();
            let NewPolicy { id, version, title, comment, app_data: data, prepared_by_public_key: prepared_by, .. } = r;
            done(t.publish_app(signer()?, &audience::App { id, version, title, comment, data, prepared_by, audience })?)
        }
        "listAppDistributions" => {
            let one = |a: audience::App| {
                let v = json!({
                    "appId": a.id, "title": a.title, "comment": a.comment, "version": a.version, "appData": a.data,
                    "preparedByPublicKey": a.prepared_by,
                });
                for_whom(v, &a.audience)
            };
            t.apps()?.into_iter().map(one).collect()
        }
        "deleteAppDistribution" => done(t.withdraw_app(signer()?, &text(0)?)?),
        "getAppDistributionsForCurrentUser" => {
            let a = t.apps_for(&text(0)?)?;
            let one = |a: &audience::App| json!({ "appId": a.id, "version": a.version, "title": a.title, "appData": a.data });
            json!({ "have": a.have.iter().map(one).collect::<Vec<_>>(), "notHave": a.not_have })
        }
        "publishSyncSetupPolicy" => {
            let r: NewPolicy = arg(args, 0)?;
            let (audience, permanent) = (r.audience(), r.mode == "permanent");
            let NewPolicy { id, title, comment, database_ids: databases, prepared_by_public_key: prepared_by, .. } = r;
            done(t.publish_sync_setup(signer()?, &SyncSetup { id, permanent, title, comment, databases, prepared_by, audience })?)
        }
        "listSyncSetupPolicies" => {
            let one = |s: SyncSetup| {
                let v = json!({
                    "policyId": s.id, "mode": if s.permanent { "permanent" } else { "initial" }, "title": s.title, "comment": s.comment,
                    "databaseIds": s.databases, "preparedByPublicKey": s.prepared_by,
                });
                for_whom(v, &s.audience)
            };
            t.sync_setups()?.into_iter().map(one).collect()
        }
        "deleteSyncSetupPolicy" => done(t.withdraw_sync_setup(signer()?, &text(0)?)?),
        "getSyncSetupForCurrentUser" => {
            let one = |(db, locked): (String, bool)| json!({ "databaseId": db, "locked": locked });
            json!({ "databases": t.sync_setup_for(&text(0)?)?.into_iter().map(one).collect::<Vec<_>>() })
        }

        // ---- erasing documents, and settings
        "publishDocHistoryPurge" => {
            let r: PurgeRequest = arg(args, 0)?;
            done(t.request_purge(signer()?, &r)?)
        }
        "listDocHistoryPurges" | "getRequestedDocHistoryPurges" => {
            let one = |a: crate::purge::Asked| {
                let r = a.request;
                let mut v = json!({
                    "requestId": r.request_id, "dbId": r.db_id, "docIds": r.doc_ids, "reason": r.reason,
                    "preparedByPublicKey": r.prepared_by_public_key, "requestedAt": a.requested_at, "purgeRequestDocId": a.doc,
                });
                if let (true, Some(all)) = (call != "listDocHistoryPurges", v.as_object_mut()) {
                    all.remove("preparedByPublicKey");
                    all.retain(|_, v| !v.is_null());
                }
                v
            };
            t.purge_requests()?.into_iter().map(one).collect()
        }
        "deleteDocHistoryPurge" => done(t.delete_purge_request(signer()?, &text(0)?)?),
        "listKnownDBIds" => json!(t.known_databases()?),
        _ => return Ok(None),
    }))
}
