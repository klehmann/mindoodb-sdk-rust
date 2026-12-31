//! Who is in the tenant, in which groups, and what they may do. Members can read all of it, only
//! administrators can change it, and others get it with the next `sync` on both sides.
use super::App;
use crate::access::{Content, Decision, ADMIN, AUTHOR, EVERYONE};
use crate::people::{Device, UserChange};
use crate::rights::Rule;
use crate::rights::USER_DIRECTORY_DB;
use crate::trust::{norm, DIRECTORY_DB, HEAD};
use crate::{ids, names, Identity};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::HashMap;

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Member {
    pub name: String,
    /// The person at this device.
    pub is_me: bool,
    /// Those that name the person. A group can be in others.
    pub groups: Vec<String>,
    /// Empty of ones that may still work if the person was removed.
    pub devices: Vec<MemberDevice>,
}
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemberDevice {
    pub id: String,
    pub label: String,
    /// It gets nothing any more: an administrator removed it, or the person did.
    pub is_removed: bool,
    /// It shall delete the tenant when it connects next.
    pub shall_wipe: bool,
    pub is_this: bool,
    /// The `id` of the device that added it. None if an administrator let it in.
    pub added_by: Option<String>,
}
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Group {
    pub name: String,
    pub members: Vec<String>,
}

macro_rules! operations {
    ($($(#[$doc:meta])* $name:ident = $text:literal,)*) => {
        /// What a rule is about.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(rename_all = "camelCase")]
        pub enum Operation { $($(#[$doc])* $name),* }
        impl Operation {
            pub const ALL: &[Self] = &[$(Self::$name),*];
            /// As the TypeScript variant writes it.
            pub fn name(self) -> &'static str {
                match self { $(Self::$name => $text),* }
            }
        }
    };
}
operations! {
    Create = "doc_create",
    Change = "doc_change",
    Delete = "doc_delete",
    Undelete = "doc_undelete",
    /// Shortens what has to be read of a long history.
    Snapshot = "doc_snapshot",
    Read = "doc_read",
    /// Documents of others, where people otherwise only see their own.
    ReadOthers = "doc_read_all",
    /// Leaving a document for people in a database that one cannot read.
    Deposit = "doc_deposit",
    /// Language models, in apps that have some.
    UseAi = "llm_use",
    UseVoice = "llm_voice",
}
impl Operation {
    pub fn named(name: &str) -> Result<Self> {
        Self::ALL.iter().find(|o| o.name() == name).copied().with_context(|| format!("unknown operation \"{name}\""))
    }
}

/// Allows or forbids something to some people. Whatever forbids wins.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccessRule {
    /// Empty: a new one gets its own.
    #[serde(default)]
    pub id: String,
    pub operation: Operation,
    /// `*` for all. For reading and leaving documents also the start of a name with a `*`.
    pub database: String,
    pub allow: bool,
    #[serde(default)]
    pub people: Vec<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub everyone: bool,
    #[serde(default)]
    pub admins: bool,
    /// Whoever created the document.
    #[serde(default)]
    pub author: bool,
    /// Only for documents that meet all of these conditions: a list of `{"key", "op", "value"}`. The
    /// server cannot read documents, so the devices of the others check it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conditions: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Only for `Deposit`: for how many people one document may be.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_recipients: Option<u32>,
    /// Only for `Deposit`: how the ids of the documents may start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_prefixes: Option<Vec<String>>,
}
impl AccessRule {
    /// For nobody yet: `AccessRule { everyone: true, ..AccessRule::allow(Operation::Read, "notes") }`.
    pub fn allow(operation: Operation, database: &str) -> Self {
        Self {
            id: String::new(),
            operation,
            database: database.into(),
            allow: true,
            people: vec![],
            groups: vec![],
            everyone: false,
            admins: false,
            author: false,
            conditions: None,
            description: None,
            max_recipients: None,
            id_prefixes: None,
        }
    }
    pub fn forbid(operation: Operation, database: &str) -> Self {
        Self { allow: false, ..Self::allow(operation, database) }
    }
}

/// What people may do where no rule says otherwise.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Access {
    pub create: bool,
    pub change: bool,
    pub delete: bool,
    pub undelete: bool,
    pub read: bool,
    /// False: people only see the documents that they created.
    pub read_others: bool,
}
impl Access {
    pub const ALL: Self = Self { create: true, change: true, delete: true, undelete: true, read: true, read_others: true };
}
const DENY: [&str; 5] = ["denyDocCreate", "denyDocChange", "denyDocDelete", "denyDocUndelete", "denyDocRead"];
const SCOPE: &str = "docReadScope";
const OFF: &str = "disableAllAccessChecksAndPolicies";

pub(super) fn device_id(signing_key: &str) -> String {
    crate::crypto::fingerprint(signing_key)
}
fn refs(all: &[String]) -> Vec<&str> {
    all.iter().map(String::as_str).collect()
}

impl App {
    /// The name of somebody, a group, or of all below a level, as in `*/Sales/Acme`.
    fn member(&self, name: &str) -> Result<String> {
        let name = name.trim();
        if name.starts_with('*') {
            return Ok(names::expand(name).trim_start_matches("cn=").into());
        }
        if !name.contains('/') && !self.tenant.group(name)?.is_empty() {
            return Ok(name.into());
        }
        super::full_name(name)
    }
    fn full_names(&self, all: &[&str]) -> Result<Vec<String>> {
        all.iter().map(|n| self.member(n)).collect()
    }
    /// The name under which the directory has somebody.
    pub(super) fn known(&self, name: &str) -> Result<String> {
        let known = |n: &str| Ok::<_, anyhow::Error>(!self.tenant.grants(n)?.is_empty());
        if known(name)? {
            return Ok(name.into());
        }
        let full = super::full_name(name)?;
        ensure!(known(&full)?, "there is nobody with the name \"{name}\"");
        Ok(full)
    }

    // ---- people

    /// Everybody who was let in, also those who were removed.
    pub fn members(&self) -> Result<Vec<Member>> {
        let (me, groups) = (self.tenant.my_name()?, self.groups()?);
        let added_by = self.added_by()?;
        let one = |name: String| {
            let hashes = self.tenant.name_hashes(&name);
            let is_in = |g: &&Group| g.members.iter().any(|m| hashes.contains(&self.tenant.name_hash(m)));
            Ok(Member {
                is_me: names::equal(&name, &me),
                groups: groups.iter().filter(is_in).map(|g| g.name.clone()).collect(),
                devices: self.devices_of(&name)?.into_iter().map(|(d, wipe)| self.row(&d, wipe, &added_by)).collect(),
                name,
            })
        };
        self.tenant.usernames()?.into_iter().map(one).collect()
    }
    /// The `id` of devices that people added themselves, with that of the one that did.
    pub(super) fn added_by(&self) -> Result<HashMap<String, String>> {
        let all = self.tenant.device_certificates()?.into_iter().rev();
        Ok(all.map(|c| (device_id(&c.signing_public_key), device_id(&c.written_by))).collect())
    }
    fn row(&self, d: &Device, shall_wipe: bool, added_by: &HashMap<String, String>) -> MemberDevice {
        let id = device_id(&d.signing_public_key);
        MemberDevice {
            added_by: added_by.get(&id).cloned(),
            id,
            label: d.label.clone().unwrap_or_default(),
            is_removed: d.revoked,
            shall_wipe,
            is_this: norm(&d.signing_public_key) == norm(&self.tenant.who.signing_public_pem),
        }
    }
    /// All of a person, also those the person added or took back, each with whether it shall be wiped.
    fn devices_of(&self, name: &str) -> Result<Vec<(Device, bool)>> {
        let profile = self.tenant.profile(name)?;
        let mut all = profile.active;
        let mut add = |more: Vec<Device>| {
            for d in more {
                if all.iter().all(|o| norm(&o.signing_public_key) != norm(&d.signing_public_key)) {
                    all.push(d);
                }
            }
        };
        add(self.tenant.certified_devices(name)?);
        add(profile.revoked);
        add(self.tenant.withdrawn_devices(name)?);
        let wipe: Vec<String> = profile.wipe.iter().map(|k| norm(k)).collect();
        Ok(all.into_iter().map(|d| (wipe.contains(&norm(&d.signing_public_key)), d)).map(|(w, d)| (d, w)).collect())
    }
    /// Takes a device away from a person, or all if `device` is None. They get nothing any more, and nothing new
    /// from them counts. What a device has it keeps, unless it shall `wipe` it: then it deletes the tenant when it
    /// connects next.
    pub fn remove_member(&self, name: &str, device: Option<&str>, wipe: bool) -> Result<()> {
        let (admin, name) = (self.need_admin()?, self.known(name)?);
        let admin = &*admin;
        let found = self.chosen(&name, device)?;
        let this = norm(&self.tenant.who.signing_public_pem);
        ensure!(found.iter().all(|k| norm(k) != this), "this is the device you are working with");
        if device.is_some() {
            self.keep_others(admin, &name, &found)?;
        }
        let mut marked = self.tenant.profile(&name)?.wipe;
        marked.extend(found.iter().filter(|_| wipe).cloned());
        self.tenant.update_user(admin, &name, &UserChange { revoke: &refs(&found), wipe: Some(&refs(&marked)), ..Default::default() })
    }
    /// Devices that a person added themselves count only as long as an administrator let one in. If the last of those
    /// goes, for example the one that founded the tenant, the others take its place.
    fn keep_others(&self, admin: &Identity, name: &str, gone: &[String]) -> Result<()> {
        let stays = |d: &Device| gone.iter().all(|k| norm(k) != norm(&d.signing_public_key));
        if self.tenant.user_devices(name)?.iter().any(stays) {
            return Ok(());
        }
        let rescue: Vec<String> = self.tenant.rescue_signing_keys()?.into_iter().map(|(_, k)| norm(&k)).collect();
        let mut others = self.tenant.certified_devices(name)?;
        others.retain(|d| stays(d) && !rescue.contains(&norm(&d.signing_public_key)));
        if others.is_empty() {
            Ok(())
        } else {
            self.tenant.add_devices(admin, name, &others)
        }
    }
    /// Signing keys.
    fn chosen(&self, name: &str, device: Option<&str>) -> Result<Vec<String>> {
        let mut found: Vec<String> = self.devices_of(name)?.into_iter().map(|(d, _)| d.signing_public_key).collect();
        found.retain(|k| device.is_none_or(|d| d == device_id(k)));
        ensure!(!found.is_empty() || device.is_none(), "{name} has no such device");
        Ok(found)
    }
    /// Not to delete the tenant any more, as long as the device has not connected.
    pub fn cancel_wipe(&self, name: &str, device: Option<&str>) -> Result<()> {
        let (admin, name) = (self.need_admin()?, self.known(name)?);
        let admin = &*admin;
        let found = self.chosen(&name, device)?;
        self.tenant.cancel_wipe(admin, &name, &refs(&found))
    }

    // ---- groups

    pub fn groups(&self) -> Result<Vec<Group>> {
        let one = |name: String| Ok(Group { members: self.tenant.group_members(&name)?, name });
        self.tenant.groups()?.into_iter().map(one).collect()
    }
    /// Makes the group if there is none. Members can be people, groups, or all below a level as in `*/Acme`.
    pub fn add_to_group(&self, group: &str, members: &[&str]) -> Result<()> {
        ensure!(!group.trim().is_empty() && !group.contains('/'), "\"{group}\" cannot be the name of a group");
        self.tenant.add_to_group(&*self.need_admin()?, group, &refs(&self.full_names(members)?))
    }
    pub fn remove_from_group(&self, group: &str, members: &[&str]) -> Result<()> {
        self.tenant.remove_from_group(&*self.need_admin()?, group, &refs(&self.full_names(members)?))
    }
    /// Rules that name it stay.
    pub fn delete_group(&self, group: &str) -> Result<()> {
        self.tenant.delete_group(&*self.need_admin()?, group)
    }

    // ---- rights

    /// None: there are no limits, everybody may do everything, and no rule counts. A new tenant begins like that.
    /// For a database with what the tenant says about all, where it has nothing of its own.
    pub fn access(&self, db: Option<&str>) -> Result<Option<Access>> {
        let rules = self.tenant.directory()?.rules_at(HEAD);
        // No database has an empty name.
        let db = db.unwrap_or_default();
        if rules.open(db).is_some() {
            return Ok(None);
        }
        let [create, change, delete, undelete, read] = DENY.map(|k| !rules.is(db, k, false));
        let own = rules.setting(db, SCOPE, |v| v.as_str().filter(|s| ["own", "all"].contains(s))) == Some("own");
        Ok(Some(Access { create, change, delete, undelete, read, read_others: !own }))
    }
    /// What people may do where no rule says otherwise. Without a database it is for all of them, and switches limits
    /// on: only then those of a database and rules count. The tenant's own databases, with people and rights, stay open. None switches them off, or lets a database be like the others.
    pub fn set_access(&self, db: Option<&str>, access: Option<&Access>) -> Result<()> {
        let admin = &*self.need_admin()?;
        ensure!(db.is_none_or(|d| !d.is_empty() && !d.contains('*')), "limits are for one database or for all");
        let Some(a) = access else {
            return match db {
                Some(db) => self.tenant.clear_policy(admin, db, &[&DENY[..], &[SCOPE, OFF]].concat()),
                None if self.access(None)?.is_none() => Ok(()),
                None => self.tenant.set_policy(admin, None, &[(OFF, json!(true))]),
            };
        };
        let may = [a.create, a.change, a.delete, a.undelete, a.read];
        let mut fields: Vec<(&str, Value)> = DENY.into_iter().zip(may).map(|(k, may)| (k, json!(!may))).collect();
        fields.push((SCOPE, json!(if a.read_others { "all" } else { "own" })));
        fields.push((OFF, json!(false)));
        if db.is_none() {
            // Limits for all databases would count for these two as well: then servers refuse what administrators
            // write from now on, also that the limits are gone, and nobody could take an own device back.
            let rules = self.tenant.directory()?.rules_at(HEAD);
            for own in [DIRECTORY_DB, USER_DIRECTORY_DB].into_iter().filter(|d| !rules.databases.contains_key(*d)) {
                let open: Vec<_> = DENY.into_iter().map(|k| (k, json!(false))).chain([(SCOPE, json!("all"))]).collect();
                self.tenant.set_policy(admin, Some(own), &open)?;
            }
        }
        self.tenant.set_policy(admin, db, &fields)
    }
    pub fn rules(&self) -> Result<Vec<AccessRule>> {
        let one = |r: crate::rights::StoredRule| {
            let named: Vec<String> = crate::people::strings(&r.rule["users_hashes"]);
            let is = |pseudo: &str| named.iter().any(|n| n == pseudo);
            Ok(AccessRule {
                operation: Operation::named(&r.op)?,
                allow: r.rule["action"] == "allow",
                people: r.users.unwrap_or_default(),
                groups: r.groups.unwrap_or_default(),
                everyone: is(EVERYONE),
                admins: is(ADMIN),
                author: is(AUTHOR),
                conditions: r.rule["withfields"].as_array().filter(|a| !a.is_empty()).map(|a| json!(a)),
                description: r.rule["description"].as_str().map(String::from),
                max_recipients: r.rule["maxRecipients"].as_f64().map(|n| n as u32),
                id_prefixes: r.rule["docIdPrefixes"].is_array().then(|| crate::people::strings(&r.rule["docIdPrefixes"])),
                id: r.id,
                database: r.db,
            })
        };
        self.tenant.list_rules(None, None)?.into_iter().map(one).collect()
    }
    /// Adds a rule, or replaces the one with this id. Returns the id. Rules count as soon as the tenant has limits,
    /// see `set_access`: so they can be made in peace before.
    pub fn set_rule(&self, r: &AccessRule) -> Result<String> {
        let admin = &*self.need_admin()?;
        let id = if r.id.is_empty() { ids::object_id() } else { r.id.clone() };
        let people = self.full_names(&refs(&r.people))?;
        let conditions = r.conditions.as_ref();
        ensure!(conditions.is_none_or(Value::is_array), "the conditions must be a list");
        let pseudo: Vec<&str> =
            [(EVERYONE, r.everyone), (ADMIN, r.admins), (AUTHOR, r.author)].into_iter().filter(|p| p.1).map(|p| p.0).collect();
        ensure!(!(people.is_empty() && r.groups.is_empty() && pseudo.is_empty()), "the rule is about nobody");
        let prefixes = r.id_prefixes.as_deref().map(refs);
        let rule = Rule {
            id: &id,
            op: r.operation.name(),
            db: &r.database,
            deny: !r.allow,
            users: &refs(&people),
            groups: &refs(&r.groups),
            pseudo: &pseudo,
            fields: conditions,
            description: r.description.as_deref(),
            max_recipients: r.max_recipients.map(i64::from),
            doc_id_prefixes: prefixes.as_deref(),
        };
        self.tenant.set_rule(admin, &rule)?;
        Ok(id)
    }
    pub fn delete_rule(&self, id: &str) -> Result<()> {
        self.tenant.delete_rule(&*self.need_admin()?, id)
    }
    /// Whether the person at this device may do it, without doing it. For `Create` with the `fields` of the
    /// document, for others with its `id`, and for `Change` with the fields that change. Without them
    /// it is about any document, and no rule with conditions applies.
    pub fn can(&self, what: Operation, db: &str, id: Option<&str>, given: Option<Map<String, Value>>) -> Result<Decision> {
        let doc = |id: &str| self.db(db)?.load(id, None);
        // As the rules name it, also in a draft.
        let base = &super::draft::base(db);
        match (what, id) {
            (Operation::UseAi, _) => self.tenant.can_use_llm(),
            (Operation::UseVoice, _) => self.tenant.can_use_voice(),
            (Operation::ReadOthers, _) => {
                let who = self.tenant.who(&self.tenant.who.signing_public_pem, HEAD, false)?;
                Ok(self.tenant.directory()?.rules_at(HEAD).decide_read_all(base, &who))
            }
            (Operation::Create, _) if given.is_some() => {
                self.db(db)?.can_create(&crate::db::NewDoc { values: given.unwrap_or_default(), ..Default::default() })
            }
            (Operation::Change, Some(id)) => {
                let doc = doc(id)?;
                let mut after = doc.to_json()?;
                for (k, v) in given.unwrap_or_default() {
                    match (v.is_null(), after.as_object_mut()) {
                        (true, Some(all)) => _ = all.remove(&k),
                        (false, Some(all)) => _ = all.insert(k, v),
                        _ => {}
                    }
                }
                self.db(db)?.can_change(&doc, &after, None)
            }
            (Operation::Delete, Some(id)) => self.db(db)?.can_delete(&doc(id)?, None),
            (Operation::Undelete, Some(id)) => self.db(db)?.can_undelete(&doc(id)?, None),
            // Whether they are the author is only known with a document.
            _ => {
                let who = self.tenant.who(&self.tenant.who.signing_public_pem, HEAD, what == Operation::Create)?;
                let none = Content::Known { before: None, after: None };
                Ok(self.tenant.directory()?.rules_at(HEAD).decide(what.name(), base, &who, none))
            }
        }
    }

    /// All of this for programs in other languages: `request` says what to do, the answer is JSON.
    pub fn manage(&self, request: &str) -> Result<String> {
        fn json<T: Serialize>(v: T) -> Result<String> {
            Ok(serde_json::to_string(&v)?)
        }
        match serde_json::from_str(request).context("the request is not valid")? {
            Request::Members => json(self.members()?),
            Request::RemoveMember { name, device, wipe } => json(self.remove_member(&name, device.as_deref(), wipe)?),
            Request::CancelWipe { name, device } => json(self.cancel_wipe(&name, device.as_deref())?),
            Request::Groups => json(self.groups()?),
            Request::AddToGroup { group, members } => json(self.add_to_group(&group, &refs(&members))?),
            Request::RemoveFromGroup { group, members } => json(self.remove_from_group(&group, &refs(&members))?),
            Request::DeleteGroup { group } => json(self.delete_group(&group)?),
            Request::Access { database } => json(self.access(database.as_deref())?),
            Request::SetAccess { database, access } => json(self.set_access(database.as_deref(), access.as_ref())?),
            Request::Rules => json(self.rules()?),
            Request::SetRule { rule } => json(self.set_rule(&rule)?),
            Request::DeleteRule { id } => json(self.delete_rule(&id)?),
            Request::AdminKey => json(self.admin_key()?),
            Request::ShareAdminKey { devices } => json(self.share_admin_key(devices.as_deref())?),
            Request::AskForAdminKey { reason, waits: false } => json(self.ask_for_admin_key(&reason)?),
            Request::AskForAdminKey { reason, waits: true } => json(self.ask_for_admin_key_soon(&reason)?),
            Request::AdminAnswer => json(self.fetch_admin_answer()?),
            Request::OpenAdminKey { code } => json(self.open_admin_key(&code)?),
            Request::LockAdminKey => {
                self.lock_admin_key();
                json(())
            }
            Request::AdminKeyRequests => json(self.admin_key_requests()?),
            Request::AnswerAdminKey { id, allow } => json(self.answer_admin_key_request(&id, allow)?),
            Request::RecoveryContacts => json(self.recovery_contacts()?),
            Request::SetRecoveryContacts { members } => json(self.set_recovery_contacts(&refs(&members))?),
            Request::RemoveRecoveryContacts => json(self.remove_recovery_contacts()?),
            Request::PeopleToHelp => json(self.people_to_help()?),
            Request::HelpToRecover { name } => json(self.help_to_recover(&name)?),
            Request::CreateRecoverySheet { password } => json(self.create_recovery_sheet(&password)?),
            Request::RemoveRecoverySheets => json(self.remove_recovery_sheets()?),
            Request::RecoveryProtection => json(self.recovery_protection()?),
            Request::Admins => json(self.admins()?),
            Request::RequestToBeAdmin { label, password } => json(self.request_to_be_admin(&label, &password)?),
            Request::ReadAdminRequest { request } => json(self.read_admin_request(&request)?),
            Request::AddAdmin { request, from } => json(self.add_admin(&request, from)?),
            Request::EndAdmin { id, at } => json(self.end_admin(&id, at)?),
            Request::ResumeAdmin { id } => json(self.resume_admin(&id)?),
            Request::Keys => json(self.keys()?),
            Request::CreateKey { id, title, comment, members } => {
                json(self.create_key(&id, title.as_deref(), comment.as_deref(), &refs(&members))?)
            }
            Request::ShareKey { id, members } => json(self.share_key(&id, &refs(&members))?),
            Request::UnshareKey { id, members } => json(self.unshare_key(&id, &refs(&members))?),
            Request::DeleteKey { id } => json(self.delete_key(&id)?),
            Request::DatabaseKey { database } => json(self.database_key(&database)?),
            Request::SetDatabaseKey { database, id } => json(self.set_database_key(&database, id.as_deref())?),
            Request::Purge { database, documents, reason } => json(self.purge(&database, &refs(&documents), reason.as_deref())?),
            Request::Purges => json(self.purges()?),
            Request::CancelPurge { id } => json(self.cancel_purge(&id)?),
            Request::AllowedDatabases => json(self.allowed_databases()?),
            Request::SetAllowedDatabases { databases } => json(self.set_allowed_databases(databases.as_deref().map(refs).as_deref())?),
            Request::TrustedServers => json(self.trusted_servers()?),
            Request::TrustServer { url } => json(self.trust_server(&url)?),
            Request::DistrustServer { id } => json(self.distrust_server(&id)?),
            Request::GuestAccess => json(self.guest_access()?),
            Request::SetGuestAccess { access } => json(self.set_guest_access(access.as_ref())?),
            Request::CreateGuestLink { new } => json(self.create_guest_link(&new)?),
            Request::GuestLinks => json(self.guest_links()?),
            Request::GuestLinkUse { id } => json(self.guest_link_use(&id)?),
            Request::RevokeGuestLink { id } => json(self.revoke_guest_link(&id)?),
            Request::SetGuestLinkPin { id, pin } => json(self.set_guest_link_pin(&id, &pin)?),
            Request::Apps => json(self.apps()?),
            Request::MyApps => json(self.my_apps()?),
            Request::PublishApp { app } => json(self.publish_app(&app)?),
            Request::WithdrawApp { id } => json(self.withdraw_app(&id)?),
            Request::SyncSetups => json(self.sync_setups()?),
            Request::MyDatabases => json(self.my_databases()?),
            Request::PublishSyncSetup { setup } => json(self.publish_sync_setup(&setup)?),
            Request::WithdrawSyncSetup { id } => json(self.withdraw_sync_setup(&id)?),
            Request::GroupMails => json(self.group_mails()?),
            Request::SetGroupMail { group, address } => json(self.set_group_mail(&group, address.as_deref())?),
            Request::TeamMailboxes => json(self.team_mailboxes()?),
            Request::CreateTeamMailbox { group } => json(self.create_team_mailbox(&group)?),
            Request::RemoveTeamMailbox { group } => json(self.remove_team_mailbox(&group)?),
            Request::Service { service } => json(self.service(service)?),
            Request::SetService { service, settings } => json(self.set_service(service, settings.as_ref())?),
            Request::Can { operation, database, id, fields } => json(self.can(operation, &database, id.as_deref(), fields)?.allowed),
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "do", rename_all = "camelCase", deny_unknown_fields)]
#[allow(clippy::enum_variant_names)]
enum Request {
    Members,
    RemoveMember {
        name: String,
        device: Option<String>,
        wipe: bool,
    },
    CancelWipe {
        name: String,
        device: Option<String>,
    },
    Groups,
    AddToGroup {
        group: String,
        members: Vec<String>,
    },
    RemoveFromGroup {
        group: String,
        members: Vec<String>,
    },
    DeleteGroup {
        group: String,
    },
    Access {
        database: Option<String>,
    },
    SetAccess {
        database: Option<String>,
        access: Option<Access>,
    },
    Rules,
    SetRule {
        rule: AccessRule,
    },
    DeleteRule {
        id: String,
    },
    AdminKey,
    ShareAdminKey {
        #[serde(default)]
        devices: Option<Vec<String>>,
    },
    AskForAdminKey {
        reason: String,
        /// Somebody waits with `adminAnswer` then, so it does not matter if the server cannot be reached right now.
        #[serde(default)]
        waits: bool,
    },
    AdminAnswer,
    OpenAdminKey {
        code: String,
    },
    LockAdminKey,
    AdminKeyRequests,
    AnswerAdminKey {
        id: String,
        allow: bool,
    },
    RecoveryContacts,
    SetRecoveryContacts {
        members: Vec<String>,
    },
    RemoveRecoveryContacts,
    PeopleToHelp,
    HelpToRecover {
        name: String,
    },
    CreateRecoverySheet {
        password: String,
    },
    RemoveRecoverySheets,
    RecoveryProtection,
    Admins,
    RequestToBeAdmin {
        label: String,
        password: String,
    },
    ReadAdminRequest {
        request: String,
    },
    AddAdmin {
        request: String,
        from: Option<i64>,
    },
    EndAdmin {
        id: String,
        at: Option<i64>,
    },
    ResumeAdmin {
        id: String,
    },
    Keys,
    CreateKey {
        id: String,
        title: Option<String>,
        comment: Option<String>,
        members: Vec<String>,
    },
    ShareKey {
        id: String,
        members: Vec<String>,
    },
    UnshareKey {
        id: String,
        members: Vec<String>,
    },
    DeleteKey {
        id: String,
    },
    DatabaseKey {
        database: String,
    },
    SetDatabaseKey {
        database: String,
        id: Option<String>,
    },
    Purge {
        database: String,
        documents: Vec<String>,
        reason: Option<String>,
    },
    Purges,
    CancelPurge {
        id: String,
    },
    AllowedDatabases,
    SetAllowedDatabases {
        databases: Option<Vec<String>>,
    },
    TrustedServers,
    TrustServer {
        url: String,
    },
    DistrustServer {
        id: String,
    },
    GuestAccess,
    SetGuestAccess {
        access: Option<super::GuestAccess>,
    },
    CreateGuestLink {
        new: super::NewGuestLink,
    },
    GuestLinks,
    GuestLinkUse {
        id: String,
    },
    RevokeGuestLink {
        id: String,
    },
    SetGuestLinkPin {
        id: String,
        pin: String,
    },
    Apps,
    MyApps,
    PublishApp {
        app: super::PublishedApp,
    },
    WithdrawApp {
        id: String,
    },
    SyncSetups,
    MyDatabases,
    PublishSyncSetup {
        setup: super::SyncSetup,
    },
    WithdrawSyncSetup {
        id: String,
    },
    GroupMails,
    SetGroupMail {
        group: String,
        address: Option<String>,
    },
    TeamMailboxes,
    CreateTeamMailbox {
        group: String,
    },
    RemoveTeamMailbox {
        group: String,
    },
    Service {
        service: super::Service,
    },
    SetService {
        service: super::Service,
        settings: Option<Value>,
    },
    Can {
        operation: Operation,
        database: String,
        id: Option<String>,
        fields: Option<Map<String, Value>>,
    },
}
