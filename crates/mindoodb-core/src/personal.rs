//! Databases that belong to one person or team (docs/accesscontrol.md §6.10 and §6.11 in
//! the TypeScript repo): `mmail_<grant>` is the mailbox of the person with that grant,
//! `tmail_<id>` that of the group with that `team_mailbox_id`. Who may read, write or only
//! drop something there is fixed. The tenant's rules can take away from it, never add.
use crate::access::{group_name, Content, Decision};
use crate::crypto::Identity;
use crate::db::{Db, NewDoc};
use crate::draft::DraftNotAllowed;
use crate::entry::EntryMeta;
use crate::keys::PUBLIC_INFOS_KEY;
use crate::people::{devices, strings};
use crate::policy::doc_id_prefixes;
use crate::rights::{JOIN_REQUESTS_DB, USER_DIRECTORY_DB};
use crate::shares::{is_prefix, Right};
use crate::tenant::Kind;
use crate::transfer::PURGE_REQUEST_PREFIX;
use crate::trust::{norm, Directory, DIRECTORY_DB, HEAD};
use crate::written::first_content;
use crate::{clock, Tenant};
use anyhow::{bail, ensure, Result};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashSet};

const PERSONAL: [&str; 8] = ["mmail_", "mmailout_", "mbusy_", "mcal_", "mcon_", "mshare_", "mshelf_", "majob_"];
const TEAM: [&str; 2] = ["tmail_", "tcal_"];
/// When a person is busy. Colleagues may see it.
const BUSY: &str = "mbusy_";
/// Where members of the tenant can leave something for each other.
const INTERNAL_MAIL: [&str; 4] = ["mmail_", "mcal_", "tmail_", "tcal_"];
/// Documents that decide who can decrypt; only the owner changes them.
const PROTECTED: [&str; 4] = ["mgrp_", "cgrp_", "kgrp_", "dkey_"];
const OUTGOING: &str = "mout_";
const PURGE_FORM: &str = "purgerequest";

#[derive(Clone, Debug, PartialEq)]
pub struct Owner {
    pub prefix: String,
    /// The grant of a person, or the id of a team's mailbox.
    pub id: String,
}
impl Owner {
    /// `more`: prefixes that the tenant's policy adds.
    pub fn of(db: &str, more: &[String]) -> Option<Self> {
        let all = PERSONAL.into_iter().chain(TEAM).chain(more.iter().map(String::as_str));
        let found = all.filter_map(|p| Some((p, db.strip_prefix(p)?))).find(|(_, id)| !id.is_empty());
        found.map(|(p, id)| Self { prefix: p.into(), id: id.into() })
    }
    pub fn is_team(&self) -> bool {
        TEAM.contains(&self.prefix.as_str())
    }
}
/// What documents are called that others may drop there, unless their grant says more.
fn droppable(prefix: &str) -> Vec<String> {
    match prefix {
        "mmail_" | "tmail_" => vec!["memo_".into()],
        "mcal_" | "tcal_" => vec!["cinv_".into()],
        _ => vec![],
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MailLimits {
    /// For a document and, apart from it, for its attachments.
    pub bytes: u64,
    /// From one device into one database.
    pub per_hour: usize,
}
/// Drops sealed documents without reading any.
#[derive(Clone, Debug, PartialEq)]
pub struct Deposit {
    pub max_recipients: usize,
    /// How the ids must start. Empty: anyhow.
    pub doc_ids: Vec<String>,
    pub limits: Option<MailLimits>,
}
#[derive(Clone, Debug, PartialEq)]
pub enum Mode {
    None,
    Deposit(Deposit),
    Read,
    /// Reads, and writes only documents whose id starts like one of these. None: nothing.
    WriteOnly(Vec<String>),
    /// Reads and writes, except documents whose id starts like one of these.
    WriteExcept(Vec<String>),
}
/// What a device may do with a database.
#[derive(Clone, Debug, PartialEq)]
pub struct Access {
    pub mode: Mode,
    pub reason: String,
}
impl Access {
    pub fn new(mode: Mode, reason: impl Into<String>) -> Self {
        Self { mode, reason: reason.into() }
    }
    fn none(reason: impl Into<String>) -> Self {
        Self::new(Mode::None, reason)
    }
    pub fn reads(&self) -> bool {
        !matches!(self.mode, Mode::None | Mode::Deposit(_))
    }
    pub fn deposit(&self) -> Option<&Deposit> {
        match &self.mode {
            Mode::Deposit(d) => Some(d),
            _ => None,
        }
    }
    /// Why the database stays closed.
    pub fn refusal(&self, db: &str) -> Option<String> {
        (self.mode == Mode::None).then(|| format!("Access denied to database \"{db}\": {}", self.reason))
    }
    /// Why a reader may not write to this document.
    pub fn refuses_write(&self, db: &str, doc: &str) -> Option<String> {
        let any = |all: &[String]| all.iter().any(|p| doc.starts_with(p));
        match &self.mode {
            Mode::WriteOnly(p) if p.is_empty() => Some(format!("this user may read database \"{db}\" but not write it")),
            Mode::WriteOnly(p) if !any(p) => Some(format!("this user may only write {} documents in database \"{db}\"", p.join(", "))),
            Mode::WriteExcept(p) if any(p) => Some(format!("this user may not write {} documents in database \"{db}\"", p.join(", "))),
            _ => None,
        }
    }
}

/// Rights of a person or service in the databases of others. None leaves a right as it
/// is, an empty list takes it away.
#[derive(Clone, Copy, Debug, Default)]
pub struct PersonalRights<'a> {
    /// Kinds of databases, such as `mmail_`, into which they may drop documents.
    pub deposit: Option<&'a [&'a str]>,
    /// Kinds of databases which they may read and write.
    pub access: Option<&'a [&'a str]>,
    /// How ids of dropped documents must start, by kind of database. An empty list: anyhow.
    pub deposit_ids: &'a [(&'a str, &'a [&'a str])],
    /// Single databases into which they may drop documents, and how the ids must start.
    pub deposit_dbs: &'a [(&'a str, &'a [&'a str])],
}

fn decided_by_rule(d: &Decision) -> bool {
    d.allowed && d.rule.is_some()
}

impl Directory {
    /// Prefixes of personal databases that the tenant's policy adds.
    pub(crate) fn more_prefixes(&self) -> Vec<String> {
        self.rules_for(HEAD).default.as_ref().map(|d| strings(&d["personalDatabasePrefixes"])).unwrap_or_default()
    }
    /// The grant with this document id.
    pub(crate) fn grant(&self, id: &str) -> Option<&Value> {
        let found = self.records.iter().find(|(i, v)| i == id && v["form"] == "useroperation" && v["type"] == "grantaccess");
        found.map(|(_, v)| v)
    }
    fn team_mailboxes(&self) -> Vec<(String, String)> {
        let mut out = BTreeMap::new();
        for (_, g) in self.records.iter().filter(|(_, v)| v["form"] == "group" && v["type"] == "group") {
            // Of several documents about one group the last one counts.
            if let (Some(name), Some(id)) = (g["groupName"].as_str(), g["team_mailbox_id"].as_str().filter(|id| !id.is_empty())) {
                out.insert(group_name(name), id.to_string());
            }
        }
        out.into_iter().collect()
    }
    pub(crate) fn team_group(&self, mailbox: &str) -> Option<String> {
        self.team_mailboxes().into_iter().find(|(_, id)| id == mailbox).map(|(group, _)| group)
    }
}

impl Tenant {
    /// Whose database it is, if it is a personal one.
    pub fn owner_of(&self, db: &str) -> Result<Option<Owner>> {
        Ok(Owner::of(db, &self.directory()?.more_prefixes()))
    }

    /// What a trusted device may do with a database, as a server decides it.
    pub fn db_access(&self, pem: &str, db: &str) -> Result<Access> {
        let is_admin = self.directory()?.is_admin_at(pem, HEAD);
        match db {
            JOIN_REQUESTS_DB if !is_admin => Ok(Access::none("joinrequests: tenant admins only")),
            _ => self.data_access(pem, db),
        }
    }
    /// The same without `joinrequests`, which an administrator opens as a user.
    pub(crate) fn data_access(&self, pem: &str, db: &str) -> Result<Access> {
        let d = self.directory()?;
        if db == DIRECTORY_DB || db == USER_DIRECTORY_DB {
            return Ok(Access::new(Mode::Read, "open to all members"));
        }
        let personal = self.personal_access(pem, db)?;
        if d.is_admin_at(pem, HEAD) {
            return Ok(personal.unwrap_or_else(|| Access::new(Mode::Read, "tenant admin")));
        }
        if let Some(p) = personal.as_ref().filter(|p| p.mode == Mode::None) {
            return Ok(p.clone());
        }
        let rules = d.rules_for(HEAD);
        if !rules.is_listed(db) {
            return Ok(Access::none("it is not in the tenant's allowed database list"));
        }
        let who = self.who(pem, HEAD, false)?;
        let read = rules.decide("doc_read", db, &who, Content::Unknown);
        let deposit = || rules.decide("doc_deposit", db, &who, Content::Unknown);
        let no_read = format!("the user does not have read access ({})", read.reason);
        Ok(match personal {
            Some(p) if p.reads() && !read.allowed => Access::none(no_read),
            Some(p) if p.reads() => p,
            // The fixed rule stands in for one that allows it.
            Some(p) => match deposit() {
                Decision { allowed: false, rule: Some(rule), .. } => Access::none(format!("deposit denied by rule {rule}")),
                _ => p,
            },
            None if read.allowed => Access::new(Mode::Read, read.reason),
            None => {
                let d = deposit();
                if !d.allowed {
                    return Ok(Access::none(no_read));
                }
                let rule = rules.rules.iter().find(|r| r["type"] == "doc_deposit" && r["ruleId"].as_str() == d.rule.as_deref());
                let max_recipients = rule.and_then(|r| r["maxRecipients"].as_u64()).unwrap_or(1) as usize;
                let doc_ids = rule.map(|r| strings(&r["docIdPrefixes"])).unwrap_or_default();
                Access::new(Mode::Deposit(Deposit { max_recipients, doc_ids, limits: None }), d.reason)
            }
        })
    }

    /// The fixed rule. None for a database that is not a personal one.
    fn personal_access(&self, pem: &str, db: &str) -> Result<Option<Access>> {
        let Some(owner) = self.owner_of(db)? else { return Ok(None) };
        let d = self.directory()?;
        let is_admin = d.is_admin_at(pem, HEAD);
        if is_admin && owner.prefix != BUSY {
            return Ok(Some(Access::new(Mode::Read, "tenant admin")));
        }
        if owner.is_team() {
            return self.team_access(pem, db, &owner).map(Some);
        }
        let grant = self.grant(&owner.id)?;
        if let Some(g) = &grant {
            if devices(g).iter().any(|d| !d.revoked && norm(&d.signing_public_key) == norm(pem)) {
                return Ok(Some(Access::new(Mode::Read, "a device of the owner")));
            }
            let hash = d.user_hash_at(pem, HEAD).filter(|_| d.is_certified_at(pem, HEAD));
            if hash.is_some() && hash == g["username_hash"].as_str() {
                return Ok(Some(Access::new(Mode::Read, "a certified device of the owner")));
            }
        }
        if is_admin {
            return Ok(Some(Access::new(Mode::WriteOnly(vec![]), "tenant admin (free/busy, read-only)")));
        }
        let mine = self.grants_of_device(pem)?;
        let prefix = owner.prefix.as_str();
        let lists = |g: &Value, field: &str| strings(&g[field]).iter().any(|p| p == prefix);
        if mine.iter().any(|(_, g)| lists(g, "accessPrefixes")) {
            return Ok(Some(Access::new(Mode::Read, format!("service access to {prefix}* granted"))));
        }
        let to_colleague = grant.is_some() && !mine.is_empty();
        if to_colleague {
            let ids: Vec<&str> = mine.iter().map(|(id, _)| id.as_str()).collect();
            if let Some(a) = self.delegated(pem, db, &owner, &ids)? {
                return Ok(Some(a));
            }
            if prefix == BUSY {
                let (mode, open) = self.gate("freeBusy", "doc_read", pem, db)?;
                return Ok(Some(match open {
                    true => Access::new(Mode::WriteOnly(vec![]), format!("free/busy ({mode})")),
                    false => Access::none(format!("free/busy of another person ({mode})")),
                }));
            }
        }
        let drops =
            |doc_ids, limits, why: String| Ok(Some(Access::new(Mode::Deposit(Deposit { max_recipients: 1, doc_ids, limits }), why)));
        if let Some(ids) = mine.iter().map(|(_, g)| strings(&g["depositDatabases"][db])).find(|ids| !ids.is_empty()) {
            return drops(ids, None, format!("deposit into {db} granted"));
        }
        let mut drop_all = mine.iter().filter(|(_, g)| lists(g, "depositPrefixes")).peekable();
        if drop_all.peek().is_some() {
            let chosen = drop_all.map(|(_, g)| &g["depositDocIdPrefixes"][prefix]).find(|v| v.is_array());
            return drops(chosen.map_or_else(|| droppable(prefix), strings), None, format!("deposit into {prefix}* granted"));
        }
        if to_colleague && INTERNAL_MAIL.contains(&prefix) {
            let (mode, open) = self.gate("internalMail", "doc_deposit", pem, db)?;
            if open {
                return drops(droppable(prefix), Some(self.mail_limits()?), format!("internal mail ({mode})"));
            }
        }
        Ok(Some(Access::none(match grant {
            Some(_) => "personal database of another person",
            None => "personal database without a matching grant",
        })))
    }
    /// Members of the group read and write; everyone else in the tenant can drop mail.
    fn team_access(&self, pem: &str, db: &str, owner: &Owner) -> Result<Access> {
        let Some(group) = self.team_group(&owner.id)? else { return Ok(Access::none("team database without a group")) };
        if self.who(pem, HEAD, false)?.groups.contains(&group) {
            return Ok(Access::new(Mode::Read, format!("member of team group {group}")));
        }
        let mine = self.grants_of_device(pem)?;
        if mine.is_empty() {
            return Ok(Access::none("not a member of the tenant"));
        }
        let drops = |limits, why| {
            let d = Deposit { max_recipients: 1, doc_ids: droppable(&owner.prefix), limits };
            Ok(Access::new(Mode::Deposit(d), why))
        };
        if mine.iter().any(|(_, g)| strings(&g["depositPrefixes"]).contains(&owner.prefix)) {
            return drops(None, format!("deposit into {}* granted", owner.prefix));
        }
        match self.gate("internalMail", "doc_deposit", pem, db)? {
            (mode, true) => drops(Some(self.mail_limits()?), format!("internal mail to a team ({mode})")),
            (mode, false) => Ok(Access::none(format!("team database of another group ({mode})"))),
        }
    }
    /// What the owner allowed a colleague.
    fn delegated(&self, pem: &str, db: &str, owner: &Owner, mine: &[&str]) -> Result<Option<Access>> {
        let Some(right) = self.personal_shares(&owner.id)?.and_then(|s| s.right_of(mine, &owner.prefix)) else { return Ok(None) };
        if !self.gate("mailDelegation", "doc_read", pem, db)?.1 {
            return Ok(None);
        }
        let list = |all: &[&str]| all.iter().map(|p| p.to_string()).collect();
        let p = &owner.prefix;
        Ok(Some(match right {
            Right::Read => Access::new(Mode::WriteOnly(vec![]), format!("delegate (read {p}*)")),
            Right::Send => Access::new(Mode::WriteOnly(list(&[OUTGOING])), format!("delegate (send via {p}*)")),
            Right::Edit => Access::new(Mode::WriteExcept(list(&PROTECTED)), format!("delegate (edit {p}*)")),
        }))
    }
    /// A setting of the tenant that is `off`, open to all `members` or left to `rules`.
    fn gate(&self, setting: &str, op: &str, pem: &str, db: &str) -> Result<(String, bool)> {
        let rules = self.directory()?.rules_for(HEAD);
        let mode = rules.default.as_ref().and_then(|d| d[setting].as_str()).unwrap_or("members").to_string();
        let open = match mode.as_str() {
            "members" => true,
            "rules" => decided_by_rule(&rules.decide(op, db, &self.who(pem, HEAD, false)?, Content::Unknown)),
            _ => false,
        };
        Ok((mode, open))
    }
    fn mail_limits(&self) -> Result<MailLimits> {
        let rules = self.directory()?.rules_for(HEAD);
        let set = |k: &str| rules.default.as_ref().and_then(|d| d["internalMailLimits"][k].as_u64());
        Ok(MailLimits { bytes: set("maxBytesPerMail").unwrap_or(25 << 20), per_hour: set("maxMailsPerHour").unwrap_or(200) as usize })
    }

    /// The grant with this document id.
    pub(crate) fn grant(&self, id: &str) -> Result<Option<Value>> {
        Ok(self.directory()?.grant(id).cloned())
    }
    /// The grants that list a device, or for one the person added themselves all of theirs.
    pub(crate) fn grants_of_device(&self, pem: &str) -> Result<Vec<(String, Value)>> {
        let (d, key) = (self.directory()?, norm(pem));
        let grants = || d.records.iter().filter(|(_, v)| v["form"] == "useroperation" && v["type"] == "grantaccess");
        let lists = |v: &Value| devices(v).iter().any(|d| !d.revoked && norm(&d.signing_public_key) == key);
        let listed: Vec<_> = grants().filter(|(_, v)| lists(v)).cloned().collect();
        if !listed.is_empty() || !d.is_certified_at(pem, HEAD) {
            return Ok(listed);
        }
        let hash = d.user_hash_at(pem, HEAD);
        Ok(grants().filter(|(_, v)| hash.is_some() && v["username_hash"].as_str() == hash).cloned().collect())
    }
    /// What an administrator allows a person or service in the databases of others.
    pub fn set_personal_rights(&self, admin: &Identity, username: &str, r: &PersonalRights) -> Result<()> {
        for (db, ids) in r.deposit_dbs {
            ensure!(Owner::of(db, &[]).is_some(), "depositDatabases: \"{db}\" is not a personal database like \"mmail_<grantDocId>\"");
            doc_id_prefixes(&json!(ids), &format!("depositDatabases.{db}"))?;
        }
        for p in [r.deposit, r.access].into_iter().flatten().flatten() {
            ensure!(is_prefix(p), "depositPrefixes: \"{p}\" is not a personal-database prefix like \"mmail_\"");
        }
        for (p, ids) in r.deposit_ids {
            ensure!(is_prefix(p), "depositDocIdPrefixes: \"{p}\" is not a personal-database prefix like \"mmail_\"");
            doc_id_prefixes(&json!(ids), &format!("depositDocIdPrefixes.{p}"))?;
        }
        let grants = self.grants(username)?;
        ensure!(!grants.is_empty(), "No grant for {username}");
        let unique = |all: &[&str]| {
            let mut seen = HashSet::new();
            json!(all.iter().filter(|p| seen.insert(**p)).collect::<Vec<_>>())
        };
        let db = self.open_db(DIRECTORY_DB)?;
        for (id, g) in grants {
            let mut fields = vec![];
            for (k, list) in [("depositPrefixes", r.deposit), ("accessPrefixes", r.access)] {
                fields.extend(list.map(|l| (k, unique(l))));
            }
            for (k, more, drop_empty) in [("depositDocIdPrefixes", r.deposit_ids, false), ("depositDatabases", r.deposit_dbs, true)] {
                let mut all: Map<String, Value> = g[k].as_object().cloned().unwrap_or_default();
                for (name, ids) in more {
                    if ids.is_empty() && drop_empty {
                        all.remove(*name);
                    } else {
                        all.insert(name.to_string(), unique(ids));
                    }
                }
                if !more.is_empty() {
                    fields.push((k, Value::Object(all)));
                }
            }
            db.change_as(admin, &mut db.get(&id)?, &fields)?;
        }
        Ok(())
    }

    // ---- teams

    /// The group that a mailbox belongs to.
    pub(crate) fn team_group(&self, mailbox: &str) -> Result<Option<String>> {
        Ok(self.directory()?.team_group(mailbox))
    }
    /// Groups with the id of their mailbox, by name.
    pub fn team_mailboxes(&self) -> Result<Vec<(String, String)>> {
        Ok(self.directory()?.team_mailboxes())
    }
    /// Gives a group the databases `tmail_<id>` and `tcal_<id>`. None takes them away.
    pub fn set_team_mailbox(&self, admin: &Identity, group: &str, id: Option<&str>) -> Result<()> {
        let group = crate::access::group_name(group);
        if let Some(id) = id {
            let valid = (8..=40).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
            ensure!(valid, "\"{id}\" is not a team mailbox id (8 to 40 lowercase letters and digits)");
        }
        let docs = self.group(&group)?;
        ensure!(!docs.is_empty(), "Group \"{group}\" does not exist");
        if let Some((other, id)) = self.team_mailboxes()?.into_iter().find(|(g, i)| *g != group && Some(i.as_str()) == id) {
            bail!("Team mailbox {id} already belongs to group \"{other}\"");
        }
        let db = self.open_db(DIRECTORY_DB)?;
        for (doc, g) in &docs {
            let mut doc = db.get(doc)?;
            match id {
                Some(id) => db.edit_as(admin, &mut doc, &[("team_mailbox_id", json!(id))], &[])?,
                None if g["team_mailbox_id"].is_null() => {}
                None => db.edit_as(admin, &mut doc, &[], &["team_mailbox_id"])?,
            }
        }
        Ok(())
    }

    // ---- what clients read from the policy

    /// How many weeks ahead people show when they are busy.
    pub fn free_busy_weeks(&self) -> Result<u32> {
        let rules = self.directory()?.rules_for(HEAD);
        let set = rules.default.as_ref().and_then(|d| d["freeBusyWeeksAhead"].as_f64());
        Ok(set.map_or(12, |w| w.round().clamp(1.0, 52.0) as u32))
    }
    /// What people show of their calendar at first, and at most: `none`, `busy`, `business`
    /// or `all`.
    pub fn calendar_shares(&self) -> Result<(&'static str, &'static str)> {
        const LEVELS: [&str; 4] = ["none", "busy", "business", "all"];
        let rules = self.directory()?.rules_for(HEAD);
        let set = |k: &str| LEVELS.iter().position(|l| rules.default.as_ref().is_some_and(|d| d[k] == *l));
        let max = set("calendarShareMax").filter(|m| *m > 0).unwrap_or(3);
        Ok((LEVELS[set("calendarShareDefault").unwrap_or(1).min(max)], LEVELS[max]))
    }
}

/// The documents that a purge request in a personal database names, from its first entry.
pub fn asked_to_purge(first: &[u8]) -> Option<Vec<String>> {
    let v = first_content(first).ok()?;
    let ids = strings(&v["docIds"]).into_iter().filter(|id| !id.is_empty());
    Some(ids.collect::<Vec<_>>()).filter(|ids| v["form"] == PURGE_FORM && !ids.is_empty())
}
/// Why a purge request is refused. `history` has the entries of the documents it names.
pub fn refuse_purge(
    m: &EntryMeta,
    access: &Access,
    asked: Option<&[String]>,
    history: impl Fn(&str) -> Result<Vec<EntryMeta>>,
) -> Result<Option<String>> {
    let no = |why: &str| Ok(Some(why.to_string()));
    if m.entry_type != "doc_create" {
        return no("a purge request can only be created, not changed or deleted");
    }
    if m.decryption_key_id != PUBLIC_INFOS_KEY {
        return no("a purge request must be encrypted with $publicinfos");
    }
    let protected = match &access.mode {
        Mode::Read => &[][..],
        Mode::WriteExcept(p) => p,
        _ => return no("only the owner, a service with access, a delegate who may edit or the tenant admin may purge"),
    };
    let Some(asked) = asked else { return no("not a readable purge request") };
    for doc in asked {
        if doc.starts_with(PURGE_REQUEST_PREFIX) {
            return no("purge requests cannot be purged");
        }
        if protected.iter().any(|p| doc.starts_with(p)) {
            return no(&format!("a delegate cannot purge {doc}: only the owner changes group documents and deposit keys"));
        }
        let ends = history(doc)?.into_iter().filter(|m| matches!(m.entry_type.as_str(), "doc_delete" | "doc_undelete"));
        // Of two at the same time the later one in the list counts.
        if ends.max_by_key(|m| m.received_at.unwrap_or(m.created_at)).is_none_or(|m| m.entry_type != "doc_delete") {
            return no(&format!("document {doc} is not deleted"));
        }
    }
    Ok(None)
}

impl Db<'_> {
    pub(crate) fn is_personal(&self) -> Result<bool> {
        Ok(self.tenant.owner_of(&self.id)?.is_some())
    }
    fn check_whole(&self, what: &'static str) -> Result<()> {
        if self.draft.is_some() {
            return Err(DraftNotAllowed(what).into());
        }
        ensure!(!self.is_read_only(), "database \"{}\" is opened in time travel read-only mode", self.id);
        Ok(())
    }
    /// Asks the server and all devices to erase deleted documents of a personal database
    /// with their history. It goes with the next push, and cannot be undone.
    /// Returns the document with the request.
    pub fn request_purge(&self, docs: &[&str]) -> Result<String> {
        self.check_whole("Requesting a purge")?;
        ensure!(self.is_personal()?, "Purge requests are only for personal databases, not {}", self.id);
        let docs: BTreeSet<&str> = docs.iter().copied().filter(|d| !d.is_empty()).collect();
        ensure!(!docs.is_empty(), "No document ids to purge");
        let deleted: HashSet<String> = self.deleted_doc_ids(&[])?.into_iter().collect();
        for d in &docs {
            ensure!(!d.starts_with(PURGE_REQUEST_PREFIX), "A purge request cannot be purged: {d}");
            ensure!(deleted.contains(*d), "Document {d} is not deleted; delete it before purging");
        }
        let values = json!({ "form": PURGE_FORM, "docIds": docs, "requestedAt": clock::now() });
        let id_prefix = Some(PURGE_REQUEST_PREFIX.trim_end_matches('_'));
        let values = values.as_object().cloned().unwrap_or_default();
        Ok(self.create_doc(NewDoc { id_prefix, key_id: Some(PUBLIC_INFOS_KEY), values, ..Default::default() })?.id)
    }
    /// Documents that requests in this personal database name. `accepted`: only of requests
    /// that a server has accepted. A refused one must not erase what stays on the server.
    pub fn purge_requested(&self, accepted: bool) -> Result<HashSet<String>> {
        let mut out = HashSet::new();
        if !self.is_personal()? {
            return Ok(out);
        }
        for id in self.doc_ids(&[PURGE_REQUEST_PREFIX.trim_end_matches('_')])? {
            let known = |m: &EntryMeta| m.entry_type == "doc_create" && m.received_at.is_some();
            if accepted && !self.store().doc_metas(&id)?.iter().any(known) {
                continue;
            }
            // Without the key it is found by a later run.
            let Ok(v) = self.get(&id).and_then(|d| d.to_json()) else { continue };
            if v["form"] == PURGE_FORM {
                out.extend(strings(&v["docIds"]).into_iter().filter(|d| !d.is_empty() && !d.starts_with(PURGE_REQUEST_PREFIX)));
            }
        }
        Ok(out)
    }
    /// Erases them here. Every pull does it. Returns how many were still there.
    pub fn apply_purge_requests(&self) -> Result<usize> {
        self.check_whole("Applying purge requests")?;
        let mut removed = 0;
        for doc in self.purge_requested(true)? {
            let gone = self.purge(&doc)?;
            removed += usize::from(gone.entries + gone.chunks > 0);
        }
        Ok(removed)
    }
    /// Erases the copy of someone else's database when their directory no longer lets this
    /// user read it. The keys that would lock them out never arrive here, since the server
    /// refuses the sync. Returns how many documents were removed.
    pub fn drop_if_revoked(&self) -> Result<usize> {
        let t = self.tenant;
        if self.is_read_only()
            || self.draft.is_some()
            || !self.is_personal()?
            || t.data_access(&t.who.signing_public_pem, &self.id)?.reads()
        {
            return Ok(0);
        }
        let files = self.files_store()?;
        let mut docs = BTreeSet::new();
        for store in [&self.store, &files] {
            let mut after = String::new();
            loop {
                let ids = store.lock().unwrap().doc_ids(&after, 1000)?;
                let Some(last) = ids.last() else { break };
                after.clone_from(last);
                docs.extend(ids);
            }
        }
        if !self.ephemeral {
            docs.iter().try_for_each(|d| t.purge_drafts(&self.id, d))?;
        }
        // Also forgets how far the last sync came: a later one starts from the beginning.
        self.store().clear()?;
        files.lock().unwrap().clear()?;
        *t.sealed.lock().unwrap() = Default::default();
        t.verdicts.lock().unwrap().clear();
        Ok(docs.len())
    }
    /// After a pull of this database.
    pub(crate) fn after_pull(&self, kind: Kind) -> Result<()> {
        if kind == Kind::Docs && self.is_personal()? {
            self.apply_purge_requests()?;
        }
        Ok(())
    }
}
