//! What people and teams make known in `userdirectory` about their databases
//! (docs/accesscontrol.md §6.11 in the TypeScript repo; reference: `personalShares.ts`,
//! `teamShares.ts`): the keys for what others drop there, and the colleagues who may
//! read, edit or send. Servers go by it, see `personal`.
use crate::crypto::KeyRing;
use crate::db::NewDoc;
use crate::keys::PUBLIC_INFOS_KEY;
use crate::rights::USER_DIRECTORY_DB;
use crate::trust::{norm, HEAD};
use crate::written::{read_all, Written};
use crate::{clock, Store, Tenant};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

const PERSONAL: &str = "pbox_";
const TEAM: &str = "tbox_";
const TEAM_PREFIXES: [&str; 2] = ["tmail_", "tcal_"];

/// The strongest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Right {
    Edit,
    /// Leaves mail to be sent in the owner's name.
    Send,
    Read,
}
/// The rights that exist for a kind of database.
fn rights_for(prefix: &str) -> &'static [Right] {
    match prefix {
        "mmail_" | "mcal_" | "mcon_" => &[Right::Read, Right::Edit],
        "mmailout_" => &[Right::Send],
        _ => &[],
    }
}

/// For documents that whoever writes them must not read later, see `Db::create_deposit_key`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublishedKey {
    pub public_key: String,
    pub fingerprint: String,
}
/// By the beginning of the database's id, such as `mmail_`.
pub type PublishedKeys = BTreeMap<String, PublishedKey>;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Delegate {
    /// Their grant in the directory.
    pub grant: String,
    pub rights: BTreeMap<String, Right>,
}

/// What a person shares.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PersonalShares {
    /// The grant of the person.
    pub grant: String,
    pub revision: i64,
    pub deposit_keys: PublishedKeys,
    pub delegates: Vec<Delegate>,
    pub written_at: i64,
}
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamShares {
    pub mailbox_id: String,
    pub revision: i64,
    pub deposit_keys: PublishedKeys,
    pub written_at: i64,
}

pub(crate) fn text(v: &Value) -> Option<String> {
    v.as_str().filter(|s| !s.is_empty()).map(String::from)
}
/// `mmail_`, or another one of that form.
pub(crate) fn is_prefix(p: &str) -> bool {
    let name = p.strip_suffix('_').unwrap_or_default();
    name.starts_with(|c: char| c.is_ascii_lowercase()) && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}
fn published_keys(v: &Value) -> PublishedKeys {
    let one = |(p, v): (&String, &Value)| {
        Some((p.clone(), PublishedKey { public_key: text(&v["publicKey"])?, fingerprint: text(&v["fingerprint"])? }))
    };
    v.as_object().into_iter().flatten().filter_map(one).collect()
}

/// Reading is lenient: what makes no sense gives no right.
impl PersonalShares {
    pub fn read(v: &Value) -> Option<Self> {
        let grant = text(&v["grant"]).filter(|_| v["form"] == "personalshares")?;
        let delegate = |d: &Value| {
            let right = |(p, r): (&String, &Value)| {
                let found = rights_for(p).iter().find(|x| r.as_str() == Some(x.name()))?;
                Some((p.clone(), *found))
            };
            let rights = d["rights"].as_object().into_iter().flatten().filter_map(right).collect();
            Some(Delegate { grant: text(&d["grant"]).filter(|g| *g != grant)?, rights })
        };
        Some(Self {
            revision: v["revision"].as_f64()? as i64,
            deposit_keys: published_keys(&v["depositKeys"]),
            delegates: v["delegates"].as_array().into_iter().flatten().filter_map(delegate).collect(),
            written_at: v["writtenAt"].as_f64().unwrap_or(0.0) as i64,
            grant,
        })
    }
    pub fn check(&self) -> Result<()> {
        ensure!(!self.grant.is_empty(), "personal shares: grant is required");
        let mut seen = BTreeSet::new();
        for d in &self.delegates {
            ensure!(!d.grant.is_empty(), "personal shares: delegate grant is required");
            ensure!(d.grant != self.grant, "personal shares: the owner cannot be their own delegate");
            ensure!(seen.insert(&d.grant), "personal shares: delegate {} is listed twice", d.grant);
            for (p, r) in &d.rights {
                ensure!(!rights_for(p).is_empty(), "personal shares: \"{p}\" cannot be delegated");
                ensure!(rights_for(p).contains(r), "personal shares: \"{}\" is not a right for \"{p}\"", r.name());
            }
        }
        for (p, k) in &self.deposit_keys {
            ensure!(is_prefix(p), "personal shares: \"{p}\" is not a personal database prefix");
            k.check(|| format!("personal shares: deposit key for \"{p}\" is incomplete"))?;
        }
        Ok(())
    }
    /// The strongest right that one of the grants has.
    pub fn right_of(&self, grants: &[&str], prefix: &str) -> Option<Right> {
        let mine = self.delegates.iter().filter(|d| grants.contains(&d.grant.as_str()));
        mine.filter_map(|d| d.rights.get(prefix).copied()).min()
    }
}
impl Right {
    pub fn name(self) -> &'static str {
        match self {
            Self::Edit => "edit",
            Self::Send => "send",
            Self::Read => "read",
        }
    }
}
impl PublishedKey {
    fn check(&self, why: impl Fn() -> String) -> Result<()> {
        ensure!(!self.public_key.is_empty() && !self.fingerprint.is_empty(), why());
        Ok(())
    }
}
impl TeamShares {
    pub fn read(v: &Value) -> Option<Self> {
        let mailbox_id = text(&v["mailboxId"]).filter(|_| v["form"] == "teamshares")?;
        let mut deposit_keys = published_keys(&v["depositKeys"]);
        deposit_keys.retain(|p, _| TEAM_PREFIXES.contains(&p.as_str()));
        let written_at = v["writtenAt"].as_f64().unwrap_or(0.0) as i64;
        Some(Self { mailbox_id, revision: v["revision"].as_f64()? as i64, deposit_keys, written_at })
    }
}

/// A record with who wrote it and when.
pub(crate) struct Shared<T> {
    doc: String,
    by: String,
    at: i64,
    record: T,
}
impl<T> Shared<T> {
    fn read(w: Written, read: fn(&Value) -> Option<T>) -> Option<Self> {
        let record = read(&w.value).filter(|_| w.withdrawn_at.is_none())?;
        Some(Self { doc: w.doc, by: w.by, at: w.at, record })
    }
}
#[derive(Default)]
pub(crate) struct AllShares {
    personal: Vec<Shared<PersonalShares>>,
    team: Vec<Shared<TeamShares>>,
}
impl AllShares {
    pub fn load(store: &Store, keys: &KeyRing) -> Result<Self> {
        Ok(Self {
            personal: read_all(store, keys, PERSONAL)?.into_iter().filter_map(|w| Shared::read(w, PersonalShares::read)).collect(),
            team: read_all(store, keys, TEAM)?.into_iter().filter_map(|w| Shared::read(w, TeamShares::read)).collect(),
        })
    }
}

impl Tenant {
    /// What the person with this grant shares. Others can write such a record as well,
    /// but only the person's own count.
    pub fn personal_shares(&self, grant: &str) -> Result<Option<PersonalShares>> {
        let d = self.directory()?;
        let Some(owner) = self.grant(grant)?.and_then(|g| text(&g["username_hash"])) else { return Ok(None) };
        let theirs = d.shares.personal.iter().filter(|s| s.record.grant == grant && d.user_hash_at(&s.by, s.at) == Some(&owner));
        Ok(theirs.max_by_key(|s| (s.record.revision, s.at, Reverse(&s.doc))).map(|s| s.record.clone()))
    }
    /// Those who gave a right to the person with this grant.
    pub fn shares_for(&self, delegate: &str) -> Result<Vec<PersonalShares>> {
        let grants: BTreeSet<String> = self.directory()?.shares.personal.iter().map(|s| s.record.grant.clone()).collect();
        let mut out = vec![];
        for g in grants {
            let is_for = |s: &PersonalShares| s.delegates.iter().any(|d| d.grant == delegate && !d.rights.is_empty());
            out.extend(self.personal_shares(&g)?.filter(is_for));
        }
        Ok(out)
    }
    /// Only what a present member of the team's group wrote counts.
    pub fn team_shares(&self, mailbox: &str) -> Result<Option<TeamShares>> {
        let Some(group) = self.team_group(mailbox)? else { return Ok(None) };
        let d = self.directory()?;
        let mut best: Option<&Shared<TeamShares>> = None;
        for s in d.shares.team.iter().filter(|s| s.record.mailbox_id == mailbox) {
            let rank = |s: &Shared<TeamShares>| (s.record.revision, s.at, Reverse(s.doc.clone()));
            if best.is_none_or(|b| rank(s) > rank(b)) && self.who(&s.by, HEAD, false)?.groups.contains(&group) {
                best = Some(s);
            }
        }
        Ok(best.map(|s| s.record.clone()))
    }

    /// The document with the person's devices.
    pub fn own_grant(&self) -> Result<Option<String>> {
        let grants = self.grants_of_device(&self.who.signing_public_pem)?;
        Ok(grants.into_iter().next().map(|(id, _)| id))
    }
    /// Makes known what this person shares; None keeps what they shared before.
    pub fn share(&self, deposit_keys: Option<PublishedKeys>, delegates: Option<Vec<Delegate>>) -> Result<PersonalShares> {
        let grant = self.own_grant()?.context("publishPersonalShares: no grant for the current user")?;
        let old = self.personal_shares(&grant)?;
        let (revision, had_keys, had) = old.map_or((0, PublishedKeys::new(), vec![]), |o| (o.revision, o.deposit_keys, o.delegates));
        let new = PersonalShares {
            grant,
            revision: revision + 1,
            deposit_keys: deposit_keys.unwrap_or(had_keys),
            delegates: delegates.unwrap_or(had),
            written_at: clock::now(),
        };
        new.check()?;
        let d = self.directory()?;
        let me = d.user_hash_at(&self.who.signing_public_pem, HEAD);
        let mine = d.shares.personal.iter().filter(|s| s.record.grant == new.grant && d.user_hash_at(&s.by, HEAD) == me);
        self.publish_shares(PERSONAL, "personalshares", serde_json::to_value(&new)?, mine.map(|s| &s.doc))?;
        Ok(new)
    }
    /// Makes keys of a team known, besides those that were known before.
    pub fn share_team_keys(&self, mailbox: &str, keys: PublishedKeys) -> Result<TeamShares> {
        let (revision, mut deposit_keys) = self.team_shares(mailbox)?.map_or_else(Default::default, |o| (o.revision, o.deposit_keys));
        deposit_keys.extend(keys);
        for (p, k) in &deposit_keys {
            ensure!(TEAM_PREFIXES.contains(&p.as_str()), "team shares: \"{p}\" is not a team database prefix");
            k.check(|| format!("team shares: deposit key for \"{p}\" is incomplete"))?;
        }
        let new = TeamShares { mailbox_id: mailbox.into(), revision: revision + 1, deposit_keys, written_at: clock::now() };
        let (d, me) = (self.directory()?, norm(&self.who.signing_public_pem));
        let mine = d.shares.team.iter().filter(|s| s.record.mailbox_id == mailbox && norm(&s.by) == me);
        self.publish_shares(TEAM, "teamshares", serde_json::to_value(&new)?, mine.map(|s| &s.doc))?;
        Ok(new)
    }
    fn publish_shares<'a>(&self, prefix: &str, form: &str, mut v: Value, old: impl Iterator<Item = &'a String>) -> Result<()> {
        v["form"] = json!(form);
        let values = v.as_object().cloned().unwrap_or_default();
        let db = self.open_db(USER_DIRECTORY_DB)?;
        let id_prefix = Some(prefix.trim_end_matches('_'));
        db.create_docs(&[NewDoc { id_prefix, key_id: Some(PUBLIC_INFOS_KEY), values, ..Default::default() }])?;
        // The new one counts already, so it does not matter if one of these stays.
        old.for_each(|id| _ = db.delete(id));
        Ok(())
    }
}
