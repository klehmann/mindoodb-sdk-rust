//! Tickets for people without a grant (docs/accesscontrol.md §6.14 and §6.15 in the
//! TypeScript repo; reference: `core/guestTickets.ts` and the ticket part of
//! `BaseMindooTenantDirectory.ts`). A link holds the ticket's private key. It lets a guest
//! leave documents, read one or knock at a call. Members write tickets to
//! `userdirectory`, where servers can read them. What a guest leaves counts by the ticket,
//! without a grant. For guests who were let in see `admissions`.
use crate::access::Content;
use crate::admissions::{AdmissionInfo, Admissions};
use crate::crypto::{b64url, random, KeyRing};
use crate::db::NewDoc;
use crate::keys::PUBLIC_INFOS_KEY;
use crate::personal::Owner;
use crate::pin::{Cost, PinHash};
use crate::rights::USER_DIRECTORY_DB;
use crate::sealed;
use crate::shares::text;
use crate::trust::{norm, Directory, HEAD};
use crate::user::OpenPair;
use crate::value::utf16_len;
use crate::written::{read_all, Written};
use crate::{now_ms, EntryMeta, Store, Tenant};
use anyhow::{anyhow, bail, ensure, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;

const TICKET: &str = "ptkt_";
const FORM: &str = "guestticket";
const DAY: i64 = 24 * 60 * 60_000;
const MINUTE: i64 = 60_000;
/// Databases of an app in which guests hand something in. All who read them own the tickets.
const SHARED: &str = "gfolders_";
const DEPOSIT_DBS: [&str; 3] = ["mmail_", "tmail_", SHARED];
pub const MAX_WRONG_PINS: u32 = 5;
pub const MAX_REMEMBER_DAYS: i64 = 30;
pub const MAX_REMEMBERED_DEVICES: usize = 10;
pub const DEFAULT_KNOCKS: i64 = 50;

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TicketMode {
    /// Leaves sealed documents.
    Deposit,
    /// Reads one document.
    Read,
    /// Asks to be let in; see `admissions`.
    Knock,
}
/// How the PIN was chosen, as a hint for the guest.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PinKind {
    Generated,
    Knowledge,
    Password,
}

/// A ticket as it is stored.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Ticket {
    pub ticket_id: String,
    pub mode: TicketMode,
    /// The ticket's signing key.
    pub public_key: String,
    pub db_id: String,
    /// How ids of documents must start that the guest leaves.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub doc_id_prefix: Option<String>,
    /// The document to read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub doc_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_docs: Option<i64>,
    /// How often the guest can sign in or knock.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_uses: Option<i64>,
    /// For all documents and attachments together.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<i64>,
    /// By the clock of the server.
    pub expires_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_from: Option<i64>,
    /// How long a call may last, for the page of the guest.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_call_ms: Option<i64>,
    /// `chat` lets someone into one chat for longer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
    /// How long a browser can come back without the PIN.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remember_days: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pin: Option<PinHash>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pin_kind: Option<PinKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pin_hint: Option<String>,
    pub display_name: String,
    pub revoked: bool,
    pub created_at: i64,
}

pub(crate) fn is_guest_id(id: &str) -> bool {
    (12..=40).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}
pub(crate) fn is_call_db(id: &str) -> bool {
    (1..=200).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
}
fn is_shared(db: &str) -> bool {
    db.strip_prefix(SHARED).is_some_and(|name| !name.is_empty())
}
pub(crate) fn number(v: &Value) -> Option<f64> {
    v.as_f64().or_else(|| v.as_str()?.trim().parse().ok()).filter(|n: &f64| n.is_finite())
}
pub(crate) fn time(v: &Value) -> Option<i64> {
    number(v).map(|n| n as i64)
}
/// A count. Zero, which is never valid, for a number with a fraction.
fn count(v: &Value) -> Option<i64> {
    number(v).map(|n| if n.fract() == 0.0 { n as i64 } else { 0 })
}
/// Random, about 103 bits for 20 characters.
pub(crate) fn guest_id<const N: usize>() -> String {
    random::<N>().iter().map(|b| b"abcdefghijklmnopqrstuvwxyz0123456789"[*b as usize % 36] as char).collect()
}
/// How ids of the documents start that a ticket allows.
pub fn deposit_prefix(ticket_id: &str) -> String {
    format!("memo_t{ticket_id}")
}

impl Ticket {
    pub fn read(v: &Value) -> Option<Self> {
        if v["form"] != FORM {
            return None;
        }
        let mode: TicketMode = serde_json::from_value(v["mode"].clone()).ok()?;
        let p = &v["pin"];
        let pin = if p.is_object() {
            let cost = |k: &str| count(&p[k]).and_then(|n| n.try_into().ok()).unwrap_or(0);
            let part = |k: &str| p[k].as_str().unwrap_or_default().to_string();
            Some(PinHash {
                algorithm: text(&p["algorithm"]).filter(|a| a == "argon2id")?,
                salt: part("salt"),
                hash: part("hash"),
                memory_kib: cost("memoryKiB"),
                iterations: cost("iterations"),
                parallelism: cost("parallelism"),
            })
        } else if mode == TicketMode::Knock {
            None
        } else {
            return None;
        };
        Some(Self {
            ticket_id: text(&v["ticketId"])?,
            mode,
            public_key: text(&v["publicKey"])?,
            db_id: text(&v["dbId"])?,
            doc_id_prefix: text(&v["docIdPrefix"]),
            doc_id: text(&v["docId"]),
            max_docs: count(&v["maxDocs"]),
            max_uses: count(&v["maxUses"]),
            max_bytes: count(&v["maxBytes"]),
            expires_at: time(&v["expiresAt"])?,
            valid_from: time(&v["validFrom"]),
            max_call_ms: count(&v["maxCallMs"]),
            // One that is unknown here stays, so that `problem` refuses it.
            purpose: text(&v["purpose"]),
            remember_days: count(&v["rememberDays"]),
            pin,
            pin_kind: serde_json::from_value(v["pinKind"].clone()).ok(),
            pin_hint: text(&v["pinHint"]),
            display_name: text(&v["displayName"])?,
            revoked: v["revoked"] == true,
            created_at: time(&v["createdAt"]).unwrap_or(0),
        })
    }
    pub fn to_value(&self) -> Value {
        let mut v = json!(self);
        v["form"] = json!(FORM);
        v
    }
    pub fn is_chat(&self) -> bool {
        self.mode == TicketMode::Knock && self.purpose.as_deref() == Some("chat")
    }

    /// What is wrong with it. `more`: prefixes of personal databases that the policy adds.
    pub fn problem(&self, more: &[String]) -> Option<String> {
        self.check(more).err().map(|e| e.to_string())
    }
    fn check(&self, more: &[String]) -> Result<()> {
        let within = |n: Option<i64>, max: i64| n.is_none_or(|n| (1..=max).contains(&n));
        let knock = self.mode == TicketMode::Knock;
        ensure!(is_guest_id(&self.ticket_id), "ticket id must be 12 to 40 lowercase letters and digits");
        ensure!(self.public_key.contains("PUBLIC KEY"), "public key missing");
        ensure!((1..=200).contains(&utf16_len(&self.display_name)), "display name must be 1 to 200 characters");
        ensure!(self.expires_at > 0, "expiresAt missing");
        ensure!(self.remember_days.is_none() || !knock, "knock tickets cannot remember devices");
        ensure!(within(self.remember_days, MAX_REMEMBER_DAYS), "rememberDays must be 1 to {MAX_REMEMBER_DAYS}");
        ensure!(self.pin.as_ref().map_or(knock, PinHash::is_acceptable), "PIN hash missing or its parameters out of bounds");
        ensure!(self.pin.as_ref().is_none_or(|p| !p.salt.is_empty() && !p.hash.is_empty()), "PIN hash missing");
        if knock {
            ensure!(is_call_db(&self.db_id), "knock tickets name the database of the call");
            ensure!(within(self.max_uses, 10_000), "maxUses must be 1 to 10000");
            ensure!(self.valid_from.is_none_or(|t| t < self.expires_at), "validFrom must be before expiresAt");
            ensure!(self.max_call_ms.is_none_or(|t| t >= MINUTE), "maxCallMs must be at least a minute");
            let opens = self.doc_id.is_some() || self.doc_id_prefix.is_some() || self.max_docs.is_some() || self.max_bytes.is_some();
            ensure!(!opens, "knock tickets open no documents");
            if let Some(p) = self.purpose.as_ref().filter(|p| *p != "chat") {
                bail!("unknown purpose \"{p}\"");
            }
            ensure!(!self.is_chat() || self.pin.is_some(), "chat invitations need a PIN");
            return Ok(());
        }
        ensure!(self.purpose.is_none(), "only knock tickets have a purpose");
        let db = &self.db_id;
        ensure!(Owner::of(db, more).is_some() || is_shared(db), "\"{db}\" is not a personal, team or shared ticket database");
        if self.mode == TicketMode::Deposit {
            ensure!(
                DEPOSIT_DBS.iter().any(|p| db.starts_with(p)),
                "deposit tickets target a mailbox (mmail_ or tmail_) or a shared ticket database ({SHARED})"
            );
            let prefix = deposit_prefix(&self.ticket_id);
            ensure!(self.doc_id_prefix.as_ref() == Some(&prefix), "deposit tickets use the document id prefix \"{prefix}\"");
            ensure!(within(self.max_docs, 1000), "maxDocs must be 1 to 1000");
        } else {
            ensure!(self.doc_id.is_some(), "read tickets name one document");
            ensure!(within(self.max_uses, 1000), "maxUses must be 1 to 1000");
        }
        ensure!(within(self.max_bytes, i64::MAX), "maxBytes must be a positive integer");
        Ok(())
    }

    /// Whether the ticket allows an entry of this kind. Says nothing about its signature.
    pub fn allows(&self, kind: &str, doc_id: &str, key_id: &str, db: &str) -> bool {
        self.mode == TicketMode::Deposit
            && db == self.db_id
            && ["doc_create", "attachment_chunk"].contains(&kind)
            && doc_id.starts_with(&deposit_prefix(&self.ticket_id))
            && key_id == sealed::key_id(doc_id)
    }
}

/// A ticket with who wrote it and when.
#[derive(Clone, Debug)]
pub struct TicketInfo {
    pub doc: String,
    pub ticket: Ticket,
    /// Signing key of the member.
    pub by: String,
    /// When a server accepted it.
    pub at: i64,
    /// Someone deleted the document. Counts like `revoked`.
    pub deleted: bool,
}

/// How much a ticket allows, after the tenant's policy.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Limits {
    pub docs: u64,
    pub uses: u64,
    pub bytes: u64,
}
/// A ticket, if there is one for the key, and what it allows or why it does not count.
#[derive(Clone, Debug)]
pub struct TicketCheck {
    pub ticket: Option<TicketInfo>,
    pub limits: Result<Limits, String>,
}

/// Everything about guests in the directory.
#[derive(Default)]
pub(crate) struct Guests {
    tickets: Vec<TicketInfo>,
    /// Places in `tickets`, by key.
    by_key: HashMap<String, usize>,
    pub admissions: Admissions,
}
/// The first one with a key keeps it, whatever others write later.
pub(crate) fn in_order(all: &mut [Written]) {
    all.sort_by(|a, b| (a.at, &a.doc).cmp(&(b.at, &b.doc)));
}
/// What no server has received yet is as good as written now.
pub(crate) fn since(at: i64) -> i64 {
    if at == HEAD {
        now_ms()
    } else {
        at
    }
}
impl Guests {
    pub fn load(tenant: &Tenant, d: &Directory, store: &Store, keys: &KeyRing) -> Result<Self> {
        let mut out = Self::default();
        let mut all = read_all(store, keys, TICKET)?;
        in_order(&mut all);
        let more = d.more_prefixes();
        for w in all {
            let Some(person) = d.user_hash_at(&w.by, w.at) else { continue };
            let Some(t) = w.changed(|by, at| d.user_hash_at(by, at) == Some(person)).ok().and_then(|v| Ticket::read(&v)) else { continue };
            let key = norm(&t.public_key);
            let counts = w.doc == format!("{TICKET}{}", t.ticket_id) && t.problem(&more).is_none() && !out.by_key.contains_key(&key);
            if counts && tenant.is_ticket_owner(d, &t, &w.by, w.at) {
                out.by_key.insert(key, out.tickets.len());
                out.tickets.push(TicketInfo { doc: w.doc, ticket: t, by: w.by, at: since(w.at), deleted: w.withdrawn_at.is_some() });
            }
        }
        out.admissions = Admissions::load(tenant, d, store, keys, &out)?;
        Ok(out)
    }
    pub fn ticket(&self, id: &str) -> Option<&TicketInfo> {
        self.tickets.iter().find(|t| t.ticket.ticket_id == id)
    }
    pub fn ticket_of(&self, key: &str) -> Option<&TicketInfo> {
        self.by_key.get(&norm(key)).map(|i| &self.tickets[*i])
    }
    /// All there is about the guest with this key.
    pub fn about(&self, key: &str) -> String {
        format!("{:?} {:?}", self.ticket_of(key), self.admissions.of(key))
    }
    /// Whether a guest was allowed to write an entry.
    pub fn wrote(&self, m: &EntryMeta, db: &str) -> bool {
        match self.ticket_of(&m.created_by_public_key) {
            Some(t) => t.ticket.allows(&m.entry_type, &m.doc_id, &m.decryption_key_id, db),
            None => self.admissions.of(&m.created_by_public_key).is_some_and(|a| a.allows(m, db)),
        }
    }
}

/// What a new ticket is to allow. `mode` decides which fields matter.
#[derive(Clone, Copy, Debug)]
pub struct NewTicket<'a> {
    pub mode: TicketMode,
    pub db: &'a str,
    pub doc_id: Option<&'a str>,
    pub display_name: &'a str,
    /// Optional only for knocking.
    pub pin: Option<&'a str>,
    pub pin_kind: Option<PinKind>,
    pub pin_hint: Option<&'a str>,
    pub pin_cost: Cost,
    pub expires_at: i64,
    pub valid_from: Option<i64>,
    pub max_call_ms: Option<i64>,
    /// Invites into one chat.
    pub chat: bool,
    pub max_docs: Option<i64>,
    pub max_uses: Option<i64>,
    pub max_bytes: Option<i64>,
    pub remember_days: Option<i64>,
    /// A key that was made elsewhere.
    pub public_key: Option<&'a str>,
}
impl<'a> NewTicket<'a> {
    pub fn new(mode: TicketMode, db: &'a str, display_name: &'a str, expires_at: i64) -> Self {
        Self {
            mode,
            db,
            doc_id: None,
            display_name,
            pin: None,
            pin_kind: None,
            pin_hint: None,
            pin_cost: Cost::default(),
            expires_at,
            valid_from: None,
            max_call_ms: None,
            chat: false,
            max_docs: None,
            max_uses: None,
            max_bytes: None,
            remember_days: None,
            public_key: None,
        }
    }
}
#[derive(Clone, Debug)]
pub struct CreatedTicket {
    pub ticket: Ticket,
    /// PKCS#8 as base64url, for the link. None with a key that was made elsewhere.
    pub private_key: Option<String>,
}

/// A setting about guests; `or` if the policy says nothing.
fn setting<'p>(policy: &'p Option<Value>, name: &str, or: &'static str) -> &'p str {
    policy.as_ref().and_then(|p| p[name].as_str()).unwrap_or(or)
}
/// Why the policy keeps guests out of calls, or out of chats.
pub(crate) fn no_guests(policy: &Option<Value>, chat: bool) -> Option<&'static str> {
    if setting(policy, "guestMeetings", "members") == "off" {
        return Some("guests in calls are switched off in this tenant");
    }
    let no_chat = chat && setting(policy, "guestChats", "off") != "members";
    no_chat.then_some("external people in chats are switched off in this tenant")
}
fn limit(policy: &Option<Value>, name: &str, or: i64) -> i64 {
    policy.as_ref().and_then(|p| p["guestTicketLimits"][name].as_f64()).map_or(or, |n| n as i64)
}
fn max_lifetime(policy: &Option<Value>) -> i64 {
    limit(policy, "maxLifetimeMs", 90 * DAY)
}
fn max_bytes(policy: &Option<Value>) -> i64 {
    limit(policy, "maxBytes", 25 << 20)
}

/// What the policy lets a ticket have at most: milliseconds and bytes.
pub fn policy_limits(policy: &Value) -> (i64, i64) {
    let policy = Some(policy.clone());
    (max_lifetime(&policy), max_bytes(&policy))
}

impl Tenant {
    /// A member, who could read the database then, as somebody who is in the groups of today.
    /// Administrators are no members.
    pub(crate) fn could_read(&self, d: &Directory, pem: &str, db: &str, at: i64) -> bool {
        let read = || d.rules_for(at).decide("doc_read", db, &self.who_today(d, pem, at), Content::Unknown);
        d.user_hash_at(pem, at).is_some() && read().allowed
    }
    /// Whose database a ticket is about.
    fn is_ticket_owner(&self, d: &Directory, t: &Ticket, pem: &str, at: i64) -> bool {
        if t.mode == TicketMode::Knock {
            return self.could_read(d, pem, &t.db_id, at);
        }
        self.has_guest_db(d, &t.db_id, pem, at)
    }
    fn has_guest_db(&self, d: &Directory, db: &str, pem: &str, at: i64) -> bool {
        if is_shared(db) {
            return self.could_read(d, pem, db, at);
        }
        let Some(owner) = Owner::of(db, &d.more_prefixes()) else { return false };
        if owner.is_team() {
            return d.team_group(&owner.id).is_some_and(|g| self.who_today(d, pem, at).groups.contains(&g));
        }
        let hash = d.grant(&owner.id).and_then(|g| g["username_hash"].as_str());
        hash.is_some() && d.user_hash_at(pem, at) == hash
    }

    /// Also one that was revoked or expired.
    pub fn ticket(&self, id: &str) -> Result<Option<TicketInfo>> {
        Ok(self.directory()?.guests.ticket(id).cloned())
    }
    /// The ticket whose key this is.
    pub fn ticket_of(&self, key: &str) -> Result<Option<TicketInfo>> {
        Ok(self.directory()?.guests.ticket_of(key).cloned())
    }
    /// Whoever may see how often a ticket was used.
    pub fn owns_ticket(&self, id: &str, key: &str) -> Result<bool> {
        let d = self.directory()?;
        Ok(d.guests.ticket(id).is_some_and(|t| self.is_ticket_owner(&d, &t.ticket, key, HEAD)))
    }
    /// The user's tickets and those of their teams, newest first.
    pub fn tickets(&self, db: Option<&str>) -> Result<Vec<TicketInfo>> {
        let d = self.directory()?;
        let me = &self.user().user_signing_public_key;
        let my_hash = d.user_hash_at(me, HEAD);
        let mine = |t: &&TicketInfo| {
            let wrote = norm(&t.by) == norm(me) || my_hash.is_some() && d.user_hash_at(&t.by, t.at) == my_hash;
            let db = &t.ticket.db_id;
            let shared = t.ticket.mode == TicketMode::Knock || is_shared(db) || Owner::of(db, &[]).is_some_and(|o| o.is_team());
            wrote || shared && self.is_ticket_owner(&d, &t.ticket, me, HEAD)
        };
        let mut out: Vec<_> = d.guests.tickets.iter().filter(|t| db.is_none_or(|db| t.ticket.db_id == db)).filter(mine).cloned().collect();
        out.sort_by_key(|t| std::cmp::Reverse(t.at));
        Ok(out)
    }

    /// Whether the ticket with this key works at `now`.
    pub fn check_ticket(&self, key: &str, now: i64) -> Result<TicketCheck> {
        let d = self.directory()?;
        let ticket = d.guests.ticket_of(key).cloned();
        let limits = match &ticket {
            Some(t) => self.ticket_limits(&d, t, now),
            None => Err("unknown guest ticket".into()),
        };
        Ok(TicketCheck { limits, ticket })
    }
    fn ticket_limits(&self, d: &Directory, info: &TicketInfo, now: i64) -> Result<Limits, String> {
        let (t, rules) = (&info.ticket, d.rules_for(HEAD));
        let policy = &rules.default;
        let no = |why: &str| Err(why.to_string());
        let knock = t.mode == TicketMode::Knock;
        if info.deleted || t.revoked {
            return no("the guest ticket was revoked");
        }
        if now >= t.expires_at {
            return no("the guest ticket expired");
        }
        if knock {
            if let Some(why) = no_guests(policy, t.is_chat()) {
                return no(why);
            }
            if t.valid_from.is_some_and(|from| now < from) {
                return no("the guest ticket is not valid yet");
            }
            if !self.is_ticket_owner(d, t, &info.by, HEAD) {
                return no("the guest ticket's issuer can no longer read the database");
            }
        } else {
            let mode = setting(policy, "guestTickets", "off");
            if mode == "off" {
                return no("guest tickets are switched off in this tenant");
            }
            if !self.is_ticket_owner(d, t, &info.by, HEAD) {
                return no("the guest ticket's owner no longer has the database");
            }
            if mode == "rules" {
                let op = if t.mode == TicketMode::Deposit { "doc_deposit" } else { "doc_read" };
                let may = rules.decide(op, &t.db_id, &self.who_in(d, &info.by, HEAD, false), Content::Unknown);
                if !may.allowed || may.rule.is_none() {
                    return no("no rule lets this member issue guest tickets");
                }
            }
        }
        if t.expires_at.saturating_sub(info.at) > max_lifetime(policy) {
            return no("the guest ticket's lifetime exceeds the tenant limit");
        }
        let most = max_bytes(policy);
        let n = |n: Option<i64>, or: i64| n.unwrap_or(or) as u64;
        Ok(match knock {
            true => Limits { uses: n(t.max_uses, DEFAULT_KNOCKS), ..Default::default() },
            false => Limits { docs: n(t.max_docs, 1), uses: n(t.max_uses, 1), bytes: t.max_bytes.unwrap_or(most).min(most) as u64 },
        })
    }

    pub fn create_ticket(&self, new: &NewTicket) -> Result<CreatedTicket> {
        self.new_ticket(new).map_err(|e| anyhow!("createGuestTicket: {e}"))
    }
    fn new_ticket(&self, new: &NewTicket) -> Result<CreatedTicket> {
        let d = self.directory()?;
        let rules = d.rules_for(HEAD);
        let policy = &rules.default;
        let me = &self.user().user_signing_public_key;
        let (db, knock) = (new.db, new.mode == TicketMode::Knock);
        if knock {
            ensure!(self.could_read(&d, me, db, HEAD), "the current user cannot read \"{db}\"");
            if let Some(why) = no_guests(policy, new.chat) {
                bail!(why);
            }
            ensure!(!new.chat || new.pin.is_some(), "chat invitations need a PIN");
        } else {
            ensure!(self.has_guest_db(&d, db, me, HEAD), "\"{db}\" is not a database of the current user");
            ensure!(setting(policy, "guestTickets", "off") != "off", "guest tickets are switched off in this tenant");
            ensure!(new.pin.is_some(), "the PIN is required");
        }
        let (longest, most) = (max_lifetime(policy), max_bytes(policy));
        ensure!(new.expires_at.saturating_sub(now_ms()) <= longest, "the tenant allows tickets for at most {} days", longest / DAY);
        ensure!(new.max_bytes.is_none_or(|b| b <= most), "the tenant allows at most {most} bytes per ticket");
        let (public_key, private_key) = match new.public_key {
            Some(k) => (k.to_string(), None),
            None => {
                let key = OpenPair::ed25519()?;
                (key.public_key, Some(b64url(&key.private)))
            }
        };
        ensure!(!self.is_key_taken(&d, &public_key), "this key is already in use");
        let ticket_id = guest_id::<20>();
        let (deposit, read) = (new.mode == TicketMode::Deposit, new.mode == TicketMode::Read);
        let ticket = Ticket {
            mode: new.mode,
            public_key,
            db_id: db.into(),
            doc_id_prefix: deposit.then(|| deposit_prefix(&ticket_id)),
            doc_id: new.doc_id.filter(|_| read).map(String::from),
            max_docs: deposit.then(|| new.max_docs.unwrap_or(1)),
            max_uses: (!deposit).then(|| new.max_uses.unwrap_or(if knock { DEFAULT_KNOCKS } else { 1 })),
            max_bytes: new.max_bytes,
            expires_at: new.expires_at,
            valid_from: new.valid_from.filter(|_| knock),
            max_call_ms: new.max_call_ms.filter(|_| knock),
            purpose: (knock && new.chat).then(|| "chat".into()),
            remember_days: new.remember_days.filter(|_| !knock),
            pin: new.pin.map(|p| PinHash::of(p, new.pin_cost)).transpose()?,
            pin_kind: new.pin_kind,
            pin_hint: new.pin_hint.map(String::from),
            display_name: new.display_name.into(),
            revoked: false,
            created_at: now_ms(),
            ticket_id,
        };
        if let Some(why) = ticket.problem(&d.more_prefixes()) {
            bail!(why);
        }
        self.write_guest_doc(&format!("{TICKET}{}", ticket.ticket_id), ticket.to_value())?;
        Ok(CreatedTicket { ticket, private_key })
    }
    /// By a ticket, a guest or a member.
    pub(crate) fn is_key_taken(&self, d: &Directory, key: &str) -> bool {
        d.guests.ticket_of(key).is_some() || d.guests.admissions.of(key).is_some() || d.user_hash_at(key, HEAD).is_some()
    }
    /// Servers read it.
    pub(crate) fn write_guest_doc(&self, id: &str, v: Value) -> Result<()> {
        let values = v.as_object().cloned().unwrap_or_default();
        let new = NewDoc { id: Some(id), assume_unique_id: true, key_id: Some(PUBLIC_INFOS_KEY), values, ..Default::default() };
        self.open_db(USER_DIRECTORY_DB)?.create_doc(new).map(|_| ())
    }
    /// Takes effect on the server with the next push of `userdirectory`.
    pub fn revoke_ticket(&self, id: &str) -> Result<()> {
        self.change_ticket(id, &[("revoked", json!(true))])
    }
    /// The server forgets wrong attempts and remembered devices with a new PIN.
    pub fn set_ticket_pin(&self, id: &str, pin: &str, kind: Option<PinKind>, hint: Option<&str>, cost: Cost) -> Result<()> {
        let mut fields = vec![("pin", json!(PinHash::of(pin, cost)?))];
        fields.extend(kind.map(|k| ("pinKind", json!(k))));
        fields.extend(hint.map(|h| ("pinHint", json!(h))));
        self.change_ticket(id, &fields)
    }
    fn change_ticket(&self, id: &str, fields: &[(&str, Value)]) -> Result<()> {
        ensure!(is_guest_id(id), "guest ticket: invalid id \"{id}\"");
        let db = self.open_db(USER_DIRECTORY_DB)?;
        let mut doc = db.get(&format!("{TICKET}{id}"))?;
        let d = self.directory()?;
        let creator = db.store().creator(&doc.id)?;
        let my_key = &self.user().user_signing_public_key;
        let me = d.user_hash_at(my_key, HEAD);
        // This very device, too, as long as no server has said since when it belongs to the person.
        let same = creator.is_some_and(|(key, at)| norm(&key) == norm(my_key) || me.is_some() && d.user_hash_at(&key, at) == me);
        ensure!(same, "guest ticket: only the person who issued a ticket can change it");
        db.change(&mut doc, fields)
    }

    /// Whether a guest was allowed to write an entry of this database.
    pub fn is_guest_entry(&self, m: &EntryMeta, db: &str) -> Result<bool> {
        Ok(self.directory()?.guests.wrote(m, db))
    }
    /// The admission of a guest who was let in; also one that ended.
    pub fn admission_of(&self, key: &str) -> Result<Option<AdmissionInfo>> {
        Ok(self.directory()?.guests.admissions.of(key).cloned())
    }
}
