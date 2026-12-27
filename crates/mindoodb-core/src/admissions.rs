//! Guests whom a member let into a call or a chat (docs/accesscontrol.md §6.15 and §6.16
//! in the TypeScript repo; reference: `core/guestAdmissions.ts` and the admission part of
//! `BaseMindooTenantDirectory.ts`). The guest's browser made the keys; the member writes
//! them to `userdirectory`, with what the guest may do and until when. Ending or extending
//! an admission are documents of their own, since any reader of the database may do it.
use crate::crypto::KeyRing;
use crate::guests::{guest_id, in_order, is_call_db, is_guest_id, no_guests, since, time, Guests, TicketMode};
use crate::people::strings;
use crate::sealed;
use crate::shares::text;
use crate::trust::{norm, Directory, HEAD};
use crate::written::read_all;
use crate::{now_ms, EntryMeta, Store, Tenant};
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;

const ADMISSION: &str = "pgst_";
const END: &str = "pgrv_";
const EXTENSION: &str = "pgex_";
const FORM: &str = "guestadmission";
const END_FORM: &str = "guestadmissionrevocation";
const EXTENSION_FORM: &str = "guestadmissionextension";
const HOUR: i64 = 60 * 60_000;
const DAY: i64 = 24 * HOUR;
/// A call.
pub const MAX_CALL_LIFETIME: i64 = DAY;
/// With the chat of a call, which can be read for a while after it.
pub const MAX_CHAT_LIFETIME: i64 = 31 * DAY;
/// Someone who was invited into a chat.
pub const MAX_INVITED_LIFETIME: i64 = 90 * DAY;
/// Clocks of servers differ.
const SKEW: i64 = 5 * 60_000;
pub const LOBBY: &str = "lobby";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum GuestRight {
    Call,
    ChatRead,
    ChatWrite,
    Attachments,
}
use GuestRight::*;

/// Which documents of the database are the chat.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GuestChat {
    /// Its key encrypts the chat, and the guest is one of its readers.
    pub group_doc_id: String,
    pub read_prefixes: Vec<String>,
    /// How ids of the guest's own documents start.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub write_prefix: Option<String>,
}
impl GuestChat {
    /// Whether the guest may read a document that a server received at `at`.
    pub fn may_read(&self, from: Option<i64>, doc_id: &str, at: i64) -> bool {
        doc_id == self.group_doc_id
            || self.read_prefixes.iter().any(|p| doc_id.starts_with(p.as_str())) && from.is_none_or(|from| at >= from)
    }
}

/// An admission as it is stored.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Admission {
    pub admission_id: String,
    /// The ticket the guest knocked with.
    pub ticket_id: String,
    pub db_id: String,
    pub guest_signing_key: String,
    /// What the server sends the guest is encrypted for it.
    pub guest_encryption_key: String,
    pub rights: Vec<GuestRight>,
    /// Older messages stay hidden.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_from: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chat: Option<GuestChat>,
    pub expires_at: i64,
    pub created_at: i64,
}

fn is_doc_prefix(p: &str) -> bool {
    p.len() <= 64 && p.starts_with(|c: char| c.is_ascii_lowercase()) && is_doc_name(p)
}
fn is_doc_name(id: &str) -> bool {
    id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}
/// `lobby` or `call:<id>`
pub fn is_live_channel(name: &str) -> bool {
    name == LOBBY || is_call_channel(name)
}
pub fn is_call_channel(name: &str) -> bool {
    let ok = |id: &str| (1..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    name.strip_prefix("call:").is_some_and(ok)
}
/// How long an admission may last. `invited`: into a chat, not to a call.
pub fn max_lifetime(rights: &[GuestRight], invited: bool) -> i64 {
    match (rights.contains(&ChatRead), invited) {
        (true, true) => MAX_INVITED_LIFETIME,
        (true, false) => MAX_CHAT_LIFETIME,
        _ => MAX_CALL_LIFETIME,
    }
}

impl Admission {
    pub fn read(v: &Value) -> Option<Self> {
        if v["form"] != FORM {
            return None;
        }
        let rights = strings(&v["rights"]).into_iter().filter_map(|r| serde_json::from_value(json!(r)).ok()).collect();
        let chat = &v["chat"];
        let prefixes = || strings(&chat["readPrefixes"]).into_iter().filter(|p| !p.is_empty()).collect();
        let chat = text(&chat["groupDocId"]).map(|group_doc_id| GuestChat {
            group_doc_id,
            read_prefixes: prefixes(),
            write_prefix: text(&chat["writePrefix"]),
        });
        Some(Self {
            admission_id: text(&v["admissionId"])?,
            ticket_id: text(&v["ticketId"])?,
            db_id: text(&v["dbId"])?,
            guest_signing_key: text(&v["guestSigningKey"])?,
            guest_encryption_key: text(&v["guestEncryptionKey"])?,
            rights,
            read_from: time(&v["readFrom"]),
            chat,
            expires_at: time(&v["expiresAt"])?,
            created_at: time(&v["createdAt"]).unwrap_or(0),
        })
    }
    pub fn to_value(&self) -> Value {
        let mut v = json!(self);
        v["form"] = json!(FORM);
        v
    }
    pub fn may(&self, right: GuestRight) -> bool {
        self.rights.contains(&right)
    }

    pub fn problem(&self) -> Option<String> {
        self.check().err().map(|e| e.to_string())
    }
    fn check(&self) -> Result<()> {
        let is_key = |k: &str, max: usize| k.contains("PUBLIC KEY") && k.len() <= max;
        ensure!(is_guest_id(&self.admission_id), "admission id must be 12 to 40 lowercase letters and digits");
        ensure!(is_guest_id(&self.ticket_id), "ticket id missing");
        ensure!(is_call_db(&self.db_id), "database id missing");
        ensure!(is_key(&self.guest_signing_key, 1000), "the guest's signing key is missing");
        ensure!(is_key(&self.guest_encryption_key, 2000), "the guest's encryption key is missing");
        ensure!(self.may(Call), "an admission includes the call");
        ensure!(self.may(ChatRead) || !self.may(ChatWrite) && !self.may(Attachments), "writing to the chat needs reading it");
        ensure!(self.expires_at > 0, "expiresAt missing");
        if !self.may(ChatRead) {
            ensure!(self.chat.is_none(), "chat documents need the chatRead right");
            return Ok(());
        }
        let is_group = |id: &str| (1..=64).contains(&id.len()) && !id.starts_with('_') && is_doc_name(id);
        let chat = self.chat.as_ref().filter(|c| is_group(&c.group_doc_id)).context("chat rights need the chat's group document")?;
        let named = !chat.read_prefixes.is_empty() && chat.read_prefixes.iter().all(|p| is_doc_prefix(p));
        ensure!(named, "chat rights need the prefixes of the documents to read");
        if !self.may(ChatWrite) {
            ensure!(chat.write_prefix.is_none(), "a write prefix needs the chatWrite right");
            return Ok(());
        }
        let own = chat.write_prefix.as_ref().filter(|p| is_doc_prefix(p) && p.ends_with(&format!("{}_", self.admission_id)));
        let own = own.context("writing to the chat needs a prefix that names the admission")?;
        ensure!(chat.read_prefixes.iter().any(|p| own.starts_with(p.as_str())), "the guest must read what it writes");
        Ok(())
    }
}

/// An admission with who let the guest in and what happened since.
#[derive(Clone, Debug)]
pub struct AdmissionInfo {
    pub doc: String,
    /// With the end that the last extension set.
    pub admission: Admission,
    /// Signing key of the member.
    pub by: String,
    /// When a server accepted it.
    pub at: i64,
    pub ended: bool,
    /// The last extension, or `at`.
    pub valid_since: i64,
    /// How long it may last from then on.
    pub max_lifetime: i64,
    /// Into a chat, not to a call.
    pub invited: bool,
}
impl AdmissionInfo {
    pub fn new(doc: String, admission: Admission, by: String, at: i64, invited: bool) -> Self {
        Self { doc, max_lifetime: max_lifetime(&admission.rights, invited), admission, by, at, ended: false, valid_since: at, invited }
    }
    pub fn end(&self) -> i64 {
        self.admission.expires_at.min(self.valid_since.saturating_add(self.max_lifetime))
    }
    /// Whether the admission allows an entry. Says nothing about its signature.
    pub fn allows(&self, m: &EntryMeta, db: &str) -> bool {
        let a = &self.admission;
        let Some((chat, own)) = a.chat.as_ref().and_then(|c| Some((c, c.write_prefix.as_ref()?))) else { return false };
        let is_file = m.entry_type == "attachment_chunk";
        let kind = ["doc_create", "doc_change"].contains(&m.entry_type.as_str()) || is_file && a.may(Attachments);
        // Readers named on an entry would count as those of the chat. Only the group's
        // document has them.
        let shape = a.db_id == db
            && a.may(ChatWrite)
            && kind
            && m.doc_id.starts_with(own.as_str())
            && m.decryption_key_id == sealed::key_id(&chat.group_doc_id)
            && m.recipients.as_ref().is_none_or(Value::is_null);
        // Files have no receipts. They count because a document names them.
        let when = m.received_at.map_or(is_file, |at| at >= self.at.saturating_sub(SKEW) && at <= self.end());
        shape && when
    }
}

#[derive(Default)]
pub(crate) struct Admissions {
    all: Vec<AdmissionInfo>,
    /// Places in `all`, by the guest's key.
    by_key: HashMap<String, usize>,
}
impl Admissions {
    pub fn load(tenant: &Tenant, d: &Directory, store: &Store, keys: &KeyRing, guests: &Guests) -> Result<Self> {
        let mut out = Self::default();
        let sorted = |prefix| {
            let mut all = read_all(store, keys, prefix)?;
            in_order(&mut all);
            anyhow::Ok(all)
        };
        for w in sorted(ADMISSION)? {
            let Some(a) = Admission::read(&w.value) else { continue };
            let key = norm(&a.guest_signing_key);
            let named = w.doc == format!("{ADMISSION}{}", a.admission_id) && a.problem().is_none() && !out.by_key.contains_key(&key);
            let ticket = guests.ticket(&a.ticket_id).map(|t| &t.ticket).filter(|t| t.mode == TicketMode::Knock && t.db_id == a.db_id);
            let Some(ticket) = ticket.filter(|_| named && tenant.could_read(d, &w.by, &a.db_id, w.at)) else { continue };
            let mut info = AdmissionInfo::new(w.doc, a, w.by, since(w.at), ticket.is_chat());
            info.ended = w.withdrawn_at.is_some();
            out.by_key.insert(key, out.all.len());
            out.all.push(info);
        }
        if out.all.is_empty() {
            return Ok(out);
        }
        for w in sorted(END)? {
            let Some(a) = out.named(&w.value, END_FORM, END, &w.doc) else { continue };
            a.ended |= tenant.could_read(d, &w.by, &a.admission.db_id, w.at);
        }
        for w in sorted(EXTENSION)? {
            let Some(until) = extended_until(&w.value) else { continue };
            let Some(a) = out.named(&w.value, EXTENSION_FORM, EXTENSION, &w.doc) else { continue };
            let at = since(w.at);
            if at >= a.valid_since && tenant.could_read(d, &w.by, &a.admission.db_id, w.at) {
                (a.admission.expires_at, a.valid_since) = (until, at);
            }
        }
        Ok(out)
    }
    /// The admission that a document with this form is about.
    fn named(&mut self, v: &Value, form: &str, prefix: &str, doc: &str) -> Option<&mut AdmissionInfo> {
        let id = text(&v["admissionId"]).filter(|id| v["form"] == form && is_guest_id(id) && doc.starts_with(&format!("{prefix}{id}")))?;
        self.all.iter_mut().find(|a| a.admission.admission_id == id)
    }
    pub fn of(&self, key: &str) -> Option<&AdmissionInfo> {
        self.by_key.get(&norm(key)).map(|i| &self.all[*i])
    }
    fn get(&self, id: &str) -> Option<&AdmissionInfo> {
        self.all.iter().find(|a| a.admission.admission_id == id)
    }
}
/// The new end that an extension sets.
pub fn extended_until(v: &Value) -> Option<i64> {
    let valid = v["form"] == EXTENSION_FORM && v["admissionId"].as_str().is_some_and(is_guest_id);
    time(&v["expiresAt"]).filter(|t| valid && *t > 0)
}

/// Whom to let in.
#[derive(Clone, Copy, Debug)]
pub struct NewAdmission<'a> {
    pub ticket_id: &'a str,
    pub signing_key: &'a str,
    pub encryption_key: &'a str,
    /// Empty: the call only.
    pub rights: &'a [GuestRight],
    pub read_from: Option<i64>,
    pub chat: Option<NewChat<'a>>,
    /// None: in 12 hours.
    pub expires_at: Option<i64>,
}
#[derive(Clone, Copy, Debug)]
pub struct NewChat<'a> {
    pub group_doc_id: &'a str,
    pub read_prefixes: &'a [&'a str],
    /// How ids of the guest's documents start. The id of the admission follows.
    pub write_prefix: Option<&'a str>,
}

/// An admission, if there is one for the key, and why it does not count.
#[derive(Clone, Debug)]
pub struct AdmissionCheck {
    pub admission: Option<AdmissionInfo>,
    pub refused: Option<String>,
}

impl Tenant {
    /// Also one that ended.
    pub fn admission(&self, id: &str) -> Result<Option<AdmissionInfo>> {
        Ok(self.directory()?.guests.admissions.get(id).cloned())
    }
    /// The guests of a database, also earlier ones, newest first. Only for its readers.
    pub fn admissions(&self, db: &str) -> Result<Vec<AdmissionInfo>> {
        let d = self.directory()?;
        if !self.could_read(&d, &self.user().user_signing_public_key, db, HEAD) {
            return Ok(vec![]);
        }
        let mut out: Vec<_> = d.guests.admissions.all.iter().filter(|a| a.admission.db_id == db).cloned().collect();
        out.sort_by_key(|a| std::cmp::Reverse(a.at));
        Ok(out)
    }
    /// Whether the guest with this key is still let in at `now`.
    pub fn check_admission(&self, key: &str, now: i64) -> Result<AdmissionCheck> {
        let d = self.directory()?;
        let admission = d.guests.admissions.of(key).cloned();
        let refused = match &admission {
            Some(a) => self.ended(&d, a, now),
            None => Some("unknown guest"),
        };
        Ok(AdmissionCheck { refused: refused.map(String::from), admission })
    }
    fn ended(&self, d: &Directory, a: &AdmissionInfo, now: i64) -> Option<&'static str> {
        if a.ended {
            return Some("the guest was put out of the call");
        }
        if now >= a.admission.expires_at {
            return Some("the guest's admission expired");
        }
        if now >= a.end() {
            return Some("the guest's admission lasts too long");
        }
        let gone = || {
            (!self.could_read(d, &a.by, &a.admission.db_id, HEAD))
                .then_some("the member who let the guest in can no longer read the database")
        };
        no_guests(&d.rules_for(HEAD).default, a.invited).or_else(gone)
    }

    pub fn admit_guest(&self, new: &NewAdmission) -> Result<Admission> {
        self.admit(new).map_err(|e| anyhow!("createGuestAdmission: {e}"))
    }
    fn admit(&self, new: &NewAdmission) -> Result<Admission> {
        let d = self.directory()?;
        let ticket = d.guests.ticket(new.ticket_id).map(|t| &t.ticket).filter(|t| t.mode == TicketMode::Knock);
        let ticket = ticket.context("unknown knock ticket")?;
        self.check_reader(&d, &ticket.db_id)?;
        if let Some(why) = no_guests(&d.rules_for(HEAD).default, ticket.is_chat()) {
            bail!(why);
        }
        ensure!(!self.is_key_taken(&d, new.signing_key), "this key is already in use");
        let (now, admission_id) = (now_ms(), guest_id::<20>());
        let mut rights: Vec<GuestRight> = vec![];
        for r in if new.rights.is_empty() { &[Call] } else { new.rights } {
            if !rights.contains(r) {
                rights.push(*r);
            }
        }
        let chat = new.chat.map(|c| GuestChat {
            group_doc_id: c.group_doc_id.into(),
            read_prefixes: c.read_prefixes.iter().map(|p| p.to_string()).collect(),
            write_prefix: c.write_prefix.map(|p| format!("{p}{admission_id}_")),
        });
        // A minute less, because the server's clock decides.
        let latest = now + max_lifetime(&rights, ticket.is_chat()) - 60_000;
        let a = Admission {
            admission_id,
            ticket_id: new.ticket_id.into(),
            db_id: ticket.db_id.clone(),
            guest_signing_key: new.signing_key.into(),
            guest_encryption_key: new.encryption_key.into(),
            rights,
            read_from: new.read_from,
            chat,
            expires_at: new.expires_at.unwrap_or(now + 12 * HOUR).min(latest),
            created_at: now,
        };
        if let Some(why) = a.problem() {
            bail!(why);
        }
        self.write_guest_doc(&format!("{ADMISSION}{}", a.admission_id), a.to_value())?;
        Ok(a)
    }
    fn check_reader(&self, d: &Directory, db: &str) -> Result<()> {
        ensure!(self.could_read(d, &self.user().user_signing_public_key, db, HEAD), "the current user cannot read \"{db}\"");
        Ok(())
    }

    /// Puts a guest out. Any reader of the database may.
    pub fn end_admission(&self, id: &str) -> Result<()> {
        ensure!(is_guest_id(id), "guest admission: invalid id \"{id}\"");
        let d = self.directory()?;
        let a = d.guests.admissions.get(id).context("revokeGuestAdmission: unknown admission")?;
        self.check_reader(&d, &a.admission.db_id).map_err(|e| anyhow!("revokeGuestAdmission: {e}"))?;
        let v = json!({ "form": END_FORM, "admissionId": id, "revokedAt": now_ms() });
        self.write_guest_doc(&format!("{END}{id}_{}", guest_id::<8>()), v)
    }
    /// Returns the new end, which the longest lifetime limits. One in the past ends it.
    pub fn extend_admission(&self, id: &str, until: i64) -> Result<i64> {
        ensure!(is_guest_id(id), "guest admission: invalid id \"{id}\"");
        let extend = || {
            let d = self.directory()?;
            let a = d.guests.admissions.get(id).context("unknown admission")?;
            ensure!(!a.ended, "the admission was revoked");
            self.check_reader(&d, &a.admission.db_id)?;
            ensure!(until > 0, "expiresAt missing");
            let now = now_ms();
            let end = until.min(now + a.max_lifetime - 60_000);
            let v = json!({ "form": EXTENSION_FORM, "admissionId": id, "expiresAt": end, "extendedAt": now });
            self.write_guest_doc(&format!("{EXTENSION}{id}_{}", guest_id::<8>()), v)?;
            Ok(end)
        };
        extend().map_err(|e: anyhow::Error| anyhow!("extendGuestAdmission: {e}"))
    }
}
