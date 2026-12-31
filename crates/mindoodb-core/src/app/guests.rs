//! Links for people without an account: to read a copy of one document, or to hand something in. A guest needs the link
//! and a PIN, but no tenant. See `crate::guests` for the tickets and `crate::guest` for the other side.
use super::{full_name, App};
use crate::clock;
use crate::copy::CopyOptions;
use crate::crypto::{b64, unb64};
use crate::db::NewDoc;
use crate::error::NoServer;
use crate::files::NewFile;
use crate::guest::{At, Deposit, DepositContent, GuestRefused, GuestSession};
use crate::guest_link::{GuestLink as Link, LinkDeposit, LinkMode, LinkRead};
use crate::guests::{NewTicket, TicketMode};
use crate::rights::USER_DIRECTORY_DB;
use crate::sealed::Reader;
use crate::sync::HttpClient;
use crate::trust::HEAD;
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

/// Where the copies for guests are.
const COPIES: &str = "gfolders_links";
/// How the names of databases start in which guests can hand something in.
const INBOXES: &str = "gfolders_";
const DAY: i64 = 86_400_000;

/// What links for guests may do at most.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GuestAccess {
    pub max_days: u32,
    /// Of all files and documents of one link.
    pub max_bytes: u64,
}
impl Default for GuestAccess {
    fn default() -> Self {
        Self { max_days: 90, max_bytes: 25 << 20 }
    }
}
/// What a link is about.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase", tag = "kind")]
pub enum GuestLinkKind {
    /// Reads one document as it is now. Later changes do not get into the copy.
    Read { database: String, id: String },
    /// Hands in documents with files, which get into this database. Its name starts with `gfolders_`. Besides whoever made the
    /// link, these people can read them.
    Upload {
        database: String,
        #[serde(default)]
        readers: Vec<String>,
    },
}
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NewGuestLink {
    pub about: GuestLinkKind,
    /// What the guest sees before the PIN, such as who sent the link.
    pub name: String,
    /// At least 4 characters. Send it another way than the link.
    pub pin: String,
    pub days: u32,
    /// How often a guest can open it, or how many documents can be handed in. None: once.
    #[serde(default)]
    pub limit: Option<u32>,
}
/// A link that this person made. The link itself is only shown once.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GuestLink {
    pub id: String,
    pub name: String,
    pub is_upload: bool,
    /// Where the copy is, or where documents get to: their ids start with `memo_t` and the id of the link.
    pub database: String,
    /// In milliseconds since 1970.
    pub until: i64,
    pub is_revoked: bool,
}
/// What the server knows about a link.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GuestLinkUse {
    /// How often a guest came in.
    pub sign_ins: u64,
    /// What was handed in.
    pub documents: u64,
    pub bytes: u64,
    /// After too many wrong PINs, until there is a new one.
    pub is_locked: bool,
}
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NewLink {
    pub id: String,
    /// Put it after the `#` of the address of a page of yours, which never gets to a server.
    pub link: String,
}
/// What a link says without the PIN.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GuestLinkInfo {
    pub name: String,
    pub is_upload: bool,
    pub server: String,
}
#[derive(Clone, Debug, PartialEq)]
pub struct GuestFile {
    pub file_name: String,
    pub mime_type: String,
    pub data: Vec<u8>,
}
#[derive(Clone, Debug, PartialEq)]
pub struct GuestContent {
    pub fields: Map<String, Value>,
    pub files: Vec<GuestFile>,
}

impl App {
    /// None: there are no links for guests.
    pub fn guest_access(&self) -> Result<Option<GuestAccess>> {
        let rules = self.tenant.directory()?.rules_for(HEAD);
        let policy = rules.default.as_ref().filter(|p| p["guestTickets"].as_str().is_some_and(|s| s != "off"));
        Ok(policy.map(|p| {
            let (ms, bytes) = crate::guests::policy_limits(p);
            GuestAccess { max_days: (ms / DAY) as u32, max_bytes: bytes as u64 }
        }))
    }
    /// Whether members of the tenant can make links for guests. None ends all that there are.
    pub fn set_guest_access(&self, access: Option<&GuestAccess>) -> Result<()> {
        let mut fields = vec![("guestTickets", json!(if access.is_some() { "members" } else { "off" }))];
        if let Some(a) = access {
            ensure!(a.max_days > 0 && a.max_bytes > 0, "guests need at least a day and a byte");
            fields.push(("guestTicketLimits", json!({ "maxLifetimeMs": i64::from(a.max_days) * DAY, "maxBytes": a.max_bytes })));
        }
        self.set_tenant_policy(fields)
    }
    /// For a guest, who can use it at once: this syncs.
    pub fn create_guest_link(&self, new: &NewGuestLink) -> Result<NewLink> {
        let server = self.server().ok_or(NoServer::SET)?;
        ensure!(self.guest_access()?.is_some(), "links for guests are switched off in this tenant");
        let until = clock::now() + i64::from(new.days.max(1)) * DAY;
        let limit = Some(i64::from(new.limit.unwrap_or(1).max(1)));
        let ticket = |mode, db| NewTicket { pin: Some(new.pin.as_str()), ..NewTicket::new(mode, db, &new.name, until) };
        let t = &self.tenant;
        let (mode, db) = match &new.about {
            GuestLinkKind::Read { .. } => (LinkMode::Read, COPIES),
            GuestLinkKind::Upload { database, .. } => (LinkMode::Upload, database.as_str()),
        };
        let mut link = Link::new(mode, &server, t.id(), &new.name);
        let id = match &new.about {
            GuestLinkKind::Read { database, id } => {
                let (key_id, content_key) = t.create_guest_share_key()?;
                self.save_keys()?;
                let to = self.db(COPIES)?;
                let o = CopyOptions { key_id: Some(&key_id), without_provenance: true, ..Default::default() };
                let copy = self.db(database)?.copy_doc(id, &to, &o)?.doc_id;
                let made = t.create_ticket(&NewTicket { doc_id: Some(&copy), max_uses: limit, ..ticket(TicketMode::Read, COPIES) });
                let made = made.inspect_err(|_| _ = to.purge(&copy))?;
                let ticket_id = made.ticket.ticket_id;
                link.read = Some(LinkRead {
                    ticket_id: ticket_id.clone(),
                    private_key: made.private_key.context("the link has no key")?,
                    db_id: COPIES.into(),
                    doc_id: copy,
                    content_key: Some(content_key),
                    wrapped_key: None,
                });
                ticket_id
            }
            GuestLinkKind::Upload { database, readers } => {
                let is_inbox = database.strip_prefix(INBOXES).is_some_and(|n| !n.is_empty()) && database != COPIES;
                ensure!(is_inbox, "guests can only hand something in where the name starts with \"{INBOXES}\"");
                let readers = readers.iter().map(|n| Ok(Reader::User(full_name(n)?))).collect::<Result<_>>()?;
                let made = t.create_ticket(&NewTicket { max_docs: limit, ..ticket(TicketMode::Deposit, database) })?;
                let ticket_id = made.ticket.ticket_id;
                let key = self.inbox(database, &ticket_id, readers).inspect_err(|_| _ = t.revoke_ticket(&ticket_id))?;
                link.deposit = Some(LinkDeposit {
                    ticket_id: ticket_id.clone(),
                    private_key: made.private_key.context("the link has no key")?,
                    db_id: database.clone(),
                    deposit_key: key,
                    account_id: None,
                    mailbox_id: None,
                });
                ticket_id
            }
        };
        ensure!(self.sync(&[db])?.refused == 0, "the server did not take the link");
        Ok(NewLink { id, link: link.encode()? })
    }
    /// A document whose readers can open what guests hand in, and the key for that.
    fn inbox(&self, db: &str, ticket: &str, readers: Vec<Reader>) -> Result<String> {
        let db = self.db(db)?;
        let values = json!({ "form": "guestinbox", "ticketId": ticket }).as_object().cloned().unwrap_or_default();
        let group = db.create_doc(NewDoc { values, readers: Some(readers), strict: true, ..Default::default() })?.id;
        Ok(db.create_deposit_key(&group)?.public_key)
    }
    /// Those that this person made, the latest first.
    pub fn guest_links(&self) -> Result<Vec<GuestLink>> {
        let mut all = self.tenant.tickets(None)?;
        all.retain(|t| t.ticket.mode != TicketMode::Knock && t.ticket.db_id.starts_with(INBOXES) && !t.deleted);
        all.sort_by_key(|t| std::cmp::Reverse(t.ticket.created_at));
        let one = |t: crate::guests::TicketInfo| GuestLink {
            id: t.ticket.ticket_id,
            name: t.ticket.display_name,
            is_upload: t.ticket.mode == TicketMode::Deposit,
            database: t.ticket.db_id,
            until: t.ticket.expires_at,
            is_revoked: t.ticket.revoked,
        };
        Ok(all.into_iter().map(one).collect())
    }
    /// Asks the server. None if it does not know the link.
    pub fn guest_link_use(&self, id: &str) -> Result<Option<GuestLinkUse>> {
        let server = self.server().ok_or(NoServer::SET)?;
        let at = HttpClient::connect(&server, self.tenant.id(), USER_DIRECTORY_DB, &self.tenant.who);
        let number = |v: &Value, k: &str| v[k].as_u64().unwrap_or(0);
        let read = |v: Value| GuestLinkUse {
            sign_ins: number(&v, "uses"),
            documents: number(&v, "docs"),
            bytes: number(&v, "bytes"),
            is_locked: v["locked"] == true,
        };
        Ok(at.ticket_status(&[id])?.into_iter().next().map(read))
    }
    /// The link does not work any more, also for somebody who has it open. What was handed in stays. This syncs.
    pub fn revoke_guest_link(&self, id: &str) -> Result<()> {
        self.tenant.revoke_ticket(id)?;
        self.sync_link()
    }
    /// Also opens a link again that is locked after wrong ones. This syncs.
    pub fn set_guest_link_pin(&self, id: &str, pin: &str) -> Result<()> {
        self.tenant.set_ticket_pin(id, pin, None, None, Default::default())?;
        self.sync_link()
    }
    fn sync_link(&self) -> Result<()> {
        ensure!(self.sync(&[])?.refused == 0, "the server did not take it");
        Ok(())
    }

    // ---- for guests, without a tenant

    /// Before the PIN.
    pub fn read_guest_link(link: &str) -> Result<GuestLinkInfo> {
        let link = guest_link(link)?;
        Ok(GuestLinkInfo { is_upload: link.deposit.is_some(), name: link.display_name, server: link.server_url })
    }
    /// The document with its files. Each time counts, see `NewGuestLink::limit`. Fails with [`GuestRefused`] if the PIN is wrong.
    pub fn open_guest_link(link: &str, pin: &str) -> Result<GuestContent> {
        let link = guest_link(link)?;
        let r = link.read.as_ref().context("this link is for handing something in")?;
        let at = At { server: &link.server_url, tenant: &link.tenant_id, private_key: &r.private_key };
        let key = r.content_key.as_deref().context("this link has no key")?;
        let found = GuestSession::sign_in(&at, pin, None)?.read(&r.db_id, &r.doc_id, key)?;
        let Value::Object(mut fields) = found.values else { bail!("the document has no fields") };
        fields.retain(|k, _| !k.starts_with('_'));
        let file = |(a, data): (crate::files::Attachment, Vec<u8>)| GuestFile { file_name: a.file_name, mime_type: a.mime_type, data };
        Ok(GuestContent { fields, files: found.files.into_iter().map(file).collect() })
    }
    /// Hands in a document, which only the readers of the link can open. It has `type`, the fields, and in `delivery` which link
    /// it came by. Returns its id.
    pub fn send_to_guest_link(link: &str, pin: &str, kind: &str, content: &GuestContent) -> Result<String> {
        let link = guest_link(link)?;
        let d = link.deposit.as_ref().context("this link is for reading")?;
        let at = At { server: &link.server_url, tenant: &link.tenant_id, private_key: &d.private_key };
        let files = content.files.iter().map(|f| NewFile { name: &f.file_name, mime_type: &f.mime_type, data: &f.data }).collect();
        let new = Deposit { content: DepositContent::Document { kind, fields: content.fields.clone() }, files };
        let done = GuestSession::sign_in(&at, pin, None)?.deposit(&d.db_id, &d.deposit_key, &new)?;
        if let Some(r) = done.rejected.first() {
            bail!("not taken: {}", r.reason);
        }
        Ok(done.doc_id)
    }
    /// The three above for other languages: `{ "do": "read" | "open" | "send", "link", "pin", .. }`, files in base64. A refusal is
    /// `{ "refused": { "message", "isLocked", "attemptsLeft" } }`.
    pub fn guest(request: &str) -> Result<String> {
        let ask: Ask = serde_json::from_str(request).context("the request is not valid")?;
        let done = match ask {
            Ask::Read { link } => Self::read_guest_link(&link).map(|i| json!(i)),
            Ask::Open { link, pin } => Self::open_guest_link(&link, &pin).map(|c| {
                let files: Vec<_> =
                    c.files.iter().map(|f| json!({ "fileName": f.file_name, "mimeType": f.mime_type, "data": b64(&f.data) })).collect();
                json!({ "fields": c.fields, "files": files })
            }),
            Ask::Send { link, pin, kind, fields, files } => {
                let file = |f: AskFile| {
                    Ok(GuestFile { file_name: f.file_name, mime_type: f.mime_type.unwrap_or_default(), data: unb64(&f.data)? })
                };
                let files = files.into_iter().map(file).collect::<Result<_>>()?;
                Self::send_to_guest_link(&link, &pin, &kind, &GuestContent { fields, files }).map(|id| json!(id))
            }
        };
        let done = done.or_else(|e| {
            let r = e.downcast::<GuestRefused>()?;
            anyhow::Ok(json!({ "refused": { "message": r.message, "isLocked": r.locked, "attemptsLeft": r.attempts_left } }))
        })?;
        Ok(done.to_string())
    }
}
/// Also as a whole address.
fn guest_link(text: &str) -> Result<Link> {
    let text = text.trim();
    Link::decode(text.split_once('#').map_or(text, |(_, link)| link)).context("this is no link for guests")
}

#[derive(Deserialize)]
#[serde(tag = "do", rename_all = "camelCase", rename_all_fields = "camelCase", deny_unknown_fields)]
enum Ask {
    Read {
        link: String,
    },
    Open {
        link: String,
        pin: String,
    },
    Send {
        link: String,
        pin: String,
        /// `type` of the document.
        kind: String,
        fields: Map<String, Value>,
        #[serde(default)]
        files: Vec<AskFile>,
    },
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AskFile {
    file_name: String,
    mime_type: Option<String>,
    data: String,
}
