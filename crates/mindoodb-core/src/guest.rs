//! What a guest does with a link: sign in, leave something, read a document, take part in
//! a call and its chat (reference: `src/guest/` and `GuestTicketClient.ts`). A guest has
//! no tenant here, only keys and a server. Its tickets are in `guests`.
use crate::crypto::{aes_open, aes_seal, b64, b64url, hex, random, rsa_wrap, unb64, unb64url, Identity, KeyRing, SignKey};
use crate::doc::{Author, Document};
use crate::edit::set_all;
use crate::entry::{Entry, EntryMeta};
use crate::files::{self, Attachment, Files, NewFile};
use crate::guests::deposit_prefix;
use crate::live::{sign, Publish};
use crate::login::{device_renewal_bytes, same_key, Token, ADMITTED};
use crate::sealed::{key_id, seal_for_key, Block, Series, READERS};
use crate::sync::{HttpClient, SignedIn};
use crate::tenant::Kind;
use crate::transfer::{Peer, Rejected};
use crate::trust::Reason;
use crate::user::OpenPair;
use crate::value::utf16_len;
use crate::{ids, now_ms, Store, Tenant};
use anyhow::{anyhow, bail, ensure, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::HashSet;

/// `delivery.by` in what a guest left.
pub const DELIVERED_BY: &str = "guest-ticket";
/// So that a large file does not become one huge request.
const BATCH: usize = 8;
const MAX_FIELDS: usize = 256 * 1024;

/// The server and the ticket's key, from a link.
#[derive(Clone, Copy, Debug)]
pub struct At<'a> {
    pub server: &'a str,
    pub tenant: &'a str,
    /// PKCS#8 as base64url
    pub private_key: &'a str,
}

/// The server does not let a guest in.
#[derive(Clone, Debug, PartialEq)]
pub struct GuestRefused {
    pub message: String,
    pub locked: bool,
    pub attempts_left: Option<u32>,
}
impl std::fmt::Display for GuestRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for GuestRefused {}

/// Lets a browser or program come back without the PIN. Never leaves it.
pub struct DeviceKey(p256::ecdsa::SigningKey);
impl DeviceKey {
    pub fn new() -> Self {
        loop {
            // Almost every value is a valid key.
            if let Ok(k) = Self::from_bytes(&random::<32>()) {
                return k;
            }
        }
    }
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        p256::ecdsa::SigningKey::from_slice(b).map(Self).map_err(|e| anyhow!("device key: {e}"))
    }
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes().to_vec()
    }
    pub fn public_key(&self) -> Result<String> {
        use p256::pkcs8::EncodePublicKey;
        let der = self.0.verifying_key().to_public_key_der().map_err(|e| anyhow!("device key: {e}"))?;
        Ok(crate::crypto::pem(der.as_bytes()))
    }
    fn sign(&self, bytes: &[u8]) -> Vec<u8> {
        use p256::ecdsa::signature::Signer;
        let s: p256::ecdsa::Signature = self.0.sign(bytes);
        s.to_bytes().to_vec()
    }
}
impl Default for DeviceKey {
    fn default() -> Self {
        Self::new()
    }
}

/// Fresh keys for a call.
pub fn call_keys() -> Result<Identity> {
    let (signing, encryption) = (OpenPair::ed25519()?, OpenPair::rsa()?);
    Identity::from_pkcs8("$guest", &signing.public_key, &signing.private, &encryption.private)
}

/// What a session needs to go on later without the PIN. As secret as the PIN.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedSession {
    token: String,
    transport_key: Vec<u8>,
}

/// A guest who is signed in with a ticket.
pub struct GuestSession {
    server: String,
    tenant: String,
    who: Identity,
    transport_key: Vec<u8>,
    token: String,
    claims: Token,
    /// Until when the device can come back without the PIN.
    pub remembered_until: Option<i64>,
}
impl GuestSession {
    /// `remember`: this device, if the ticket allows it.
    pub fn sign_in(at: &At, pin: &str, remember: Option<&DeviceKey>) -> Result<Self> {
        let mut body = json!({ "pin": pin });
        if let Some(d) = remember {
            body["rememberDevice"] = d.public_key()?.into();
        }
        Self::open(at, |_| body)
    }
    /// Without the PIN, on a device that was remembered.
    pub fn renew(at: &At, device: &DeviceKey) -> Result<Self> {
        let key = device.public_key()?;
        Self::open(
            at,
            |challenge| json!({ "renew": { "devicePublicKey": key, "deviceSignature": b64(&device.sign(&device_renewal_bytes(challenge))) } }),
        )
    }
    fn open(at: &At, credentials: impl FnOnce(&str) -> Value) -> Result<Self> {
        let transport_key = OpenPair::rsa()?;
        let who = Self::identity(at, &transport_key.private)?;
        let done = HttpClient::sign_in_as_guest(at.server, at.tenant, &who, |challenge| {
            let mut body = credentials(challenge);
            body["encryptionPublicKey"] = transport_key.public_key.clone().into();
            body
        })?;
        Self::of(at, who, transport_key.private, done)
    }
    fn identity(at: &At, transport_key: &[u8]) -> Result<Identity> {
        let signing = unb64url(at.private_key)?;
        Identity::from_pkcs8("$guest", &SignKey::from_pkcs8(&signing)?.public_key, &signing, transport_key)
    }
    fn of(at: &At, who: Identity, transport_key: Vec<u8>, done: SignedIn) -> Result<Self> {
        let claims = Token::peek(&done.token)?;
        let (server, tenant) = (at.server.into(), at.tenant.into());
        Ok(Self { server, tenant, who, transport_key, token: done.token, claims, remembered_until: done.remembered_until })
    }
    pub fn save(&self) -> SavedSession {
        SavedSession { token: self.token.clone(), transport_key: self.transport_key.clone() }
    }
    /// None if it is over or belongs to another link.
    pub fn resume(at: &At, saved: &SavedSession) -> Result<Option<Self>> {
        let claims = Token::peek(&saved.token)?;
        let who = Self::identity(at, &saved.transport_key)?;
        if claims.exp.saturating_mul(1000) <= now_ms() + 30_000 || !same_key(&claims.device_signing_key, &who.signing_public_pem) {
            return Ok(None);
        }
        let done = SignedIn { token: saved.token.clone(), remembered_until: None, until: None };
        Self::of(at, who, saved.transport_key.clone(), done).map(Some)
    }
    pub fn ticket_id(&self) -> &str {
        self.claims.guest_ticket_id.as_deref().unwrap_or_default()
    }
    pub fn expires_at(&self) -> i64 {
        self.claims.exp.saturating_mul(1000)
    }
    pub fn at(&self, db: &str) -> HttpClient {
        HttpClient::with_token(&self.server, &self.tenant, db, &self.who, &self.token)
    }

    /// The document that the ticket is for. `content_key`: 32 bytes as base64url.
    pub fn read(&self, db: &str, doc_id: &str, content_key: &str) -> Result<GuestDocument> {
        let key = unb64url(content_key.trim_end_matches('='))?;
        ensure!(key.len() == 32, "guest read: the content key must be 32 bytes");
        let fetch = |kind| {
            let (server, mut store) = (self.at(db).of(kind), Store::in_memory()?);
            let metas = server.entries_of(doc_id, &[])?;
            store.put(&server.get(&metas)?)?;
            anyhow::Ok((store, metas))
        };
        let (store, metas) = fetch(Kind::Docs)?;
        ensure!(!metas.is_empty(), "guest read: the document is not available");
        let ring_for = |metas: &[EntryMeta]| {
            let mut ring = KeyRing::default();
            metas.iter().for_each(|m| ring.put_sealed(&m.decryption_key_id, vec![key.clone()], false));
            ring
        };
        let doc = Document::load(&store, &ring_for(&metas), doc_id, None)?;
        let mut files = vec![];
        let named = doc.attachments()?;
        if !named.is_empty() {
            let (chunks, metas) = fetch(Kind::Attachments)?;
            let ring = ring_for(&metas);
            for file in named {
                files.push((files::read_all(&chunks, &ring, &file)?, file));
            }
        }
        Ok(GuestDocument { values: doc.to_json()?, files: files.into_iter().map(|(data, file)| (file, data)).collect() })
    }

    /// Leaves a mail or a document of an app. Only whoever has the private half of
    /// `deposit_key` can read it.
    pub fn deposit(&self, db: &str, deposit_key: &str, new: &Deposit) -> Result<Deposited> {
        let (doc, chunks) = new.build(self.ticket_id(), deposit_key, &self.who)?;
        let doc_id = doc.meta.doc_id.clone();
        let mut rejected = self.at(db).put(vec![doc])?.rejected;
        if rejected.is_empty() {
            rejected = put_files(&self.at(db), chunks)?;
        }
        Ok(Deposited { doc_id, rejected })
    }
}
fn put_files(at: &HttpClient, chunks: Vec<Entry>) -> Result<Vec<Rejected>> {
    let (at, mut chunks, mut rejected) = (at.clone().of(Kind::Attachments), chunks.into_iter().peekable(), vec![]);
    while chunks.peek().is_some() {
        rejected.extend(at.put(chunks.by_ref().take(BATCH).collect())?.rejected);
    }
    Ok(rejected)
}

pub struct GuestDocument {
    pub values: Value,
    pub files: Vec<(Attachment, Vec<u8>)>,
}
#[derive(Debug)]
pub struct Deposited {
    pub doc_id: String,
    pub rejected: Vec<Rejected>,
}

/// Something to leave with a ticket.
#[derive(Clone, Debug)]
pub struct Deposit<'a> {
    pub content: DepositContent<'a>,
    pub files: Vec<NewFile<'a>>,
}
#[derive(Clone, Debug)]
pub enum DepositContent<'a> {
    /// For Mindoo Mail.
    Message(GuestMessage<'a>),
    /// In the format of an app. `kind` is its type, such as `speaker.slides`.
    Document { kind: &'a str, fields: Map<String, Value> },
}
#[derive(Clone, Copy, Debug, Default)]
pub struct GuestMessage<'a> {
    /// As the guest typed it; nobody checked it.
    pub from_name: &'a str,
    pub from_email: &'a str,
    pub subject: &'a str,
    pub text: &'a str,
    /// None makes it from the text.
    pub html: Option<&'a str>,
    pub account_id: Option<&'a str>,
    pub mailbox_id: Option<&'a str>,
    pub ticket_display_name: Option<&'a str>,
}

impl Deposit<'_> {
    /// The document and the chunks of its files.
    fn build(&self, ticket: &str, deposit_key: &str, who: &Identity) -> Result<(Entry, Vec<Entry>)> {
        let doc_id = format!("{}_{}", deposit_prefix(ticket), ids::object_id());
        let names = file_names(&self.files);
        let listed: Vec<Value> = std::iter::zip(&self.files, &names)
            .map(|(f, name)| {
                let shown = if f.name.is_empty() { name } else { f.name };
                json!({ "blobId": format!("doc:{name}"), "name": shown, "fileName": name, "type": mime(f),
                    "size": f.data.len(), "disposition": "attachment", "stored": true })
            })
            .collect();
        let received = crate::value::iso(now_ms());
        let fields = match &self.content {
            DepositContent::Message(m) => m.fields(&doc_id, ticket, &received, listed),
            DepositContent::Document { kind, fields } => document_fields(kind, fields, ticket, &received, listed)?,
        };
        let sealing = seal_for_key(deposit_key, "mailbox", who)?;
        let key = key_id(&doc_id);
        let mut keys = KeyRing::default();
        keys.put_sealed(&key, vec![sealing.key], false);
        let files = Files::in_memory(&keys, who, &doc_id, &key)?;
        let by = Author { keys: &keys, who, message: None };
        let (_, doc) = Document::create_with(&doc_id, &key, by, Some(&files), Some(sealing.block), |d| {
            let fields: Vec<(&str, Value)> = fields.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
            set_all(d, &fields)?;
            d.set(READERS, sealing.list)?;
            std::iter::zip(&self.files, &names).try_for_each(|(f, name)| d.add_attachment(name, mime(f), f.data).map(|_| ()))
        })?;
        Ok((doc, files.entries()?))
    }
}
fn mime<'a>(f: &NewFile<'a>) -> &'a str {
    if f.mime_type.is_empty() {
        "application/octet-stream"
    } else {
        f.mime_type
    }
}
/// Without paths and different from each other.
fn file_names(files: &[NewFile]) -> Vec<String> {
    let mut used = HashSet::new();
    let name = |(i, f): (usize, &NewFile)| {
        let clean: String = f.name.chars().filter(|c| !c.is_ascii_control()).map(|c| if "\\/".contains(c) { '_' } else { c }).collect();
        let clean: String = clean.trim_start_matches('.').trim().chars().take(200).collect();
        let mut name = if clean.is_empty() { format!("attachment-{}", i + 1) } else { clean };
        if used.contains(&name.to_lowercase()) {
            let (stem, end) = name.split_at(name.rfind('.').filter(|p| *p > 0).unwrap_or(name.len()));
            name = format!("{stem} ({}){end}", i + 1);
        }
        used.insert(name.to_lowercase());
        name
    };
    files.iter().enumerate().map(name).collect()
}
fn cut(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}
fn object(v: Value) -> Map<String, Value> {
    match v {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}
impl GuestMessage<'_> {
    /// Format 1 of Mindoo Mail.
    fn fields(&self, doc_id: &str, ticket: &str, received: &str, files: Vec<Value>) -> Map<String, Value> {
        let (name, email) = (cut(self.from_name.trim(), 200), cut(self.from_email.trim(), 320));
        let escaped = || self.text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;");
        let html = match self.html {
            Some(h) => h.to_string(),
            None if self.text.is_empty() => String::new(),
            None => format!("<div style=\"white-space:pre-wrap\">{}</div>", escaped()),
        };
        let preview = cut(&self.text.split_whitespace().collect::<Vec<_>>().join(" "), 256);
        let (account, mailbox) = (self.account_id.unwrap_or(DELIVERED_BY), self.mailbox_id.unwrap_or("inbox"));
        let mut delivery =
            json!({ "by": DELIVERED_BY, "ticketId": ticket, "envelopeFrom": email, "envelopeTo": "", "receivedAt": received });
        if let Some(n) = self.ticket_display_name {
            delivery["ticketDisplayName"] = n.into();
        }
        object(json!({
            "type": "message", "formatVersion": 1, "accountId": account, "providerObjectId": doc_id, "threadId": doc_id,
            "mailboxIds": [mailbox], "mailboxTags": format!("|{account}/{mailbox}|"),
            "from": { "name": name, "email": email }, "fromName": name, "fromEmail": email, "sender": null, "replyTo": [],
            "to": [], "toList": "", "cc": [], "ccList": "", "bcc": [],
            "subject": cut(self.subject, 998), "preview": preview, "visiblePreview": preview,
            "receivedAt": received, "sentAt": received, "isRead": false, "isFlagged": false,
            "hasAttachment": !files.is_empty(), "hasCalendarPart": false, "attachments": files,
            "bodyState": "loaded", "textBody": self.text, "htmlBody": html,
            "messageId": format!("<{doc_id}@guest-ticket.mindoodb>"), "inReplyTo": [], "references": [], "headers": [],
            "serverGone": false, "localOnly": true, "delivery": delivery,
        }))
    }
}
fn document_fields(kind: &str, given: &Map<String, Value>, ticket: &str, received: &str, files: Vec<Value>) -> Result<Map<String, Value>> {
    let valid = (1..=80).contains(&kind.len()) && kind.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    ensure!(valid, "guest deposit: type must be 1 to 80 letters, digits, '.', '-' or '_'");
    ensure!(utf16_len(&serde_json::to_string(given)?) <= MAX_FIELDS, "guest deposit: the fields are too large");
    let mut out = given.clone();
    out.retain(|k, _| !k.starts_with('_'));
    // These say who left it, so the guest has no say in them.
    out.extend(object(json!({
        "type": kind, "formatVersion": 1, "attachments": files, "receivedAt": received,
        "delivery": { "by": DELIVERED_BY, "ticketId": ticket, "receivedAt": received },
    })));
    Ok(out)
}

// ---- calls

/// Encrypts a short message for a key, such as the answer to a knock.
pub fn seal_message(public_key: &str, plain: &[u8]) -> Result<Value> {
    let (key, iv) = (random::<32>(), random::<12>());
    Ok(json!({ "v": 1, "k": b64(&rsa_wrap(public_key, &key)?), "iv": b64(&iv), "c": b64(&aes_seal(&key, &iv, plain)?) }))
}
pub fn open_message(who: &Identity, sealed: &Value) -> Result<Vec<u8>> {
    ensure!(sealed["v"] == 1, "sealed message: unknown format");
    let part = |k: &str| unb64(sealed[k].as_str().unwrap_or_default());
    aes_open(&who.rsa_unwrap(&part("k")?)?, &part("iv")?, &part("c")?)
}
/// As a guest on a channel of a call.
pub fn publish(at: &HttpClient, who: &Identity, channel: &str, payload: &[u8], stream: Option<&str>) -> Result<()> {
    at.publish_live(&sign(who, at.db_id(), channel, payload)?, &Publish { channel: Some(channel), from: stream, to: None })
}

/// A guest whom a member let in, signed in with the keys from `call_keys`.
#[derive(Clone)]
pub struct AdmittedGuest {
    server: String,
    tenant: String,
    who: Identity,
    token: String,
    pub admission_id: String,
    /// When the admission ends. The sign-in itself lasts an hour.
    pub until: Option<i64>,
}
impl AdmittedGuest {
    pub fn sign_in(server: &str, tenant: &str, keys: &Identity) -> Result<Self> {
        let done = HttpClient::sign_in_as_guest(server, tenant, keys, |_| json!({}))?;
        let admission_id = Token::peek(&done.token)?.sub.strip_prefix(ADMITTED).unwrap_or_default().into();
        let (server, tenant) = (server.into(), tenant.into());
        Ok(Self { server, tenant, who: keys.clone(), token: done.token, admission_id, until: done.until })
    }
    pub fn at(&self, db: &str) -> HttpClient {
        HttpClient::with_token(&self.server, &self.tenant, db, &self.who, &self.token)
    }
    /// `group`: the document whose readers can read the chat. `own`: how ids of the
    /// guest's documents start. Both are in the admission.
    pub fn chat(&self, db: &str, group: &str, own: Option<&str>) -> Result<GuestChat> {
        Ok(GuestChat {
            at: self.at(db),
            who: self.who.clone(),
            group: group.into(),
            own: own.map(String::from),
            store: Store::in_memory()?,
            keys: Series::default(),
            unreadable: HashSet::new(),
        })
    }
}

/// Where and how to join the media of a call.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallToken {
    pub url: String,
    pub token: String,
    pub room: String,
    pub identity: String,
    pub expires_at: i64,
}
pub fn call_token(gateway: &str, tenant: &str, db: &str, call: &str, keys: &Identity) -> Result<CallToken> {
    let http = crate::transport::Transport::default();
    let post = |path: &str, body: Value| {
        let url = format!("{}/guest/{path}", gateway.trim_end_matches('/'));
        let crate::transport::Answer { status, body: answer, .. } =
            http.post(&url, "application/json", None, body.to_string().as_bytes())?;
        let v: Value = serde_json::from_slice(&answer).unwrap_or_default();
        if !(200..300).contains(&status) {
            bail!(v["detail"].as_str().map_or_else(|| format!("media gateway refused ({status})"), String::from));
        }
        Ok(v)
    };
    let key = &keys.signing_public_pem;
    let v = post("challenge", json!({ "tenantId": tenant, "signingPublicKey": key }))?;
    let challenge = v["challenge"].as_str().ok_or_else(|| anyhow!("media gateway: no challenge"))?;
    let text = format!("mindoo-media-gateway/guest-call-token/v1\n{challenge}\n{tenant}\n{db}\n{call}");
    let body = json!({ "tenantId": tenant, "databaseId": db, "callId": call, "signingPublicKey": key,
        "challenge": challenge, "signature": b64(&keys.sign(text.as_bytes())) });
    Ok(serde_json::from_value(post("call/token", body)?)?)
}

/// The chat of a call as a guest sees it. Kept in memory only.
pub struct GuestChat {
    at: HttpClient,
    who: Identity,
    group: String,
    own: Option<String>,
    store: Store,
    keys: Series,
    /// Entries for which there is no key yet.
    unreadable: HashSet<String>,
}
#[derive(Clone, Debug)]
pub struct ChatDocument {
    pub id: String,
    pub values: Value,
    /// By the server's clock.
    pub created_at: i64,
    pub mine: bool,
    pub deleted: bool,
}
impl GuestChat {
    /// Whether a member made the guest a reader of the chat yet.
    pub fn can_read(&self) -> bool {
        !self.keys.is_empty()
    }
    /// After the sign-in ran out.
    pub fn continue_as(&mut self, guest: &AdmittedGuest) {
        self.at = guest.at(self.at.db_id());
    }

    /// Fetches what is new. Returns all documents the guest can read, the oldest first.
    pub fn refresh(&mut self) -> Result<Vec<ChatDocument>> {
        let metas = self.at.new_entries(&self.store.all_ids()?)?;
        let entries: Vec<Entry> = self.at.get(&metas)?.into_iter().filter(|e| e.verify().is_ok()).collect();
        let mut more_keys = false;
        for b in entries.iter().filter(|e| e.meta.doc_id == self.group).filter_map(|e| Block::of(&e.meta)) {
            more_keys |= self.keys.open(&b, &self.who)?;
        }
        self.store.put(&entries)?;
        let ring = self.keys.ring(&self.group);
        let again = if more_keys { self.store.get(&Vec::from_iter(self.unreadable.drain()))? } else { vec![] };
        let closed = |e: &&Entry| crate::doc::is_state(&e.meta) && ring.decrypt(&e.meta.decryption_key_id, &e.data).is_err();
        self.unreadable.extend(entries.iter().chain(&again).filter(closed).map(|e| e.meta.id.clone()));

        let mut out = vec![];
        for id in self.store.doc_ids("", usize::MAX >> 1)?.into_iter().filter(|id| *id != self.group) {
            // One that cannot be read does not cost the others.
            let Ok(doc) = self.load(&id, &ring) else { continue };
            let Some((creator, created_at)) = self.store.creator(&id)? else { continue };
            out.push(ChatDocument { values: doc.to_json()?, created_at, mine: self.is_me(&creator), deleted: doc.deleted, id });
        }
        out.sort_by_key(|d| d.created_at);
        Ok(out)
    }
    fn is_me(&self, key: &str) -> bool {
        same_key(key, &self.who.signing_public_pem)
    }
    fn load(&self, id: &str, ring: &KeyRing) -> Result<Document> {
        let closed = |m: &EntryMeta| self.unreadable.contains(&m.id).then_some(Reason::UntrustedAuthor);
        Document::load_judged(&self.store, ring, id, |m| Ok(closed(m)))
    }

    pub fn attachments(&self, doc_id: &str) -> Result<Vec<Attachment>> {
        self.load(doc_id, &self.keys.ring(&self.group))?.attachments()
    }
    pub fn read_attachment(&self, doc_id: &str, id: &str) -> Result<Vec<u8>> {
        let file = self.attachments(doc_id)?.into_iter().find(|f| f.attachment_id == id);
        let file = file.ok_or_else(|| anyhow!("guest chat: no such file"))?;
        let (at, mut store) = (self.at.clone().of(Kind::Attachments), Store::in_memory()?);
        let metas = at.entries_of(doc_id, &[])?;
        // Only the chunks of this file.
        let mine = |m: &EntryMeta| ids::parse_chunk_id(&m.id).is_some_and(|c| c.attachment_id == id);
        let metas: Vec<EntryMeta> = metas.into_iter().filter(mine).collect();
        store.put(&at.get(&metas)?)?;
        files::read_all(&store, &self.keys.ring(&self.group), &file)
    }

    /// A document of the guest's own. `name` ends its id. Returns the id.
    pub fn create(&mut self, name: &str, fields: &[(&str, Value)], files: &[NewFile]) -> Result<String> {
        let own = self.own.as_ref().ok_or_else(|| anyhow!("guest chat: this guest may not write"))?;
        ensure!(self.can_read(), "guest chat: no key of the chat yet");
        let valid = (1..=80).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        ensure!(valid, "guest chat: invalid document id");
        let (doc_id, key, ring) = (format!("{own}{name}"), key_id(&self.group), self.keys.ring(&self.group));
        let written = Files::in_memory(&ring, &self.who, &doc_id, &key)?;
        let by = Author { keys: &ring, who: &self.who, message: None };
        let (_, entry) = Document::create_with(&doc_id, &key, by, Some(&written), None, |d| {
            set_all(d, fields)?;
            files.iter().try_for_each(|f| d.add_attachment(f.name, mime(f), f.data).map(|_| ()))
        })?;
        // The files first, so that nobody sees a document whose files never come.
        let chunks = written.entries()?;
        drop(written);
        accepted(put_files(&self.at, chunks)?)?;
        self.send(entry)?;
        Ok(doc_id)
    }
    pub fn update(&mut self, doc_id: &str, fields: &[(&str, Value)], remove: &[&str]) -> Result<()> {
        let mine = self.own.as_ref().is_some_and(|own| doc_id.starts_with(own)) && self.store.has_doc(doc_id)?;
        ensure!(mine, "guest chat: only the guest's own documents can be changed");
        let ring = self.keys.ring(&self.group);
        let entry = self.load(doc_id, &ring)?.edit(&ring, &self.who, fields, remove)?;
        self.send(entry)
    }
    fn send(&mut self, mut entry: Entry) -> Result<()> {
        let ack = self.at.put(vec![entry.clone()])?;
        accepted(ack.rejected)?;
        if let Some(m) = ack.receipts.into_iter().find(|m| m.id == entry.meta.id) {
            entry.meta = m;
        }
        self.store.put(&[entry]).map(|_| ())
    }
}
fn accepted(rejected: Vec<Rejected>) -> Result<()> {
    let why: Vec<String> = rejected.into_iter().map(|r| r.reason).collect();
    ensure!(why.is_empty(), "guest chat: {}", why.join("; "));
    Ok(())
}

const SHARE_KEY: &str = "gshare_";
/// Keys of single documents that a link lets someone read.
impl Tenant {
    /// Returns the id and the key as base64url for the link.
    pub fn create_guest_share_key(&self) -> Result<(String, String)> {
        let (id, key) = (format!("{SHARE_KEY}{}", hex(&random::<12>())), random::<32>());
        self.keys().set(self.id(), &id, key.to_vec(), Some(now_ms()))?;
        Ok((id, b64url(&key)))
    }
    /// For another device or a colleague. A key that is there already stays.
    pub fn import_guest_share_key(&self, id: &str, content_key: &str) -> Result<()> {
        let is_id = |h: &str| h.len() == 24 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        ensure!(id.strip_prefix(SHARE_KEY).is_some_and(is_id), "importGuestShareKey: not a guest share key id");
        let key = unb64url(content_key)?;
        ensure!(key.len() == 32, "importGuestShareKey: the key must be 32 bytes");
        let mut keys = self.keys();
        if keys.get(self.id(), id).is_none() {
            keys.set(self.id(), id, key, Some(now_ms()))?;
        }
        Ok(())
    }
}
