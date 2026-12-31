//! Client side of sync-v5 over HTTP: login, scan, pull, push.
use crate::bloom::BloomSummary;
use crate::clock::now;
use crate::crypto::{aes_open, b64, challenge_bytes, unb64, Identity};
use crate::dense;
use crate::entry::{Entry, EntryMeta};
use crate::files::ReadPlan;
use crate::framing::{put_chunk, put_json, size, Reader, GET_FORMAT, PUT_FORMAT};
use crate::gate::{Gate, Paused};
use crate::guest::GuestRefused;
use crate::invitations::escape;
use crate::lock::Mutex;
use crate::login::Token;
use crate::rpc::{connects_later, Locator, NotYet, MAX_FRAME};
use crate::store::{Cursor, Store};
use crate::tenant::Kind;
use crate::transfer::{self, AccessDenied, Ack, Head, InvalidToken, Options, Outcome, Peer, RateLimited, Scan, SignInRefused, TooLarge};
use crate::transport::{origin, Answer, Transport};
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::sync::{Arc, LazyLock, OnceLock};
use std::time::Duration;

const ATTEMPTS: u32 = 3;

/// What a guest gets for signing in.
pub(crate) struct SignedIn {
    pub token: String,
    pub remembered_until: Option<i64>,
    /// The end of the admission.
    pub until: Option<i64>,
}

/// What a server can do, as far as clients need to know.
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Capabilities {
    pub protocol_version: String,
    pub supports_change_events: bool,
    pub supports_live_channel: bool,
    pub supports_compaction_status: bool,
    pub supports_batch_materialization_planning: bool,
    pub supports_attachment_read_planning: bool,
}
/// How a server packs small files into larger ones, if it stores entries in files.
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CompactionStatus {
    pub enabled: bool,
    pub total_compactions: u64,
    pub total_compacted_files: u64,
    pub total_compacted_bytes: u64,
    pub last_compaction_at: Option<i64>,
}

type Asked = Arc<Mutex<Option<Arc<Capabilities>>>>;
/// What all clients of a device have in common that talk to the same tenant on the same
/// server: one sign-in is enough for all of them.
struct Shared {
    gate: Arc<Gate>,
    /// With the time it expires. Locked while somebody signs in, so the others wait for that.
    token: Mutex<Option<(String, i64)>>,
    /// The largest request the server takes; None if it does not say.
    limit: OnceLock<Option<usize>>,
    /// By database and store.
    capabilities: Mutex<HashMap<(String, Kind), Asked>>,
}
impl Shared {
    fn new(server: &str) -> Arc<Self> {
        Arc::new(Self { gate: Gate::of(server), token: Mutex::default(), limit: OnceLock::new(), capabilities: Mutex::default() })
    }
    fn of(server: &str, key: String) -> Arc<Self> {
        static ALL: LazyLock<Mutex<HashMap<String, Arc<Shared>>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
        let mut all = ALL.lock().unwrap();
        if !all.contains_key(&key) {
            // Nobody needs these any more. Only those in use may be signing in, which takes a while.
            all.retain(|_, s| Arc::strong_count(s) > 1 || s.token.try_lock().is_ok_and(|t| t.as_ref().is_some_and(|t| t.1 > now())));
        }
        all.entry(key).or_insert_with(|| Self::new(server)).clone()
    }
}

#[derive(Clone)]
enum Login {
    /// With the device key, and a name unless the server should find it out.
    Device(Option<String>),
    /// The token of a guest, who has to sign in in another way.
    Guest(String),
    /// A server at another one with this address, for all tenants at once.
    #[cfg_attr(target_family = "wasm", allow(dead_code))]
    Server(String),
}

/// Talks to one store of a database on a server. Requests to a server wait for each other
/// when there are many, or when it asks for a pause. Signs in again when needed.
#[derive(Clone)]
pub struct HttpClient {
    http: Transport,
    base: String,
    tenant: String,
    db: String,
    kind: Kind,
    who: Identity,
    login: Login,
    shared: Arc<Shared>,
    attempts: u32,
}

impl HttpClient {
    /// Signs in with the device key, now and whenever that has expired.
    pub fn login(server: &str, tenant: &str, db: &str, who: &Identity) -> Result<Self> {
        Self::login_as(server, tenant, db, who, Some(&who.username))
    }
    /// For a delegated administrator, who has no grant and so no name there.
    pub fn login_as_admin(server: &str, tenant: &str, db: &str, who: &Identity) -> Result<Self> {
        Self::login_as(server, tenant, db, who, Some(&crate::login::admin_key_user(&who.signing_public_pem)))
    }
    /// Without a name: the server knows whose key it is.
    pub fn login_with_key(server: &str, tenant: &str, db: &str, who: &Identity) -> Result<Self> {
        Self::login_as(server, tenant, db, who, None)
    }
    fn login_as(server: &str, tenant: &str, db: &str, who: &Identity, username: Option<&str>) -> Result<Self> {
        let c = Self::to(server, tenant, db, who, username);
        c.sign_out();
        c.token(None)?;
        Ok(c)
    }
    /// Signs in with the first request, unless another client of this device did already.
    pub fn connect(server: &str, tenant: &str, db: &str, who: &Identity) -> Self {
        Self::to(server, tenant, db, who, Some(&who.username))
    }
    /// `connect` for `login_as_admin`.
    pub fn connect_as_admin(server: &str, tenant: &str, db: &str, who: &Identity) -> Self {
        Self::to(server, tenant, db, who, Some(&crate::login::admin_key_user(&who.signing_public_pem)))
    }
    /// `connect` for `login_with_key`.
    pub fn connect_with_key(server: &str, tenant: &str, db: &str, who: &Identity) -> Self {
        Self::to(server, tenant, db, who, None)
    }
    fn to(server: &str, tenant: &str, db: &str, who: &Identity, username: Option<&str>) -> Self {
        let base = format!("{}/{tenant}", server.trim_end_matches('/'));
        // Two devices of a person must not share a sign-in: what the server sends is
        // encrypted for one of them.
        let device: String = who.signing_public_pem.split_whitespace().collect();
        let shared = Shared::of(server, format!("{base}\n{}\n{device}", username.unwrap_or_default()));
        let (tenant, db, who, login) = (tenant.into(), db.into(), who.clone(), Login::Device(username.map(String::from)));
        Self { http: Transport::default(), base, tenant, db, kind: Kind::Docs, who, login, shared, attempts: ATTEMPTS }
    }
    /// Guests have no name there. `more`: what goes with the signature.
    pub(crate) fn sign_in_as_guest(server: &str, tenant: &str, who: &Identity, more: impl FnOnce(&str) -> Value) -> Result<SignedIn> {
        let http = Transport::default();
        let post = |path: &str, body: &Value| {
            let url = format!("{}/{tenant}/auth/{path}", server.trim_end_matches('/'));
            let Answer { status, body: answer, .. } = http.post(&url, "application/json", None, body.to_string().as_bytes())?;
            let v: Value = serde_json::from_slice(&answer).unwrap_or_default();
            if !(200..300).contains(&status) {
                return Err(anyhow::Error::new(GuestRefused {
                    message: v["error"].as_str().map_or_else(|| format!("sign-in: HTTP {status}"), String::from),
                    locked: v["locked"] == true,
                    attempts_left: v["remainingPinAttempts"].as_u64().map(|n| n as u32),
                }));
            }
            Ok(v)
        };
        let r = post("challenge", &json!({ "signingPublicKey": who.signing_public_pem }))?;
        let challenge = r["challenge"].as_str().ok_or_else(|| anyhow!("no challenge"))?;
        let mut body = more(challenge);
        body["challenge"] = challenge.into();
        body["signature"] = b64(&who.sign(&challenge_bytes(challenge)?)).into();
        let r = post("authenticate", &body)?;
        let token = r["token"].as_str().ok_or_else(|| anyhow!("no token"))?.into();
        Ok(SignedIn { token, remembered_until: r["guestRememberedUntil"].as_i64(), until: r["guestAdmissionExpiresAt"].as_i64() })
    }
    pub(crate) fn with_token(server: &str, tenant: &str, db: &str, who: &Identity, token: &str) -> Self {
        Self { login: Login::Guest(token.into()), shared: Shared::new(server), ..Self::to(server, tenant, db, who, None) }
    }
    /// The same login for the other store of the database.
    pub fn of(self, kind: Kind) -> Self {
        Self { kind, ..self }
    }

    pub fn db_id(&self) -> &str {
        &self.db
    }
    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// How often a request is made that does not get through; usually three times.
    pub fn with_attempts(self, attempts: u32) -> Self {
        Self { attempts: attempts.max(1), ..self }
    }

    /// The next request signs in anew, also those of other clients that share the sign-in.
    pub fn sign_out(&self) {
        *self.shared.token.lock().unwrap() = None;
        self.shared.capabilities.lock().unwrap().clear();
    }
    /// `refused`: one that the server does not take any more.
    fn token(&self, refused: Option<&str>) -> Result<String> {
        if let Login::Guest(t) = &self.login {
            return Ok(t.clone());
        }
        let mut known = self.shared.token.lock().unwrap();
        if let Some((t, _)) = known.as_ref().filter(|(t, until)| *until > now() + 60_000 && Some(t.as_str()) != refused) {
            return Ok(t.clone());
        }
        if known.take().is_some() {
            // Another version of the server may run by now.
            self.shared.capabilities.lock().unwrap().clear();
        }
        let key = &self.who.signing_public_pem;
        let (base, at, who) = match &self.login {
            Login::Server(url) => (url, "system/peer", json!({ "publicsignkey": key })),
            Login::Device(name) => (&self.base, "auth", json!({ "username": name, "signingPublicKey": key })),
            Login::Guest(_) => unreachable!("has a token"),
        };
        let post = |path: &str, body: Value| -> Result<Value> {
            let path = format!("{at}/{path}");
            let answer = self.request_at(base, None, &path, "application/json", body.to_string().as_bytes(), self.attempts)?;
            Ok(serde_json::from_slice(&answer)?)
        };
        let r = post("challenge", who)?;
        let challenge = r["challenge"].as_str().ok_or_else(|| anyhow!("no challenge"))?;
        let signature = b64(&self.who.sign(&challenge_bytes(challenge)?));
        let r = post("authenticate", json!({ "challenge": challenge, "signature": signature }))?;
        let token = r["token"].as_str().ok_or_else(|| anyhow!("login failed: {r}"))?;
        let until = Token::peek(token).map_or_else(|_| now() + 60 * 60_000, |t| t.exp.saturating_mul(1000));
        Ok(known.insert((token.into(), until)).0.clone())
    }
    /// Runs `f` with a token, and again with a new one if the server refuses it.
    fn signed_in<T>(&self, f: impl Fn(&str) -> Result<T>) -> Result<T> {
        let token = self.token(None)?;
        match f(&token) {
            Err(e) if e.is::<InvalidToken>() && !matches!(self.login, Login::Guest(_)) => f(&self.token(Some(&token))?),
            r => r,
        }
    }

    fn request(&self, token: Option<&str>, path: &str, content_type: &str, body: &[u8], attempts: u32) -> Result<Vec<u8>> {
        self.request_at(&self.base, token, path, content_type, body, attempts)
    }
    fn request_at(&self, base: &str, token: Option<&str>, path: &str, content_type: &str, body: &[u8], attempts: u32) -> Result<Vec<u8>> {
        let (url, auth) = (format!("{base}/{path}"), token.map(|t| format!("Bearer {t}")));
        let ask = || self.http.post(&url, content_type, auth.as_deref(), body);
        let a = self.patiently(attempts, ask).with_context(|| path.to_string())?;
        check(path, token.is_some(), &a)?;
        Ok(a.body)
    }
    /// Asks again if the request does not get through or the server has a problem, but
    /// not if it has decided.
    fn patiently(&self, attempts: u32, ask: impl Fn() -> Result<Answer>) -> Result<Answer> {
        let attempts = if connects_later() { 1 } else { attempts };
        let mut n = 0;
        loop {
            let answer = {
                let _pass = self
                    .shared
                    .gate
                    .enter()
                    .map_err(|Paused(wait)| RateLimited { message: "Too many requests".into(), wait: Some(wait) })?;
                ask()
            };
            n += 1;
            match answer {
                Ok(a) if a.status == 429 => {
                    self.shared.gate.pause_as_told(a.wait());
                    return Ok(a);
                }
                Ok(a) if a.status < 500 || n >= attempts => return Ok(a),
                Err(e) if n >= attempts || e.is::<NotYet>() => return Err(e),
                _ => std::thread::sleep(Duration::from_secs(1 << (n - 1).min(5))),
            }
        }
    }
    fn send(&self, path: &str, content_type: &str, body: &[u8]) -> Result<Vec<u8>> {
        self.signed_in(|t| self.request(Some(t), path, content_type, body, self.attempts))
    }
    pub(crate) fn post(&self, path: &str, body: &Value) -> Result<Value> {
        Ok(serde_json::from_slice(&self.send(path, "application/json", &serde_json::to_vec(body)?)?)?)
    }
    /// For something that is worth nothing later.
    pub(crate) fn post_once(&self, path: &str, body: &Value) -> Result<()> {
        self.signed_in(|t| self.request(Some(t), path, "application/json", &serde_json::to_vec(body)?, 1)).map(|_| ())
    }
    #[cfg(not(target_family = "wasm"))]
    pub(crate) fn open_stream(&self, path: &str, query: &[(&str, String)]) -> Result<Box<dyn std::io::Read + Send>> {
        use std::io::Read;
        self.signed_in(|token| {
            let mut s = Transport::stream(&format!("{}/{path}", self.base), query, &format!("Bearer {token}"))?;
            if s.status != 200 {
                let mut body = vec![];
                s.body.by_ref().take(4096).read_to_end(&mut body)?;
                check(path, true, &Answer { status: s.status, body, retry_after: None })?;
                bail!("{path}: HTTP {}", s.status);
            }
            if !s.is_events {
                bail!("{path}: the server's answer is not streaming");
            }
            Ok(s.body)
        })
    }

    /// See `App::news_address`. `refused`: a token that is no longer good.
    pub fn news_address(&self, refused: Option<&str>) -> Result<Option<(String, String)>> {
        if !self.capabilities()?.supports_change_events {
            return Ok(None);
        }
        let url = format!("{}/sync/{}/events?dbId={}", self.base, self.kind.name(), escape(&self.db));
        Ok(Some((url, self.token(refused)?)))
    }
    /// The same with the messages of this database. `stream`: whose own ones are left out.
    pub(crate) fn live_address(&self, stream: &str, refused: Option<&str>) -> Result<Option<(String, String)>> {
        if !self.capabilities()?.supports_live_channel {
            return Ok(None);
        }
        let address = self.news_address(refused)?;
        Ok(address.map(|(url, token)| (format!("{url}&client={}&live={}", escape(stream), escape(&self.db)), token)))
    }
    fn get_json(&self, path: &str) -> Result<Value> {
        let url = format!("{}/{path}", self.base);
        self.signed_in(|t| {
            let auth = format!("Bearer {t}");
            let a = self.patiently(self.attempts, || self.http.get(&url, Some(&auth))).with_context(|| path.to_string())?;
            check(path, true, &a)?;
            Ok(serde_json::from_slice(&a.body)?)
        })
    }
    pub fn capabilities(&self) -> Result<Arc<Capabilities>> {
        let asked = self.shared.capabilities.lock().unwrap().entry((self.db.clone(), self.kind)).or_default().clone();
        let mut known = asked.lock().unwrap();
        if let Some(c) = &*known {
            return Ok(c.clone());
        }
        let mut v = self.get_json(&format!("sync/{}/capabilities?dbId={}", self.kind.name(), escape(&self.db)))?;
        Ok(known.insert(Arc::new(serde_json::from_value(v["capabilities"].take())?)).clone())
    }
    pub fn compaction_status(&self) -> Result<CompactionStatus> {
        if !self.capabilities()?.supports_compaction_status {
            return Ok(Default::default());
        }
        Ok(serde_json::from_value(self.sync("getCompactionStatus", json!({}))?["status"].take())?)
    }
    /// Which chunks of a file hold a part of it.
    pub fn plan_attachment(&self, last_chunk: &str, size: u64, start: u64, end: u64) -> Result<ReadPlan> {
        let can = self.capabilities()?.supports_attachment_read_planning;
        ensure!(can, "Remote server does not support required attachment read planning protocol");
        let options = json!({ "startByte": start, "endByteExclusive": end });
        let body = json!({ "lastChunkId": last_chunk, "attachmentSize": size, "options": options });
        Ok(serde_json::from_value(self.sync("planAttachmentReadByWalkingMetadata", body)?["plan"].take())?)
    }
    /// The largest request the server takes, if it says so.
    fn limit(&self) -> Result<Option<usize>> {
        if let Some(known) = self.shared.limit.get() {
            return Ok(*known);
        }
        let ask = || self.http.get(&format!("{}/.well-known/mindoodb-server-info", origin(&self.base).unwrap_or_default()), None);
        let answer = match self.patiently(1, ask) {
            Err(e) if e.is::<NotYet>() => return Err(e),
            a => a.ok(),
        };
        let find = || {
            let a = answer.filter(Answer::is_ok)?;
            let info: Value = serde_json::from_slice(&a.body).ok()?;
            let bytes = info["maxJsonRequestBodyBytes"].as_u64().filter(|n| *n > 0).map(|n| n as usize);
            let bytes = bytes.or_else(|| size(info["maxJsonRequestBodyLimit"].as_str()?));
            if Locator::is_one(&self.base) {
                // Entries are longer there, as text.
                return Some(bytes.unwrap_or(MAX_FRAME).min(MAX_FRAME) / 10 * 7);
            }
            bytes
        };
        Ok(*self.shared.limit.get_or_init(find))
    }
    /// One operation of the protocol, with its fields.
    pub fn sync(&self, op: &str, body: Value) -> Result<Value> {
        self.post(&self.path(op), &self.named(body))
    }
    fn path(&self, op: &str) -> String {
        format!("sync/{}/{op}", self.kind.name())
    }
    fn named(&self, mut body: Value) -> Value {
        body["tenantId"] = json!(self.tenant);
        body["dbId"] = json!(self.db);
        body
    }
    /// The same request later gets its answer from this one. Nothing happens if it cannot be asked now.
    #[cfg(target_family = "wasm")]
    fn ahead(&self, op: &str, body: Value) {
        if Locator::is_one(&self.base) {
            return;
        }
        let (Ok(token), Ok(_pass)) = (self.token(None), self.shared.gate.enter()) else { return };
        let url = format!("{}/{}", self.base, self.path(op));
        crate::transport::ahead(url, &format!("Bearer {token}"), self.named(body).to_string());
    }

    /// Everything but the entries with these ids.
    pub fn new_entries(&self, known: &[String]) -> Result<Vec<EntryMeta>> {
        Ok(serde_json::from_value(self.sync("findNewEntries", json!({ "haveIds": known }))?["entries"].take())?)
    }
    pub fn entries_of(&self, doc_id: &str, known: &[String]) -> Result<Vec<EntryMeta>> {
        Ok(serde_json::from_value(self.sync("findNewEntriesForDoc", json!({ "docId": doc_id, "haveIds": known }))?["entries"].take())?)
    }
    /// How a server uses the caller's guest tickets: wrong PINs, sign-ins and what was left.
    pub fn ticket_status(&self, ids: &[&str]) -> Result<Vec<Value>> {
        Ok(serde_json::from_value(self.post("guest-tickets/status", &json!({ "ticketIds": ids }))?["statuses"].take())?)
    }

    /// Brings everything new into `store`. Continues where the last pull stopped.
    pub fn pull(&self, store: &Mutex<Store>) -> Result<Outcome> {
        transfer::sync(self, store, store, &Options::default())
    }
    /// Sends what the server does not have, and keeps its receipts.
    pub fn push(&self, store: &Mutex<Store>) -> Result<Outcome> {
        transfer::sync(store, self, store, &Options::default())
    }
}

/// `signed_in`: the request had a token.
fn check(path: &str, signed_in: bool, a: &Answer) -> Result<()> {
    if a.is_ok() {
        return Ok(());
    }
    let why = format!("{path}: HTTP {}: {}", a.status, String::from_utf8_lossy(&a.body[..a.body.len().min(500)]));
    let answer: Value = serde_json::from_slice(&a.body).unwrap_or_default();
    Err(match (a.status, answer["type"].as_str()) {
        (401, _) if signed_in => InvalidToken(why).into(),
        (413, _) => TooLarge(why).into(),
        (429, _) => RateLimited { message: why, wait: a.wait() }.into(),
        (_, Some("ACCESS_DENIED")) => AccessDenied(why).into(),
        (_, Some("USER_REVOKED" | "USER_NOT_FOUND")) => SignInRefused(why).into(),
        (403, Some("INVALID_SIGNATURE" | "CHALLENGE_EXPIRED" | "CLOCK_SKEW" | "INVALID_TOKEN")) => anyhow!(why),
        // Older servers say no more, and mean this.
        (403, _) => SignInRefused(why).into(),
        (status, _) => Failed { status, message: why }.into(),
    })
}

/// The server says no, without a reason that has a type of its own.
#[derive(Debug)]
pub struct Failed {
    pub status: u16,
    pub message: String,
}
impl std::fmt::Display for Failed {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for Failed {}

/// Whether the server could not be reached or the connection broke.
pub fn is_network_error(e: &anyhow::Error) -> bool {
    #[cfg(not(target_family = "wasm"))]
    if e.chain().any(|c| c.is::<ureq::Error>()) {
        return true;
    }
    e.chain().any(|c| c.is::<std::io::Error>())
}

/// How a server talks to another one that trusts it. One sign-in is good for all tenants
/// that both have.
#[cfg(not(target_family = "wasm"))]
#[derive(Clone)]
pub struct ServerLink(HttpClient);
#[cfg(not(target_family = "wasm"))]
impl ServerLink {
    pub fn new(url: &str, who: &Identity) -> Self {
        let url = url.trim_end_matches('/');
        let login = Login::Server(url.into());
        Self(HttpClient { base: url.into(), login, shared: Shared::new(url), attempts: 1, ..HttpClient::to(url, "", "", who, None) })
    }
    pub fn store(&self, tenant: &str, db: &str, kind: Kind) -> HttpClient {
        let base = format!("{}/{}", self.0.base, escape(tenant));
        HttpClient { base, tenant: tenant.into(), db: db.into(), kind, attempts: ATTEMPTS, ..self.0.clone() }
    }
    /// The tenants of the other server that might be among these.
    pub fn shared_tenants(&self, bloom: &BloomSummary) -> Result<Vec<String>> {
        Ok(serde_json::from_value(self.0.post("system/peer/tenant-bloom", &json!({ "bloom": bloom }))?["tenantIds"].take())?)
    }
    pub fn databases(&self, tenant: &str) -> Result<Vec<String>> {
        let path = format!("system/peer/databases?tenantId={}", escape(tenant));
        Ok(serde_json::from_value(self.0.get_json(&path)?["databases"].take())?)
    }
    /// Asks the other server to come and get what is new.
    pub fn ask_to_sync(&self, tenant: Option<&str>, db: Option<&str>) -> Result<()> {
        self.0.post("system/peer/sync", &json!({ "tenantId": tenant, "dbId": db })).map(|_| ())
    }
    /// Changes in the tenants of the last `shared_tenants`.
    pub fn events(&self) -> Result<crate::live::Events> {
        self.0.open_stream("system/peer/events", &[]).map(|r| crate::live::Events(std::io::BufReader::new(r)))
    }
}

/// Entries one after the other, and where each of them ends.
#[derive(Default)]
struct Frames {
    head: Vec<u8>,
    bytes: Vec<u8>,
    ends: Vec<(String, usize)>,
}
impl Frames {
    fn start(&self, i: usize) -> usize {
        if i == 0 {
            0
        } else {
            self.ends[i - 1].1
        }
    }
}
impl HttpClient {
    fn put_frames(&self, f: &Frames, part: Range<usize>, limit: Option<usize>, ack: &mut Ack) -> Result<()> {
        let mut from = part.start;
        while from < part.end {
            let mut to = part.end;
            if let Some(limit) = limit {
                let fits = |to: usize| f.head.len() + f.ends[to - 1].1 - f.start(from) <= limit;
                if !fits(from + 1) {
                    bail!(TooLarge(format!("Single entry {} exceeds remote request body limit of {limit} bytes", f.ends[from].0)));
                }
                to = (from + 1..=part.end).take_while(|to| fits(*to)).last().unwrap_or(to);
            }
            let body = [&f.head[..], &f.bytes[f.start(from)..f.ends[to - 1].1]].concat();
            match self.send(&format!("sync/{}/putEntriesBinary", self.kind.name()), "application/octet-stream", &body) {
                Ok(answer) => {
                    let a: Ack = serde_json::from_slice(&answer)?;
                    ack.receipts.extend(a.receipts);
                    ack.rejected.extend(a.rejected);
                }
                Err(e) if e.is::<TooLarge>() && to - from > 1 => {
                    drop(body);
                    let middle = from + (to - from).div_ceil(2);
                    self.put_frames(f, from..middle, limit, ack)?;
                    self.put_frames(f, middle..to, limit, ack)?;
                }
                Err(e) => return Err(e),
            }
            from = to;
        }
        Ok(())
    }

    /// Entries with their ids, IVs and payloads, as far as the server has and shows them.
    fn fetch(&self, ids: &[&str], payload_only: bool, each: &mut dyn FnMut(Value, Vec<u8>) -> Result<()>) -> Result<()> {
        let body = self.named(json!({ "ids": ids, "payloadOnly": payload_only }));
        let raw = match self.send(&self.path("getEntriesBinary"), "application/json", &serde_json::to_vec(&body)?) {
            // Direct connections carry only so much at a time.
            Err(e) if e.is::<TooLarge>() && ids.len() > 1 => {
                let (a, b) = ids.split_at(ids.len() / 2);
                self.fetch(a, payload_only, each)?;
                return self.fetch(b, payload_only, each);
            }
            r => r?,
        };
        let mut r = Reader(&raw);
        let header: Value = serde_json::from_slice(r.require()?)?;
        if header["format"] != GET_FORMAT {
            bail!("unsupported entry format {}", header["format"]);
        }
        let key = self.who.rsa_unwrap(&unb64(header["wrappedSessionKey"].as_str().unwrap_or_default())?)?;
        while let Some(meta) = r.next_chunk()? {
            let frame: Value = serde_json::from_slice(meta)?;
            let data = aes_open(&key, &unb64(frame["iv"].as_str().unwrap_or_default())?, r.require()?)?;
            each(frame, data)?;
        }
        Ok(())
    }
    /// For whom has only the ids. `get` is cheaper after a scan. Leaves out what the
    /// server does not have or does not show.
    pub fn entries(&self, ids: &[&str]) -> Result<Vec<Entry>> {
        let mut out = vec![];
        self.fetch(ids, false, &mut |frame, data| {
            out.push(Entry { meta: serde_json::from_value(frame)?, data });
            Ok(())
        })?;
        Ok(out)
    }
    pub fn entry_meta(&self, id: &str) -> Result<Option<EntryMeta>> {
        Ok(serde_json::from_value(self.sync("getEntryMetadata", json!({ "id": id }))?["entry"].take())?)
    }
}

impl Peer for HttpClient {
    fn identity(&self) -> Result<String> {
        if let Some((server, tenant)) = self.base.split_once('/').filter(|(s, _)| Locator::is_one(s)) {
            // A server has many tickets in the course of time, but one key.
            return Ok(format!("{}/{tenant}/{}/{}", Locator::parse(server)?.name(), self.db, self.kind.name()));
        }
        Ok(format!("{}/{}/{}", self.base, self.db, self.kind.name()))
    }
    fn holds(&self) -> Option<(String, Kind)> {
        Some((self.db.clone(), self.kind))
    }
    fn head(&self) -> Result<Head> {
        Ok(serde_json::from_value(self.sync("getStoreHead", json!({}))?["head"].take())?)
    }
    fn scan(&self, cursor: Option<&Cursor>, limit: usize) -> Result<Scan> {
        let page: Scan = serde_json::from_value(self.sync("scanEntriesSince", json!({ "cursor": cursor, "limit": limit }))?)?;
        #[cfg(target_family = "wasm")]
        page.entries.iter().for_each(|m| m.check_soon(&self.db));
        Ok(page)
    }
    #[cfg(target_family = "wasm")]
    fn scan_ahead(&self, cursor: Option<&Cursor>, limit: usize) {
        self.ahead("scanEntriesSince", json!({ "cursor": cursor, "limit": limit }));
    }
    #[cfg(target_family = "wasm")]
    fn get_ahead(&self, metas: &[EntryMeta]) {
        let ids: Vec<&str> = metas.iter().map(|m| m.id.as_str()).collect();
        self.ahead("getEntriesBinary", json!({ "ids": ids, "payloadOnly": true }));
    }
    fn bloom(&self) -> Result<BloomSummary> {
        Ok(serde_json::from_value(self.sync("getIdBloomSummary", json!({}))?["summary"].take())?)
    }
    fn has(&self, ids: &[String]) -> Result<HashSet<String>> {
        Ok(serde_json::from_value(self.sync("hasEntries", json!({ "ids": ids }))?["ids"].take())?)
    }

    /// Fetches payloads only and joins them with the metadata from the scan.
    fn get(&self, metas: &[EntryMeta]) -> Result<Vec<Entry>> {
        let mut by_id: HashMap<&str, &EntryMeta> = metas.iter().map(|m| (m.id.as_str(), m)).collect();
        let ids: Vec<&str> = metas.iter().map(|m| m.id.as_str()).collect();
        let mut out = Vec::with_capacity(metas.len());
        self.fetch(&ids, true, &mut |frame, data| {
            let id = frame["id"].as_str().unwrap_or_default();
            let meta = by_id.remove(id).ok_or_else(|| anyhow!("server sent an entry nobody asked for: {id}"))?;
            out.push(Entry { meta: meta.clone(), data });
            Ok(())
        })?;
        if !by_id.is_empty() {
            bail!("server left out {} entries", by_id.len());
        }
        Ok(out)
    }

    fn needed(&self) -> Result<Vec<String>> {
        let can = self.capabilities()?.supports_batch_materialization_planning;
        ensure!(can, "Remote server does not support required batch materialization planning protocol");
        dense::ask(
            |kind| Ok(serde_json::from_value(self.sync("findEntries", json!({ "type": kind }))?["entries"].take())?),
            |docs| Ok(self.sync("planDocumentMaterializationBatch", json!({ "docIds": docs }))?["plan"].take()),
        )
    }
    fn by_id(&self, ids: &[String]) -> Result<Vec<Entry>> {
        self.entries(&ids.iter().map(String::as_str).collect::<Vec<_>>())
    }

    /// In several requests if the server does not take that much in one.
    fn put(&self, entries: Vec<Entry>) -> Result<Ack> {
        let sent: HashSet<String> = entries.iter().map(|e| e.meta.id.clone()).collect();
        let mut f = Frames { bytes: Vec::with_capacity(entries.iter().map(|e| e.data.len() + 1024).sum()), ..Default::default() };
        put_json(&mut f.head, &json!({ "format": PUT_FORMAT, "tenantId": self.tenant, "dbId": self.db }))?;
        for mut e in entries {
            e.meta.receipt_order = None;
            put_json(&mut f.bytes, &e.meta)?;
            put_chunk(&mut f.bytes, &e.data);
            f.ends.push((e.meta.id, f.bytes.len()));
        }
        let mut ack = Ack::default();
        self.put_frames(&f, 0..f.ends.len(), self.limit()?, &mut ack)?;
        // Only for what was sent, and only genuine ones.
        ack.receipts.retain(|m| sent.contains(&m.id) && m.verify_witness(&self.db));
        ack.rejected.retain(|r| sent.contains(&r.id));
        Ok(ack)
    }
}
