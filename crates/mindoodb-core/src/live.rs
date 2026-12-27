//! Messages to everyone who has a database open right now, such as "is typing"
//! (reference: `core/live/`). The server passes them on and keeps nothing. Those between
//! members are encrypted with a key of the database. Guests have no such key, so the
//! channels of a call (`lobby`, `call:<id>`) carry signed bytes, and callers encrypt what
//! must stay secret.
use crate::admissions::{is_live_channel, LOBBY};
use crate::crypto::{b64, unb64, verify_ed25519, Identity};
use crate::login::{same_key, ADMITTED, GUEST};
use crate::sync::HttpClient;
use crate::value::utf16_len;
use crate::{ids, now_ms, Tenant};
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::cell::Cell;
#[cfg(not(target_family = "wasm"))]
use std::{
    sync::atomic::{AtomicBool, Ordering},
    sync::mpsc::{channel, RecvTimeoutError, Sender},
    sync::Arc,
    time::Duration,
};

/// Older ones are dropped, by the clock of the sender.
pub const MAX_AGE: i64 = 60_000;
/// Of a message between members, as JSON.
pub const MAX_MESSAGE: usize = 8000;
/// Of a message in a call channel.
pub const MAX_CALL_MESSAGE: usize = 12_000;

/// As the server passes it on.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveEvent {
    pub db_id: String,
    /// Whom the server knows as the sender.
    pub sender: String,
    /// Base64
    pub payload: String,
    pub channel: Option<String>,
    /// Only for this listener.
    #[serde(default)]
    pub addressed: bool,
    /// The sender's stream, for an answer.
    pub from: Option<String>,
}
impl LiveEvent {
    pub fn bytes(&self) -> Vec<u8> {
        unb64(&self.payload).unwrap_or_default()
    }
}
/// A message goes to everyone in the database, on a channel of it or to one listener.
#[derive(Clone, Copy, Debug, Default)]
pub struct Publish<'a> {
    /// The sender's own stream, which does not get it back.
    pub from: Option<&'a str>,
    pub channel: Option<&'a str>,
    pub to: Option<&'a str>,
}
#[derive(Clone, Copy, Debug, Default)]
pub struct Listen<'a> {
    /// Name of this stream, from `stream_id`.
    pub stream: Option<&'a str>,
    /// Messages between members of the database.
    pub messages: bool,
    pub channels: &'a [&'a str],
}
pub fn stream_id() -> String {
    ids::object_id()
}

#[derive(Clone, Debug, PartialEq)]
pub enum Event {
    /// Listening from now on.
    Open,
    /// A database of the tenant has something new.
    Change(StoreChange),
    Live(LiveEvent),
    /// Nothing for a while.
    Idle,
}
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoreChange {
    /// Only another server is told, it asks about several.
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub db_id: String,
    pub store_kind: String,
    pub epoch: Option<String>,
    pub max_receipt_order: Option<i64>,
}

/// What a server reports. `next` waits, but at most until the server sends a sign of life,
/// twice a minute. Ends when the connection breaks or the server is silent for too long.
#[cfg(not(target_family = "wasm"))]
pub struct Events(pub(crate) std::io::BufReader<Box<dyn std::io::Read + Send>>);
#[cfg(not(target_family = "wasm"))]
impl Iterator for Events {
    type Item = Event;
    fn next(&mut self) -> Option<Event> {
        use std::io::BufRead;
        loop {
            let (mut kind, mut data) = (String::new(), String::new());
            loop {
                let mut line = String::new();
                if self.0.read_line(&mut line).ok()? == 0 {
                    return None;
                }
                let line = line.trim_end();
                if line.is_empty() {
                    break;
                }
                if let Some(k) = line.strip_prefix("event:") {
                    kind = k.trim().into();
                } else if let Some(d) = line.strip_prefix("data:") {
                    data.push_str(if data.is_empty() { "" } else { "\n" });
                    data.push_str(d.trim_start());
                }
            }
            let event = match kind.as_str() {
                "hello" => Some(Event::Open),
                "change" => serde_json::from_str(&data).ok().map(Event::Change),
                "live" => serde_json::from_str(&data).ok().map(Event::Live),
                "" => Some(Event::Idle),
                _ => None,
            };
            if event.is_some() {
                return event;
            }
        }
    }
}

impl HttpClient {
    pub fn publish_live(&self, payload: &[u8], o: &Publish) -> Result<()> {
        let mut body = json!({ "dbId": self.db_id(), "payload": b64(payload) });
        for (name, value) in [("clientId", o.from), ("channel", o.channel), ("to", o.to)] {
            if let Some(v) = value {
                body[name] = v.into();
            }
        }
        self.post_once("sync/docs/publishLive", &body)
    }
}
#[cfg(not(target_family = "wasm"))]
impl HttpClient {
    fn listen_query(&self, o: &Listen) -> Vec<(&'static str, String)> {
        let db = self.db_id();
        let mut query = vec![("dbId", db.to_string())];
        query.extend(o.stream.map(|s| ("client", s.to_string())));
        if o.messages {
            query.push(("live", db.into()));
        }
        if !o.channels.is_empty() {
            query.push(("livech", o.channels.iter().map(|c| format!("{db}|{c}")).collect::<Vec<_>>().join(",")));
        }
        query
    }
    /// One connection; `subscribe` renews it.
    pub fn listen(&self, o: &Listen) -> Result<Events> {
        self.events(&self.listen_query(o))
    }
    fn events(&self, query: &[(&'static str, String)]) -> Result<Events> {
        self.open_stream(&format!("sync/{}/events", self.kind().name()), query).map(|r| Events(std::io::BufReader::new(r)))
    }

    /// Reports what happens on the server until the subscription is dropped. Connects
    /// again whenever the connection breaks. `on` runs in a thread of its own.
    pub fn subscribe(&self, o: &Listen, mut on: impl FnMut(News) + Send + 'static) -> Subscription {
        let (tx, rx) = channel();
        let subscription = Subscription { stopped: Arc::default(), wake: tx.clone() };
        let (stopped, query, live) = (subscription.stopped.clone(), self.listen_query(o), o.messages || !o.channels.is_empty());
        let me = self.clone();
        std::thread::spawn(move || {
            let mut tell = |n: News| {
                let go_on = !stopped.load(Ordering::SeqCst);
                if go_on {
                    on(n);
                }
                go_on
            };
            let (mut wait, mut stream) = (FIRST_WAIT, 0);
            loop {
                let c = me.capabilities();
                if c.as_ref().is_ok_and(|c| !c.supports_change_events || live && !c.supports_live_channel) {
                    tell(News::Unavailable);
                    return;
                }
                if let Ok(events) = c.and_then(|_| me.events(&query)) {
                    stream += 1;
                    wait = FIRST_WAIT;
                    if !tell(News::Connected) {
                        return;
                    }
                    let (tx, now) = (tx.clone(), stream);
                    // It notices only with the next sign of life that nobody listens any more.
                    std::thread::spawn(move || {
                        for e in events {
                            if tx.send(Wake::Heard(e)).is_err() {
                                return;
                            }
                        }
                        _ = tx.send(Wake::Ended(now));
                    });
                    loop {
                        let go_on = match rx.recv() {
                            Ok(Wake::Heard(Event::Change(c))) => tell(News::Change(c)),
                            Ok(Wake::Heard(Event::Live(l))) => tell(News::Live(l)),
                            Ok(Wake::Heard(_)) => true,
                            Ok(Wake::Ended(n)) if n == stream => break,
                            Ok(Wake::Ended(_)) => true,
                            Ok(Wake::Stop) | Err(_) => false,
                        };
                        if !go_on {
                            return;
                        }
                    }
                    if !tell(News::Lost) {
                        return;
                    }
                }
                // Nothing else comes in while there is no stream.
                if !matches!(rx.recv_timeout(wait), Err(RecvTimeoutError::Timeout)) {
                    return;
                }
                wait = (wait * 2).min(LONGEST_WAIT);
            }
        });
        subscription
    }
}

#[cfg(not(target_family = "wasm"))]
const FIRST_WAIT: Duration = Duration::from_secs(1);
#[cfg(not(target_family = "wasm"))]
const LONGEST_WAIT: Duration = Duration::from_secs(60);

#[derive(Clone, Debug, PartialEq)]
pub enum News {
    /// Again, too, after `Lost`: what happened in between is not reported, so look for it.
    Connected,
    Change(StoreChange),
    Live(LiveEvent),
    /// It connects again soon.
    Lost,
    /// The server cannot do that. The subscription is over.
    Unavailable,
}
#[cfg(not(target_family = "wasm"))]
enum Wake {
    Heard(Event),
    /// The stream with this number.
    Ended(u32),
    Stop,
}
/// Nothing is reported any more once it is dropped, except for what is being reported
/// at that moment.
#[cfg(not(target_family = "wasm"))]
pub struct Subscription {
    stopped: Arc<AtomicBool>,
    wake: Sender<Wake>,
}
#[cfg(not(target_family = "wasm"))]
impl Drop for Subscription {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::SeqCst);
        _ = self.wake.send(Wake::Stop);
    }
}

// ---- between members

#[derive(Serialize, Deserialize)]
struct Envelope {
    v: u8,
    /// Key of the sending device.
    k: String,
    s: String,
    c: String,
}
#[derive(Clone, Debug, PartialEq)]
pub struct LiveMessage {
    /// Checked user name.
    pub from: String,
    pub kind: String,
    pub data: Value,
    /// By the clock of the sender.
    pub sent_at: i64,
}

/// Messages of a database that are encrypted with one of its keys.
pub struct LiveChannel<'t> {
    tenant: &'t Tenant,
    client: HttpClient,
    key_id: String,
    pub stream: String,
    closed: Cell<bool>,
}
impl<'t> LiveChannel<'t> {
    pub fn new(tenant: &'t Tenant, client: HttpClient, key_id: &str) -> Self {
        Self { tenant, client, key_id: key_id.into(), stream: stream_id(), closed: Cell::default() }
    }
    pub fn close(&self) {
        self.closed.set(true);
    }
    /// Reaches whoever listens now. Nobody else ever sees it.
    pub fn send(&self, kind: &str, data: Value) -> Result<()> {
        ensure!(!self.closed.get(), "The live channel is closed.");
        ensure!((1..=64).contains(&utf16_len(kind)), "A live message needs a type of 1 to 64 characters.");
        let plain = json!({ "t": kind, "d": data, "at": now_ms() }).to_string();
        ensure!(plain.len() <= MAX_MESSAGE, "A live message can be at most {MAX_MESSAGE} bytes.");
        let c = self.tenant.open_db(self.client.db_id())?.ring([self.key_id.as_str()])?.encrypt(&self.key_id, plain.as_bytes())?;
        let who = &self.tenant.who;
        let envelope = Envelope { v: 1, k: who.signing_public_pem.clone(), s: b64(&who.sign(&c)), c: b64(&c) };
        self.client.publish_live(&serde_json::to_vec(&envelope)?, &Publish { from: Some(&self.stream), ..Default::default() })
    }
    #[cfg(not(target_family = "wasm"))]
    pub fn listen(&self) -> Result<Events> {
        self.client.listen(&Listen { stream: Some(&self.stream), messages: true, channels: &[] })
    }
    /// None for what is damaged, forged, too old or encrypted with another key.
    pub fn open(&self, e: &LiveEvent, now: i64) -> Option<LiveMessage> {
        let v: Envelope = serde_json::from_slice(&e.bytes()).ok()?;
        let c = unb64(&v.c).ok().filter(|_| v.v == 1 && !self.closed.get() && e.db_id == self.client.db_id())?;
        let signed = verify_ed25519(&v.k, &c, &unb64(&v.s).ok()?).unwrap_or(false);
        if !signed || !self.tenant.is_device_of(&v.k, &e.sender) {
            return None;
        }
        let ring = self.tenant.open_db(&e.db_id).ok()?.ring([self.key_id.as_str()]).ok()?;
        let m: Value = serde_json::from_slice(&ring.decrypt(&self.key_id, &c).ok()?).ok()?;
        let sent_at = m["at"].as_f64()? as i64;
        let from = e.sender.clone();
        is_recent(sent_at, now).then_some(LiveMessage { from, kind: m["t"].as_str()?.into(), data: m["d"].clone(), sent_at })
    }
}
fn is_recent(at: i64, now: i64) -> bool {
    now.saturating_sub(at).saturating_abs() <= MAX_AGE
}

// ---- channels of a call

#[derive(Serialize, Deserialize)]
struct Signed {
    v: u8,
    k: String,
    s: String,
    at: f64,
    p: String,
}
fn signing_bytes(db: &str, channel: &str, at: i64, payload: &[u8]) -> Vec<u8> {
    [format!("mindoodb-live-sub/v1\n{db}\n{channel}\n{at}\n").as_bytes(), payload].concat()
}
/// What to publish on a channel of a call.
pub fn sign(who: &Identity, db: &str, channel: &str, payload: &[u8]) -> Result<Vec<u8>> {
    ensure!(payload.len() <= MAX_CALL_MESSAGE, "A live message can be at most {MAX_CALL_MESSAGE} bytes.");
    let at = now_ms();
    let s = b64(&who.sign(&signing_bytes(db, channel, at, payload)));
    Ok(json!({ "v": 1, "k": who.signing_public_pem, "s": s, "at": at, "p": b64(payload) }).to_string().into_bytes())
}
#[derive(Clone, Debug, PartialEq)]
pub struct SignedMessage {
    /// Whoever holds this key wrote it. Whose key it is says `Tenant::call_message`.
    pub signing_key: String,
    pub payload: Vec<u8>,
    pub sent_at: i64,
}
/// None for what is damaged, forged or too old.
pub fn open_signed(e: &LiveEvent, now: i64) -> Option<SignedMessage> {
    let v: Signed = serde_json::from_slice(&e.bytes()).ok()?;
    let (channel, at) = (e.channel.as_ref().filter(|c| is_live_channel(c))?, v.at as i64);
    let payload = unb64(&v.p).ok().filter(|_| v.v == 1 && is_recent(at, now))?;
    let signed = verify_ed25519(&v.k, &signing_bytes(&e.db_id, channel, at, &payload), &unb64(&v.s).ok()?).unwrap_or(false);
    signed.then_some(SignedMessage { signing_key: v.k, payload, sent_at: at })
}
#[derive(Clone, Debug, PartialEq)]
pub enum CallSender {
    Member(String),
    /// Someone who asks to be let in, by ticket. The key in the message is theirs.
    Knock(String),
    /// Someone who was let in, by admission.
    Guest(String),
}

impl Tenant {
    fn is_device_of(&self, key: &str, user: &str) -> bool {
        let is = || anyhow::Ok(self.is_trusted(key)? && self.device_keys(user)?.active.iter().any(|k| same_key(k, key)));
        is().unwrap_or(false)
    }
    pub fn publish_in_call(&self, at: &HttpClient, channel: &str, payload: &[u8], o: &Publish) -> Result<()> {
        at.publish_live(&sign(&self.who, at.db_id(), channel, payload)?, &Publish { channel: Some(channel), ..*o })
    }
    /// A message on a channel of a call, if its key belongs to whom the server names.
    pub fn call_message(&self, e: &LiveEvent, now: i64) -> Option<(CallSender, SignedMessage)> {
        let m = open_signed(e, now)?;
        let sender = if let Some(ticket) = e.sender.strip_prefix(GUEST) {
            (e.channel.as_deref() == Some(LOBBY)).then(|| CallSender::Knock(ticket.into()))
        } else if let Some(id) = e.sender.strip_prefix(ADMITTED) {
            let a = self.admission(id).ok()??.admission;
            (a.db_id == e.db_id && same_key(&a.guest_signing_key, &m.signing_key)).then(|| CallSender::Guest(id.into()))
        } else {
            self.is_device_of(&m.signing_key, &e.sender).then(|| CallSender::Member(e.sender.clone()))
        };
        Some((sender?, m))
    }
}
