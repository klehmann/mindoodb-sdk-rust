//! Direct connections between devices and servers, found by a public key instead of a host
//! name (reference: `IrohStreamIO.ts`, `IrohNetworkTransport.ts`). What carries them is an
//! `Endpoint`; the one for Iroh is in `crates/iroh`, `loopback` connects within a process.
//!
//! Each call has a stream of its own: one frame of JSON there, one back. Only a feed goes on
//! sending. A server at an address like `iroh:endpoint…` works everywhere an `https` one
//! does, once the program has said what connects (`use_endpoint`).
use crate::crypto::{b64, unb64};
use crate::lock::Mutex;
use crate::log;
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, LazyLock, RwLock};
use std::time::Duration;

#[cfg(not(target_family = "wasm"))]
mod events;
mod http;
mod later;
mod locator;
pub mod loopback;
mod store;
pub use crate::asked::STORE_METHODS;
pub(crate) use crate::asked::{mark_bytes, plain};
#[cfg(not(target_family = "wasm"))]
pub(crate) use events::open_feed;
pub(crate) use http::ask;
pub use http::{feed_event, Request};
pub use later::{Later, NotYet, Question};
pub use locator::Locator;
pub(crate) use store::answer_with;
pub use store::{answer_for_store, PeerStore};

pub const PROTOCOL: &str = "mindoodb/sync-v5";
pub const MAX_FRAME: usize = 32 << 20;
/// How long the other side may take for an answer.
const PATIENCE: Duration = Duration::from_secs(120);
/// How long a stream may stay open without a call.
const IDLE: Duration = Duration::from_secs(300);
/// A feed says that it is alive that often.
pub const HEARTBEAT: Duration = Duration::from_secs(20);

/// Carries frames in both directions. May be closed by another thread than the one that waits.
pub trait Stream: Send + Sync {
    fn send(&self, frame: &[u8]) -> Result<()>;
    /// None when the stream is closed, on whichever side. Without `patience` it waits forever.
    fn recv(&self, patience: Option<Duration>) -> Result<Option<Vec<u8>>>;
    fn close(&self);
    /// The id of the endpoint at the other end, which it has proved.
    fn peer(&self) -> Option<&str>;
}
pub trait Connection: Send + Sync {
    fn open(&self) -> Result<Arc<dyn Stream>>;
    fn close(&self);
}
pub trait Endpoint: Send + Sync {
    /// 64 hex digits, the public key.
    fn id(&self) -> &str;
    /// Tells others how to connect.
    fn ticket(&self) -> Result<String>;
    fn connect(&self, ticket: &str) -> Result<Arc<dyn Connection>>;
    /// The next stream somebody opens here. None when the endpoint is closed.
    fn accept(&self) -> Option<Arc<dyn Stream>>;
    /// Ids of endpoints that are in the same network right now, if this one looks for them.
    fn nearby(&self) -> Vec<String> {
        vec![]
    }
    fn close(&self);
}

/// The connection broke. Trying again later may help.
pub fn broken(why: impl Into<String>) -> anyhow::Error {
    std::io::Error::new(std::io::ErrorKind::ConnectionReset, why.into()).into()
}

/// What a call is about.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Scope {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub db_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub store_kind: Option<String>,
}

/// The other side says no.
#[derive(Clone, Debug, PartialEq)]
pub struct Refused {
    pub message: String,
    /// One of `KINDS`.
    pub kind: Option<String>,
    /// As over HTTP, if it is known.
    pub status: Option<u16>,
}
impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for Refused {}
const TOO_LARGE: &str = "PAYLOAD_TOO_LARGE";
const KINDS: [&str; 12] = [
    "INVALID_TOKEN",
    "USER_REVOKED",
    "INVALID_SIGNATURE",
    "CHALLENGE_EXPIRED",
    "NETWORK_ERROR",
    TOO_LARGE,
    "RATE_LIMITED",
    "SERVER_ERROR",
    "USER_NOT_FOUND",
    "ACCESS_DENIED",
    "CLOCK_SKEW",
    // Only between Rust programs.
    "MISSING_DEPENDENCY",
];

/// Bytes within a frame.
pub(crate) fn bytes(b: &[u8]) -> Value {
    json!({ "$bytes": b64(b) })
}

/// Base64 text or marked bytes.
pub(crate) fn read_bytes(v: &Value) -> Result<Vec<u8>> {
    unb64(v["$bytes"].as_str().or(v.as_str()).context("bytes are missing")?)
}

fn encode(v: &Value) -> Result<Vec<u8>> {
    let out = serde_json::to_vec(v)?;
    if out.len() > MAX_FRAME {
        bail!(Refused { message: format!("Iroh frame too large: {}", out.len()), kind: Some(TOO_LARGE.into()), status: Some(413) });
    }
    Ok(out)
}

/// One call on a stream, which stays open.
pub fn call_on(stream: &dyn Stream, method: &str, args: Value, scope: &Scope) -> Result<Value> {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    call_as(stream, id, method, args, scope)
}
fn call_as(stream: &dyn Stream, id: u64, method: &str, args: Value, scope: &Scope) -> Result<Value> {
    stream.send(&request(id, method, args, scope)?)?;
    read_answer(id, &stream.recv(Some(PATIENCE))?.ok_or_else(|| broken("Iroh stream closed"))?)
}
fn request(id: u64, method: &str, args: Value, scope: &Scope) -> Result<Vec<u8>> {
    encode(&json!({ "id": id, "method": method, "args": args, "ctx": scope }))
}
fn read_answer(id: u64, answer: &[u8]) -> Result<Value> {
    let mut answer: Value = serde_json::from_slice(answer).context("the answer is not JSON")?;
    if answer["id"] != id {
        return Err(broken(format!("Iroh response id mismatch: expected {id}, got {}", answer["id"])));
    }
    if answer["ok"] == true {
        return Ok(answer["result"].take());
    }
    bail!(Refused {
        message: answer["error"].as_str().unwrap_or("Iroh RPC failed").into(),
        kind: answer["errorType"].as_str().filter(|k| KINDS.contains(k)).map(String::from),
        status: answer["status"].as_u64().map(|s| s as u16),
    })
}

/// The connection to one peer, which all calls to it share. Connects when needed and again
/// after it broke.
pub struct Line {
    to: To,
    ticket: String,
    open: Mutex<Option<Arc<dyn Connection>>>,
}
enum To {
    Endpoint(Arc<dyn Endpoint>),
    /// Somebody else asks.
    Later(Later),
}
struct Closing(Arc<dyn Stream>);
impl Drop for Closing {
    fn drop(&mut self) {
        self.0.close();
    }
}
impl Line {
    pub fn new(endpoint: Arc<dyn Endpoint>, ticket: &str) -> Self {
        Self { to: To::Endpoint(endpoint), ticket: ticket.into(), open: Mutex::default() }
    }
    /// See `rpc::Later`.
    pub fn without_endpoint(address: &str) -> Self {
        Self { to: To::Later(Later::default()), ticket: address.into(), open: Mutex::default() }
    }
    pub fn later(&self) -> Option<&Later> {
        match &self.to {
            To::Later(l) => Some(l),
            To::Endpoint(_) => None,
        }
    }
    pub fn question(&self) -> Option<Question> {
        Some(Question { address: self.ticket.clone(), frame: self.later()?.question()? })
    }
    pub fn address(&self) -> &str {
        &self.ticket
    }
    pub fn stream(&self) -> Result<Arc<dyn Stream>> {
        let To::Endpoint(endpoint) = &self.to else { bail!(NotYet) };
        let mut open = self.open.lock().unwrap();
        if let Some(c) = &*open {
            if let Ok(s) = c.open() {
                return Ok(s);
            }
            *open = None;
        }
        let c = endpoint.connect(&self.ticket)?;
        let s = c.open()?;
        *open = Some(c);
        Ok(s)
    }
    pub fn call(&self, method: &str, args: Value, scope: &Scope) -> Result<Value> {
        if let To::Later(l) = &self.to {
            return l.ask(method, args, scope);
        }
        call_on(&*Closing(self.stream()?).0, method, args, scope)
    }
    /// Frames until one side ends it.
    pub fn listen(&self, method: &str, args: Value, scope: &Scope) -> Result<Arc<dyn Stream>> {
        let s = Closing(self.stream()?);
        call_on(&*s.0, method, args, scope)?;
        let stream = s.0.clone();
        std::mem::forget(s);
        Ok(stream)
    }
    pub fn close(&self) {
        // Whoever is connecting right now holds the lock, and gives up with the line.
        let open = self.open.try_lock().ok().and_then(|mut o| o.take());
        if let Some(c) = open {
            c.close();
        }
    }
}

static ENDPOINT: RwLock<Option<Arc<dyn Endpoint>>> = RwLock::new(None);
static LINES: LazyLock<Mutex<HashMap<String, Arc<Line>>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
/// Connects this program to addresses with `iroh:`. None ends that.
pub fn use_endpoint(endpoint: Option<Arc<dyn Endpoint>>) {
    *ENDPOINT.write().unwrap() = endpoint;
    LINES.lock().unwrap().drain().for_each(|(_, l)| l.close());
}
pub fn has_endpoint() -> bool {
    ENDPOINT.read().unwrap().is_some()
}
static LATER: AtomicBool = AtomicBool::new(cfg!(target_family = "wasm"));
/// From now on whoever syncs brings the answers itself, see `Later`. In a browser it is always so.
pub fn connect_later() {
    LATER.store(true, Ordering::Relaxed);
}
pub(crate) fn connects_later() -> bool {
    LATER.load(Ordering::Relaxed)
}
/// To a server at an address with `iroh:`.
pub(crate) fn line_to(server: &str) -> Result<Arc<Line>> {
    let to = Locator::parse(server)?;
    ensure!(!to.ticket.is_empty(), "{server}: url is an endpoint id only; store a full ticket to dial");
    let new = match ENDPOINT.read().unwrap().clone() {
        _ if connects_later() => Line::without_endpoint(&to.ticket),
        Some(e) => Line::new(e, &to.ticket),
        None => bail!("{server}: requires iroh.enabled and a ready Iroh endpoint"),
    };
    let mut lines = LINES.lock().unwrap();
    Ok(lines.entry(to.ticket.clone()).or_insert_with(|| Arc::new(new)).clone())
}

// ---- the side that answers

pub struct Call<'a> {
    pub method: &'a str,
    pub args: &'a [Value],
    pub scope: &'a Scope,
    /// Who is calling, by the key of the endpoint.
    pub peer: Option<&'a str>,
}
pub enum Reply {
    Value(Value),
    Feed(Feed),
}
/// What goes on sending. Ends when nobody holds the sender any more; `stop` is called when
/// nobody listens any more.
pub struct Feed {
    pub frames: Receiver<Value>,
    pub stop: Box<dyn Fn() + Send + Sync>,
}
pub type Handler = dyn Fn(&Call) -> Result<Reply> + Send + Sync;

#[derive(Deserialize)]
struct Asked {
    #[serde(default)]
    id: Value,
    #[serde(default)]
    method: String,
    #[serde(default)]
    args: Value,
    #[serde(default)]
    ctx: Option<Scope>,
}

/// Answers what comes in on a stream until it is closed.
pub fn serve(stream: &Arc<dyn Stream>, handler: &Handler, heartbeat: Duration) -> Result<()> {
    while let Some(frame) = stream.recv(Some(IDLE))? {
        let (answer, feed) = reply_to(&frame, stream.peer(), handler)?;
        drop(frame);
        stream.send(&answer)?;
        if let Some(f) = feed {
            return pass_on(stream, f, heartbeat);
        }
    }
    Ok(())
}
/// The frame that answers this one, and what follows it.
pub fn reply_to(frame: &[u8], peer: Option<&str>, handler: &dyn Fn(&Call) -> Result<Reply>) -> Result<(Vec<u8>, Option<Feed>)> {
    let q: Asked = serde_json::from_slice(frame).context("not a call")?;
    let scope = q.ctx.unwrap_or_default();
    let reply = match &q.args {
        Value::Null => Ok(&[][..]),
        Value::Array(a) => Ok(&a[..]),
        // Something that only looks like one could pass a check and still be used.
        _ => Err(anyhow::anyhow!("Iroh RPC {} needs its arguments as an array", q.method)),
    };
    let reply = reply.and_then(|args| handler(&Call { method: &q.method, args, scope: &scope, peer }));
    let answer = match reply {
        Ok(Reply::Feed(f)) => return Ok((encode(&json!({ "id": q.id, "ok": true, "result": { "subscribed": true } }))?, Some(f))),
        Ok(Reply::Value(v)) => encode(&json!({ "id": q.id, "ok": true, "result": v })),
        Err(e) => Err(e),
    };
    let answer = answer.or_else(|e| {
        let mut out = json!({ "id": q.id, "ok": false, "error": e.to_string() });
        if let Some(r) = e.downcast_ref::<Refused>() {
            out["errorType"] = json!(r.kind);
            out["status"] = json!(r.status);
            out.as_object_mut().expect("is one").retain(|_, v| !v.is_null());
        }
        encode(&out)
    })?;
    Ok((answer, None))
}
fn pass_on(stream: &Arc<dyn Stream>, f: Feed, heartbeat: Duration) -> Result<()> {
    let Feed { frames, stop } = f;
    std::thread::scope(|s| {
        // Nothing more is expected from there but the end.
        s.spawn(|| {
            while let Ok(Some(_)) = stream.recv(None) {}
            stop();
        });
        loop {
            let frame = match frames.recv_timeout(heartbeat) {
                Ok(v) => v,
                Err(RecvTimeoutError::Timeout) => json!({ "type": "heartbeat" }),
                Err(RecvTimeoutError::Disconnected) => break,
            };
            if encode(&frame).and_then(|f| stream.send(&f)).is_err() {
                break;
            }
        }
        stream.close();
    });
    Ok(())
}

pub type Authorize = dyn Fn(Option<&str>) -> bool + Send + Sync;
pub struct Listening {
    /// Whether the endpoint with this id may call at all.
    pub authorize: Option<Box<Authorize>>,
    /// Streams at a time. What is more is closed at once.
    pub at_once: usize,
    /// The same for one peer.
    pub per_peer: usize,
    pub heartbeat: Duration,
}
impl Default for Listening {
    fn default() -> Self {
        Self { authorize: None, at_once: 256, per_peer: 32, heartbeat: HEARTBEAT }
    }
}
/// Answers whoever connects, each stream in a thread of its own, until the endpoint is closed.
pub fn listen(endpoint: &dyn Endpoint, handler: Arc<Handler>, o: Listening) {
    /// Streams by peer.
    type Open = Arc<Mutex<HashMap<String, usize>>>;
    struct Place(Open, String);
    impl Drop for Place {
        fn drop(&mut self) {
            let mut open = self.0.lock().unwrap();
            if let Some(n) = open.get_mut(&self.1) {
                *n -= 1;
                if *n == 0 {
                    open.remove(&self.1);
                }
            }
        }
    }
    let open = Open::default();
    while let Some(stream) = endpoint.accept() {
        let peer = stream.peer().unwrap_or_default().to_string();
        let place = {
            let mut all = open.lock().unwrap();
            let total: usize = all.values().sum();
            let has_room = total < o.at_once && all.get(&peer).is_none_or(|n| *n < o.per_peer);
            has_room.then(|| {
                *all.entry(peer.clone()).or_default() += 1;
                Place(open.clone(), peer)
            })
        };
        let Some(place) = place.filter(|_| o.authorize.as_ref().is_none_or(|may| may(stream.peer()))) else {
            stream.close();
            continue;
        };
        let (handler, heartbeat) = (handler.clone(), o.heartbeat);
        let run = move || {
            let _place = place;
            let stream = Closing(stream);
            // That the other side went away is not worth a line.
            match serve(&stream.0, &*handler, heartbeat) {
                Err(e) if !crate::sync::is_network_error(&e) => log!(Warn, "a direct connection ended: {e:#}"),
                _ => {}
            }
        };
        if let Err(e) = std::thread::Builder::new().name("peer".into()).stack_size(1 << 20).spawn(run) {
            log!(Warn, "no thread for a direct connection: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Canned(Mutex<Vec<Value>>);
    impl Stream for Canned {
        fn send(&self, _: &[u8]) -> Result<()> {
            Ok(())
        }
        fn recv(&self, _: Option<Duration>) -> Result<Option<Vec<u8>>> {
            Ok(self.0.lock().unwrap().pop().map(|v| v.to_string().into_bytes()))
        }
        fn close(&self) {}
        fn peer(&self) -> Option<&str> {
            None
        }
    }

    // ts: IrohMultiStream › rpcCall throws on a mismatched response id
    #[test]
    fn an_answer_to_something_else() {
        let s = Canned(Mutex::new(vec![json!({ "id": 2, "ok": true, "result": "two" })]));
        let e = call_as(&s, 1, "echo", json!(["one"]), &Scope::default()).unwrap_err();
        assert_eq!(e.to_string(), "Iroh response id mismatch: expected 1, got 2");
        assert!(crate::sync::is_network_error(&e));
        assert!(crate::sync::is_network_error(&call_as(&s, 1, "echo", json!([]), &Scope::default()).unwrap_err()));
    }

    // ts: IrohNetworkTransport › ignores an error type the far side made up
    #[test]
    fn kinds_of_errors() {
        for (kind, want) in [("INVENTED_TYPE", None), ("ACCESS_DENIED", Some("ACCESS_DENIED"))] {
            let s = Canned(Mutex::new(vec![json!({ "id": 1, "ok": false, "error": "nope", "errorType": kind })]));
            let e = call_as(&s, 1, "x", json!([]), &Scope::default()).unwrap_err();
            let r = e.downcast_ref::<Refused>().unwrap();
            assert_eq!((r.message.as_str(), r.kind.as_deref()), ("nope", want));
        }
    }

    #[test]
    fn bytes_within_json() {
        let mut v = json!([{ "signature": bytes(&[1, 2]), "n": 1 }, bytes(&[])]);
        assert_eq!(read_bytes(&v[0]["signature"]).unwrap(), [1, 2]);
        plain(&mut v);
        assert_eq!(v, json!([{ "signature": "AQI=", "n": 1 }, ""]));
        mark_bytes(&mut v[0]);
        assert_eq!(v[0]["signature"], json!({ "$bytes": "AQI=" }));
        assert!(encode(&json!("x".repeat(MAX_FRAME))).unwrap_err().to_string().contains("too large"));
    }
}
