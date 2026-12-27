//! The same requests as over HTTP, for clients that talk to a server directly and for the
//! server that answers them. Both sides use one table, so neither the client nor the
//! server's rules know which way a request came.
use super::{bytes, line_to, mark_bytes, plain, read_bytes, Call, Refused, Scope, Stream};
use crate::framing::{put_chunk, put_json, Reader, GET_FORMAT};
use crate::invitations::escape;
use crate::transport::{self, Answer};
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde_json::{json, Map, Value};
use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

/// Operations on a store of a server: name, parameters after the token, and the field that
/// holds the result over HTTP.
const STORE: [(&str, &[&str], &str); 18] = [
    ("getCapabilities", &[], "capabilities"),
    ("getAllIds", &[], "ids"),
    ("findNewEntries", &["haveIds"], "entries"),
    ("findNewEntriesForDoc", &["haveIds", "docId"], "entries"),
    ("findEntries", &["type", "creationDateFrom", "creationDateUntil"], "entries"),
    ("scanEntriesSince", &["cursor", "limit", "filters"], ""),
    ("getIdBloomSummary", &[], "summary"),
    ("getStoreHead", &[], "head"),
    ("getCompactionStatus", &[], "status"),
    ("planDocumentMaterialization", &["docId", "options"], "plan"),
    ("planDocumentMaterializationBatch", &["docIds", "options"], "plan"),
    ("planAttachmentReadByWalkingMetadata", &["lastChunkId", "attachmentSize", "options"], "plan"),
    ("getEntries", &["ids"], "entries"),
    ("getEntriesSessionWrapped", &["ids"], ""),
    ("getEntryMetadata", &["id"], "entry"),
    ("putEntries", &["entries"], ""),
    ("hasEntries", &["ids"], "ids"),
    ("resolveDependencies", &["startId", "options"], "ids"),
];
fn store_op(name: &str) -> Option<&'static (&'static str, &'static [&'static str], &'static str)> {
    STORE.iter().find(|(n, ..)| *n == name)
}

/// Marks the bytes in the entries of an answer.
fn mark(v: &mut Value) {
    match v {
        Value::Array(all) => all.iter_mut().for_each(mark_bytes),
        Value::Object(o) => {
            for name in ["entries", "receipts"] {
                o.get_mut(name).into_iter().filter_map(Value::as_array_mut).flatten().for_each(mark_bytes);
            }
            mark_bytes(v);
        }
        _ => {}
    }
}

// ---- for the server

/// A call as an HTTP request.
#[derive(Debug, PartialEq)]
pub struct Request {
    pub verb: &'static str,
    /// With the query.
    pub path: String,
    pub token: Option<String>,
    pub body: Value,
    /// The answer is a stream of events.
    pub is_feed: bool,
    method: String,
}
fn text(v: Option<&Value>) -> &str {
    v.and_then(Value::as_str).unwrap_or_default()
}
impl Request {
    /// What cannot be asked for this way is an error, among it most of the administration.
    pub fn of(call: &Call) -> Result<Self> {
        let arg = |i: usize| {
            let mut v = call.args.get(i).cloned().unwrap_or_default();
            plain(&mut v);
            v
        };
        let own = |s: &Option<String>| s.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(String::from);
        let tenant = || own(&call.scope.tenant_id).map(|t| t.to_lowercase()).context("Iroh RPC requires ctx.tenantId");
        let new = |verb, path: String, token: bool, body| {
            let token = token.then(|| text(call.args.first()).to_string());
            Ok(Self { verb, path, token, body, is_feed: false, method: call.method.into() })
        };
        let get = |path, token| new("GET", path, token, Value::Null);
        let post = |path, token, body| new("POST", path, token, body);
        let login = |path: String| post(path, false, json!({ "challenge": arg(0), "signature": arg(1) }));
        match call.method {
            "getServerInfo" => get("/.well-known/mindoodb-server-info".into(), false),
            "getTenantPublicInfosFingerprints" => {
                get(format!("/.well-known/mindoodb-tenants/{}/publicinfos-fingerprints", escape(text(call.args.first()).trim())), false)
            }
            "requestChallenge" => {
                let body = json!({ "username": arg(0), "signingPublicKey": arg(1)["signingPublicKey"] });
                post(format!("/{}/auth/challenge", escape(&tenant()?)), false, body)
            }
            "authenticate" => {
                let mut r = login(format!("/{}/auth/authenticate", escape(&tenant()?)))?;
                // What only guests send; not in TypeScript.
                if let (Value::Object(more), Some(body)) = (arg(2), r.body.as_object_mut()) {
                    more.into_iter().for_each(|(k, v)| _ = body.entry(k).or_insert(v));
                }
                Ok(r)
            }
            "peer.challenge" => post("/system/peer/challenge".into(), false, json!({ "publicsignkey": arg(0) })),
            "peer.authenticate" => login("/system/peer/authenticate".into()),
            "peer.tenantBloom" => post("/system/peer/tenant-bloom".into(), true, json!({ "bloom": arg(1) })),
            "peer.listDatabases" => get(format!("/system/peer/databases?tenantId={}", escape(text(call.args.get(1)).trim())), true),
            "peer.subscribeEvents" => Ok(Self { is_feed: true, ..get("/system/peer/events".into(), true)? }),
            "peer.sync" => post("/system/peer/sync".into(), true, Some(arg(1)).filter(Value::is_object).unwrap_or_else(|| json!({}))),
            "system.requestChallenge" => {
                post("/system/auth/challenge".into(), false, json!({ "username": arg(0), "publicsignkey": arg(1) }))
            }
            "system.authenticate" => login("/system/auth/authenticate".into()),
            "system.registerTenant" => {
                let id = text(call.args.get(1)).trim().to_lowercase();
                post(format!("/system/tenants/{}", escape(&id)), true, arg(2))
            }
            name => {
                let is_feed = name == "subscribeToChanges";
                ensure!(is_feed || store_op(name).is_some(), "Unknown Iroh RPC method {name}");
                let kind = if call.scope.store_kind.as_deref() == Some("attachments") { "attachments" } else { "docs" };
                let (tenant, db) = (tenant()?, own(&call.scope.db_id).context("Iroh RPC requires ctx.dbId")?);
                let at = format!("/{}/sync/{kind}", escape(&tenant));
                let Some((_, params, _)) = store_op(name) else {
                    return Ok(Self { is_feed, ..get(format!("{at}/events?dbId={}", escape(&db)), true)? });
                };
                match name {
                    "getCapabilities" => return get(format!("{at}/capabilities?dbId={}", escape(&db)), true),
                    "getAllIds" => return get(format!("{at}/getAllIds?dbId={}", escape(&db)), true),
                    _ => {}
                }
                let mut body = Map::from_iter([("tenantId".into(), json!(tenant)), ("dbId".into(), json!(db))]);
                body.extend(params.iter().enumerate().map(|(i, p)| (p.to_string(), arg(i + 1))));
                let op = if name == "getEntriesSessionWrapped" {
                    body.insert("sessionKeyWrap".into(), json!(true));
                    "getEntries"
                } else {
                    name
                };
                post(format!("{at}/{op}"), true, body.into())
            }
        }
    }
    /// The result of the call, from the answer over HTTP.
    pub fn result(&self, status: u16, body: &[u8]) -> Result<Value> {
        let mut v: Value = serde_json::from_slice(body).unwrap_or_default();
        let is_login = self.method == "authenticate" && v["success"].is_boolean();
        if !(200..300).contains(&status) && !is_login {
            let message = v["error"].as_str().map_or_else(|| format!("HTTP {status}"), String::from);
            let kind = v["type"].as_str().or(match status {
                413 => Some("PAYLOAD_TOO_LARGE"),
                429 => Some("RATE_LIMITED"),
                500.. => Some("SERVER_ERROR"),
                _ => None,
            });
            bail!(Refused { message, kind: kind.map(String::from), status: Some(status) });
        }
        match self.method.as_str() {
            "requestChallenge" => return Ok(v["challenge"].take()),
            "getServerInfo" => v["supportsSystemAdmin"] = json!(true),
            name => {
                if let Some((_, _, field)) = store_op(name) {
                    if !field.is_empty() {
                        v = v[*field].take();
                    }
                    mark(&mut v);
                }
                if name == "getCapabilities" {
                    // There is no such thing here.
                    for no in ["supportsLiveChannel", "supportsBinaryEntries", "supportsPayloadOnlyEntries"] {
                        v[no] = json!(false);
                    }
                }
            }
        }
        Ok(v)
    }
}
/// What a server-sent event says that belongs into a feed.
pub fn feed_event(event: &str) -> Option<Value> {
    let mut lines = event.lines();
    lines.next().filter(|l| *l == "event: change")?;
    serde_json::from_str(lines.next()?.strip_prefix("data: ")?).ok()
}

// ---- for the client

struct Target<'a> {
    server: &'a str,
    parts: Vec<String>,
    query: Vec<(&'a str, String)>,
}
fn unescape(s: &str) -> String {
    let (b, mut out, mut i) = (s.as_bytes(), vec![], 0);
    while i < b.len() {
        let hex = (b[i] == b'%').then(|| s.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(h, 16).ok())).flatten();
        out.push(hex.unwrap_or(b[i]));
        i += if hex.is_some() { 3 } else { 1 };
    }
    String::from_utf8_lossy(&out).into_owned()
}
fn target(url: &str) -> Target<'_> {
    let (all, query) = url.split_once('?').unwrap_or((url, ""));
    let (server, path) = all.split_once('/').unwrap_or((all, ""));
    let query = query.split('&').filter_map(|p| p.split_once('=')).map(|(k, v)| (k, unescape(v))).collect();
    Target { server, parts: path.split('/').map(unescape).collect(), query }
}
fn token_of(auth: Option<&str>) -> Value {
    auth.and_then(|a| a.strip_prefix("Bearer ")).unwrap_or_default().into()
}
fn answer(status: u16, body: &Value) -> Answer {
    Answer { status, body: body.to_string().into_bytes(), retry_after: None }
}
fn refused(e: anyhow::Error) -> Result<Answer> {
    let r = e.downcast::<Refused>()?;
    let says = |s: &str| r.message.contains(s);
    let status = r.status.unwrap_or(match r.kind.as_deref() {
        Some("INVALID_TOKEN") => 401,
        Some("USER_NOT_FOUND") => 404,
        Some("PAYLOAD_TOO_LARGE") => 413,
        Some("RATE_LIMITED") => 429,
        Some("SERVER_ERROR") => 500,
        Some("NETWORK_ERROR") | None => match () {
            // TypeScript gives these no kind.
            _ if says("nvalid or expired") => 401,
            _ if says("Too many") => 429,
            _ => 400,
        },
        Some(_) => 403,
    });
    Ok(answer(status, &json!({ "error": r.message, "type": r.kind.filter(|k| k != "NETWORK_ERROR") })))
}

/// Makes a request to an address with `iroh:`.
pub(crate) fn ask(verb: &str, url: &str, auth: Option<&str>, body: &[u8]) -> Result<Answer> {
    let to = target(url);
    let line = line_to(to.server)?;
    let parts: Vec<&str> = to.parts.iter().map(String::as_str).collect();
    let query = |name: &str| to.query.iter().find(|(k, _)| *k == name).map(|(_, v)| v.clone());
    let token = || token_of(auth);
    let of_tenant = |t: &str| Scope { tenant_id: Some(t.into()), ..Default::default() };
    let none = Scope::default;
    let signature = |b: &Value| Ok::<_, anyhow::Error>(bytes(&read_bytes(&b["signature"])?));

    if let ("POST", [tenant, "sync", kind, op @ ("getEntriesBinary" | "putEntriesBinary")]) = (verb, &parts[..]) {
        let scope = |db: &Value| Scope { db_id: db.as_str().map(String::from), store_kind: Some(kind.to_string()), ..of_tenant(tenant) };
        let done = if *op == "getEntriesBinary" {
            let b: Value = serde_json::from_slice(body)?;
            let found = line.call("getEntriesSessionWrapped", json!([token(), b["ids"]]), &scope(&b["dbId"]));
            found.and_then(|v| pack(v, b["payloadOnly"] == true))
        } else {
            let (db, entries) = unpack(body)?;
            line.call("putEntries", json!([token(), entries]), &scope(&db)).map(|mut v| {
                plain(&mut v);
                v.to_string().into_bytes()
            })
        };
        return done.map(|body| Answer { status: 200, body, retry_after: None }).or_else(refused);
    }

    let mut b: Value = if body.is_empty() { json!({}) } else { serde_json::from_slice(body)? };
    let mut field = "";
    let (method, args, scope) = match (verb, &parts[..]) {
        ("GET", [".well-known", "mindoodb-server-info"]) => ("getServerInfo", json!([]), none()),
        ("GET", [".well-known", "mindoodb-tenants", tenant, "publicinfos-fingerprints"]) => {
            ("getTenantPublicInfosFingerprints", json!([tenant]), none())
        }
        ("POST", ["system", "peer", "challenge"]) => ("peer.challenge", json!([b["publicsignkey"]]), none()),
        ("POST", ["system", "peer", "authenticate"]) => ("peer.authenticate", json!([b["challenge"], signature(&b)?]), none()),
        ("POST", ["system", "peer", "tenant-bloom"]) => ("peer.tenantBloom", json!([token(), b["bloom"]]), none()),
        ("GET", ["system", "peer", "databases"]) => ("peer.listDatabases", json!([token(), query("tenantId")]), none()),
        ("POST", ["system", "peer", "sync"]) => {
            b.as_object_mut().into_iter().for_each(|o| o.retain(|_, v| !v.is_null()));
            ("peer.sync", json!([token(), b]), none())
        }
        ("POST", ["system", "auth", "challenge"]) => ("system.requestChallenge", json!([b["username"], b["publicsignkey"]]), none()),
        ("POST", ["system", "auth", "authenticate"]) => ("system.authenticate", json!([b["challenge"], signature(&b)?]), none()),
        ("POST", ["system", "tenants", id]) => ("system.registerTenant", json!([token(), id, b]), none()),
        ("POST", [tenant, "auth", "challenge"]) => {
            field = "challenge";
            let mut key = json!({});
            if b["signingPublicKey"].is_string() {
                key["signingPublicKey"] = b["signingPublicKey"].take();
            }
            ("requestChallenge", json!([b["username"], key]), of_tenant(tenant))
        }
        ("POST", [tenant, "auth", "authenticate"]) => {
            let mut args = vec![b["challenge"].take(), signature(&b)?];
            let more: Map<String, Value> = b.as_object_mut().map(std::mem::take).unwrap_or_default();
            let more: Map<String, Value> = more.into_iter().filter(|(k, _)| k != "challenge" && k != "signature").collect();
            args.extend((!more.is_empty()).then(|| more.into()));
            ("authenticate", args.into(), of_tenant(tenant))
        }
        (_, [tenant, "sync", kind, op]) => {
            let name = if *op == "capabilities" { "getCapabilities" } else { op };
            let Some((name, params, result)) = store_op(name) else {
                return Ok(answer(404, &json!({ "error": format!("{op} is not available over a direct connection") })));
            };
            field = result;
            let db = b["dbId"].as_str().map(String::from).or_else(|| query("dbId"));
            let args: Vec<Value> = std::iter::once(token()).chain(params.iter().map(|p| b[*p].take())).collect();
            (*name, args.into(), Scope { db_id: db, store_kind: Some(kind.to_string()), ..of_tenant(tenant) })
        }
        _ => {
            let what = parts.join("/");
            return Ok(answer(404, &json!({ "error": format!("{what} is not available over a direct connection") })));
        }
    };
    let mut v = match line.call(method, args, &scope) {
        Ok(v) => v,
        Err(e) => return refused(e),
    };
    plain(&mut v);
    let status = if method == "authenticate" && v["success"] == false { 401 } else { 200 };
    Ok(answer(status, &if field.is_empty() { v } else { json!({ field: v }) }))
}

/// Entries of an answer as they are over HTTP.
fn pack(mut v: Value, payload_only: bool) -> Result<Vec<u8>> {
    let mut out = vec![];
    let key = json!(crate::crypto::b64(&read_bytes(&v["wrappedSessionKey"])?));
    put_json(&mut out, &json!({ "format": GET_FORMAT, "wrappedSessionKey": key, "payloadOnly": payload_only }))?;
    for mut e in v["entries"].as_array_mut().map(std::mem::take).unwrap_or_default() {
        let data = read_bytes(&e["sessionEncryptedPayload"])?;
        e.as_object_mut().context("an entry is invalid")?.remove("sessionEncryptedPayload");
        plain(&mut e);
        put_json(&mut out, &if payload_only { json!({ "id": e["id"], "iv": e["iv"] }) } else { e })?;
        put_chunk(&mut out, &data);
    }
    Ok(out)
}
/// The database and the entries.
fn unpack(body: &[u8]) -> Result<(Value, Vec<Value>)> {
    let mut r = Reader(body);
    let mut head: Value = serde_json::from_slice(r.require()?)?;
    let mut entries = vec![];
    while let Some(meta) = r.next_chunk()? {
        let mut e: Value = serde_json::from_slice(meta)?;
        mark_bytes(&mut e);
        e["encryptedData"] = bytes(r.require()?);
        entries.push(e);
    }
    Ok((head["dbId"].take(), entries))
}

/// The events of a server.
pub(crate) fn open_feed(url: &str, query: &[(&str, String)], auth: &str) -> Result<transport::Stream> {
    let to = target(url);
    let parts: Vec<&str> = to.parts.iter().map(String::as_str).collect();
    let (method, scope) = match parts[..] {
        ["system", "peer", "events"] => ("peer.subscribeEvents", Scope::default()),
        [tenant, "sync", kind, "events"] => {
            let db = query.iter().find(|(k, _)| *k == "dbId").map(|(_, v)| v.clone());
            ("subscribeToChanges", Scope { tenant_id: Some(tenant.into()), db_id: db, store_kind: Some(kind.into()) })
        }
        _ => return Err(anyhow!("{url} has no events")),
    };
    match line_to(to.server)?.listen(method, json!([token_of(Some(auth))]), &scope) {
        Ok(s) => {
            let now = b"event: hello\ndata: {}\n\n".to_vec();
            Ok(transport::Stream { status: 200, is_events: true, body: Box::new(Events { stream: s, now, at: 0 }) })
        }
        Err(e) => {
            let a = refused(e)?;
            Ok(transport::Stream { status: a.status, is_events: false, body: Box::new(std::io::Cursor::new(a.body)) })
        }
    }
}
/// Frames as server-sent events.
struct Events {
    stream: Arc<dyn Stream>,
    now: Vec<u8>,
    at: usize,
}
impl Read for Events {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.at == self.now.len() {
            let frame = self.stream.recv(Some(Duration::from_secs(90))).map_err(std::io::Error::other)?;
            let Some(frame) = frame else { return Ok(0) };
            let v: Value = serde_json::from_slice(&frame).unwrap_or_default();
            let is_change = v["dbId"].is_string() && v["storeKind"].is_string();
            self.now = if is_change { format!("event: change\ndata: {v}\n\n") } else { ":\n\n".into() }.into_bytes();
            self.at = 0;
        }
        let n = buf.len().min(self.now.len() - self.at);
        buf[..n].copy_from_slice(&self.now[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}
impl Drop for Events {
    fn drop(&mut self) {
        self.stream.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(method: &str, args: Value, scope: &Scope) -> Result<Request> {
        Request::of(&Call { method, args: args.as_array().unwrap(), scope, peer: None })
    }

    #[test]
    fn calls_as_requests() {
        let s = Scope { tenant_id: Some(" Acme ".into()), db_id: Some("my db".into()), store_kind: Some("attachments".into()) };
        let r = request("findNewEntriesForDoc", json!(["tok", ["a"], "d1"]), &s).unwrap();
        assert_eq!((r.verb, r.path.as_str(), r.token.as_deref()), ("POST", "/acme/sync/attachments/findNewEntriesForDoc", Some("tok")));
        assert_eq!(r.body, json!({ "tenantId": "acme", "dbId": "my db", "haveIds": ["a"], "docId": "d1" }));
        assert_eq!(request("getAllIds", json!(["t"]), &s).unwrap().path, "/acme/sync/attachments/getAllIds?dbId=my%20db");
        // Nobody gets out of the path.
        let odd = Scope { tenant_id: Some("../system".into()), ..s.clone() };
        assert!(request("getStoreHead", json!(["t"]), &odd).unwrap().path.starts_with("/..%2Fsystem/sync/"));
        assert!(request("system.registerTenant", json!(["t", "a/../../config", {}]), &s).unwrap().path.starts_with("/system/tenants/a%2F"));
        for (method, scope, want) in [
            ("notAStoreMethod", &s, "Unknown Iroh RPC method notAStoreMethod"),
            ("getStoreHead", &Scope::default(), "Iroh RPC requires ctx.tenantId"),
            ("getStoreHead", &Scope { db_id: None, ..s.clone() }, "Iroh RPC requires ctx.dbId"),
        ] {
            assert_eq!(request(method, json!(["t"]), scope).unwrap_err().to_string(), want);
        }
    }

    #[test]
    fn answers_as_results() {
        let s = Scope { tenant_id: Some("t".into()), db_id: Some("d".into()), store_kind: None };
        let r = request("getEntryMetadata", json!(["t", "e1"]), &s).unwrap();
        let v = r.result(200, br#"{"entry":{"id":"e1","signature":"AQI="}}"#).unwrap();
        assert_eq!(v, json!({ "id": "e1", "signature": { "$bytes": "AQI=" } }));
        let e = r.result(403, br#"{"error":"no","type":"ACCESS_DENIED"}"#).unwrap_err().downcast::<Refused>().unwrap();
        assert_eq!((e.kind.as_deref(), e.status), (Some("ACCESS_DENIED"), Some(403)));
        assert_eq!(refused(e.into()).unwrap().status, 403);
        let e = Refused { message: "Invalid or expired peer token".into(), kind: None, status: None };
        assert_eq!(refused(e.into()).unwrap().status, 401);
        assert_eq!(feed_event("event: change\ndata: {\"dbId\":\"x\"}"), Some(json!({ "dbId": "x" })));
        assert_eq!((feed_event(": heartbeat 1"), feed_event("event: live\ndata: {}")), (None, None));
    }
}
