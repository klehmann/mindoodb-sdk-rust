//! The feed of a server at an address with `iroh:`, as over HTTP.
use super::http::{refused, target, token_of};
use super::{line_to, Scope, Stream};
use crate::transport;
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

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
