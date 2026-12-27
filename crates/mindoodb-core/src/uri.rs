//! `mdb://<kind>/<JSON as base64url>`: requests and answers that people send each other
//! by mail, chat or QR code. The JSON has its version in `v`.
use crate::crypto::{b64, unb64};
use anyhow::{anyhow, bail, ensure, Result};
use serde_json::Value;

const SCHEME: &str = "mdb://";
const KINDS: [&str; 8] = [
    "join-request",
    "join-response",
    "key-distribution",
    "app-distribution",
    "sync-setup-policy",
    "doc-history-purge",
    "admin-request",
    "admin-response",
];

#[derive(Clone, Debug, PartialEq)]
pub struct Link {
    pub kind: String,
    pub version: u64,
    pub content: Value,
}

fn known(kind: &str) -> Result<()> {
    ensure!(KINDS.contains(&kind), "Invalid MindooDB URI type: \"{kind}\". Valid types: {}", KINDS.join(", "));
    Ok(())
}
fn version(v: &Value) -> Option<u64> {
    v["v"].as_f64().filter(|n| n.fract() == 0.0 && *n >= 1.0).map(|n| n as u64)
}

pub fn encode(kind: &str, content: &Value) -> Result<String> {
    known(kind)?;
    ensure!(version(content).is_some(), "MindooDB URI payload must contain a \"v\" field with a positive integer version number");
    let text = b64(content.to_string().as_bytes()).replace('+', "-").replace('/', "_");
    Ok(format!("{SCHEME}{kind}/{}", text.trim_end_matches('=')))
}

pub fn decode(uri: &str) -> Result<Link> {
    let Some(rest) = uri.strip_prefix(SCHEME) else { bail!("Invalid MindooDB URI: must start with \"{SCHEME}\"") };
    let (kind, data) = rest.split_once('/').ok_or_else(|| anyhow!("Invalid MindooDB URI: missing type/payload separator \"/\""))?;
    known(kind)?;
    ensure!(!data.is_empty(), "Invalid MindooDB URI: empty payload");
    let mut data = data.trim_end_matches('=').replace('-', "+").replace('_', "/");
    data.push_str(&"===="[..(4 - data.len() % 4) % 4]);
    let json = unb64(&data).map_err(|_| anyhow!("Invalid MindooDB URI: payload is not valid base64url"))?;
    let content: Value = serde_json::from_slice(&json).map_err(|_| anyhow!("Invalid MindooDB URI: payload is not valid JSON"))?;
    ensure!(content.is_object(), "Invalid MindooDB URI: payload must be a JSON object");
    let no_version = || anyhow!("Invalid MindooDB URI: payload must contain a \"v\" field with a positive integer version number");
    Ok(Link { kind: kind.into(), version: version(&content).ok_or_else(no_version)?, content })
}
/// The same if only one kind makes sense.
pub fn decode_as(kind: &str, uri: &str) -> Result<Link> {
    let link = decode(uri)?;
    ensure!(link.kind == kind, "Invalid URI type: expected \"{kind}\", got \"{}\"", link.kind);
    Ok(link)
}
pub fn is_uri(text: &str) -> bool {
    decode(text).is_ok()
}

/// A document key that someone without administrator rights prepared for handing out.
pub fn decode_key_distribution(uri: &str) -> Result<Value> {
    let v = decode_as("key-distribution", uri)?.content;
    ensure!(v["keyId"].as_str().is_some_and(|k| !k.is_empty()), "Invalid key-distribution request: missing keyId");
    let lists = ["keyVersions", "pushto", "pullfrom"].iter().all(|k| v[k].is_array());
    ensure!(lists, "Invalid key-distribution request: missing keyVersions/pushto/pullfrom");
    Ok(v)
}
