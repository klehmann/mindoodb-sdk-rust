//! Id formats (reference: `utils/idGeneration.ts`).
use crate::crypto::{hex, random, sha256_hex};
use crate::now_ms;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::OnceLock;

/// 24 hex chars: seconds (4 bytes), a value per process (5), a counter (3). Ids
/// of later seconds sort after earlier ones.
pub fn object_id() -> String {
    object_id_at((now_ms() / 1000) as u32)
}

pub fn object_id_at(seconds: u32) -> String {
    static PROCESS: OnceLock<([u8; 5], AtomicU32)> = OnceLock::new();
    let (process, counter) = PROCESS.get_or_init(|| (random(), AtomicU32::new(u32::from_be_bytes(random()))));
    let n = counter.fetch_add(1, Ordering::Relaxed).to_be_bytes();
    hex(&[&seconds.to_be_bytes()[..], process, &n[1..]].concat())
}

/// An object id, with `<prefix>_` in front when given.
pub fn doc_id(prefix: Option<&str>) -> String {
    match prefix {
        Some(p) if !p.is_empty() => format!("{p}_{}", object_id()),
        _ => object_id(),
    }
}

/// Whether an id is the prefix or starts with it and `_`. Everything has the empty one.
pub(crate) fn has_prefix(id: &str, prefix: &str) -> bool {
    let prefix = prefix.trim_end_matches('_');
    prefix.is_empty() || id.strip_prefix(prefix).is_some_and(|rest| rest.is_empty() || rest.starts_with('_'))
}

fn uuid(mut b: [u8; 16], version: u8) -> String {
    b[6] = (b[6] & 0x0f) | (version << 4);
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex(&b);
    format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])
}
/// Random UUID, for values that must not be guessable.
pub fn uuid_v4() -> String {
    uuid(random(), 4)
}
/// Time-ordered UUID; older attachments carry one as their id.
pub fn uuid_v7() -> String {
    let mut b = random::<16>();
    b[..6].copy_from_slice(&now_ms().to_be_bytes()[2..]);
    uuid(b, 7)
}

/// `<doc>_d_<deps fingerprint>_<automerge hash>`
pub fn doc_entry_id(doc_id: &str, hash: &str, deps: &[String]) -> String {
    let mut deps = deps.to_vec();
    deps.sort();
    let print = if deps.is_empty() { "0".into() } else { sha256_hex(deps.join(",").as_bytes())[..8].to_string() };
    format!("{doc_id}_d_{print}_{hash}")
}

/// `<doc>_a_<attachment>_<chunk>`
pub fn chunk_id(doc_id: &str, attachment_id: &str, chunk: &str) -> String {
    format!("{doc_id}_a_{attachment_id}_{chunk}")
}

#[derive(Debug, PartialEq)]
pub struct ChunkId<'a> {
    pub doc_id: &'a str,
    pub attachment_id: &'a str,
    pub chunk: &'a str,
}

pub fn parse_chunk_id(id: &str) -> Option<ChunkId<'_>> {
    // The last `_a_` followed by an attachment id and a chunk part.
    id.rmatch_indices("_a_").find_map(|(at, sep)| {
        let (attachment_id, chunk) = id[at + sep.len()..].split_once('_')?;
        (at > 0 && !attachment_id.is_empty() && !chunk.is_empty()).then_some(ChunkId { doc_id: &id[..at], attachment_id, chunk })
    })
}
