//! Checks at the moment entries arrive (reference: `accesscontrol/receiptValidation.ts`):
//! the witness receipt with its time, and whether a sync may start at all.
use crate::EntryMeta;
use std::collections::HashMap;

/// The only kind of receipt so far; entries stamped before the field existed have none.
pub const SCHEME: &str = "ed25519-witness";
pub const CLOCK_SKEW_TOLERANCE_MS: i64 = 5 * 60 * 1000;
/// A receipt older than this is accepted but flagged.
pub const IMPLAUSIBLE_PAST_MS: i64 = 365 * 24 * 60 * 60 * 1000;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ClockSkew {
    pub ok: bool,
    pub skew_ms: i64,
}

pub fn check_clock_skew(local_ms: i64, server_ms: i64, tolerance_ms: i64) -> ClockSkew {
    let skew_ms = local_ms.saturating_sub(server_ms).saturating_abs();
    ClockSkew { ok: skew_ms <= tolerance_ms, skew_ms }
}

/// What a server reports in `/capabilities`.
#[derive(Clone, Copy, Default)]
pub struct Capabilities {
    pub server_time: Option<i64>,
    pub access_control_v1: bool,
}

#[derive(Debug)]
pub struct Negotiation {
    /// Why the sync must not start.
    pub refused: Option<String>,
    pub clock_skew: Option<ClockSkew>,
    pub access_control: bool,
}

pub fn negotiate_sync(local_ms: i64, server: Capabilities, strict: bool) -> Negotiation {
    let clock_skew = server.server_time.map(|t| check_clock_skew(local_ms, t, CLOCK_SKEW_TOLERANCE_MS));
    let refused = match clock_skew {
        Some(s) if !s.ok => Some(format!("clock skew {}ms exceeds tolerance {CLOCK_SKEW_TOLERANCE_MS}ms", s.skew_ms)),
        _ if strict && !server.access_control_v1 => Some("strict mode: server does not support access control v1".into()),
        _ => None,
    };
    Negotiation { refused, clock_skew, access_control: server.access_control_v1 }
}

#[derive(Debug, PartialEq)]
pub enum Receipt {
    /// No receipt field at all: a local entry.
    Absent,
    Valid {
        implausible_past: bool,
    },
    Invalid(String),
}

/// Keep one per store: a witness must not go back in time.
#[derive(Default)]
pub struct ReceiptValidator {
    last_seen: HashMap<String, i64>,
}

impl ReceiptValidator {
    /// `trusted` decides whether a witness key counts.
    pub fn validate(&mut self, m: &EntryMeta, db_id: &str, trusted: impl Fn(&str) -> bool, now: i64) -> Receipt {
        let invalid = |why: &str| Receipt::Invalid(why.into());
        let (at, by) = match (m.received_at, &m.received_by_public_key, &m.received_date_signature) {
            (None, None, None) => return Receipt::Absent,
            (Some(at), Some(by), Some(_)) => (at, by),
            // TypeScript up to 0.5.2 treats this as absent, see "Trust" in crates/core/README.md.
            _ => return invalid("incomplete witness receipt"),
        };
        if let Some(other) = m.receipt_scheme().filter(|s| *s != SCHEME) {
            return Receipt::Invalid(format!("unsupported receipt scheme: {other}"));
        }
        if !trusted(by) {
            return invalid("receipt from an untrusted witness key");
        }
        if !m.verify_witness(db_id) {
            return invalid("invalid witness signature");
        }
        if let Some(last) = self.last_seen.get(by).filter(|last| at < **last) {
            return Receipt::Invalid(format!("non-monotonic receivedAt ({at} < last-seen {last}) from witness"));
        }
        if at > now.saturating_add(CLOCK_SKEW_TOLERANCE_MS) {
            return invalid("receivedAt is implausibly in the future");
        }
        self.last_seen.insert(by.clone(), at);
        Receipt::Valid { implausible_past: at < now.saturating_sub(IMPLAUSIBLE_PAST_MS) }
    }
}
