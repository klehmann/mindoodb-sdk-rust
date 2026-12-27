//! Points in the past (reference: `normalizeTimePoint` and its neighbours in
//! `compareAt.ts`).
use crate::query::fail;
use crate::{clock, value, EntryMeta};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Whose clock says when something was written.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TimeBasis {
    /// The one of the device that wrote it. It may be wrong, and what was written offline
    /// appears in the past once it arrives.
    #[default]
    Author,
    /// The one of the server that received it first. What no server has yet is not there.
    Trusted,
}
impl TimeBasis {
    pub fn from_json(v: &Value) -> Result<Self> {
        Self::deserialize(v).or_else(|_| fail(format!("Invalid timeBasis \"{}\": use \"author\" or \"trusted\".", plain(v))))
    }
}

/// What there was before a time, that moment excluded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Until {
    pub before: i64,
    pub basis: TimeBasis,
}
impl Until {
    pub(crate) fn has(&self, m: &EntryMeta) -> bool {
        match self.basis {
            TimeBasis::Author => m.created_at < self.before,
            TimeBasis::Trusted => m.trusted_time(clock::now()) < self.before,
        }
    }
}

/// Goes down to the last full one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Rounding {
    Minute,
    Hour,
    Day,
}
impl Rounding {
    pub fn from_json(v: &Value) -> Result<Self> {
        Self::deserialize(v).or_else(|_| fail(format!("Invalid roundTo \"{}\": use \"minute\", \"hour\" or \"day\".", plain(v))))
    }
    pub fn round(self, t: i64) -> i64 {
        let unit = match self {
            Self::Minute => 60_000,
            Self::Hour => 3_600_000,
            Self::Day => value::DAY,
        };
        t.div_euclid(unit) * unit
    }
}

/// When a query looks at a database.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AsOf {
    pub at: i64,
    /// None: that of the history index, or else that of the authors.
    pub basis: Option<TimeBasis>,
    /// So that "a week ago" is the same for a while.
    pub round_to: Option<Rounding>,
}
impl From<i64> for AsOf {
    fn from(at: i64) -> Self {
        Self { at, basis: None, round_to: None }
    }
}
impl AsOf {
    pub fn by(at: i64, basis: TimeBasis) -> Self {
        Self { basis: Some(basis), ..at.into() }
    }
    pub fn rounded(self, to: Rounding) -> Self {
        Self { round_to: Some(to), ..self }
    }
    pub(crate) fn time(&self) -> i64 {
        self.round_to.map_or(self.at, |r| r.round(self.at))
    }
}

fn plain(v: &Value) -> String {
    v.as_str().map_or_else(|| v.to_string(), String::from)
}
/// Milliseconds or an ISO date.
pub fn point(v: &Value, label: &str) -> Result<i64> {
    let ms = |f: f64| (f.is_finite() && f.abs() <= 8.64e15).then_some(f as i64);
    match v.as_f64().and_then(ms).or_else(|| value::parse_iso(v.as_str()?)) {
        Some(at) => Ok(at),
        None => fail(format!("Invalid {label}: {}", plain(v))),
    }
}
