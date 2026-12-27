//! What the history index keeps (reference: `history/types.ts`).
use crate::summary;
use crate::time::TimeBasis;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;

/// Of the setup document.
pub const SETUP_FIELD: &str = "historySetup";
const MAX_FIELDS: usize = 32;

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryConfig {
    pub enabled: bool,
    /// `address.city` for one inside of another, at most 32. None given: those that the
    /// summary includes by name.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
    pub time_basis: TimeBasis,
    /// Changes of one person that are not further apart are one version.
    #[serde(skip_serializing_if = "is_zero")]
    pub coalesce_seconds: f64,
    /// The changes of one run of an agent are one version.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub coalesce_agent_runs: bool,
    /// Versions that ended before are left out.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retention_days: Option<f64>,
    /// Only documents whose ids have one of these; none means all.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub id_prefixes: Vec<String>,
}
fn is_zero(n: &f64) -> bool {
    *n == 0.0
}
impl Default for HistoryConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            fields: vec![],
            time_basis: TimeBasis::Trusted,
            coalesce_seconds: 0.0,
            coalesce_agent_runs: false,
            retention_days: None,
            id_prefixes: vec![],
        }
    }
}
fn is_valid(field: &str) -> bool {
    crate::value::utf16_len(field) <= 200 && field.split('.').all(|s| !s.is_empty() && !s.starts_with('_'))
}
impl HistoryConfig {
    pub fn of(fields: &[&str], time_basis: TimeBasis) -> Self {
        Self { enabled: true, fields: fields.iter().map(|f| f.to_string()).collect(), time_basis, ..Self::default() }
    }
    /// What makes no sense is ignored. None for something else.
    pub fn from_json(v: &Value) -> Option<Self> {
        v.is_object().then_some(())?;
        let texts =
            |k: &str| -> Vec<String> { v[k].as_array().into_iter().flatten().filter_map(|s| s.as_str().map(String::from)).collect() };
        let number = |k: &str| v[k].as_f64().filter(|n| n.is_finite());
        let mut fields = texts("fields");
        fields.retain(|f| is_valid(f));
        Some(Self {
            enabled: v["enabled"] == true,
            fields: unique(fields),
            time_basis: TimeBasis::deserialize(&v["timeBasis"]).unwrap_or(TimeBasis::Trusted),
            coalesce_seconds: number("coalesceSeconds").filter(|n| *n >= 0.0).unwrap_or(0.0),
            coalesce_agent_runs: v["coalesceAgentRuns"] == true,
            retention_days: number("retentionDays").filter(|n| *n > 0.0),
            id_prefixes: texts("idPrefixes"),
        })
    }
    pub(super) fn resolve(&self, of_summary: impl FnOnce() -> Vec<String>) -> Resolved {
        let mut fields = if self.fields.is_empty() { of_summary() } else { self.fields.clone() };
        fields.retain(|f| is_valid(f));
        fields = unique(fields);
        fields.truncate(MAX_FIELDS);
        Resolved {
            enabled: self.enabled,
            fields,
            basis: self.time_basis,
            coalesce: (self.coalesce_seconds * 1000.0).round() as i64,
            agent_runs: self.coalesce_agent_runs,
            retention: self.retention_days.map(|d| (d * crate::value::DAY as f64).round() as i64),
            prefixes: summary::prefixes(&self.id_prefixes),
        }
    }
}
fn unique(mut all: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    all.retain(|f| seen.insert(f.clone()));
    all
}

/// Ready for use.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct Resolved {
    pub enabled: bool,
    pub fields: Vec<String>,
    pub basis: TimeBasis,
    /// Milliseconds.
    pub coalesce: i64,
    pub agent_runs: bool,
    pub retention: Option<i64>,
    pub prefixes: Vec<String>,
}
impl Resolved {
    pub fn wants(&self, id: &str) -> bool {
        id != summary::SETUP_DOC && (self.prefixes.is_empty() || self.prefixes.iter().any(|p| crate::ids::has_prefix(id, p)))
    }
    pub fn position(&self, field: &str) -> anyhow::Result<usize> {
        match self.fields.iter().position(|f| f == field) {
            Some(i) => Ok(i),
            None => crate::query::fail(format!("Field \"{field}\" is not tracked by the history index (historySetup.fields).")),
        }
    }
}
