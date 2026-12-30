//! Who wrote what, and what fields had when: of a whole database, and not only of one document.
use crate::{Database, Filter, Object, Result, Timestamp, Value};
use serde::{Deserialize, Serialize};
use serde_json::json;

/// Acts for the person at this device, see [`Database::as_agent`]. Short labels, never prompts or contents.
///
/// ```
/// # use mindoodb::Agent;
/// Agent { model: Some("large-1".into()), run_id: Some("7f3a".into()), ..Agent::new("mcp") };
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Agent {
    /// Its way in, such as `mcp`, or the name of your program.
    pub via: String,
    /// The app whose tool it used.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// The same for all changes of one request, for [`Database::agent_runs`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    /// The person agreed to this step before.
    pub confirmed: bool,
}
impl Agent {
    pub fn new(via: &str) -> Self {
        Self { via: via.into(), ..Default::default() }
    }
}

/// What the history index of a database knows, see [`Database::set_history_setup`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct HistorySetup {
    /// At most 32, such as `state` or `address.city`.
    pub fields: Vec<String>,
    /// Only what a server has received counts, at the time when it did. Otherwise it is what the devices said when they
    /// wrote.
    pub confirmed: bool,
    /// Changes of one person that are not further apart are one.
    pub coalesce_seconds: f64,
    /// The changes of one run of an agent are one.
    pub coalesce_agent_runs: bool,
    /// What ended before is left out.
    pub retention_days: Option<f64>,
    /// Only documents whose ids start so, see [`Creating::id_prefix`](crate::Creating::id_prefix). None means all.
    pub id_prefixes: Vec<String>,
}
impl HistorySetup {
    pub fn of(fields: &[&str]) -> Self {
        Self { fields: fields.iter().map(|f| f.to_string()).collect(), ..Default::default() }
    }
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", default)]
#[derive(Default)]
struct RawSetup {
    fields: Vec<String>,
    time_basis: String,
    coalesce_seconds: f64,
    coalesce_agent_runs: bool,
    retention_days: Option<f64>,
    id_prefixes: Vec<String>,
}

/// Whether the index knows the whole time that was asked for: not if it began later, see
/// [`HistorySetup::retention_days`], or if a server has not received all yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HistoryCoverage {
    Full,
    Partial,
    Building,
}

/// When a value has to have been there.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum HistoryTime {
    #[default]
    All,
    /// Right before.
    AsOf(Timestamp),
    /// At some time from the first on, before the second.
    FromTo(Timestamp, Timestamp),
    /// The same with the second.
    Between(Timestamp, Timestamp),
    /// From beginning to end.
    ContainedIn(Timestamp, Timestamp),
}
impl HistoryTime {
    fn json(self) -> Value {
        match self {
            Self::All => json!({ "all": true }),
            Self::AsOf(t) => json!({ "asOf": t.0 }),
            Self::FromTo(a, b) => json!({ "fromTo": [a.0, b.0] }),
            Self::Between(a, b) => json!({ "between": [a.0, b.0] }),
            Self::ContainedIn(a, b) => json!({ "containedIn": [a.0, b.0] }),
        }
    }
}
/// For [`Database::query_history`].
#[derive(Clone, Debug, Default)]
pub struct HistoryQuery {
    pub time: HistoryTime,
    /// None: all of the setup.
    pub fields: Option<Vec<String>>,
    /// About the document when the value was set. Knows only the fields of the setup.
    pub filter: Option<Filter>,
    pub doc_id: Option<String>,
    pub id_prefix: Option<String>,
    /// Only what an agent set, or only the rest.
    pub by_agent: Option<bool>,
    pub newest_first: bool,
    pub limit: Option<usize>,
    pub offset: usize,
}
/// A value of a field, and how long it was there.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryRow {
    pub doc_id: String,
    pub field: String,
    pub value: Value,
    pub valid_from: Timestamp,
    /// None: it is still there.
    pub valid_to: Option<Timestamp>,
    /// Who set it. Empty if the device is not known here.
    pub by: String,
    /// The key that the device signs with.
    pub author: String,
    pub agent: Option<Agent>,
}
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct HistoryRows {
    pub rows: Vec<HistoryRow>,
    /// On all pages.
    pub total: usize,
    pub coverage: HistoryCoverage,
}

/// A time, and which documents: from the first moment on, before the second.
#[derive(Clone, Debug)]
pub struct HistoryRange {
    pub from: Timestamp,
    pub to: Timestamp,
    /// About the document at that time. Knows only the fields of the setup.
    pub filter: Option<Filter>,
    pub id_prefix: Option<String>,
}
impl HistoryRange {
    pub fn new(from: impl Into<Timestamp>, to: impl Into<Timestamp>) -> Self {
        Self { from: from.into(), to: to.into(), filter: None, id_prefix: None }
    }
    fn json(&self) -> Object {
        let filter = self.filter.as_ref().map(|f| &f.0);
        let all = json!({ "range": [self.from.0, self.to.0], "filter": filter, "idPrefix": self.id_prefix });
        all.as_object().cloned().unwrap_or_default()
    }
    fn with(&self, more: Value) -> Value {
        let mut all = self.json();
        all.extend(more.as_object().cloned().unwrap_or_default());
        all.into()
    }
}
/// For how long a field had a value, over all documents.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValueDuration {
    pub value: Value,
    /// How often.
    pub count: usize,
    /// In how many documents.
    pub docs: usize,
    pub total_ms: i64,
    pub avg_ms: f64,
    pub min_ms: i64,
    pub max_ms: i64,
    pub median_ms: i64,
    /// Nine of ten were not longer.
    pub p90_ms: i64,
}
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct Durations {
    pub values: Vec<ValueDuration>,
    pub coverage: HistoryCoverage,
}
/// How often a field went from one value to another.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Transition {
    /// None: it had no value before.
    pub from: Option<Value>,
    pub to: Value,
    pub count: usize,
    /// How long the value before had been there.
    pub avg_after_ms: Option<f64>,
}
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct Transitions {
    pub transitions: Vec<Transition>,
    pub coverage: HistoryCoverage,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bucket {
    Day,
    /// From Monday on.
    Week,
    Month,
    Quarter,
    Year,
    Milliseconds(i64),
}
/// For [`Database::trend`].
#[derive(Clone, Debug)]
pub struct TrendQuery {
    pub range: HistoryRange,
    pub bucket: Bucket,
    /// Where days begin: 60 for one hour ahead of UTC.
    pub utc_offset_minutes: i64,
    pub group_by: Option<String>,
    /// Totals by name, as in [`Database::aggregate`], such as `{ "sum": { "op": "sum", "field": "amount" } }`.
    pub totals: Object,
}
impl TrendQuery {
    pub fn new(range: HistoryRange, bucket: Bucket) -> Self {
        Self { range, bucket, utc_offset_minutes: 0, group_by: None, totals: Object::new() }
    }
}
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct TrendPoint {
    pub start: Timestamp,
    pub end: Timestamp,
    /// Such as `2026-01`.
    pub label: String,
    /// The value of `group_by`.
    pub key: Value,
    /// How many documents there were at the end.
    pub count: usize,
    pub totals: Object,
}
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct Trend {
    /// None for times and groups without documents.
    pub points: Vec<TrendPoint>,
    pub coverage: HistoryCoverage,
}

/// What [`Database::change_stats`] counts by.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum ChangesBy {
    /// The names of people.
    #[serde(rename = "_author")]
    Author,
    #[serde(rename = "docId")]
    Document,
    #[serde(rename = "field")]
    Field,
    /// `agent` or `user`.
    #[serde(rename = "_agent")]
    Agent,
    #[serde(rename = "_app")]
    App,
    #[serde(rename = "_tool")]
    Tool,
    #[serde(rename = "_runId")]
    Run,
}
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct ChangeStat {
    pub key: String,
    /// How often a field got another value.
    pub changes: usize,
    /// The same with the first value of a field.
    pub sets: usize,
}
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct ChangeStats {
    /// The most changed first.
    pub stats: Vec<ChangeStat>,
    pub coverage: HistoryCoverage,
}

/// For [`Database::agent_runs`].
#[derive(Clone, Debug, Default)]
pub struct AgentRunsQuery {
    /// From the first moment on, before the second.
    pub range: Option<(Timestamp, Timestamp)>,
    pub doc_id: Option<String>,
    pub id_prefix: Option<String>,
    pub via: Option<String>,
    pub app: Option<String>,
    /// At most 1000, and 100 if none is given.
    pub limit: Option<usize>,
    /// [`AgentRuns::next`] of the page before.
    pub after: Option<String>,
}
/// What an agent did on one request.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentRun {
    /// None for a change without one, which is a run of its own.
    pub run_id: Option<String>,
    pub from: Timestamp,
    pub to: Timestamp,
    /// For whom it did it.
    pub by: String,
    /// The key that the device signs with.
    pub author: String,
    pub via: String,
    pub app: Option<String>,
    pub model: Option<String>,
    pub tools: Vec<String>,
    /// How many changes.
    pub entries: usize,
    /// The person agreed to each of them.
    pub confirmed: bool,
    pub docs: Vec<AgentRunDocument>,
}
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentRunDocument {
    pub doc_id: String,
    pub from: Timestamp,
    pub to: Timestamp,
    /// All that it changed, also those that are not in the setup.
    pub fields: Vec<String>,
    pub tools: Vec<String>,
    pub entries: usize,
}
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct AgentRuns {
    /// The last one first.
    pub runs: Vec<AgentRun>,
    /// For `after`, if there are more.
    #[serde(rename = "nextCursor")]
    pub next: Option<String>,
    pub coverage: HistoryCoverage,
}

/// A signed change as it is kept, without its content.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    pub id: String,
    pub doc_id: String,
    /// Such as `doc_create`, `doc_change` or `doc_delete`.
    pub kind: String,
    /// What the device said when it wrote.
    #[serde(rename = "at")]
    pub date: Timestamp,
    /// When a server received it, with its signature. None: no server has it yet, as far as is known here.
    pub received_at: Option<Timestamp>,
    /// Empty if the device is not known here.
    pub by: String,
    /// The key that the device signed with.
    pub author: String,
    /// The entries it builds on.
    pub depends_on: Vec<String>,
    /// Bytes of the content.
    pub size: u64,
}
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct Entries {
    pub entries: Vec<Entry>,
    /// For `since` in the next call.
    pub next: String,
    /// There are more right now.
    pub more: bool,
}

impl Database {
    /// The same database for an agent that acts for the person at this device: all that is written with it says so, also
    /// files and what is deleted. Others see it in the [`history`](Self::history). Works with a database of a draft,
    /// too. It says what your program claims; the signature is still that of this device.
    pub fn as_agent(&self, agent: &Agent) -> Database {
        let mut mark = json!(agent);
        mark["kind"] = "agent".into();
        Self::new(self.core.clone(), format!("agent:{mark}/{}", self.name()))
    }

    /// None if there is no history index.
    pub fn history_setup(&self) -> Result<Option<HistorySetup>> {
        let raw: Option<RawSetup> = self.ask(json!({ "do": "historySetup" }))?;
        Ok(raw.map(|r| HistorySetup {
            fields: r.fields,
            confirmed: r.time_basis == "trusted",
            coalesce_seconds: r.coalesce_seconds,
            coalesce_agent_runs: r.coalesce_agent_runs,
            retention_days: r.retention_days,
            id_prefixes: r.id_prefixes,
        }))
    }
    /// Says which fields have a history index, for everybody and also for what was written before: each device builds its
    /// own when somebody asks. What follows here needs it. None removes it.
    pub fn set_history_setup(&self, setup: Option<&HistorySetup>) -> Result<()> {
        let setup = setup.map(|s| {
            json!({
                "enabled": true, "fields": s.fields, "timeBasis": if s.confirmed { "trusted" } else { "author" },
                "coalesceSeconds": s.coalesce_seconds, "coalesceAgentRuns": s.coalesce_agent_runs,
                "retentionDays": s.retention_days, "idPrefixes": s.id_prefixes,
            })
        });
        self.ask(json!({ "do": "setHistorySetup", "setup": setup }))
    }
    /// The values that fields had, with who set them and how long they were there.
    pub fn query_history(&self, q: &HistoryQuery) -> Result<HistoryRows> {
        self.ask(json!({ "do": "queryHistory", "query": {
            "time": q.time.json(), "fields": q.fields, "filter": q.filter.as_ref().map(|f| &f.0), "docId": q.doc_id, "idPrefix": q.id_prefix,
            "agent": q.by_agent, "direction": if q.newest_first { "descending" } else { "ascending" }, "limit": q.limit, "offset": q.offset,
        } }))
    }
    /// What agents did, one entry for each request. Finds those that were marked with [`as_agent`](Self::as_agent).
    pub fn agent_runs(&self, q: &AgentRunsQuery) -> Result<AgentRuns> {
        self.ask(json!({ "do": "agentRuns", "query": {
            "range": q.range.map(|(a, b)| [a.0, b.0]), "docId": q.doc_id, "idPrefix": q.id_prefix, "via": q.via, "app": q.app,
            "limit": q.limit, "after": q.after,
        } }))
    }
    /// For how long the field had each of its values.
    pub fn durations(&self, field: &str, range: &HistoryRange) -> Result<Durations> {
        self.ask(json!({ "do": "durations", "query": range.with(json!({ "field": field })) }))
    }
    /// From which value to which others the field went.
    pub fn transitions(&self, field: &str, range: &HistoryRange) -> Result<Transitions> {
        self.ask(json!({ "do": "transitions", "query": range.with(json!({ "field": field })) }))
    }
    /// How many documents there were at the end of each day, week or longer.
    pub fn trend(&self, q: &TrendQuery) -> Result<Trend> {
        let bucket = match q.bucket {
            Bucket::Day => "day".into(),
            Bucket::Week => "week".into(),
            Bucket::Month => "month".into(),
            Bucket::Quarter => "quarter".into(),
            Bucket::Year => "year".into(),
            Bucket::Milliseconds(ms) => json!(ms),
        };
        let more = json!({ "bucket": bucket, "utcOffsetMinutes": q.utc_offset_minutes, "groupBy": q.group_by, "totals": q.totals });
        self.ask(json!({ "do": "trend", "query": q.range.with(more) }))
    }
    /// How often fields were changed. Without `fields` all of the setup.
    pub fn change_stats(&self, by: ChangesBy, range: &HistoryRange, fields: Option<&[&str]>, limit: Option<usize>) -> Result<ChangeStats> {
        self.ask(json!({ "do": "changeStats", "query": range.with(json!({ "groupBy": by, "fields": fields, "limit": limit })) }))
    }

    /// The signed changes that came to this device since the last time, in the order they came, for a log or a check of
    /// your own. Keep `next` for the next time; it is only good for the database on this device. One comes again when a
    /// server has confirmed it, now with [`Entry::received_at`].
    pub fn scan_entries(&self, since: Option<&str>, limit: usize) -> Result<Entries> {
        self.ask(json!({ "do": "scanEntries", "since": since, "limit": limit.max(1) }))
    }
}
