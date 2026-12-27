//! Who or what made a change besides the user who signed it, for example an AI agent
//! on their behalf (reference: `changeAttribution.ts`).
//!
//! It is the message of the Automerge change: encrypted and signed with the change,
//! and out of sight for servers. It says what the writing program claims, no more.
use crate::value::utf16_len;
use anyhow::{ensure, Result};
use automerge::Change;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const MESSAGE_KEY: &str = "mindoo.attribution";
const VERSION: u64 = 1;
/// In UTF-16 units.
const MAX_MESSAGE: usize = 1024;
const MAX_LABEL: usize = 128;

/// Short labels; never prompts, inputs of tools or content of documents.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Attribution {
    #[serde(default)]
    pub v: u64,
    /// So far always `agent`.
    pub kind: String,
    /// The agent's way in: `haven-assistant`, `webmcp`, `mcp` or another.
    pub via: String,
    /// The application whose tool wrote the change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// The same for all changes of one request to the agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    /// The user agreed to this step before it ran.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub confirmed: bool,
}

impl Attribution {
    pub fn agent(via: &str) -> Self {
        Self { v: VERSION, kind: "agent".into(), via: via.into(), ..Default::default() }
    }

    /// The change message. Fails for a malformed one, so that no agent's change goes
    /// unmarked.
    pub fn encode(&self) -> Result<String> {
        let clean = clean(&serde_json::to_value(self)?).map(|a| Self { v: VERSION, ..a });
        ensure!(clean.is_some(), "Invalid change attribution: expected {{ kind: \"agent\", via: <non-empty string> }}");
        let message = json!({ MESSAGE_KEY: clean }).to_string();
        ensure!(utf16_len(&message) <= MAX_MESSAGE, "Change attribution is too large");
        Ok(message)
    }
    /// None for a message about something else. Ignores fields it does not know.
    pub fn decode(message: &str) -> Option<Self> {
        if utf16_len(message) > MAX_MESSAGE {
            return None;
        }
        clean(serde_json::from_str::<Value>(message).ok()?.get(MESSAGE_KEY)?)
    }
    pub(crate) fn of(change: &[u8]) -> Option<Self> {
        Self::decode(Change::from_bytes(change.to_vec()).ok()?.message()?)
    }
}

fn clean(v: &Value) -> Option<Attribution> {
    let label = |k: &str| {
        let s = v[k].as_str()?.trim();
        // Cut like JavaScript counts.
        let cut: Vec<u16> = s.encode_utf16().take(MAX_LABEL).collect();
        (!s.is_empty()).then(|| String::from_utf16_lossy(&cut))
    };
    (v["kind"] == "agent").then_some(())?;
    Some(Attribution {
        v: v["v"].as_u64().filter(|v| *v > 0).unwrap_or(VERSION),
        kind: "agent".into(),
        via: label("via")?,
        app: label("app"),
        tool: label("tool"),
        model: label("model"),
        run_id: label("runId"),
        confirmed: v["confirmed"] == true,
    })
}
