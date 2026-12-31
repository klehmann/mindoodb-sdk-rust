//! Messages to whoever has a database open right now, such as "is typing". No server and no device keeps them.
use super::{App, NoServer};
use crate::keys::DEFAULT_KEY;
use crate::live::{self, stream_id, LiveChannel, LiveEvent};
use crate::sync::HttpClient;
use crate::{now_ms, Tenant};
use anyhow::Result;
use serde::Serialize;
use serde_json::{json, Value};
#[cfg(not(target_family = "wasm"))]
use {
    crate::live::{Listen, News, Subscription},
    std::sync::Arc,
};

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct LiveMessage {
    /// The person, whose device signed it.
    pub from: String,
    pub kind: String,
    pub data: Value,
    /// By the clock of the sender.
    pub at: i64,
}
impl LiveMessage {
    /// As the bindings pass it on.
    pub fn json(&self) -> String {
        json!(self).to_string()
    }
}
impl From<live::LiveMessage> for LiveMessage {
    fn from(m: live::LiveMessage) -> Self {
        Self { from: m.from, kind: m.kind, data: m.data, at: m.sent_at }
    }
}

/// The server does not send back what came from `stream`.
fn channel<'t>(tenant: &'t Tenant, client: HttpClient, key: Option<&str>, stream: &str) -> LiveChannel<'t> {
    let mut channel = LiveChannel::new(tenant, client, key.unwrap_or(DEFAULT_KEY));
    channel.stream = stream.into();
    channel
}

impl App {
    /// What the server knows this app by, for as long as it is open.
    fn live_stream(&self) -> &str {
        self.stream.get_or_init(stream_id)
    }
    fn live_client(&self, db: &str) -> Result<HttpClient> {
        let server = self.server().ok_or(NoServer::SET)?;
        Ok(HttpClient::connect(&server, self.tenant.id(), db, &self.tenant.who))
    }
    /// To the others that follow this database now, also the person's other devices, but not to this app. Encrypted
    /// with `key`, or with that of all members.
    pub fn send_live(&self, db: &str, kind: &str, data: Value, key: Option<&str>) -> Result<()> {
        channel(&self.tenant, self.live_client(db)?, key, self.live_stream()).send(kind, data)
    }
    /// Calls `f` with every message from a thread of its own, until the subscription is dropped. What was sent while there
    /// was no connection is lost. Messages that are forged, old or encrypted with another key are left out.
    #[cfg(not(target_family = "wasm"))]
    pub fn follow_live(&self, db: &str, key: Option<&str>, mut f: impl FnMut(LiveMessage) + Send + 'static) -> Result<Subscription> {
        let (client, tenant): (_, Arc<Tenant>) = (self.live_client(db)?, self.tenant.clone());
        let (key, stream) = (key.map(String::from), self.live_stream().to_string());
        let listen = Listen { stream: Some(&stream), messages: true, channels: &[] };
        let at = client.clone();
        Ok(client.subscribe(&listen, {
            let stream = stream.clone();
            move |n| {
                let News::Live(e) = n else { return };
                if let Some(m) = channel(&tenant, at.clone(), key.as_deref(), &stream).open(&e, now_ms()) {
                    f(m.into());
                }
            }
        }))
    }
    /// As `news_address`, for the messages of this database. `open_live` reads what comes.
    pub fn live_address(&self, db: &str, refused: Option<&str>) -> Result<Option<(String, String)>> {
        self.live_client(db)?.live_address(self.live_stream(), refused)
    }
    /// `event` is the data of a `live` event of the server.
    pub fn open_live(&self, db: &str, key: Option<&str>, event: &str) -> Result<Option<LiveMessage>> {
        let e: LiveEvent = serde_json::from_str(event)?;
        Ok(channel(&self.tenant, self.live_client(db)?, key, self.live_stream()).open(&e, now_ms()).map(Into::into))
    }
}
