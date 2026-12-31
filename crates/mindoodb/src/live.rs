use crate::{Result, ServerSubscription, Timestamp, Value};
use mindoodb_core::app::{self, App};
use mindoodb_core::watch::Watch;
use serde::Serialize;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Changes are told as long as this exists.
#[must_use = "nothing is told any more once this is dropped"]
pub struct Subscription(#[allow(dead_code)] pub(crate) Watch);

/// A result now and after every change, as an iterator that waits for the next one and never ends. Changes that
/// come faster than they are looked at count as one.
pub struct Live<T> {
    watch: Watch,
    is_first: bool,
    ask: Box<dyn Fn() -> Result<T> + Send>,
}
impl<T> Live<T> {
    pub(crate) fn new(watch: Watch, ask: impl Fn() -> Result<T> + Send + 'static) -> Self {
        Self { watch, is_first: true, ask: Box::new(ask) }
    }
    /// None if nothing changed for so long.
    pub fn next_within(&mut self, time: Duration) -> Option<Result<T>> {
        let end = Instant::now() + time;
        while !std::mem::take(&mut self.is_first) {
            if self.watch.wait(end.saturating_duration_since(Instant::now())) {
                break;
            }
            if Instant::now() >= end {
                return None;
            }
        }
        Some((self.ask)())
    }
}
impl<T> Iterator for Live<T> {
    type Item = Result<T>;
    fn next(&mut self) -> Option<Result<T>> {
        loop {
            if let Some(next) = self.next_within(Duration::from_secs(3600)) {
                return Some(next);
            }
        }
    }
}

/// Messages to whoever has a database open right now, such as "is typing": see [`Database::live`](crate::Database::live).
#[derive(Clone)]
pub struct LiveChannel {
    core: Arc<App>,
    database: String,
    key: Option<String>,
}
/// See [`LiveChannel::on_message`].
#[derive(Clone, Debug, PartialEq)]
pub struct LiveMessage {
    /// The name of the person, whose device signed it.
    pub from: String,
    pub kind: String,
    pub data: Value,
    /// By the clock of the sender.
    pub date: Timestamp,
}
impl LiveChannel {
    pub(crate) fn new(core: Arc<App>, database: String) -> Self {
        Self { core, database, key: None }
    }
    /// Encrypts with this [key](crate::Keys) instead of the one that all members have. Only those who listen with the same
    /// one get the messages.
    pub fn with_key(self, key: &str) -> Self {
        Self { key: Some(key.into()), ..self }
    }
    /// Sends it to everyone who listens right now, also on other devices of the same person, but not to this program.
    /// `data` can have about 8000 bytes as JSON, and a device can send 40 messages in ten seconds. Fails without a connection.
    pub fn send(&self, kind: &str, data: impl Serialize) -> Result<()> {
        Ok(self.core.send_live(&self.database, kind, serde_json::to_value(data)?, self.key.as_deref())?)
    }
    /// Calls `f` with every message, on a thread of its own, until the subscription is dropped. It connects again by itself,
    /// but what was sent in between does not come any more.
    pub fn on_message(&self, mut f: impl FnMut(LiveMessage) + Send + 'static) -> Result<ServerSubscription> {
        let told = move |m: app::LiveMessage| f(LiveMessage { from: m.from, kind: m.kind, data: m.data, date: Timestamp(m.at) });
        Ok(ServerSubscription(self.core.follow_live(&self.database, self.key.as_deref(), told)?))
    }
}
