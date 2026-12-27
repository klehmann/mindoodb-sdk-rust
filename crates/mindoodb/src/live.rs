use crate::Result;
use mindoodb_core::watch::Watch;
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
