//! Tells when databases were written to, by anyone in this process: what is shown can
//! follow without asking all the time.
use crate::db::Db;
use crate::feed::Change;
use anyhow::Result;
use std::collections::HashSet;
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::Duration;

type Waker = Box<dyn Fn() + Send + Sync>;
#[derive(Default)]
struct Signal {
    changed: Mutex<bool>,
    /// The documents that were changed here, not by someone else.
    own: Mutex<HashSet<String>>,
    wake: Condvar,
    waker: Option<Waker>,
}
/// In a store.
#[derive(Clone)]
pub(crate) struct Watcher(Weak<Signal>);
impl Watcher {
    /// Returns whether anyone still listens.
    pub fn notify(&self) -> bool {
        let Some(s) = self.0.upgrade() else { return false };
        *s.changed.lock().unwrap() = true;
        s.wake.notify_all();
        if let Some(f) = &s.waker {
            // The change is written. What goes wrong here must not look otherwise.
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
        }
        true
    }
    pub fn wrote(&self, doc_id: &str) {
        if let Some(s) = self.0.upgrade() {
            s.own.lock().unwrap().insert(doc_id.into());
        }
    }
}

/// Changes to one or more databases. Several in a row count as one.
#[derive(Default)]
pub struct Watch(Arc<Signal>);
impl Watch {
    pub fn new() -> Self {
        Self::default()
    }
    /// Also calls `f` on every change, on the thread that writes and before it is done.
    /// So `f` must not use the database, only arrange that someone else does.
    pub fn with_waker(f: impl Fn() + Send + Sync + 'static) -> Self {
        Self(Arc::new(Signal { waker: Some(Box::new(f)), ..Default::default() }))
    }
    pub fn add(&self, db: &Db) {
        db.store().watch(Watcher(Arc::downgrade(&self.0)));
    }
    /// Whether something changed since the last time it was asked.
    pub fn take(&self) -> bool {
        std::mem::take(&mut *self.0.changed.lock().unwrap())
    }
    /// Waits until something changes. Returns false if nothing did for so long.
    #[cfg(not(target_family = "wasm"))]
    pub fn wait(&self, timeout: Duration) -> bool {
        let changed = self.0.changed.lock().unwrap();
        let (mut changed, _) = self.0.wake.wait_timeout_while(changed, timeout, |c| !*c).unwrap();
        std::mem::take(&mut *changed)
    }
    /// A browser cannot wait.
    #[cfg(target_family = "wasm")]
    pub fn wait(&self, _: Duration) -> bool {
        self.take()
    }
}

/// Changed documents, each once, however often it changed.
#[derive(Clone, Debug, PartialEq)]
pub struct Changed {
    pub changes: Vec<Change>,
    /// Those that were changed with this `Tenant`, for a program that wants to send them.
    pub own: HashSet<String>,
    /// For `Db::changes_since`.
    pub cursor: i64,
}
/// Follows one database (reference: `addChangeListener`).
pub struct Changes<'a> {
    db: Db<'a>,
    watch: Watch,
    cursor: i64,
}
impl<'a> Db<'a> {
    /// What changes from now on. See `Watch::with_waker` for the watch.
    pub fn listen(&self, watch: Watch) -> Result<Changes<'a>> {
        // What waited until now is not new.
        self.settle()?;
        watch.add(self);
        Ok(Changes { db: self.clone(), watch, cursor: self.latest_change() })
    }
}
impl Changes<'_> {
    /// Waits, but not longer than this. Everything since the last time comes at once.
    pub fn next(&mut self, timeout: Duration) -> Result<Option<Changed>> {
        if !self.watch.wait(timeout) {
            return Ok(None);
        }
        let changes = self.db.changes_since(self.cursor)?.collect::<Result<Vec<_>>>()?;
        let own = std::mem::take(&mut *self.watch.0.own.lock().unwrap());
        self.cursor = changes.iter().map(|c| c.cursor).fold(self.cursor, i64::max);
        Ok((!changes.is_empty()).then_some(Changed { changes, own, cursor: self.cursor }))
    }
}
