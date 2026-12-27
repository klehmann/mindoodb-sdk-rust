use super::CacheStore;
use crate::clock;
use crate::lock::Mutex;
use anyhow::Result;
use std::sync::Arc;

/// Something with parts that a cache does not have yet.
pub trait Cached: Send + Sync {
    fn is_dirty(&self) -> bool;
    /// Writes down what is new. After that it is not dirty.
    fn flush(&self, to: &dyn CacheStore) -> Result<()>;
}

/// Writes things to a cache after a while, several changes at once. It has no thread of its
/// own: whoever has one calls `tick` from time to time.
pub struct Flusher {
    pub store: Arc<dyn CacheStore>,
    pub interval_ms: i64,
    all: Mutex<Vec<Arc<dyn Cached>>>,
    due: Mutex<Option<i64>>,
    /// One at a time, so that nothing older is written last.
    writing: Mutex<()>,
}
impl Flusher {
    pub fn new(store: Arc<dyn CacheStore>) -> Self {
        Self { store, interval_ms: 5000, all: Mutex::default(), due: Mutex::default(), writing: Mutex::default() }
    }
    pub fn register(&self, one: Arc<dyn Cached>) {
        self.all.lock().unwrap().push(one);
    }
    /// Writes it down first.
    pub fn deregister(&self, one: &Arc<dyn Cached>) -> Result<()> {
        self.all.lock().unwrap().retain(|o| !Arc::ptr_eq(o, one));
        let _alone = self.writing.lock().unwrap();
        if one.is_dirty() {
            one.flush(&*self.store)?;
        }
        Ok(())
    }
    /// Something has changed. The time runs from the first change on.
    pub fn mark_dirty(&self) {
        self.due.lock().unwrap().get_or_insert(clock::now() + self.interval_ms);
    }
    /// Flushes if it is time. Returns when to call again, None if nothing waits.
    pub fn tick(&self) -> (Option<i64>, Result<()>) {
        let due = *self.due.lock().unwrap();
        match due {
            Some(t) if t <= clock::now() => (None, self.flush()),
            due => (due, Ok(())),
        }
    }
    /// One that fails does not keep the others from it. Returns the first error; what could
    /// not be written is tried again with the next flush. Waits for one that is running and
    /// then writes what has changed since.
    pub fn flush(&self) -> Result<()> {
        let _alone = self.writing.lock().unwrap();
        *self.due.lock().unwrap() = None;
        let all = self.all.lock().unwrap().clone();
        let mut result = Ok(());
        for one in all.iter().filter(|o| o.is_dirty()) {
            result = result.and(one.flush(&*self.store));
        }
        result
    }
}
