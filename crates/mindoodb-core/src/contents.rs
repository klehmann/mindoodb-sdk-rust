//! Where the entries of a document come from while it is read.
use crate::store::{SharedStore, Store};
use crate::Entry;
use anyhow::Result;

/// Read at once, before others can have the store.
const PORTION: usize = 1024 * 1024;

pub(crate) trait Contents {
    /// The entries that are there, each with whether its author signed it.
    fn each(&self, ids: &[String], f: &mut dyn FnMut(Entry, bool) -> Result<()>) -> Result<()>;
}
impl Contents for Store {
    fn each(&self, ids: &[String], f: &mut dyn FnMut(Entry, bool) -> Result<()>) -> Result<()> {
        self.for_each(ids, |e| {
            let is_genuine = self.is_genuine(&e);
            f(e, is_genuine)
        })
    }
}
/// Takes the store only to fetch. Others can read or write while this one decrypts, so
/// that several threads read documents at the same time.
impl Contents for SharedStore {
    fn each(&self, ids: &[String], f: &mut dyn FnMut(Entry, bool) -> Result<()>) -> Result<()> {
        let mut left = ids;
        while !left.is_empty() {
            let (n, entries) = {
                let store = self.lock().unwrap();
                let (n, entries) = store.portion(left, PORTION)?;
                (n, entries.into_iter().map(|e| (store.knows_genuine(&e), e)).collect::<Vec<_>>())
            };
            left = &left[n..];
            let mut checked = vec![];
            for (is_known, e) in entries {
                let is_genuine = is_known || e.verify().is_ok();
                if is_genuine && !is_known {
                    checked.push(e.meta.clone());
                }
                f(e, is_genuine)?;
            }
            if !checked.is_empty() {
                let store = self.lock().unwrap();
                checked.iter().for_each(|m| store.note_genuine(m));
            }
        }
        Ok(())
    }
}
