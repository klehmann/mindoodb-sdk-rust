//! Changes that others wrote. Automerge checks their form, but some that no Automerge would write get past it and make it
//! panic later (0.13; `tests/garbage.rs` finds dozens within seconds). Whoever may write a document can hand out such a
//! change, and a panic while locks are held shuts a whole tenant on a server. Here it becomes an error like any other.
//!
//! In a browser a panic cannot be caught. There it ends the worker, as it ends the module of the reference.
use crate::load::check_rows;
use anyhow::{bail, Result};
use automerge::{AutoCommit, Change, ChangeHash};
use std::panic::{catch_unwind, AssertUnwindSafe};

/// More than any document has that fits into memory.
const MOST: u64 = 50_000_000;

/// Fails for changes that would take forever or more memory than there is.
pub(crate) fn check(chunks: &[u8]) -> Result<()> {
    check_rows(chunks, |_| MOST)
}
/// The same for a record with some fields, which a server reads while others wait: texts take a byte for each operation.
pub(crate) fn check_record(chunks: &[u8]) -> Result<()> {
    check_rows(chunks, |bytes| 10_000 + bytes as u64)
}
/// What `f` changed is of no use any more if this fails.
pub(crate) fn guarded<T>(f: impl FnOnce() -> Result<T>) -> Result<T> {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|_| bail!("the content is damaged in a way that Automerge cannot handle"))
}
/// Adds changes. After a panic the document is empty: then nothing builds on what is left of it.
pub(crate) fn add(to: &mut AutoCommit, changes: &[u8]) -> Result<()> {
    check(changes)?;
    let mut panicked = true;
    let done = guarded(|| {
        let done = to.load_incremental(changes);
        panicked = false;
        Ok(done.map(|_| ())?)
    });
    if panicked {
        *to = AutoCommit::new();
    }
    done
}
pub(crate) fn load(saved: &[u8]) -> Result<AutoCommit> {
    check(saved)?;
    guarded(|| Ok(AutoCommit::load(saved)?))
}
pub(crate) fn fork_at(am: &mut AutoCommit, heads: &[ChangeHash]) -> Result<AutoCommit> {
    guarded(|| Ok(am.fork_at(heads)?))
}
pub(crate) fn change(bytes: &[u8]) -> Result<Change> {
    check(bytes)?;
    guarded(|| Ok(Change::from_bytes(bytes.to_vec())?))
}
