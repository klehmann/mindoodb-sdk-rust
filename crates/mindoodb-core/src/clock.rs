//! The time that entries are dated with. Tests set it, so that they need not wait.
use std::cell::Cell;

thread_local! {
    static FIXED: Cell<Option<i64>> = const { Cell::new(None) };
    static STEP: Cell<i64> = const { Cell::new(0) };
}

pub(crate) fn now() -> i64 {
    let Some(at) = FIXED.get() else { return crate::now_ms() };
    FIXED.set(Some(at + STEP.get()));
    at
}
pub(crate) fn fixed() -> Option<i64> {
    FIXED.get()
}
/// Stops the clock at `at` for this thread, or lets it run again.
#[doc(hidden)]
pub fn fix(at: Option<i64>) {
    FIXED.set(at);
    STEP.set(0);
}
/// Like `fix`, but every look at the clock finds it a millisecond later.
#[doc(hidden)]
pub fn fix_running(at: i64) {
    FIXED.set(Some(at));
    STEP.set(1);
}
