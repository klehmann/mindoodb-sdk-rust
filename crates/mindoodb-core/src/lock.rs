//! The locks of this crate. In tests and other debug builds they know where they were made and
//! in which order threads take them. Taking one twice, or two in different orders in different
//! places, ends in a standstill sooner or later, and there it fails at once instead.
#[cfg(not(debug_assertions))]
pub use std::sync::{Mutex, MutexGuard};

#[cfg(debug_assertions)]
pub use watched::{Mutex, MutexGuard};

#[cfg(debug_assertions)]
mod watched {
    use std::cell::RefCell;
    use std::collections::{HashMap, HashSet};
    use std::ops::{Deref, DerefMut};
    use std::panic::Location;
    use std::sync::{LockResult, PoisonError, TryLockError, TryLockResult};

    type Place = &'static Location<'static>;
    struct Held {
        address: usize,
        made: Place,
        taken: Place,
    }
    thread_local!(static HELD: RefCell<Vec<Held>> = const { RefCell::new(vec![]) });
    /// Which locks were taken while others were held, by where they were made, and where that was.
    type Order = HashMap<Place, HashMap<Place, (Place, Place)>>;
    static ORDER: std::sync::LazyLock<std::sync::Mutex<Order>> = std::sync::LazyLock::new(Default::default);

    pub struct Mutex<T> {
        made: Place,
        inner: std::sync::Mutex<T>,
    }
    pub struct MutexGuard<'a, T> {
        address: usize,
        inner: std::sync::MutexGuard<'a, T>,
    }

    fn way(order: &Order, from: Place, to: Place) -> Option<Vec<String>> {
        let (mut todo, mut seen) = (vec![(from, vec![])], HashSet::new());
        while let Some((at, path)) = todo.pop() {
            if at == to {
                return Some(path);
            }
            if seen.insert(at) {
                for (next, (held, taken)) in order.get(&at).into_iter().flatten() {
                    let step = format!("  the one of {at} was held since {held} when {taken} took the one of {next}");
                    todo.push((*next, path.iter().cloned().chain([step]).collect()));
                }
            }
        }
        None
    }

    impl<T> Mutex<T> {
        #[track_caller]
        pub const fn new(value: T) -> Self {
            Self { made: Location::caller(), inner: std::sync::Mutex::new(value) }
        }
        fn address(&self) -> usize {
            std::ptr::from_ref(self) as usize
        }
        fn check(&self, taken: Place) {
            let held: Vec<(usize, Place, Place)> = HELD.with_borrow(|h| h.iter().map(|h| (h.address, h.made, h.taken)).collect());
            for (address, made, since) in held {
                assert!(address != self.address(), "a lock of {made} is held since {since} and {taken} wants it again: a standstill");
                if made == self.made {
                    continue;
                }
                let mut order = ORDER.lock().unwrap_or_else(PoisonError::into_inner);
                if order.get(&made).is_some_and(|o| o.contains_key(&self.made)) {
                    continue;
                }
                let back = way(&order, self.made, made);
                order.entry(made).or_default().insert(self.made, (since, taken));
                drop(order);
                if let Some(back) = back {
                    let now = format!("  the one of {made} was held since {since} when {taken} took the one of {}", self.made);
                    let what = format!("locks are taken in different orders, which can end in a standstill:\n{now}\n{}\n", back.join("\n"));
                    match std::env::var_os("MINDOODB_LOCKS") {
                        // To see all of them in one run.
                        Some(file) => {
                            use std::io::Write;
                            let mut f = std::fs::File::options().append(true).create(true).open(file).unwrap();
                            f.write_all(what.as_bytes()).unwrap();
                        }
                        None => panic!("{what}"),
                    }
                }
            }
        }
        fn guard<'a>(&'a self, inner: std::sync::MutexGuard<'a, T>, taken: Place) -> MutexGuard<'a, T> {
            HELD.with_borrow_mut(|h| h.push(Held { address: self.address(), made: self.made, taken }));
            MutexGuard { address: self.address(), inner }
        }
        #[track_caller]
        pub fn lock(&self) -> LockResult<MutexGuard<'_, T>> {
            let taken = Location::caller();
            self.check(taken);
            match self.inner.lock() {
                Ok(g) => Ok(self.guard(g, taken)),
                Err(e) => Err(PoisonError::new(self.guard(e.into_inner(), taken))),
            }
        }
        /// Never waits, so the order does not matter.
        #[track_caller]
        pub fn try_lock(&self) -> TryLockResult<MutexGuard<'_, T>> {
            let taken = Location::caller();
            match self.inner.try_lock() {
                Ok(g) => Ok(self.guard(g, taken)),
                Err(TryLockError::WouldBlock) => Err(TryLockError::WouldBlock),
                Err(TryLockError::Poisoned(e)) => Err(TryLockError::Poisoned(PoisonError::new(self.guard(e.into_inner(), taken)))),
            }
        }
        pub fn into_inner(self) -> LockResult<T> {
            self.inner.into_inner()
        }
        pub fn get_mut(&mut self) -> LockResult<&mut T> {
            self.inner.get_mut()
        }
    }
    impl<T: Default> Default for Mutex<T> {
        #[track_caller]
        fn default() -> Self {
            Self::new(T::default())
        }
    }
    impl<T: std::fmt::Debug> std::fmt::Debug for Mutex<T> {
        fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            self.inner.fmt(f)
        }
    }
    impl<T> Deref for MutexGuard<'_, T> {
        type Target = T;
        fn deref(&self) -> &T {
            &self.inner
        }
    }
    impl<T> DerefMut for MutexGuard<'_, T> {
        fn deref_mut(&mut self) -> &mut T {
            &mut self.inner
        }
    }
    impl<T> Drop for MutexGuard<'_, T> {
        fn drop(&mut self) {
            let gone = |h: &mut Vec<Held>| h.iter().rposition(|h| h.address == self.address).map(|i| h.remove(i));
            let _ = HELD.try_with(|h| h.try_borrow_mut().map(|mut h| gone(&mut h)));
        }
    }

    #[cfg(test)]
    mod tests {
        use super::Mutex;
        use std::panic::{catch_unwind, AssertUnwindSafe};

        #[test]
        fn a_standstill_fails_before_it_happens() {
            let said = |f: &dyn Fn()| *catch_unwind(AssertUnwindSafe(f)).unwrap_err().downcast::<String>().unwrap();
            let one = Mutex::new(1);
            assert!(said(&|| drop((one.lock(), one.lock()))).contains("wants it again"));
            let (a, b) = (Mutex::new(1), Mutex::new(2));
            drop((b.lock(), a.lock()));
            if std::env::var_os("MINDOODB_LOCKS").is_none() {
                assert!(said(&|| drop((a.lock(), b.lock()))).contains("different orders"));
            }
        }
    }
}
