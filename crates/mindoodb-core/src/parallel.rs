//! The same work for many documents, on several cores. Decrypting and replaying is what
//! takes long when a summary or an index is built for the first time.
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

/// More would mostly wait for the store.
const MOST: usize = 8;
/// Not worth it for less.
const FEW: usize = 4;

/// 0 for as many as the device has cores.
static LIMIT: AtomicUsize = AtomicUsize::new(0);

/// How many threads read documents at the same time, for a device that has other things to
/// do. None, which is the default, for as many as it has cores, up to eight. In a browser
/// there is always one.
pub fn set_threads(most: Option<usize>) {
    LIMIT.store(most.map_or(0, |n| n.max(1)), Relaxed);
}
pub fn threads() -> usize {
    if cfg!(target_family = "wasm") {
        return 1;
    }
    match LIMIT.load(Relaxed) {
        0 => std::thread::available_parallelism().map_or(1, |n| n.get().min(MOST)),
        n => n,
    }
}

/// `f` of each, in their order.
pub(crate) fn map<'i, T: Sync, R: Send>(items: &'i [T], f: impl Fn(&'i T) -> R + Sync) -> Vec<R> {
    let n = threads().min(items.len());
    if n < 2 || items.len() < FEW {
        return items.iter().map(f).collect();
    }
    // Whoever is done takes the next one: they are of very different size.
    let next = AtomicUsize::new(0);
    let clock = crate::clock::fixed();
    let work = || {
        crate::clock::fix(clock);
        let mut out = vec![];
        while let Some((i, item)) = Some(next.fetch_add(1, Relaxed)).and_then(|i| Some((i, items.get(i)?))) {
            out.push((i, f(item)));
        }
        out
    };
    let mut all: Vec<(usize, R)> = std::thread::scope(|s| {
        let running: Vec<_> = (0..n).map(|_| s.spawn(work)).collect();
        running.into_iter().flat_map(|t| t.join().unwrap_or_else(|e| std::panic::resume_unwind(e))).collect()
    });
    all.sort_by_key(|(i, _)| *i);
    all.into_iter().map(|(_, r)| r).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // ts: MaterializationPool › splits tasks into slices of similar size
    #[test]
    fn each_once_and_in_order() {
        for n in [0, 1, 3, 100, 1000] {
            let items: Vec<usize> = (0..n).collect();
            // The first ones take longest.
            let slow = |i: &usize| {
                std::thread::sleep(std::time::Duration::from_micros(if *i < 5 { 2000 } else { 0 }));
                i * 2
            };
            assert_eq!(map(&items, slow), items.iter().map(|i| i * 2).collect::<Vec<_>>());
        }
    }
}
