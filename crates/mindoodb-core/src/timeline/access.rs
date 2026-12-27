//! What a change of the directory can alter in the index (reference:
//! `accesscontrol/accessTimeline.ts`).
//!
//! An entry is judged by the directory as it was at its own trusted time. So a rule, a
//! group or a grant that is new, different or gone affects only entries from the time on
//! that it counts from. The index keeps a few checksums of what it was built with and
//! finds that time with them: usually it is now, and nothing has to be read again.
use crate::crypto::sha256_hex;
use serde::{Deserialize, Serialize};

/// Something in the directory, by the time from which it counts.
pub(crate) type Input = (i64, String);

/// The newest times each have a checksum, older ones are ever further apart.
const DENSE: usize = 16;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Checkpoint {
    at: i64,
    /// Of everything up to then.
    sum: String,
    /// When something came next.
    next: Option<i64>,
}
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct Checkpoints(Vec<Checkpoint>);

fn sums(inputs: &[Input]) -> Vec<(i64, String)> {
    let mut sorted: Vec<&Input> = inputs.iter().collect();
    sorted.sort();
    let mut out: Vec<(i64, String)> = vec![];
    let mut sum = String::new();
    for (at, what) in sorted {
        sum = sha256_hex(format!("{sum}\n{at} {what}").as_bytes());
        match out.last_mut().filter(|(last, _)| last == at) {
            Some(last) => last.1.clone_from(&sum),
            None => out.push((*at, sum.clone())),
        }
    }
    out
}

impl Checkpoints {
    pub fn of(inputs: &[Input]) -> Self {
        let all = sums(inputs);
        let (mut out, mut step, mut i) = (vec![], 1, all.len());
        while i > 0 {
            let (at, sum) = all[i - 1].clone();
            out.push(Checkpoint { at, sum, next: all.get(i).map(|(at, _)| *at) });
            if out.len() > DENSE {
                step *= 2;
            }
            i = i.saturating_sub(step);
        }
        out.reverse();
        Self(out)
    }
    /// Entries from this time on may be judged differently now, `i64::MIN` for all. None:
    /// nothing changed.
    pub fn changed_from(&self, inputs: &[Input]) -> Option<i64> {
        let now = sums(inputs);
        if self.0.last().map(|c| &c.sum) == now.last().map(|(_, sum)| sum) {
            return None;
        }
        // The last time up to which both are the same.
        for c in self.0.iter().rev() {
            let behind = now.partition_point(|(at, _)| *at <= c.at);
            if behind > 0 && now[behind - 1].1 == c.sum {
                return c.next.into_iter().chain(now.get(behind).map(|(at, _)| *at)).min();
            }
        }
        Some(if self.0.is_empty() { now[0].0 } else { i64::MIN })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(n: i64) -> Vec<Input> {
        (1..=n).map(|i| (i * 10, format!("r{i}"))).collect()
    }
    fn with(mut all: Vec<Input>, at: i64, what: &str) -> Vec<Input> {
        all.push((at, what.into()));
        all
    }
    // ts: AccessTimeline › sees no change in the same revisions, in any order of different times
    #[test]
    fn the_same() {
        let c = Checkpoints::of(&list(100));
        assert_eq!(c.changed_from(&list(100).into_iter().rev().collect::<Vec<_>>()), None);
        assert_eq!(Checkpoints::default().changed_from(&[]), None);
    }
    // ts: AccessTimeline › names the time of a new revision
    #[test]
    fn new() {
        assert_eq!(Checkpoints::of(&list(100)).changed_from(&with(list(100), 5000, "new")), Some(5000));
        assert_eq!(Checkpoints::default().changed_from(&list(100)), Some(10));
    }
    // ts: AccessTimeline › names the exact time of a recent late, changed or removed revision
    #[test]
    fn late_and_gone() {
        let c = Checkpoints::of(&list(100));
        assert_eq!(c.changed_from(&with(list(100), 985, "late")), Some(985));
        let but = |t: i64| list(100).into_iter().filter(|(at, _)| *at != t).collect::<Vec<_>>();
        assert_eq!(c.changed_from(&with(but(960), 960, "x")), Some(960));
        assert_eq!(c.changed_from(&but(970)), Some(970));
        assert_eq!(c.changed_from(&list(95)), Some(960));
    }
    // ts: AccessTimeline › never names a later time than the change, and stays small
    #[test]
    fn long() {
        let c = Checkpoints::of(&list(5000));
        assert!(c.0.len() < 40);
        for i in (0..5000).step_by(97) {
            let at = (i + 1) * 10 + 5;
            assert!(c.changed_from(&with(list(5000), at, "late")).unwrap() <= at);
        }
        assert_eq!(c.changed_from(&[]), Some(i64::MIN));
    }
    // ts: AccessTimeline › tells revisions of the same time apart
    #[test]
    fn at_the_same_time() {
        let (a, b) = ((10, "a".to_string()), (20, "b".to_string()));
        let c = Checkpoints::of(&[a.clone(), b.clone()]);
        assert_eq!(c.changed_from(&[a, b, (20, "c".into())]), Some(20));
    }
}
