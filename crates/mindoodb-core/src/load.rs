//! What reading a document will cost in memory, known before it is read (reference:
//! `documentLoadGuard.ts`, which also explains the numbers).
//!
//! Automerge needs memory per operation, and a megabyte of collaborative text is a
//! million of them. How many a change has can be seen without reading it, from the
//! length of its `action` column. In a browser a document that needs too much takes
//! every other one down with it, so a host can set a limit.
use crate::foreign;
use anyhow::{ensure, Result};
use automerge::AutoCommit;
use std::borrow::Cow;
use std::fmt;
use std::io::Read;
use std::sync::atomic::{AtomicU64, Ordering};

/// Bytes per operation of a snapshot.
pub const SNAPSHOT_OP: u64 = 130;
/// Bytes that stay, per operation and per change.
pub const KEPT_OP: u64 = 8;
pub const KEPT_CHANGE: u64 = 300;
/// Bytes needed while changes are applied, per operation and per change of one step.
pub const STEP_OP: u64 = 500;
pub const STEP_CHANGE: u64 = 1500;
/// A step has no more than this, unless a single change does.
pub const STEP_MAX_OPS: u64 = 500_000;
pub const STEP_MAX_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, PartialEq)]
pub struct TooLarge {
    pub doc_id: String,
    pub bytes: u64,
    pub budget: u64,
    pub ops: u64,
}
impl fmt::Display for TooLarge {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let mb = |bytes: u64| (bytes + 524_288) / 1_048_576;
        write!(
            f,
            "Document {} is too large to load here: about {} MB of Automerge memory for {} operations, budget {} MB",
            self.doc_id,
            mb(self.bytes),
            self.ops,
            mb(self.budget)
        )
    }
}
impl std::error::Error for TooLarge {}

/// 0 for none.
static BUDGET: AtomicU64 = AtomicU64::new(0);

/// The most memory that reading one document may need in this process, in bytes. None,
/// which is the default, for no limit. Beyond it reading fails with `TooLarge`; the
/// document itself is fine.
pub fn set_budget(bytes: Option<u64>) -> Result<()> {
    ensure!(bytes != Some(0), "Document load budget must be a positive number of bytes or null");
    BUDGET.store(bytes.unwrap_or(0), Ordering::Relaxed);
    Ok(())
}
pub fn budget() -> Option<u64> {
    Some(BUDGET.load(Ordering::Relaxed)).filter(|b| *b > 0)
}

/// Adds up a snapshot and changes in the order they are applied.
#[derive(Clone, Debug)]
pub struct Load {
    /// How much one step may have.
    max_ops: u64,
    max_bytes: usize,
    snapshot_ops: u64,
    change_ops: u64,
    changes: u64,
    step: Step,
    largest: Step,
    /// Something in it could not be read.
    unknown: bool,
}
#[derive(Clone, Copy, Debug, Default)]
struct Step {
    ops: u64,
    changes: u64,
    bytes: usize,
}
impl Step {
    fn cost(&self) -> u64 {
        self.ops * STEP_OP + self.changes * STEP_CHANGE
    }
}
impl Default for Load {
    fn default() -> Self {
        Self::in_steps_of(STEP_MAX_OPS, STEP_MAX_BYTES)
    }
}
impl Load {
    pub fn in_steps_of(max_ops: u64, max_bytes: usize) -> Self {
        let (step, largest) = Default::default();
        Self { max_ops, max_bytes, snapshot_ops: 0, change_ops: 0, changes: 0, step, largest, unknown: false }
    }
    pub fn snapshot(&mut self, chunk: &[u8]) {
        self.snapshot_ops = self.count(chunk);
    }
    /// Returns whether the change begins a new step.
    pub fn change(&mut self, chunk: &[u8]) -> bool {
        let ops = self.count(chunk);
        let s = self.step;
        let full = s.changes > 0 && (s.bytes + chunk.len() > self.max_bytes || s.ops + ops > self.max_ops);
        if full {
            self.step = Step::default();
        }
        self.step = Step { ops: self.step.ops + ops, changes: self.step.changes + 1, bytes: self.step.bytes + chunk.len() };
        if self.step.cost() > self.largest.cost() {
            self.largest = self.step;
        }
        self.change_ops += ops;
        self.changes += 1;
        full
    }
    fn count(&mut self, chunk: &[u8]) -> u64 {
        count_ops(chunk).unwrap_or_else(|| {
            self.unknown = true;
            0
        })
    }
    pub fn ops(&self) -> u64 {
        self.snapshot_ops + self.change_ops
    }
    pub fn largest_step_ops(&self) -> u64 {
        self.largest.ops
    }
    /// None if something in it could not be read.
    pub fn bytes(&self) -> Option<u64> {
        let kept = self.change_ops * KEPT_OP + self.changes * KEPT_CHANGE;
        (!self.unknown).then_some(self.snapshot_ops * SNAPSHOT_OP + kept + self.largest.cost())
    }
    /// Fails if it is known to need more than the budget.
    pub fn check(&self, doc_id: &str) -> Result<()> {
        match (self.bytes(), budget()) {
            (Some(bytes), Some(budget)) if bytes > budget => Err(TooLarge { doc_id: doc_id.into(), bytes, budget, ops: self.ops() }.into()),
            _ => Ok(()),
        }
    }
}

/// Applies changes step by step. All at once they need far more memory.
pub struct Steps<'a> {
    pub to: &'a mut AutoCommit,
    pub load: Load,
    waiting: Vec<u8>,
}
impl<'a> Steps<'a> {
    pub fn new(to: &'a mut AutoCommit, load: Load) -> Self {
        Self { to, load, waiting: vec![] }
    }
    /// Fails if the document, as far as it is known, needs more than the budget.
    pub fn add(&mut self, doc_id: &str, change: &[u8]) -> Result<()> {
        let full = self.load.change(change);
        self.load.check(doc_id)?;
        if full {
            self.apply()?;
        }
        self.waiting.extend(change);
        Ok(())
    }
    pub fn finish(mut self) -> Result<()> {
        self.apply()
    }
    fn apply(&mut self) -> Result<()> {
        if !self.waiting.is_empty() {
            foreign::add(self.to, &std::mem::take(&mut self.waiting))?;
        }
        Ok(())
    }
}

/// How many operations a change or a saved document has. None if that cannot be seen
/// without unpacking it.
// Format: https://automerge.org/automerge-binary-format-spec/
pub fn count_ops(chunk: &[u8]) -> Option<u64> {
    let mut r = Reader(chunk);
    if r.take(4)? != [0x85, 0x6f, 0x4a, 0x83] {
        return None;
    }
    r.take(4)?; // checksum
    let kind = r.take(1)?[0];
    let length = r.length()?;
    let mut r = Reader(r.take(length)?);
    let columns = match kind {
        0 => {
            r.skip_all()?; // actors
            r.skip_hashes()?; // heads
            let changes = r.columns()?;
            let ops = r.columns()?;
            r.take(changes.iter().try_fold(0usize, |sum, (_, length)| sum.checked_add(*length))?)?;
            ops
        }
        1 => {
            r.skip_hashes()?; // what it builds on
            r.skip()?; // actor
            r.unsigned()?; // number
            r.unsigned()?; // first operation
            r.signed()?; // time
            r.skip()?; // message
            r.skip_all()?; // other actors
            r.columns()?
        }
        _ => return None,
    };
    for (spec, length) in columns {
        let data = r.take(length)?;
        // Column 4, a run-length encoded number. The bit between says "deflated".
        match (spec >> 4 == 4 && spec & 7 == 2, spec >> 3 & 1) {
            (true, 0) => return Reader(data).rows(),
            (true, _) => return None,
            _ => {}
        }
    }
    Some(0)
}

/// Runs of equal values are stored as one, and a change can be compressed: with a few bytes it can claim to have as many
/// operations as there are numbers. No column may have more rows than `most` allows for
/// that many bytes: those of all columns, or what they came in if they were packed absurdly well.
pub(crate) fn check_rows(chunks: &[u8], most: impl Fn(usize) -> u64) -> Result<()> {
    let mut r = Reader(chunks);
    while !r.0.is_empty() {
        let rows = r.chunk_rows(&most);
        ensure!(rows.is_some(), "not a change or document of Automerge, or one that would unpack to an absurd size");
    }
    Ok(())
}
fn inflate(data: &[u8], most: u64) -> Option<Vec<u8>> {
    let mut out = vec![];
    let n = flate2::bufread::DeflateDecoder::new(data).take(most + 1).read_to_end(&mut out).ok()?;
    (n as u64 <= most).then_some(out)
}
/// What one change or one column may unpack to.
const MOST_BYTES: u64 = 256 << 20;
/// Text is rarely packed to less than a twentieth.
const BEST_RATIO: usize = 20;

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }
    /// The number, the bits it came in, and whether its sign bit is set.
    fn leb(&mut self) -> Option<(u64, u32, bool)> {
        let (mut value, mut shift) = (0u64, 0);
        loop {
            let byte = self.take(1)?[0];
            value |= u64::from(byte & 0x7f).checked_shl(shift)?;
            shift += 7;
            if byte & 0x80 == 0 {
                return Some((value, shift, byte & 0x40 != 0));
            }
        }
    }
    fn unsigned(&mut self) -> Option<u64> {
        Some(self.leb()?.0)
    }
    fn signed(&mut self) -> Option<i64> {
        let (value, bits, negative) = self.leb()?;
        let sign = if negative && bits < 64 { u64::MAX << bits } else { 0 };
        Some((value | sign) as i64)
    }
    fn length(&mut self) -> Option<usize> {
        self.unsigned()?.try_into().ok()
    }
    fn skip(&mut self) -> Option<()> {
        let n = self.length()?;
        self.take(n).map(|_| ())
    }
    fn skip_all(&mut self) -> Option<()> {
        (0..self.unsigned()?).try_for_each(|_| self.skip())
    }
    fn skip_hashes(&mut self) -> Option<()> {
        let n = self.length()?.checked_mul(32)?;
        self.take(n).map(|_| ())
    }
    fn columns(&mut self) -> Option<Vec<(u64, usize)>> {
        (0..self.unsigned()?).map(|_| Some((self.unsigned()?, self.length()?))).collect()
    }
    /// Reads a chunk. None if it is none or has more rows than it may.
    fn chunk_rows(&mut self, most: &dyn Fn(usize) -> u64) -> Option<()> {
        self.take(8)?; // magic number, checksum
        let kind = self.take(1)?[0];
        let length = self.length()?;
        let data = self.take(length)?;
        let came_in = data.len();
        let unpacked;
        let (kind, data) = match kind {
            2 => {
                unpacked = inflate(data, MOST_BYTES)?;
                (1, &unpacked[..])
            }
            _ => (kind, data),
        };
        let mut r = Reader(data);
        let columns = match kind {
            0 => {
                r.skip_all()?;
                r.skip_hashes()?;
                let mut all = r.columns()?;
                all.extend(r.columns()?);
                all
            }
            1 => {
                r.skip_hashes()?;
                r.skip()?;
                r.unsigned()?;
                r.unsigned()?;
                r.signed()?;
                r.skip()?;
                r.skip_all()?;
                r.columns()?
            }
            _ => return None,
        };
        let mut all = vec![];
        for (spec, length) in columns {
            let column = r.take(length)?;
            all.push((spec & 7, if spec >> 3 & 1 == 1 { inflate(column, MOST_BYTES)?.into() } else { Cow::from(column) }));
        }
        let bytes: usize = all.iter().map(|(_, column)| column.len()).sum();
        let most = most(bytes.min(came_in.saturating_mul(BEST_RATIO)));
        all.iter().all(|(kind, column)| Reader(column).column_rows(*kind).is_some_and(|n| n <= most)).then_some(())
    }
    /// How many rows the column makes others have.
    fn column_rows(mut self, kind: u64) -> Option<u64> {
        let mut rows = 0u64;
        while kind != 7 && !self.0.is_empty() {
            if kind == 4 {
                rows = rows.checked_add(self.unsigned()?)?;
                continue;
            }
            let run = self.signed()?;
            let (times, values) = match run {
                1.. => (run as u64, 1),
                0 => (self.unsigned()?, 0),
                _ => (1, run.unsigned_abs()),
            };
            let mut n = if values == 0 { times } else { times.checked_mul(values)? };
            for _ in 0..values {
                match kind {
                    5 => self.skip()?,
                    // Rows in the columns that belong to it.
                    0 => n = n.checked_add(self.unsigned()?.checked_mul(times)?)?,
                    _ => drop(self.unsigned()?),
                }
            }
            rows = rows.checked_add(n)?;
        }
        Some(rows)
    }
    fn rows(mut self) -> Option<u64> {
        let mut rows = 0u64;
        while !self.0.is_empty() {
            let run = self.signed()?;
            let n = match run {
                1.. => {
                    self.unsigned()?;
                    run as u64
                }
                0 => self.unsigned()?,
                _ => {
                    (0..run.unsigned_abs()).try_for_each(|_| self.unsigned().map(|_| ()))?;
                    run.unsigned_abs()
                }
            };
            rows = rows.checked_add(n)?;
        }
        Some(rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{write::DeflateEncoder, Compression};
    use std::io::Write;

    fn packed(data: &[u8], level: u32) -> Vec<u8> {
        let mut e = DeflateEncoder::new(vec![], Compression::new(level));
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    // ts: AutomergeChunkGuard › reads what zlib wrote: %s
    // ts: AutomergeChunkGuard › stops at the limit
    // ts: AutomergeChunkGuard › fails for data that ends early or is damaged
    #[test]
    fn unpacks_up_to_a_limit() {
        let noise: Vec<u8> = (1..=100_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
        let text = "the quick brown fox jumps over the lazy dog. ".repeat(3000).into_bytes();
        for data in [vec![], vec![7], vec![0; 300_000], [&noise[..], &text, &noise[..500]].concat(), noise, text] {
            for level in [0, 1, 9] {
                assert!(inflate(&packed(&data, level), data.len() as u64).as_ref() == Some(&data));
            }
        }
        assert!(inflate(&packed(&[0; 100_001], 6), 100_000).is_none());
        let small = packed("hello hello hello, how are you ".repeat(50).as_bytes(), 6);
        for n in 0..small.len() {
            assert!(inflate(&small[..n], 1 << 20).is_none(), "{n} bytes");
            let mut damaged = small.clone();
            damaged[n] ^= 0x55;
            _ = inflate(&damaged, 1 << 20);
        }
    }
}
