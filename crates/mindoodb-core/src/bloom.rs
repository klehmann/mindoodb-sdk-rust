//! Compact summary of a store's entry ids (`bloom-v1`, reference: `bloom.ts`).
use crate::crypto::{b64, unb64};
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};

const SALT: &str = "mindoodb-bloom-v1";
const VERSION: &str = "bloom-v1";
const FALSE_POSITIVES: f64 = 0.01;

/// Wire form.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BloomSummary {
    pub version: String,
    pub total_ids: u64,
    pub bit_count: u64,
    pub hash_count: u64,
    pub salt: String,
    pub bitset_base64: String,
}

pub struct Bloom {
    summary: BloomSummary,
    bits: Vec<u8>,
}

/// Both hashes run over UTF-16 units, as `charCodeAt` does.
fn fnv1a(parts: [&str; 3]) -> u32 {
    parts.iter().flat_map(|p| p.encode_utf16()).fold(0x811c_9dc5, |h, c| (h ^ c as u32).wrapping_mul(0x0100_0193))
}
fn djb2(parts: [&str; 3]) -> u32 {
    parts.iter().flat_map(|p| p.encode_utf16()).fold(5381, |h: u32, c| h.wrapping_mul(33).wrapping_add(c as u32))
}

impl Bloom {
    pub fn new(expected: u64) -> Self {
        let (bit_count, hash_count) = if expected == 0 {
            (64, 2)
        } else {
            let (n, ln2) = (expected as f64, std::f64::consts::LN_2);
            let bits = ((-n * FALSE_POSITIVES.ln()) / (ln2 * ln2)).ceil().max(64.0);
            (bits as u64, ((bits / n) * ln2).round().max(1.0) as u64)
        };
        let summary =
            BloomSummary { version: VERSION.into(), total_ids: 0, bit_count, hash_count, salt: SALT.into(), bitset_base64: String::new() };
        Self { summary, bits: vec![0; bit_count.div_ceil(8) as usize] }
    }
    pub fn insert(&mut self, id: &str) {
        for i in self.indexes(id) {
            self.bits[(i / 8) as usize] |= 1 << (i % 8);
        }
        self.summary.total_ids += 1;
    }
    pub fn into_summary(self) -> BloomSummary {
        BloomSummary { bitset_base64: b64(&self.bits), ..self.summary }
    }

    /// Checks sizes: the summary comes from another machine.
    pub fn from_summary(summary: BloomSummary) -> Result<Self> {
        let bits = unb64(&summary.bitset_base64)?;
        if summary.version == VERSION {
            ensure!(summary.bit_count > 0 && bits.len() as u64 == summary.bit_count.div_ceil(8), "bloom summary has the wrong size");
            ensure!(summary.hash_count <= 64, "bloom summary has too many hashes");
        }
        Ok(Self { summary, bits })
    }
    /// False only for ids that are certainly not in the store. Always true for an
    /// unknown version.
    pub fn might_contain(&self, id: &str) -> bool {
        self.summary.version != VERSION || self.indexes(id).all(|i| self.bits[(i / 8) as usize] & (1 << (i % 8)) != 0)
    }

    fn indexes(&self, id: &str) -> impl Iterator<Item = u64> + use<> {
        let h1 = fnv1a([&self.summary.salt, ":", id]) as u64;
        let h2 = djb2([id, ":", &self.summary.salt]).max(1) as u64;
        let bits = self.summary.bit_count;
        (0..self.summary.hash_count).map(move |i| (h1 + i * h2) % bits)
    }
}
