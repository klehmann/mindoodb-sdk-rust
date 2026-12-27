//! `application/octet-stream` framing of getEntriesBinary / putEntriesBinary.
use anyhow::{bail, Result};
use serde::Serialize;
use serde_json::Value;

pub const GET_FORMAT: &str = "mdb-entries-v2";
pub const PUT_FORMAT: &str = "mdb-put-v2";

pub fn put_json<T: Serialize>(out: &mut Vec<u8>, v: &T) -> Result<()> {
    let at = out.len();
    out.extend_from_slice(&[0; 4]);
    serde_json::to_writer(&mut *out, v)?;
    let n = (out.len() - at - 4) as u32;
    out[at..at + 4].copy_from_slice(&n.to_be_bytes());
    Ok(())
}
pub fn put_chunk(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}

/// Iterates over the length-prefixed chunks without copying.
pub struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn next_chunk(&mut self) -> Result<Option<&'a [u8]>> {
        if self.0.is_empty() {
            return Ok(None);
        }
        if self.0.len() < 4 {
            bail!("Truncated binary message");
        }
        let n = u32::from_be_bytes(self.0[..4].try_into()?) as usize;
        if self.0.len() - 4 < n {
            bail!("Truncated binary message ({n} bytes expected)");
        }
        let chunk = &self.0[4..4 + n];
        self.0 = &self.0[4 + n..];
        Ok(Some(chunk))
    }
    pub fn require(&mut self) -> Result<&'a [u8]> {
        match self.next_chunk()? {
            Some(c) => Ok(c),
            None => bail!("Truncated binary message"),
        }
    }
}

/// One decoded body: the batch header and `(metadata, payload)` per entry.
#[derive(Debug, PartialEq)]
pub struct Message {
    pub header: Value,
    pub entries: Vec<(Value, Vec<u8>)>,
}

impl Message {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        put_json(&mut out, &self.header)?;
        for (meta, payload) in &self.entries {
            put_json(&mut out, meta)?;
            put_chunk(&mut out, payload);
        }
        Ok(out)
    }
    /// Size of [`encode`](Self::encode), to split batches at a server's body limit.
    pub fn encoded_len(&self) -> Result<usize> {
        let mut n = 4 + serde_json::to_vec(&self.header)?.len();
        for (meta, payload) in &self.entries {
            n += 8 + serde_json::to_vec(meta)?.len() + payload.len();
        }
        Ok(n)
    }
    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut r = Reader(body);
        let header = serde_json::from_slice(r.require()?)?;
        let mut entries = vec![];
        while let Some(meta) = r.next_chunk()? {
            entries.push((serde_json::from_slice(meta)?, r.require()?.to_vec()));
        }
        Ok(Self { header, entries })
    }
}

/// Bytes of a limit like `5mb`, `512kb` or `1000`.
pub fn size(limit: &str) -> Option<usize> {
    let limit = limit.trim().to_lowercase();
    let digits = limit.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    let unit = match &limit[digits.len()..] {
        "" | "b" => 1.0,
        "kb" => 1024.0,
        "mb" => 1024.0 * 1024.0,
        "gb" => 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    digits.trim().parse::<f64>().ok().filter(|n| *n > 0.0).map(|n| (n * unit) as usize)
}
