//! Store entry metadata and the canonical byte layouts that are signed
//! (reference: `crypto/EntrySignature.ts`, `crypto/WitnessReceipt.ts`).
use crate::crypto::{b64, sha256_hex, unb64, verify_ed25519, Checked};
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Metadata in its JSON form (binary fields are base64), as on the wire and in
/// the SQLite `metadata_json` column. Fields this code does not know are kept.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryMeta {
    pub entry_type: String,
    pub id: String,
    pub content_hash: String,
    pub doc_id: String,
    pub dependency_ids: Vec<String>,
    pub created_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receipt_order: Option<i64>,
    pub created_by_public_key: String,
    pub decryption_key_id: String,
    pub signature: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata_signature: Option<String>,
    pub original_size: i64,
    pub encrypted_size: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub received_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub received_by_public_key: Option<String>,
    #[serde(default, deserialize_with = "stored_signature", skip_serializing_if = "Option::is_none")]
    pub received_date_signature: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attachment_refs: Option<Vec<AttachmentRef>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provenance: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipients: Option<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Base64, or the index-keyed object `{"0":172,"1":92}` that older TypeScript
/// SQLite stores wrote for this field.
fn stored_signature<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Ok(match Option::<Value>::deserialize(d)? {
        None => None,
        Some(Value::String(s)) => Some(s),
        Some(Value::Object(o)) => {
            let byte = |i: usize| o.get(&i.to_string()).and_then(Value::as_u64).unwrap_or(0) as u8;
            Some(b64(&(0..o.len()).map(byte).collect::<Vec<_>>()))
        }
        Some(_) => return Err(serde::de::Error::custom("receivedDateSignature must be base64")),
    })
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentRef {
    pub attachment_id: String,
    pub last_chunk_id: String,
    pub size: i64,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Clone, Debug)]
pub struct Entry {
    pub meta: EntryMeta,
    pub data: Vec<u8>,
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}
fn put_str(out: &mut Vec<u8>, s: &str) {
    put_bytes(out, s.as_bytes());
}

/// Fields of the author layout, borrowed from an entry or a provenance record.
struct Fields<'a> {
    entry_type: &'a str,
    id: &'a str,
    doc_id: &'a str,
    key_id: &'a str,
    created_at: i64,
    deps: Vec<&'a str>,
    content_hash: &'a str,
    author: &'a str,
    refs: Vec<(&'a str, &'a str, i64)>,
    provenance: Option<&'a Value>,
    recipients: Option<&'a Value>,
}

fn build(f: &Fields) -> Result<Vec<u8>> {
    let mut o = Vec::with_capacity(512);
    o.push(1);
    for s in [f.entry_type, f.id, f.doc_id, f.key_id] {
        put_str(&mut o, s);
    }
    o.extend_from_slice(&f.created_at.to_be_bytes());
    o.extend_from_slice(&(f.deps.len() as u32).to_be_bytes());
    for d in &f.deps {
        put_str(&mut o, d);
    }
    put_str(&mut o, f.content_hash);
    put_str(&mut o, f.author);
    if !f.refs.is_empty() {
        o.extend_from_slice(&(f.refs.len() as u32).to_be_bytes());
        for (a, c, size) in &f.refs {
            put_str(&mut o, a);
            put_str(&mut o, c);
            o.extend_from_slice(&size.to_be_bytes());
        }
    }
    if let Some(p) = f.provenance {
        o.push(2);
        put_str(&mut o, str_of(p, "sourceTenantId")?);
        put_str(&mut o, str_of(p, "sourceDbId")?);
        put_bytes(&mut o, &build(&fields_from_json(&p["source"])?)?);
        let sig = match p.get("sourceMetadataSignature").and_then(Value::as_str) {
            Some(s) => unb64(s)?,
            None => vec![],
        };
        put_bytes(&mut o, &sig);
    }
    if let Some(r) = f.recipients {
        let has = |v: &Value| v["wraps"].as_array().is_some_and(|a| !a.is_empty());
        if has(r) || r["partial"].as_array().is_some_and(|t| t.iter().any(has)) {
            o.push(3);
            put_str(&mut o, &serde_json::to_string(r)?);
        }
    }
    Ok(o)
}

fn str_of<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    match v.get(key).and_then(Value::as_str) {
        Some(s) => Ok(s),
        None => bail!("provenance field {key} is missing"),
    }
}

fn fields_from_json(v: &Value) -> Result<Fields<'_>> {
    let mut refs = vec![];
    for r in v["attachmentRefs"].as_array().into_iter().flatten() {
        refs.push((str_of(r, "attachmentId")?, str_of(r, "lastChunkId")?, r["size"].as_i64().unwrap_or(0)));
    }
    Ok(Fields {
        entry_type: str_of(v, "entryType")?,
        id: str_of(v, "id")?,
        doc_id: str_of(v, "docId")?,
        key_id: str_of(v, "decryptionKeyId")?,
        created_at: v["createdAt"].as_i64().unwrap_or(0),
        deps: v["dependencyIds"].as_array().into_iter().flatten().filter_map(Value::as_str).collect(),
        content_hash: str_of(v, "contentHash")?,
        author: str_of(v, "createdByPublicKey")?,
        refs,
        provenance: v.get("provenance").filter(|p| !p.is_null()),
        recipients: v.get("recipients").filter(|p| !p.is_null()),
    })
}

/// What the author of the original entry signed, from the record a copy carries.
pub(crate) fn provenance_source_bytes(record: &Value) -> Result<Vec<u8>> {
    build(&fields_from_json(&record["source"])?)
}

impl EntryMeta {
    /// Bytes covered by `metadataSignature`.
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        build(&Fields {
            entry_type: &self.entry_type,
            id: &self.id,
            doc_id: &self.doc_id,
            key_id: &self.decryption_key_id,
            created_at: self.created_at,
            deps: self.dependency_ids.iter().map(String::as_str).collect(),
            content_hash: &self.content_hash,
            author: &self.created_by_public_key,
            refs: self.attachment_refs.iter().flatten().map(|r| (r.attachment_id.as_str(), r.last_chunk_id.as_str(), r.size)).collect(),
            provenance: self.provenance.as_ref(),
            recipients: self.recipients.as_ref(),
        })
    }

    /// Bytes covered by a server's witness receipt.
    pub fn witness_bytes(&self, db_id: &str, received_at: i64, witness_pem: &str) -> Vec<u8> {
        let mut o = vec![1];
        for s in [&self.entry_type, db_id, &self.content_hash, &self.id, &self.doc_id, &self.decryption_key_id] {
            put_str(&mut o, s);
        }
        o.extend_from_slice(&self.created_at.to_be_bytes());
        put_str(&mut o, &self.created_by_public_key);
        o.extend_from_slice(&received_at.to_be_bytes());
        put_str(&mut o, witness_pem);
        o
    }

    /// Checks the receipt against the key it names (not whether that key is
    /// trusted). False for an incomplete receipt or unusable key material.
    pub fn verify_witness(&self, db_id: &str) -> bool {
        let (Some(at), Some(by), Some(sig)) = (self.received_at, &self.received_by_public_key, &self.received_date_signature) else {
            return false;
        };
        // The same receipts are asked about whenever a document is read or listed.
        let message = self.witness_bytes(db_id, at, by);
        let known = Checked::of(&[by.as_bytes(), &message, sig.as_bytes()]);
        if known.is_there() {
            return true;
        }
        let is_ok = unb64(sig).and_then(|sig| verify_ed25519(by, &message, &sig)).unwrap_or(false);
        if is_ok {
            known.keep();
        }
        is_ok
    }

    /// Its signatures are asked for soon: that of the author when its content is there, that of the server when it is judged.
    #[cfg(target_family = "wasm")]
    pub(crate) fn check_soon(&self, db_id: &str) {
        if let (Some(sig), Ok(message)) = (&self.metadata_signature, self.signing_bytes()) {
            crate::crypto::soon(&self.created_by_public_key, message, sig);
        }
        if let (Some(at), Some(by), Some(sig)) = (self.received_at, &self.received_by_public_key, &self.received_date_signature) {
            crate::crypto::soon(by, self.witness_bytes(db_id, at, by), sig);
        }
    }

    pub fn receipt_scheme(&self) -> Option<&str> {
        self.extra.get("receiptScheme").and_then(Value::as_str)
    }

    /// Written since there are witnesses. `entryVersion` says so, but it is not signed, and
    /// whoever passes an entry on could take it off. The signature of the metadata came later
    /// than `entryVersion`: every genuine entry that has one has the other.
    pub fn is_versioned(&self) -> bool {
        self.metadata_signature.is_some() || self.extra.get("entryVersion").is_some_and(|v| !v.is_null())
    }
    /// Written by a witness-aware client but not yet accepted by a server.
    pub fn is_provisional(&self) -> bool {
        self.received_at.is_none() && self.is_versioned()
    }

    /// The time an entry is ordered and judged at: the witness time, `now` while
    /// it is provisional, `createdAt` for entries older than witnesses.
    pub fn trusted_time(&self, now: i64) -> i64 {
        self.received_at.unwrap_or(if self.is_provisional() { now } else { self.created_at })
    }
}

impl Entry {
    /// Content hash and author signature. Does NOT decide whether the author is
    /// trusted; that is a directory question.
    pub fn verify(&self) -> Result<()> {
        if sha256_hex(&self.data) != self.meta.content_hash {
            bail!("content hash mismatch: {}", self.meta.id);
        }
        let by = &self.meta.created_by_public_key;
        let ok = match &self.meta.metadata_signature {
            // Another worker may have checked it, see `check_soon`.
            Some(sig) if cfg!(target_family = "wasm") => {
                let message = self.meta.signing_bytes()?;
                Checked::of(&[by.as_bytes(), &message, sig.as_bytes()]).take() || verify_ed25519(by, &message, &unb64(sig)?)?
            }
            Some(sig) => verify_ed25519(&self.meta.created_by_public_key, &self.meta.signing_bytes()?, &unb64(sig)?)?,
            None => verify_ed25519(&self.meta.created_by_public_key, &self.data, &unb64(&self.meta.signature)?)?,
        };
        if !ok {
            bail!("invalid author signature: {}", self.meta.id);
        }
        Ok(())
    }

    /// Like `verify`, and refuses the older signature that covers only the content.
    /// For tenants that demand signed metadata from a certain time on.
    pub fn verify_metadata_signed(&self) -> Result<()> {
        if self.meta.metadata_signature.is_none() {
            bail!("entry has no metadata signature: {}", self.meta.id);
        }
        self.verify()
    }

    pub fn sign(&mut self, id: &crate::Identity) -> Result<()> {
        self.meta.signature = b64(&id.sign(&self.data));
        self.meta.metadata_signature = Some(b64(&id.sign(&self.meta.signing_bytes()?)));
        Ok(())
    }
}
