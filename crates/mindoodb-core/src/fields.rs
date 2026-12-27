//! Single encrypted fields in documents that others may read (reference:
//! `encryptedFields.ts`). `<name>_encrypted` holds the ciphertext as base64 and
//! `<name>_encrypted_key` the id of its key, unless that is the tenant's.
use crate::crypto::{b64, unb64};
use crate::keys::DEFAULT_KEY;
use crate::tenant::Tenant;
use anyhow::Result;
use serde_json::Value;

/// The key of a field: `over`, else what the document names, else the tenant's.
pub fn key_id<'a>(data: &'a Value, field: &str, over: Option<&'a str>) -> &'a str {
    let named = data.get(format!("{field}_key")).and_then(Value::as_str);
    let given = |k: &&str| !k.trim().is_empty();
    over.filter(given).or(named.filter(given)).unwrap_or(DEFAULT_KEY)
}
/// None if there is nothing in the field or it cannot be read here.
pub fn decrypt(data: &Value, field: &str, over: Option<&str>, open: impl FnOnce(&[u8], &str) -> Result<Vec<u8>>) -> Option<String> {
    let sealed = data.get(field)?.as_str().filter(|s| !s.is_empty())?;
    let plain = open(&unb64(sealed).ok()?, key_id(data, field, over)).ok()?;
    Some(String::from_utf8_lossy(&plain).into_owned())
}

impl Tenant {
    /// What to store in an encrypted field. Name a key other than the tenant's in
    /// `<field>_key`, so that readers find it.
    pub fn encrypt_field(&self, text: &str, key_id: Option<&str>) -> Result<String> {
        Ok(b64(&self.encrypt(text.as_bytes(), key_id.unwrap_or(DEFAULT_KEY))?))
    }
    /// Reads an encrypted field of a document (see `Document::to_json`). None if there
    /// is nothing in it or its key is not here.
    pub fn decrypt_field(&self, data: &Value, field: &str, key_id: Option<&str>) -> Option<String> {
        decrypt(data, field, key_id, |sealed, key| self.decrypt(sealed, key))
    }
}
