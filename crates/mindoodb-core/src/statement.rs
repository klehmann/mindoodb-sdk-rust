//! Statements an app lets a person sign, such as an approval. The key of a device also signs
//! entries and login challenges, so an app must not get a signature over bytes of its
//! choice: the purpose goes in front, and only listed ones are allowed.
use crate::crypto::verify_ed25519;
use crate::Tenant;
use anyhow::{ensure, Result};
use std::fmt;

/// An approval or countersignature.
pub const SEAL: &str = "mindoodb-seal/v1";
/// Adding one is a decision about security. Each has to start with a letter: entries start
/// with a version byte.
const PURPOSES: &[&str] = &[SEAL];
/// A person is to read them.
pub const MAX_STATEMENT: usize = 256 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnknownPurpose(pub String);
impl fmt::Display for UnknownPurpose {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "\"{}\" is not an allowed signing domain (expected one of: {})", self.0, PURPOSES.join(", "))
    }
}
impl std::error::Error for UnknownPurpose {}

pub fn is_known_purpose(purpose: &str) -> bool {
    PURPOSES.contains(&purpose)
}
/// What the signature covers. Whoever verifies one must build it anew.
pub fn statement_bytes(purpose: &str, statement: &[u8]) -> Result<Vec<u8>> {
    ensure!(is_known_purpose(purpose), UnknownPurpose(purpose.into()));
    ensure!(statement.len() <= MAX_STATEMENT, "Statement too large ({} bytes, max {MAX_STATEMENT})", statement.len());
    Ok([purpose.as_bytes(), &[0], statement].concat())
}
impl Tenant {
    pub fn sign_statement(&self, purpose: &str, statement: &[u8]) -> Result<Vec<u8>> {
        Ok(self.sign(&statement_bytes(purpose, statement)?))
    }
}
/// Whether the owner of the key made it. Not whether a tenant trusts them now: they may have
/// left, or be from another tenant.
pub fn verify_statement(purpose: &str, statement: &[u8], signature: &[u8], pem: &str) -> Result<bool> {
    Ok(verify_ed25519(pem, &statement_bytes(purpose, statement)?, signature).unwrap_or(false))
}
