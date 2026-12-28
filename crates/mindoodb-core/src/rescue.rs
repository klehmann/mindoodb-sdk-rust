//! What brings a person back who lost all devices (docs/userkeys.md §12 in the TypeScript
//! repo): a rescue device, whose private keys exist only encrypted with a secret, and the
//! packages in which contacts hand over their share of that secret.
//!
//! Everything here has to fit into QR codes. So the keys are reduced to the seed and the
//! two primes, from which the rest is calculated again.
use crate::crypto::{aes_open_with, aes_seal_with, b64, b64url, derive_key, fingerprint, random, unb64, unb64url};
use crate::crypto::{MIN_PBKDF2_ITERATIONS, PBKDF2_ITERATIONS};
use crate::shamir;
use crate::user::{OpenPair, PrivateUserId};
use anyhow::{anyhow, ensure, Result};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;

const BLOB: &[u8] = b"mindoodb-rescue-device-v1";
const BLOB_VERSION: u8 = 1;
const PACKAGE: &[u8] = b"mindoodb-recovery-package-v1";
const PREFIX: &str = "mdbrescue1.";
const KIND: &str = "mindoodb-recovery-share";
/// Nothing that looks like something else.
const LETTERS: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";

/// Why a way back could not be set up or used.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Problem {
    // ---- setting up and helping
    SelfGrantRequired,
    TooFewContacts,
    ContactIsSelf,
    ContactWithoutKey,
    NoUserKey,
    NoDefaultKey,
    NotAContact,
    NoSetup,
    // ---- packages
    Malformed,
    WrongPassword,
    TooFew,
    Mismatch,
    Duplicate,
    CannotOpen,
    // ---- coming back
    NoServer,
    TenantNotFound,
    /// The server does not accept the rescue device, for example since there is a newer one.
    NotCertified,
    SyncFailed,
    DeviceNotOnGrant,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryError {
    pub problem: Problem,
    pub text: String,
    /// Whom it is about.
    pub usernames: Vec<String>,
}
impl RecoveryError {
    pub(crate) fn new(problem: Problem, text: impl Into<String>) -> Self {
        Self { problem, text: text.into(), usernames: vec![] }
    }
    pub(crate) fn about(problem: Problem, text: impl Into<String>, usernames: Vec<String>) -> Self {
        Self { usernames, ..Self::new(problem, text) }
    }
}
impl fmt::Display for RecoveryError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&self.text)
    }
}
impl std::error::Error for RecoveryError {}

/// JavaScript may have written a whole number with a decimal point.
pub(crate) fn whole<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<i64, D::Error> {
    f64::deserialize(d).map(|n| n as i64)
}

/// A device of a person that no hardware holds, with its keys open.
#[derive(Clone)]
pub struct RescueDevice {
    signing: OpenPair,
    encryption: OpenPair,
}
impl RescueDevice {
    /// A new one, the secret and the keys encrypted with it.
    pub fn generate() -> Result<(Self, [u8; 32], String)> {
        let seed = random::<32>();
        let pair = OpenPair::rsa()?;
        let [p, q] = pair.primes()?;
        // From the primes at once, so that a key that would not come back is never used.
        let new = Self::from_parts(&seed, &p, &q)?;
        ensure!(new.encryption.public_key == pair.public_key, "the rescue device's keys cannot be restored");
        let mut plain = [&[BLOB_VERSION][..], &seed].concat();
        for prime in [p, q] {
            plain.extend((prime.len() as u16).to_be_bytes());
            plain.extend(prime);
        }
        let (secret, iv) = (random::<32>(), random::<12>());
        let blob = b64(&[&iv[..], &aes_seal_with(&secret, &iv, &plain, BLOB)?].concat());
        Ok((new, secret, blob))
    }
    pub fn open(secret: &[u8], blob: &str) -> Result<Self> {
        let blob = unb64(blob)?;
        let wrong = || anyhow!("The recovery shares do not open this rescue device.");
        let (iv, data) = blob.split_at_checked(12).ok_or_else(wrong)?;
        ensure!(secret.len() == 32, "recovery secret must be 32 bytes");
        let plain = aes_open_with(secret, iv, data, BLOB).map_err(|_| wrong())?;
        let damaged = || anyhow!("damaged rescue device keys");
        let (version, rest) = plain.split_first().ok_or_else(damaged)?;
        ensure!(*version == BLOB_VERSION, "unknown rescue device format");
        let (seed, mut rest) = rest.split_first_chunk::<32>().ok_or_else(damaged)?;
        let mut prime = || -> Result<&[u8]> {
            let (len, after) = rest.split_first_chunk::<2>().ok_or_else(damaged)?;
            let (prime, after) = after.split_at_checked(u16::from_be_bytes(*len) as usize).ok_or_else(damaged)?;
            rest = after;
            Ok(prime)
        };
        let (p, q) = (prime()?, prime()?);
        ensure!(rest.is_empty(), damaged());
        Self::from_parts(seed, p, q)
    }
    fn from_parts(seed: &[u8; 32], p: &[u8], q: &[u8]) -> Result<Self> {
        Ok(Self { signing: OpenPair::from_seed(seed)?, encryption: OpenPair::from_primes(p, q)? })
    }
    pub fn signing_public_key(&self) -> &str {
        &self.signing.public_key
    }
    pub fn encryption_public_key(&self) -> &str {
        &self.encryption.public_key
    }
    /// Of the signing key.
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.signing.public_key)
    }
    /// To work in a tenant with it.
    pub fn user(&self, username: &str, password: &str) -> Result<PrivateUserId> {
        PrivateUserId::from_pairs(username, &self.signing, &self.encryption, password)
    }
}

/// What a contact hands over. Without its password it is of no use, and one alone opens
/// nothing.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HelperPackage {
    pub v: u32,
    pub kind: String,
    pub tenant_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_url: Option<String>,
    /// Who comes back.
    pub username: String,
    /// The document with the contacts.
    pub setup_doc_id: String,
    #[serde(deserialize_with = "whole")]
    pub threshold: i64,
    pub rescue_signing_key_fingerprint: String,
    /// "admin" if the rescue device is on the grant instead of certified. Then an
    /// administrator has to add the new device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rescue_approval: Option<String>,
    pub rescue_blob: String,
    pub share: String,
    /// Who helps, to show it.
    pub helper: String,
    #[serde(deserialize_with = "whole")]
    pub created_at: i64,
}

/// An opened rescue device and where it belongs.
#[derive(Clone)]
pub struct Recovery {
    pub tenant_id: String,
    pub server_url: Option<String>,
    pub username: String,
    pub setup_doc_id: String,
    pub helpers: Vec<String>,
    /// An administrator has to add the new device.
    pub by_admin: bool,
    pub device: RescueDevice,
}

/// About 59 bits, in groups of four.
pub fn package_password() -> String {
    let four = || -> String { (0..4).map(|_| LETTERS[shamir::below(LETTERS.len())] as char).collect() };
    [four(), four(), four()].join("-")
}
/// As typed: case, blanks and dashes do not matter.
pub fn clean_password(password: &str) -> String {
    password.to_lowercase().chars().filter(char::is_ascii_alphanumeric).collect()
}
/// The package in whatever was pasted or scanned.
pub fn find_package(text: &str) -> Option<&str> {
    find_text(PREFIX, text)
}
fn find_text<'a>(prefix: &str, text: &'a str) -> Option<&'a str> {
    text.match_indices(prefix).find_map(|(at, _)| {
        let rest = &text[at..];
        let more = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
        let end = rest[prefix.len()..].find(|c| !more(c)).map_or(rest.len(), |n| n + prefix.len());
        (end > prefix.len()).then(|| &rest[..end])
    })
}
/// Something as text that only a password opens. `prefix` says what it is.
pub(crate) fn lock_text(prefix: &str, context: &[u8], what: &impl Serialize, password: &str) -> Result<String> {
    let (salt, iv) = (random::<16>(), random::<12>());
    let key = derive_key(password, &salt, PBKDF2_ITERATIONS);
    let data = aes_seal_with(&key, &iv, &serde_json::to_vec(what)?, context)?;
    Ok(format!("{prefix}{}", b64url(&[&salt[..], &iv, &PBKDF2_ITERATIONS.to_be_bytes(), &data].concat())))
}
pub(crate) fn unlock_text<T: DeserializeOwned>(prefix: &str, context: &[u8], text: &str, password: &str) -> Result<T, RecoveryError> {
    let damaged = || RecoveryError::new(Problem::Malformed, "The recovery package is damaged.");
    let found = find_text(prefix, text).ok_or_else(|| RecoveryError::new(Problem::Malformed, "This is not a recovery package."))?;
    let bytes = unb64url(&found[prefix.len()..]).map_err(|_| damaged())?;
    let (salt, rest) = bytes.split_first_chunk::<16>().ok_or_else(damaged)?;
    let (iv, rest) = rest.split_first_chunk::<12>().ok_or_else(damaged)?;
    let (iterations, data) = rest.split_first_chunk::<4>().ok_or_else(damaged)?;
    let iterations = u32::from_be_bytes(*iterations);
    if data.len() < 16 || !(MIN_PBKDF2_ITERATIONS..=10_000_000).contains(&iterations) {
        return Err(damaged());
    }
    let key = derive_key(password, salt, iterations);
    let wrong = |_| RecoveryError::new(Problem::WrongPassword, "The password does not open this package.");
    let plain = aes_open_with(&key, iv, data, context).map_err(wrong)?;
    serde_json::from_slice(&plain).map_err(|_| damaged())
}

impl HelperPackage {
    pub(crate) const KIND: &str = KIND;

    /// As text to send, with a password that goes another way.
    pub fn lock(&self, password: &str) -> Result<String> {
        let password = clean_password(password);
        ensure!(password.len() >= 8, "The package password is too short.");
        lock_text(PREFIX, PACKAGE, self, &password)
    }
    pub fn unlock(text: &str, password: &str) -> Result<Self, RecoveryError> {
        let read: Self = unlock_text(PREFIX, PACKAGE, text, &clean_password(password))?;
        if read.v == 1 && read.kind == KIND {
            Ok(read)
        } else {
            Err(RecoveryError::new(Problem::Malformed, "The recovery package is damaged."))
        }
    }
}

impl Recovery {
    /// From packages of different contacts.
    pub fn combine(packages: &[HelperPackage]) -> Result<Self, RecoveryError> {
        let fail = |problem, text: &str| Err(RecoveryError::new(problem, text));
        let Some(first) = packages.first() else { return fail(Problem::TooFew, "No recovery packages.") };
        let setup = |p: &HelperPackage| {
            let device = (p.rescue_blob.clone(), p.rescue_signing_key_fingerprint.clone());
            (p.setup_doc_id.clone(), p.tenant_id.clone(), p.username.clone(), device)
        };
        if packages.iter().any(|p| setup(p) != setup(first)) {
            return fail(Problem::Mismatch, "The packages belong to different recovery setups.");
        }
        let broken = |_| RecoveryError::new(Problem::Malformed, "The recovery package is damaged.");
        let shares: Vec<Vec<u8>> = packages.iter().map(|p| unb64(&p.share)).collect::<Result<_>>().map_err(broken)?;
        if (1..shares.len()).any(|i| shares[..i].contains(&shares[i])) {
            return fail(Problem::Duplicate, "The same contact's package was given twice.");
        }
        let needed = first.threshold.max(2);
        if (shares.len() as i64) < needed {
            return fail(Problem::TooFew, &format!("Packages from {needed} different contacts are needed."));
        }
        let device = shamir::combine(&shares).and_then(|secret| RescueDevice::open(&secret, &first.rescue_blob));
        let device = device.ok().filter(|d| d.fingerprint() == first.rescue_signing_key_fingerprint);
        let Some(device) = device else { return fail(Problem::CannotOpen, "The packages do not open the rescue device.") };
        Ok(Self {
            tenant_id: first.tenant_id.clone(),
            server_url: packages.iter().filter_map(|p| p.server_url.clone()).find(|u| !u.is_empty()),
            username: first.username.clone(),
            setup_doc_id: first.setup_doc_id.clone(),
            helpers: packages.iter().map(|p| p.helper.clone()).collect(),
            by_admin: packages.iter().any(|p| p.rescue_approval.as_deref() == Some("admin")),
            device,
        })
    }
}
