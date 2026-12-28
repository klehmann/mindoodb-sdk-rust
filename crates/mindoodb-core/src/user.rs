//! Identity files: a user name with password-protected keys (same JSON as in
//! TypeScript, `PrivateUserId`).
use crate::crypto::{lock_key, pem, random, unlock_key, EncryptedPrivateKey, Identity};
use anyhow::{anyhow, Context, Result};
use ed25519_dalek::{pkcs8::EncodePublicKey as _, SigningKey};
use getrandom::{rand_core::UnwrapErr, SysRng};
use rsa::pkcs8::EncodePrivateKey as _;
use serde::{Deserialize, Serialize};

pub(crate) const SIGNING: &str = "signing";
const ENCRYPTION: &str = "encryption";
pub(crate) const USER_KEY: &str = "userkey";
pub(crate) const SELF_GRANT: &str = "deviceselfgrant";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyPair {
    /// PEM
    pub public_key: String,
    pub private_key: EncryptedPrivateKey,
}

/// A key pair that is not locked with a password.
#[derive(Clone)]
pub(crate) struct OpenPair {
    pub public_key: String,
    /// PKCS#8
    pub private: Vec<u8>,
}
impl OpenPair {
    pub fn ed25519() -> Result<Self> {
        Self::from_seed(&random::<32>())
    }
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self> {
        let public = SigningKey::from_bytes(seed).verifying_key().to_public_key_der().map_err(|e| anyhow!("{e}"))?;
        // PKCS#8 version 1. The crate writes version 2, which WebCrypto does not read.
        let mut private = vec![0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];
        private.extend(seed);
        Ok(Self { public_key: pem(public.as_bytes()), private })
    }
    pub fn rsa() -> Result<Self> {
        Self::from_rsa(rsa::PrivateKey::new(&mut UnwrapErr(SysRng), 3072)?)
    }
    /// The primes of an RSA key, big-endian without zeros in front.
    pub fn primes(&self) -> Result<[Vec<u8>; 2]> {
        use rsa::{pkcs8::DecodePrivateKey as _, traits::PrivateKeyParts as _};
        let key = rsa::PrivateKey::from_pkcs8_der(&self.private)?;
        let bytes = |p: &rsa::BoxedUint| p.to_be_bytes().iter().copied().skip_while(|b| *b == 0).collect();
        let all: Vec<Vec<u8>> = key.primes().iter().map(|p| bytes(p.as_ref())).collect();
        all.try_into().map_err(|_| anyhow!("not an RSA key with two primes"))
    }
    pub fn from_primes(p: &[u8], q: &[u8]) -> Result<Self> {
        let number = rsa::BoxedUint::from_be_slice_vartime;
        Self::from_rsa(rsa::PrivateKey::from_p_q(number(p), number(q), rsa::BoxedUint::from(65537u64))?)
    }
    fn from_rsa(key: rsa::PrivateKey) -> Result<Self> {
        let public = key.to_public_key().to_public_key_der()?;
        Ok(Self { public_key: pem(public.as_bytes()), private: key.to_pkcs8_der()?.as_bytes().to_vec() })
    }
    pub fn lock(&self, password: &str, purpose: &str) -> Result<KeyPair> {
        Ok(KeyPair { public_key: self.public_key.clone(), private_key: lock_key(&self.private, password, purpose)? })
    }
}

impl KeyPair {
    /// Ed25519
    pub fn signing(password: &str) -> Result<Self> {
        OpenPair::ed25519()?.lock(password, SIGNING)
    }
    /// RSA-OAEP with 3072 bits
    pub fn encryption(password: &str) -> Result<Self> {
        OpenPair::rsa()?.lock(password, ENCRYPTION)
    }
    fn relock(&self, old: &str, new: &str, purpose: &str) -> Result<Self> {
        let private_key = lock_key(&unlock_key(&self.private_key, old, purpose)?, new, purpose)?;
        Ok(Self { public_key: self.public_key.clone(), private_key })
    }
}

/// One device of a user.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrivateUserId {
    pub username: String,
    pub user_signing_key_pair: KeyPair,
    pub user_encryption_key_pair: KeyPair,
    /// The person's key that all their devices share.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_key_pair: Option<KeyPair>,
    /// Signs new devices of the person.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_self_grant_key_pair: Option<KeyPair>,
}

/// What an administrator needs to register the device.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicUserId {
    pub username: String,
    pub user_signing_public_key: String,
    pub user_encryption_public_key: String,
}

impl PrivateUserId {
    pub(crate) fn from_pairs(username: &str, signing: &OpenPair, encryption: &OpenPair, password: &str) -> Result<Self> {
        Ok(Self {
            username: username.into(),
            user_signing_key_pair: signing.lock(password, SIGNING)?,
            user_encryption_key_pair: encryption.lock(password, ENCRYPTION)?,
            user_key_pair: None,
            device_self_grant_key_pair: None,
        })
    }
    pub fn create(username: &str, password: &str) -> Result<Self> {
        Ok(Self {
            username: username.into(),
            user_signing_key_pair: KeyPair::signing(password)?,
            user_encryption_key_pair: KeyPair::encryption(password)?,
            user_key_pair: None,
            device_self_grant_key_pair: None,
        })
    }
    pub fn to_public(&self) -> PublicUserId {
        PublicUserId {
            username: self.username.clone(),
            user_signing_public_key: self.user_signing_key_pair.public_key.clone(),
            user_encryption_public_key: self.user_encryption_key_pair.public_key.clone(),
        }
    }
    pub fn unlock(&self, password: &str) -> Result<Identity> {
        let signing = unlock_key(&self.user_signing_key_pair.private_key, password, SIGNING).context("signing key")?;
        let encryption = unlock_key(&self.user_encryption_key_pair.private_key, password, ENCRYPTION).context("encryption key")?;
        Identity::from_pkcs8(&self.username, &self.user_signing_key_pair.public_key, &signing, &encryption)
    }
    /// An open identity, encrypted with this password.
    pub(crate) fn of(who: &Identity, password: &str) -> Result<Self> {
        let encryption = OpenPair { public_key: who.encryption_public_pem()?, private: who.encryption_pkcs8()? };
        Self::from_pairs(&who.username, &OpenPair::from_seed(&who.signing_seed())?, &encryption, password)
    }
    /// Adds the keys of the person if they are missing.
    pub fn ensure_user_key(&mut self, password: &str) -> Result<()> {
        if self.user_key_pair.is_none() {
            self.user_key_pair = Some(OpenPair::rsa()?.lock(password, USER_KEY)?);
        }
        if self.device_self_grant_key_pair.is_none() {
            self.device_self_grant_key_pair = Some(OpenPair::ed25519()?.lock(password, SELF_GRANT)?);
        }
        Ok(())
    }
    pub fn change_password(&self, old: &str, new: &str) -> Result<Self> {
        // The person's keys can be fetched again from another device. An unreadable
        // one must not lock the user out, so it is left out.
        let optional = |k: &Option<KeyPair>, purpose| k.as_ref().and_then(|k| k.relock(old, new, purpose).ok());
        Ok(Self {
            username: self.username.clone(),
            user_signing_key_pair: self.user_signing_key_pair.relock(old, new, SIGNING)?,
            user_encryption_key_pair: self.user_encryption_key_pair.relock(old, new, ENCRYPTION)?,
            user_key_pair: optional(&self.user_key_pair, USER_KEY),
            device_self_grant_key_pair: optional(&self.device_self_grant_key_pair, SELF_GRANT),
        })
    }
}
