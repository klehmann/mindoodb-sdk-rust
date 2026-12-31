use crate::lock::Mutex;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, bail, ensure, Context, Result};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use curve25519_dalek::edwards::EdwardsBasepointTable;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::BasepointTable;
use ed25519_dalek::pkcs8::{DecodePrivateKey, DecodePublicKey};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use getrandom::{rand_core::UnwrapErr, SysRng};
use rsa::{Oaep, PrivateKey as RsaPrivateKey, PublicKey as RsaPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

pub fn b64(b: &[u8]) -> String {
    STANDARD.encode(b)
}
pub fn unb64(s: &str) -> Result<Vec<u8>> {
    Ok(STANDARD.decode(s)?)
}
/// For links.
pub fn b64url(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}
pub fn unb64url(s: &str) -> Result<Vec<u8>> {
    Ok(URL_SAFE_NO_PAD.decode(s)?)
}
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
pub fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}
pub fn sha256_hex(b: &[u8]) -> String {
    hex(&Sha256::digest(b))
}
pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("system random source");
    b
}

pub fn aes_seal(key: &[u8], iv: &[u8; 12], plain: &[u8]) -> Result<Vec<u8>> {
    let c = Aes256Gcm::new_from_slice(key).map_err(|_| anyhow!("AES-256 key must be 32 bytes"))?;
    c.encrypt(&Nonce::from(*iv), plain).map_err(|_| anyhow!("AES-GCM encrypt failed"))
}
/// The same with bytes that are not encrypted but must be the same when opening.
pub(crate) fn aes_seal_with(key: &[u8], iv: &[u8; 12], plain: &[u8], context: &[u8]) -> Result<Vec<u8>> {
    let c = Aes256Gcm::new_from_slice(key).map_err(|_| anyhow!("AES-256 key must be 32 bytes"))?;
    c.encrypt(&Nonce::from(*iv), Payload { msg: plain, aad: context }).map_err(|_| anyhow!("AES-GCM encrypt failed"))
}
pub(crate) fn aes_open_with(key: &[u8], iv: &[u8], data: &[u8], context: &[u8]) -> Result<Vec<u8>> {
    let iv: [u8; 12] = iv.try_into().context("IV must be 12 bytes")?;
    let c = Aes256Gcm::new_from_slice(key).map_err(|_| anyhow!("AES-256 key must be 32 bytes"))?;
    c.decrypt(&Nonce::from(iv), Payload { msg: data, aad: context }).map_err(|_| anyhow!("AES-GCM authentication failed"))
}
pub fn aes_open(key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let iv: [u8; 12] = iv.try_into().context("IV must be 12 bytes")?;
    let c = Aes256Gcm::new_from_slice(key).map_err(|_| anyhow!("AES-256 key must be 32 bytes"))?;
    c.decrypt(&Nonce::from(iv), data).map_err(|_| anyhow!("AES-GCM authentication failed"))
}

/// Document keys by id; several versions per id, newest first.
#[derive(Default, Clone, PartialEq)]
pub struct KeyRing(HashMap<String, Vec<Vec<u8>>>, HashSet<String>);

impl KeyRing {
    pub fn add(&mut self, id: &str, key: Vec<u8>) {
        self.0.entry(id.into()).or_default().insert(0, key);
    }
    /// The key of a sealed document, newest first. `partial` if older versions are missing.
    pub(crate) fn put_sealed(&mut self, id: &str, versions: Vec<Vec<u8>>, partial: bool) {
        self.0.insert(id.into(), versions);
        if partial {
            self.1.insert(id.into());
        }
    }
    pub(crate) fn is_partial(&self, id: &str) -> bool {
        self.1.contains(id)
    }
    pub fn has(&self, id: &str) -> bool {
        self.0.contains_key(id)
    }
    pub(crate) fn newest(&self, id: &str) -> Option<&[u8]> {
        self.0.get(id)?.first().map(Vec::as_slice)
    }
    /// `IV(12) || ciphertext+tag`
    pub fn encrypt(&self, id: &str, plain: &[u8]) -> Result<Vec<u8>> {
        let key = self.0.get(id).and_then(|v| v.first()).ok_or_else(|| anyhow!("no key {id}"))?;
        let iv = random::<12>();
        let mut out = iv.to_vec();
        out.extend(aes_seal(key, &iv, plain)?);
        Ok(out)
    }
    /// `1 || IV(12) || ciphertext+tag`. The IV comes from the content, so the same file
    /// is stored once however many documents have it.
    pub fn encrypt_file(&self, id: &str, plain: &[u8]) -> Result<Vec<u8>> {
        let key = self.0.get(id).and_then(|v| v.first()).ok_or_else(|| anyhow!("no key {id}"))?;
        let iv: [u8; 12] = Sha256::digest(plain)[..12].try_into()?;
        Ok([&[1][..], &iv, &aes_seal(key, &iv, plain)?].concat())
    }
    /// The first byte tells how the IV was chosen (0: at random).
    pub fn decrypt_file(&self, id: &str, data: &[u8]) -> Result<Vec<u8>> {
        match data.split_first() {
            Some((0 | 1, rest)) => self.decrypt(id, rest),
            Some((mode, _)) => bail!("Invalid encryption mode: {mode}"),
            None => bail!("encrypted payload too short"),
        }
    }
    pub fn decrypt(&self, id: &str, data: &[u8]) -> Result<Vec<u8>> {
        if data.len() < 12 {
            bail!("encrypted payload too short");
        }
        let versions = self.0.get(id).ok_or_else(|| anyhow!("no key {id}"))?;
        versions.iter().find_map(|k| aes_open(k, &data[..12], &data[12..]).ok()).ok_or_else(|| anyhow!("no version of key {id} fits"))
    }
}

/// The same for the same parts only. Not a `RandomState`: that one is known to everybody in a browser.
pub(crate) fn print(parts: &[&[u8]]) -> u128 {
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_be_bytes());
        h.update(p);
    }
    u128::from_be_bytes(h.finalize()[..16].try_into().expect("32 bytes"))
}
/// Signatures that were checked before.
pub(crate) struct Checked(u128);
static CHECKED: Mutex<Option<HashSet<u128>>> = Mutex::new(None);
impl Checked {
    /// So many are remembered: about 5 MB.
    const MANY: usize = 1 << 17;
    pub fn of(parts: &[&[u8]]) -> Self {
        Self(print(parts))
    }
    pub fn is_there(&self) -> bool {
        CHECKED.lock().unwrap().as_ref().is_some_and(|c| c.contains(&self.0))
    }
    pub fn keep(&self) {
        let mut known = CHECKED.lock().unwrap();
        let known = known.get_or_insert_default();
        if known.len() >= Self::MANY {
            known.clear();
        }
        known.insert(self.0);
    }
    /// Whether it is there, for whoever asks only once.
    pub fn take(&self) -> bool {
        CHECKED.lock().unwrap().as_mut().is_some_and(|c| c.remove(&self.0))
    }
}

/// Signatures that are asked for soon. In a browser the core has one thread, but other workers can check them while it
/// does something else. Whatever has no answer by then is checked as always.
static SOON: Mutex<Option<Vec<Soon>>> = Mutex::new(None);
/// Which one, and `[key, message, signature]`.
type Soon = (u128, [Vec<u8>; 3]);
/// Not more than this wait for somebody to take them.
#[cfg(any(test, target_family = "wasm"))]
const SOON_MOST: usize = 4000;
/// Whether there is anybody who takes them.
pub fn check_ahead(is_on: bool) {
    *SOON.lock().unwrap() = is_on.then(Vec::new);
}
/// `signature` as `Checked` has it, in Base64.
#[cfg(any(test, target_family = "wasm"))]
pub(crate) fn soon(pem: &str, message: Vec<u8>, signature: &str) {
    if let Some(soon) = SOON.lock().unwrap().as_mut().filter(|s| s.len() < SOON_MOST) {
        if let Ok(sig) = unb64(signature) {
            soon.push((print(&[pem.as_bytes(), &message, signature.as_bytes()]), [pem.into(), message, sig]));
        }
    }
}
/// Some of those, for `check_packet`.
pub struct ToCheck {
    prints: Vec<u128>,
    pub packet: Vec<u8>,
}
pub fn to_check(most: usize) -> Option<ToCheck> {
    let mut soon = SOON.lock().unwrap();
    let soon = soon.as_mut().filter(|s| !s.is_empty())?;
    let (mut prints, mut packet) = (vec![], vec![]);
    for (print, parts) in soon.drain(..most.min(soon.len())) {
        prints.push(print);
        for part in parts {
            packet.extend((part.len() as u32).to_le_bytes());
            packet.extend(part);
        }
    }
    Some(ToCheck { prints, packet })
}
/// For each a 1 if it is right. Needs no tenant.
pub fn check_packet(mut packet: &[u8]) -> Result<Vec<u8>> {
    let mut part = || -> Result<&[u8]> {
        let cut = || anyhow!("the packet is cut off");
        let (n, rest) = packet.split_first_chunk::<4>().ok_or_else(cut)?;
        let (part, rest) = rest.split_at_checked(u32::from_le_bytes(*n) as usize).ok_or_else(cut)?;
        packet = rest;
        Ok(part)
    };
    let mut out = vec![];
    while let Ok(pem) = part() {
        let (message, sig) = (part()?, part()?);
        out.push(std::str::from_utf8(pem).is_ok_and(|pem| verify_ed25519(pem, message, sig).unwrap_or(false)) as u8);
    }
    Ok(out)
}
impl ToCheck {
    pub fn checked(self, answer: &[u8]) {
        if answer.len() == self.prints.len() {
            self.prints.into_iter().zip(answer).filter(|(_, ok)| **ok == 1).for_each(|(p, _)| Checked(p).keep());
        }
    }
}

/// An author whose signatures were asked for.
struct Author {
    pem: String,
    key: VerifyingKey,
    asked: usize,
    /// Multiples of the negative key.
    table: Option<Arc<EdwardsBasepointTable>>,
}
/// So many signatures have to be verified before a table saves more time than it takes to make.
const TABLE_PAYS: usize = 64;

/// Verifies against a PEM key. Parsed keys are cached: a pull usually has few authors. The cache is bounded so it
/// cannot grow with the data; each may have a table of 30 KB.
pub fn verify_ed25519(pem: &str, msg: &[u8], sig: &[u8]) -> Result<bool> {
    static CACHE: Mutex<Vec<Author>> = Mutex::new(Vec::new());
    let mut cache = CACHE.lock().unwrap();
    let at = match cache.iter().position(|a| a.pem == pem) {
        Some(at) => at,
        None => {
            let key = VerifyingKey::from_public_key_der(&pem_der(pem)?).map_err(|e| anyhow!("Ed25519 public key: {e}"))?;
            if cache.len() >= 64 {
                cache.remove(0);
            }
            cache.push(Author { pem: pem.into(), key, asked: 0, table: None });
            cache.len() - 1
        }
    };
    let author = &mut cache[at];
    author.asked += 1;
    if author.asked == TABLE_PAYS {
        author.table = Some(Arc::new(EdwardsBasepointTable::create(&-author.key.to_edwards())));
    }
    let (key, table) = (author.key, author.table.clone());
    drop(cache);
    let Ok(sig) = Signature::from_slice(sig) else { return Ok(false) };
    Ok(match table {
        Some(table) => verify_with(&table, &key, msg, &sig),
        None => key.verify(msg, &sig).is_ok(),
    })
}
/// The same as `VerifyingKey::verify`, `R == s*B - k*A` with the bytes of R: it accepts and refuses exactly the same. The
/// tables save the doublings, which are most of the work.
fn verify_with(minus_a: &EdwardsBasepointTable, key: &VerifyingKey, msg: &[u8], sig: &Signature) -> bool {
    let Some(s) = Option::<Scalar>::from(Scalar::from_canonical_bytes(*sig.s_bytes())) else { return false };
    let hash = Sha512::new().chain_update(sig.r_bytes()).chain_update(key.as_bytes()).chain_update(msg).finalize();
    let k = Scalar::from_bytes_mod_order_wide(&hash.into());
    (minus_a * &k + ED25519_BASEPOINT_TABLE * &s).compress().as_bytes() == sig.r_bytes()
}

pub fn pem_der(pem: &str) -> Result<Vec<u8>> {
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).flat_map(|l| l.trim().chars()).collect();
    unb64(&body)
}

pub fn rsa_wrap(public_pem: &str, key: &[u8]) -> Result<Vec<u8>> {
    use rsa::pkcs8::DecodePublicKey as _;
    let k = RsaPublicKey::from_public_key_der(&pem_der(public_pem)?)?;
    Ok(k.encrypt(&mut UnwrapErr(SysRng), Oaep::<Sha256>::new(), key)?)
}

/// A device identity with unlocked keys.
#[derive(Clone)]
pub struct Identity {
    pub username: String,
    pub signing_public_pem: String,
    signing: SigningKey,
    encryption: RsaPrivateKey,
}

impl Identity {
    pub fn from_pkcs8(username: &str, signing_public_pem: &str, signing: &[u8], encryption: &[u8]) -> Result<Self> {
        use rsa::pkcs8::DecodePrivateKey as _;
        let signing = <SigningKey as DecodePrivateKey>::from_pkcs8_der(signing).map_err(|e| anyhow!("signing key: {e}"))?;
        // Otherwise it could write in the name of someone else, and only others
        // would notice.
        let named = VerifyingKey::from_public_key_der(&pem_der(signing_public_pem)?).map_err(|e| anyhow!("signing key: {e}"))?;
        ensure!(named == signing.verifying_key(), "Signing key pair mismatch: the private key does not belong to the public key");
        Ok(Self {
            username: username.into(),
            signing_public_pem: signing_public_pem.into(),
            signing,
            encryption: RsaPrivateKey::from_pkcs8_der(encryption).map_err(|e| anyhow!("encryption key: {e}"))?,
        })
    }
    /// The same with another key to sign with, as PKCS#8: whoever has it signs with the public key that belongs to it.
    pub(crate) fn signing_with(&self, key: &[u8]) -> Result<Self> {
        let signing = <SigningKey as DecodePrivateKey>::from_pkcs8_der(key).map_err(|e| anyhow!("signing key: {e}"))?;
        let public = ed25519_dalek::pkcs8::EncodePublicKey::to_public_key_der(&signing.verifying_key()).map_err(|e| anyhow!("{e}"))?;
        Ok(Self { signing_public_pem: pem(public.as_bytes()), signing, ..self.clone() })
    }
    /// For what this user keeps on the device in readable form otherwise.
    pub(crate) fn cache_key(&self) -> [u8; 32] {
        hkdf(&self.signing.to_bytes(), "mindoodb-cache/v1")
    }
    /// For a cache that is a SQLite file.
    pub(crate) fn cache_file_key(&self, context: &str) -> crate::sqlite::Key {
        crate::sqlite::Key::new(hkdf(&self.signing.to_bytes(), &format!("mindoodb-cache-file/v1 {context}")))
    }
    /// For the stores of a tenant. The same for all of this device, also with another password.
    pub(crate) fn store_key(&self, tenant: &str) -> crate::sqlite::Key {
        crate::sqlite::Key::new(hkdf(&self.signing.to_bytes(), &format!("mindoodb-store/v1 {tenant}")))
    }
    /// The secret key under which other devices of this tenant reach this one.
    pub fn endpoint_key(&self, tenant: &str) -> [u8; 32] {
        hkdf(&self.signing.to_bytes(), &format!("mindoodb-endpoint/v1 {tenant}"))
    }
    pub(crate) fn signing_seed(&self) -> [u8; 32] {
        self.signing.to_bytes()
    }
    pub(crate) fn encryption_pkcs8(&self) -> Result<Vec<u8>> {
        use rsa::pkcs8::EncodePrivateKey as _;
        Ok(self.encryption.to_pkcs8_der()?.as_bytes().to_vec())
    }
    pub fn encryption_public_pem(&self) -> Result<String> {
        use rsa::pkcs8::EncodePublicKey as _;
        Ok(pem(self.encryption.to_public_key().to_public_key_der()?.as_bytes()))
    }
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.signing.sign(msg).to_bytes().to_vec()
    }
    pub fn rsa_unwrap(&self, wrapped: &[u8]) -> Result<Vec<u8>> {
        // Blinded: RSA decryption timing must not depend on the key.
        Ok(self.encryption.decrypt_blinded(&mut UnwrapErr(SysRng), Oaep::<Sha256>::new(), wrapped)?)
    }
    /// Opens what [`seal_for`] made.
    pub fn open_sealed(&self, sealed: &[u8]) -> Result<Vec<u8>> {
        open_with(sealed, |wrapped| self.rsa_unwrap(wrapped))
    }
}

fn open_with(sealed: &[u8], unwrap: impl FnOnce(&[u8]) -> Result<Vec<u8>>) -> Result<Vec<u8>> {
    let short = || anyhow!("encrypted data is cut off");
    let (n, rest) = sealed.split_first_chunk::<2>().ok_or_else(short)?;
    let (wrapped, rest) = rest.split_at_checked(u16::from_be_bytes(*n) as usize).ok_or_else(short)?;
    let (iv, data) = rest.split_first_chunk::<12>().ok_or_else(short)?;
    aes_open(&unwrap(wrapped)?, iv, data)
}
/// The same with an RSA key as PKCS#8.
pub(crate) fn open_sealed_with(pkcs8: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
    open_with(sealed, |wrapped| unwrap_with(pkcs8, wrapped))
}
/// `Identity::rsa_unwrap` with a key as PKCS#8.
fn unwrap_with(pkcs8: &[u8], wrapped: &[u8]) -> Result<Vec<u8>> {
    use rsa::pkcs8::DecodePrivateKey as _;
    let key = RsaPrivateKey::from_pkcs8_der(pkcs8).map_err(|e| anyhow!("encryption key: {e}"))?;
    Ok(key.decrypt_blinded(&mut UnwrapErr(SysRng), Oaep::<Sha256>::new(), wrapped)?)
}

pub(crate) fn pem(der: &[u8]) -> String {
    let text = b64(der);
    // Base64 is ASCII, so any cut is a character boundary.
    let lines: Vec<&str> = (0..text.len()).step_by(64).map(|i| &text[i..text.len().min(i + 64)]).collect();
    format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----", lines.join("\n"))
}

/// Short name of a public key, as people see it: `6f:0a:…`, 8 bytes.
pub fn fingerprint(public_pem: &str) -> String {
    let source = pem_der(public_pem).ok().filter(|d| !d.is_empty()).unwrap_or_else(|| public_pem.into());
    let bytes: Vec<String> = Sha256::digest(&source)[..8].iter().map(|b| format!("{b:02x}")).collect();
    bytes.join(":")
}

/// An Ed25519 key that signs for a person, not for a device.
pub(crate) struct SignKey {
    pub public_key: String,
    key: SigningKey,
}
impl SignKey {
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self> {
        Self::new(SigningKey::from_bytes(seed))
    }
    pub fn from_pkcs8(der: &[u8]) -> Result<Self> {
        Self::new(<SigningKey as DecodePrivateKey>::from_pkcs8_der(der).map_err(|e| anyhow!("signing key: {e}"))?)
    }
    fn new(key: SigningKey) -> Result<Self> {
        use ed25519_dalek::pkcs8::EncodePublicKey as _;
        let public = key.verifying_key().to_public_key_der().map_err(|e| anyhow!("{e}"))?;
        Ok(Self { public_key: pem(public.as_bytes()), key })
    }
    /// Base64
    pub fn sign(&self, message: &[u8]) -> String {
        b64(&self.key.sign(message).to_bytes())
    }
}

/// HKDF with SHA-256, no salt and 32 bytes of output.
pub(crate) fn hkdf(secret: &[u8], info: &str) -> [u8; 32] {
    hkdf_salted(&[0; 32], secret, info, 32).try_into().expect("32 bytes")
}
pub(crate) fn hkdf_salted(salt: &[u8], secret: &[u8], info: &str, len: usize) -> Vec<u8> {
    use hmac::{Hmac, Mac};
    let mac = |key: &[u8], data: &[u8]| -> [u8; 32] {
        let mut m = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(key).expect("any length");
        m.update(data);
        m.finalize().into_bytes().into()
    };
    let (key, mut out, mut last) = (mac(salt, secret), vec![], vec![]);
    for n in 1..=len.div_ceil(32) {
        last = mac(&key, &[&last[..], info.as_bytes(), &[u8::try_from(n).expect("at most 255 blocks")]].concat()).to_vec();
        out.extend(&last);
    }
    out.truncate(len);
    out
}

/// Encrypts data of any length for the owner of an RSA key: length of the wrapped
/// AES key (2 bytes), that key, IV, content.
pub fn seal_for(public_pem: &str, plain: &[u8]) -> Result<Vec<u8>> {
    let (key, iv) = (random::<32>(), random::<12>());
    let wrapped = rsa_wrap(public_pem, &key)?;
    Ok([&(wrapped.len() as u16).to_be_bytes()[..], &wrapped, &iv, &aes_seal(&key, &iv, plain)?].concat())
}

/// A key that is encrypted with a password, as in identity files.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptedPrivateKey {
    pub ciphertext: String,
    pub iv: String,
    pub tag: String,
    pub salt: String,
    #[serde(default)]
    pub iterations: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<i64>,
}

pub const PBKDF2_ITERATIONS: u32 = 310_000;
pub const MIN_PBKDF2_ITERATIONS: u32 = 60_000;

/// Iterations to unlock a stored key with. Never below the minimum: a file with a
/// lowered count must not make guessing its password cheap.
pub fn stored_iterations(stored: &serde_json::Value) -> u32 {
    let n = stored.as_f64().or_else(|| stored.as_str()?.trim().parse().ok()).filter(|n: &f64| n.is_finite());
    n.map_or(PBKDF2_ITERATIONS, |n| (n as u32).max(MIN_PBKDF2_ITERATIONS))
}

pub fn derive_key(password: &str, salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut key = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, iterations, &mut key);
    key
}

/// `purpose` is part of the salt: "signing" or "encryption" for the keys of an
/// identity.
pub fn unlock_key(k: &EncryptedPrivateKey, password: &str, purpose: &str) -> Result<Vec<u8>> {
    let salt = [unb64(&k.salt)?, purpose.into()].concat();
    let data = [unb64(&k.ciphertext)?, unb64(&k.tag)?].concat();
    let (key, iv) = (derive_key(password, &salt, stored_iterations(&k.iterations)), unb64(&k.iv)?);
    ensure!(iv.len() == 12, "IV must be 12 bytes");
    // The key and the IV have the right length, so all that is left is the password.
    aes_open(&key, &iv, &data).map_err(|_| crate::error::WrongPassword::HERE.into())
}
pub fn lock_key(plain: &[u8], password: &str, purpose: &str) -> Result<EncryptedPrivateKey> {
    let (salt, iv) = (random::<16>(), random::<12>());
    let key = derive_key(password, &[&salt, purpose.as_bytes()].concat(), PBKDF2_ITERATIONS);
    let sealed = aes_seal(&key, &iv, plain)?;
    let (data, tag) = sealed.split_at(plain.len());
    Ok(EncryptedPrivateKey {
        ciphertext: b64(data),
        iv: b64(&iv),
        tag: b64(tag),
        salt: b64(&salt),
        iterations: PBKDF2_ITERATIONS.into(),
        created_at: None,
    })
}

/// Bytes a client signs for a login challenge. Unknown forms are refused, so a
/// server cannot obtain a signature over arbitrary data.
pub fn challenge_bytes(challenge: &str) -> Result<Vec<u8>> {
    let is_uuid = |s: &str| {
        s.len() == 36 && s.bytes().enumerate().all(|(i, c)| if [8, 13, 18, 23].contains(&i) { c == b'-' } else { c.is_ascii_hexdigit() })
    };
    match challenge.strip_prefix("mindoodb-auth-challenge/v2:") {
        Some(u) if is_uuid(u) => Ok([b"mindoodb-auth/v2\0", challenge.as_bytes()].concat()),
        None if is_uuid(challenge) => Ok(challenge.as_bytes().to_vec()),
        _ => bail!("refusing to sign a challenge in an unknown format"),
    }
}

/// A server's witness key: signs receipts for accepted entries.
pub struct Witness {
    key: SigningKey,
    pub public_pem: String,
}
impl Witness {
    /// Servers sign receipts with their identity's key.
    pub fn of(who: &Identity) -> Self {
        Self { key: who.signing.clone(), public_pem: who.signing_public_pem.clone() }
    }
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self> {
        use ed25519_dalek::pkcs8::EncodePublicKey;
        let key = SigningKey::from_bytes(seed);
        let der = key.verifying_key().to_public_key_der().map_err(|e| anyhow!("{e}"))?;
        let public_pem = format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----", b64(der.as_bytes()));
        Ok(Self { key, public_pem })
    }
    pub fn stamp(&self, m: &mut crate::EntryMeta, db_id: &str, now: i64) {
        let sig = self.key.sign(&m.witness_bytes(db_id, now, &self.public_pem)).to_bytes();
        m.received_at = Some(now);
        m.received_by_public_key = Some(self.public_pem.clone());
        m.received_date_signature = Some(b64(&sig));
        m.extra.insert("receiptScheme".into(), crate::receipt::SCHEME.into());
    }
}

#[cfg(test)]
mod tests {
    // ts: ReactNativeCrypto › should sign and verify with HMAC-SHA256
    #[test]
    fn keys_from_keys() {
        // RFC 5869, A.3, the first 32 bytes. It is made of three HMACs.
        let key = super::hkdf(&[0x0b; 22], "");
        assert_eq!(super::hex(&key), "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d");
        assert_ne!(super::hkdf(&[0x0b; 22], "x"), key);
    }

    #[test]
    fn others_check_signatures_ahead() {
        use super::*;
        use ed25519_dalek::pkcs8::EncodePublicKey as _;
        let who = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let pem = who.verifying_key().to_public_key_pem(Default::default()).unwrap();
        let sign = |m: &str| b64(&ed25519_dalek::Signer::sign(&who, m.as_bytes()).to_bytes());
        let mark = |m: &str, sig: &str| Checked::of(&[pem.as_bytes(), m.as_bytes(), sig.as_bytes()]);
        let (good, bad) = (sign("good"), sign("something else"));
        // Nobody would take them.
        soon(&pem, b"good".to_vec(), &good);
        assert!(to_check(9).is_none());
        check_ahead(true);
        for (m, sig) in [("good", &good), ("bad", &bad), ("third", &sign("third"))] {
            soon(&pem, m.into(), sig);
        }
        let first = to_check(2).unwrap();
        let answer = check_packet(&first.packet).unwrap();
        assert_eq!(answer, [1, 0]);
        assert!(check_packet(&first.packet[..first.packet.len() - 1]).is_err());
        first.checked(&answer);
        assert!(!mark("bad", &bad).is_there() && !mark("good", &bad).is_there());
        assert!(mark("good", &good).take() && !mark("good", &good).is_there());
        // An answer of another length says nothing.
        to_check(9).unwrap().checked(&[1, 1]);
        assert!(!mark("third", &sign("third")).is_there());
        check_ahead(false);
    }

    #[test]
    fn a_table_changes_nothing_about_signatures() {
        use super::*;
        use curve25519_dalek::{constants::EIGHT_TORSION, edwards::EdwardsPoint};
        use ed25519_dalek::pkcs8::EncodePublicKey as _;
        let same = |key: &VerifyingKey, msg: &[u8], sig: [u8; 64]| {
            let (table, sig) = (EdwardsBasepointTable::create(&-key.to_edwards()), Signature::from_bytes(&sig));
            let fast = verify_with(&table, key, msg, &sig);
            assert_eq!(fast, key.verify(msg, &sig).is_ok(), "{key:?} {sig}");
            fast
        };
        let order = hex_bytes("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
        for n in 0..20u8 {
            let (sk, msg) = (SigningKey::from_bytes(&[n; 32]), vec![n; n as usize * 9]);
            let (key, sig) = (sk.verifying_key(), sk.sign(&msg).to_bytes());
            assert!(same(&key, &msg, sig));
            assert!(!same(&key, b"something else", sig));
            for bit in (0..512).step_by(7) {
                let mut other = sig;
                other[bit / 8] ^= 1 << (bit % 8);
                assert!(!same(&key, &msg, other));
            }
            // s + the order of the group means the same number.
            let (mut more, mut carry) = (sig, 0u16);
            for i in 0..32 {
                carry += u16::from(sig[32 + i]) + u16::from(order[i]);
                more[32 + i] = carry as u8;
                carry >>= 8;
            }
            assert!(!same(&key, &msg, more));
        }
        // Keys and points that nobody gets by the usual way. Some of these signatures count.
        let mut good = 0;
        for a in EIGHT_TORSION {
            let Ok(key) = VerifyingKey::from_bytes(a.compress().as_bytes()) else { continue };
            for r in EIGHT_TORSION {
                for s in 0..8u8 {
                    let point: EdwardsPoint = r + ED25519_BASEPOINT_TABLE * &Scalar::from(s);
                    let mut sig = [0; 64];
                    sig[..32].copy_from_slice(point.compress().as_bytes());
                    sig[32] = s;
                    good += usize::from(same(&key, &[s], sig));
                }
            }
        }
        assert!(good > 0);
        // y = p + 1, another way to write the neutral element.
        let mut sig = [0xff; 64];
        (sig[0], sig[31]) = (0xee, 0x7f);
        sig[32..].fill(0);
        assert!(!same(&VerifyingKey::from_bytes(EIGHT_TORSION[0].compress().as_bytes()).unwrap(), b"", sig));
        // The public function, before and after it has a table.
        let sk = SigningKey::from_bytes(&[77; 32]);
        let pem = sk.verifying_key().to_public_key_pem(Default::default()).unwrap();
        for i in 0..TABLE_PAYS + 5 {
            let sig = sk.sign(&[i as u8]).to_bytes();
            assert!(verify_ed25519(&pem, &[i as u8], &sig).unwrap() && !verify_ed25519(&pem, &[i as u8 + 1], &sig).unwrap());
        }
    }
    fn hex_bytes(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }
}
