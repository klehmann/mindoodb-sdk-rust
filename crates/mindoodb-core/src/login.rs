//! Login of devices at a server: challenge, signature, token
//! (reference: `AuthenticationService.ts`). How guests sign in is up to the server.
use crate::crypto::{challenge_bytes, random, verify_ed25519};
use crate::lock::Mutex;
use crate::people::DeviceKeys;
use crate::trust::norm;
use crate::{clock, ids, now_ms, Tenant};
use anyhow::{Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as URL64, Engine};
use hmac::{Hmac, KeyInit, Mac};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, RwLock};

/// A delegated administrator has no name, only this and the key.
const ADMIN_KEY_USER: &str = "$adminkey:";
/// User names of guests: with this and the id of a ticket, or of an admission.
pub const GUEST: &str = "$guest:";
pub const ADMITTED: &str = "$guest-admitted:";
/// More open challenges than this push out the oldest: nobody is logged in yet
/// when asking for one.
const MAX_CHALLENGES: usize = 10_000;

/// Why there is no challenge or token.
#[derive(Debug, PartialEq)]
pub enum Denied {
    Unknown(String),
    Revoked(String),
    /// Wrong signature, or a challenge that is unknown, used or expired.
    Failed(String),
}
impl std::fmt::Display for Denied {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let (Self::Unknown(m) | Self::Revoked(m) | Self::Failed(m)) = self;
        f.write_str(m)
    }
}
impl std::error::Error for Denied {}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Token {
    pub sub: String,
    /// Seconds since 1970, as JWT wants it.
    pub iat: i64,
    pub exp: i64,
    pub tenant_id: String,
    pub device_signing_key: String,
    /// The device gets nothing but the request to erase the tenant.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub wipe: bool,
    /// Another server that signed in for all tenants. It gets everything: a copy with
    /// gaps would be none. No token of a tenant can say so.
    #[serde(skip)]
    pub is_server: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_ticket_id: Option<String>,
    /// A guest with a ticket has no grant that names one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_encryption_public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_admission_id: Option<String>,
}
impl Token {
    pub fn new(sub: impl Into<String>, tenant: &str, key: &str, valid_ms: i64) -> Self {
        let now = now_ms() / 1000;
        Self {
            sub: sub.into(),
            iat: now,
            exp: now + valid_ms / 1000,
            tenant_id: tenant.into(),
            device_signing_key: key.into(),
            wipe: false,
            is_server: false,
            guest_ticket_id: None,
            guest_encryption_public_key: None,
            guest_admission_id: None,
        }
    }
    pub fn is_guest(&self) -> bool {
        self.guest_ticket_id.is_some() || self.guest_admission_id.is_some()
    }
    /// For whoever got the token: what it says, without a check who signed it.
    pub(crate) fn peek(token: &str) -> Result<Self> {
        let body = token.split('.').nth(1).context("no token")?;
        Ok(serde_json::from_slice(&URL64.decode(body)?)?)
    }
}

/// What a remembered device of a guest signs instead of sending the PIN.
pub(crate) fn device_renewal_bytes(challenge: &str) -> Vec<u8> {
    format!("mindoodb-guest-device-renewal-v1\n{challenge}").into_bytes()
}
/// Whether that device signed the challenge (ECDSA with P-256, `r || s`).
pub fn device_signed(key: &str, challenge: &str, signature: &[u8]) -> bool {
    use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
    use p256::pkcs8::DecodePublicKey;
    let key = crate::crypto::pem_der(key).ok().and_then(|der| VerifyingKey::from_public_key_der(&der).ok());
    let signature = Signature::from_slice(signature).ok();
    key.zip(signature).is_some_and(|(k, s)| k.verify(&device_renewal_bytes(challenge), &s).is_ok())
}

/// Open challenges and what each is for. Each works once.
pub struct Challenges<T>(Mutex<Open<T>>);
/// With the order in which they were made.
type Open<T> = (HashMap<String, Challenge<T>>, VecDeque<String>);
struct Challenge<T> {
    subject: T,
    expires: i64,
    used: bool,
}
impl<T> Default for Challenges<T> {
    fn default() -> Self {
        Self(Mutex::default())
    }
}
impl<T: Clone> Challenges<T> {
    pub fn issue(&self, subject: T, valid_ms: i64) -> String {
        let (c, now) = (new_challenge(), now_ms());
        let mut all = self.0.lock().unwrap();
        let (map, order) = &mut *all;
        while let Some(old) = order.front() {
            if order.len() < MAX_CHALLENGES && map.get(old).is_some_and(|c| c.expires > now) {
                break;
            }
            map.remove(old);
            order.pop_front();
        }
        map.insert(c.clone(), Challenge { subject, expires: now + valid_ms, used: false });
        order.push_back(c.clone());
        c
    }
    pub fn has(&self, challenge: &str) -> bool {
        self.0.lock().unwrap().0.contains_key(challenge)
    }
    pub fn take(&self, challenge: &str) -> Result<T, Denied> {
        let fail = |m: &str| Err(Denied::Failed(m.into()));
        let mut all = self.0.lock().unwrap();
        let Some(c) = all.0.get_mut(challenge) else { return fail("Challenge not found or expired") };
        if c.expires <= now_ms() {
            return fail("Challenge expired");
        }
        if std::mem::replace(&mut c.used, true) {
            return fail("Challenge already used");
        }
        Ok(c.subject.clone())
    }
}

/// Old clients sign the bare challenge. As long as that is accepted, each kind of login
/// says so at most once an hour, with how many there were. When it stays silent, it can
/// be switched off.
pub struct LegacySignatures {
    pub accept: bool,
    log: Box<dyn Fn(&str) + Send + Sync>,
    /// By kind of login: how many since the last line, and when that was.
    seen: Mutex<HashMap<&'static str, (u64, i64)>>,
}
const LEGACY_LOG_MS: i64 = 3_600_000;
impl Default for LegacySignatures {
    fn default() -> Self {
        Self::new(None)
    }
}
impl LegacySignatures {
    /// By the setting `MINDOODB_ACCEPT_LEGACY_CHALLENGE_SIGNATURES`. Only an explicit no
    /// refuses them.
    pub fn new(setting: Option<&str>) -> Self {
        let value = setting.unwrap_or_default().trim().to_lowercase();
        let accept = !["0", "false", "no", "off"].contains(&value.as_str());
        Self { accept, log: Box::new(|line| crate::log!(Warn, "{line}")), seen: Mutex::default() }
    }
    pub fn with_log(self, log: impl Fn(&str) + Send + Sync + 'static) -> Self {
        Self { log: Box::new(log), ..self }
    }
    fn note(&self, kind: &'static str) {
        let mut seen = self.seen.lock().unwrap();
        let (count, last) = seen.entry(kind).or_insert((0, i64::MIN));
        *count += 1;
        let now = clock::now();
        if now.saturating_sub(*last) >= LEGACY_LOG_MS {
            (self.log)(&format!(
                "[auth] {count} {kind} login(s) answered the challenge with a legacy (pre-v2) signature. \
                 These clients need an update before MINDOODB_ACCEPT_LEGACY_CHALLENGE_SIGNATURES=0."
            ));
            (*count, *last) = (0, now);
        }
    }
}

/// Whether the key's owner signed the challenge. `kind` of login, for the log.
pub fn signed_by(key: &str, challenge: &str, signature: &[u8], legacy: &LegacySignatures, kind: &'static str) -> bool {
    let ok = |b: &[u8]| verify_ed25519(key, b, signature).unwrap_or(false);
    if challenge_bytes(challenge).is_ok_and(|b| ok(&b)) {
        return true;
    }
    let old = legacy.accept && ok(challenge.as_bytes());
    if old {
        legacy.note(kind);
    }
    old
}

/// Signs tokens (JWT with HS256). New with each start.
pub struct Secret([u8; 32]);
impl Default for Secret {
    fn default() -> Self {
        Self(random())
    }
}
impl Secret {
    fn mac(&self, text: &str) -> Hmac<sha2::Sha256> {
        let mut m = Hmac::new_from_slice(&self.0).expect("any length works");
        m.update(text.as_bytes());
        m
    }
    pub fn sign(&self, t: &impl Serialize) -> Result<String> {
        let text = format!("{}.{}", URL64.encode(r#"{"alg":"HS256","typ":"JWT"}"#), URL64.encode(serde_json::to_vec(t)?));
        let mac = URL64.encode(self.mac(&text).finalize().into_bytes());
        Ok(format!("{text}.{mac}"))
    }
    /// The content of a token signed here. Whether it expired is up to the caller.
    pub fn read<T: DeserializeOwned>(&self, token: &str) -> Option<T> {
        let (signed, mac) = token.rsplit_once('.')?;
        let (head, body) = signed.split_once('.')?;
        let head: serde_json::Value = serde_json::from_slice(&URL64.decode(head).ok()?).ok()?;
        if head["alg"] != "HS256" {
            return None;
        }
        self.mac(signed).verify_slice(&URL64.decode(mac).ok()?).ok()?;
        serde_json::from_slice(&URL64.decode(body).ok()?).ok()
    }
}

/// Someone who logs in although the directory does not list them as a user: the
/// tenant's administrator before the first sync, and other servers.
#[derive(Clone, Debug)]
pub struct Known {
    pub name: String,
    pub signing_key: String,
    pub encryption_key: String,
}

pub struct Logins {
    secret: Secret,
    pub known: Vec<Known>,
    /// Other servers. The list is shared with whoever changes it, which takes effect at once.
    pub servers: Arc<RwLock<Vec<Known>>>,
    pub challenge_ms: i64,
    pub token_ms: i64,
    /// Shared by all tenants of a server.
    pub legacy: Arc<LegacySignatures>,
    /// User and, if the client named one, device.
    challenges: Challenges<(String, Option<String>)>,
}
impl Default for Logins {
    fn default() -> Self {
        Self {
            secret: Secret::default(),
            known: vec![],
            servers: Arc::default(),
            challenge_ms: 5 * 60_000,
            token_ms: 60 * 60_000,
            legacy: Arc::default(),
            challenges: Challenges::default(),
        }
    }
}

impl Logins {
    /// What devices got from `old` stays good.
    pub fn go_on_from(&mut self, old: Logins) {
        (self.secret, self.challenges) = (old.secret, old.challenges);
    }
}

pub fn new_challenge() -> String {
    format!("mindoodb-auth-challenge/v2:{}", ids::uuid_v4())
}

/// The user name of an administrator who has only a key.
pub fn admin_key_user(pem: &str) -> String {
    format!("{ADMIN_KEY_USER}{}", pem.split_whitespace().collect::<String>())
}

/// Keys as text differ in line breaks.
pub fn same_key(a: &str, b: &str) -> bool {
    a == b || norm(a) == norm(b)
}
fn has(keys: &[String], key: &str) -> bool {
    keys.iter().any(|k| same_key(k, key))
}
fn revoked(user: &str) -> String {
    format!("Device access revoked: the tenant administrator revoked this device's access for user \"{user}\". It can no longer sync with this server.")
}
fn internal(e: anyhow::Error) -> Denied {
    Denied::Failed(e.to_string())
}

impl Logins {
    fn known(&self, is: impl Fn(&Known) -> bool) -> Vec<Known> {
        let servers = self.servers.read().unwrap();
        self.known.iter().chain(servers.iter()).filter(|k| is(k)).cloned().collect()
    }
    fn keys(&self, tenant: &Tenant, user: &str) -> Result<DeviceKeys> {
        let mut keys = match user.strip_prefix(ADMIN_KEY_USER) {
            Some(key) => {
                let active = tenant.directory()?.delegated_admin(key).map(|(k, _)| k.to_string());
                DeviceKeys { active: active.into_iter().collect(), ..Default::default() }
            }
            None => tenant.device_keys(user)?,
        };
        keys.active.extend(self.known(|k| k.name.to_lowercase() == user.to_lowercase()).into_iter().map(|k| k.signing_key));
        Ok(keys)
    }
    /// Name of the member, administrator or server with a key.
    pub fn user_of(&self, tenant: &Tenant, device: &str) -> Result<Option<String>> {
        if let Some(user) = tenant.user_of_device(device)? {
            return Ok(Some(user));
        }
        if let Some((key, _)) = tenant.directory()?.delegated_admin(device) {
            return Ok(Some(admin_key_user(key)));
        }
        Ok(self.known(|k| same_key(&k.signing_key, device)).into_iter().next().map(|k| k.name))
    }
    /// The key that payloads for a device are encrypted with.
    pub fn encryption_key(&self, tenant: &Tenant, device: &str) -> Result<Option<String>> {
        if let Some(d) = tenant.device_by_signing_key(device)? {
            return Ok(Some(d.encryption_public_key));
        }
        if let Some(key) = tenant.encryption_key_to_wipe(device)? {
            return Ok(Some(key));
        }
        if let Some((_, key)) = tenant.directory()?.delegated_admin(device) {
            return Ok(Some(key.into()));
        }
        Ok(self.known(|k| same_key(&k.signing_key, device)).into_iter().next().map(|k| k.encryption_key))
    }

    /// A challenge for a user, a device's signing key, or both. The server need
    /// not learn the name.
    pub fn challenge(&self, tenant: &Tenant, username: Option<&str>, device: Option<&str>) -> Result<String, Denied> {
        let sync = "or the tenant's directory database may not have been synced to this server yet. Ask the tenant administrator to sync the directory.";
        let username = username.filter(|u| !u.is_empty());
        let device = device.filter(|d| !d.is_empty());
        let mut user = match (username, device) {
            (Some(u), _) => u.to_string(),
            (None, Some(d)) => self.user_of(tenant, d).map_err(internal)?.ok_or_else(|| {
                Denied::Unknown(format!(
                    "No active access grant is known for the provided signing key on this server. The access may have been revoked, {sync}"
                ))
            })?,
            _ => return Err(Denied::Unknown("A username or signing public key is required to request a challenge.".into())),
        };
        let mut keys = self.keys(tenant, &user).map_err(internal)?;
        if keys.active.is_empty() && keys.wipe.is_empty() {
            // The name is unknown, but the key may not be: clients of an administrator
            // make up a name from it, also for the first one, who has a real one.
            if let Some(u) = device.map(|d| self.user_of(tenant, d)).transpose().map_err(internal)?.flatten() {
                keys = self.keys(tenant, &u).map_err(internal)?;
                user = u;
            }
        }
        if keys.active.is_empty() && keys.wipe.is_empty() {
            return Err(if keys.revoked.is_empty() {
                Denied::Unknown(format!(
                    "User \"{user}\" is not found in this server's tenant directory. The user may not have been registered yet, {sync}"
                ))
            } else {
                Denied::Revoked(format!(
                    "User \"{user}\" has no active access grant for this tenant on this server. The access may have been revoked, {sync}"
                ))
            });
        }
        if let Some(d) = device.filter(|d| !has(&keys.active, d) && !has(&keys.wipe, d)) {
            return Err(if has(&keys.revoked, d) {
                Denied::Revoked(revoked(&user))
            } else {
                Denied::Unknown(format!(
                    "This device's signing key is not yet in the tenant directory on this server for user \"{user}\". After the \
                     administrator approved the join request, they must sync the directory database to this server before the new device can connect."
                ))
            });
        }
        Ok(self.challenges.issue((user, device.map(String::from)), self.challenge_ms))
    }

    /// The token for a signed challenge. Each challenge works once.
    pub fn authenticate(&self, tenant: &Tenant, challenge: &str, signature: &[u8]) -> Result<String, Denied> {
        let (user, device) = self.challenges.take(challenge)?;
        // Read again: the directory may have changed since the challenge.
        let keys = self.keys(tenant, &user).map_err(internal)?;
        let mut candidates = keys.active.iter().chain(&keys.wipe).filter(|k| device.as_ref().is_none_or(|d| norm(d) == norm(k))).peekable();
        if candidates.peek().is_none() {
            let gone = device.as_ref().map_or(!keys.revoked.is_empty(), |d| has(&keys.revoked, d));
            return Err(if gone {
                Denied::Revoked(revoked(&user))
            } else {
                Denied::Unknown(format!("User \"{user}\" has no active access grant on this server."))
            });
        }
        let Some(key) = candidates.find(|k| signed_by(k, challenge, signature, &self.legacy, "sync")) else {
            return Err(Denied::Failed("Invalid signature".into()));
        };
        let mut token = Token::new(user, tenant.id(), key, self.token_ms);
        token.wipe = has(&keys.wipe, key);
        self.sign(&token).map_err(internal)
    }

    pub fn sign(&self, token: &Token) -> Result<String> {
        self.secret.sign(token)
    }
    /// What a token of this server says, even if the user was revoked since.
    pub fn read(&self, tenant: &Tenant, token: &str) -> Option<Token> {
        let t: Token = self.secret.read(token)?;
        (t.exp > now_ms() / 1000 && t.tenant_id == tenant.id()).then_some(t)
    }
    /// The token if its device may still work in the tenant now.
    pub fn validate(&self, tenant: &Tenant, token: &str) -> Option<Token> {
        let mut t = self.read(tenant, token)?;
        let keys = self.keys(tenant, &t.sub).ok()?;
        t.wipe = has(&keys.wipe, &t.device_signing_key);
        (t.wipe || has(&keys.active, &t.device_signing_key)).then_some(t)
    }
}
