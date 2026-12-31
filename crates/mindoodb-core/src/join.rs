//! Making a tenant, and how a device gets into one: it sends its public keys, an
//! administrator puts them on a grant and answers with what the device needs to open the
//! tenant. The tenant's own key comes later through the directory, encrypted for the
//! person.
use crate::crypto::{b64, challenge_bytes, rsa_wrap, seal_for, unb64, EncryptedPrivateKey, Identity};
use crate::keys::{KeyBag, WrappingKey, DEFAULT_KEY, PUBLIC_INFOS_KEY};
use crate::people::Device;
use crate::personal::PersonalRights;
use crate::store::Location;
use crate::sync::Failed;
use crate::transfer::{RateLimited, SignInRefused};
use crate::transport::Transport;
use crate::trust::norm;
use crate::user::{PrivateUserId, PublicUserId};
use crate::{clock, names, now_ms, uri, validate, Tenant};
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

const REQUEST: &str = "join-request";
const RESPONSE: &str = "join-response";
/// Requests with bare keys and short field names, so that they fit into a QR code.
const COMPACT: u64 = 3;
const MAX_KEY: usize = 8192;

/// What a device sends to join. Public keys only.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JoinRequest {
    /// 1, or 2 without a name: then the administrator knows it.
    pub v: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    pub signing_public_key: String,
    pub encryption_public_key: String,
    /// What the device is called.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// The person's key, if this is their first device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_self_grant_public_key: Option<String>,
    /// Document keys the person would like to have.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_doc_key_ids: Option<Vec<String>>,
}

fn text(v: &Value, max: usize) -> Option<String> {
    v.as_str().map(str::trim).filter(|s| !s.is_empty()).map(|s| s.chars().take(max).collect())
}
fn is_base64(s: &str) -> bool {
    let body = s.trim_end_matches('=');
    let fits = !body.is_empty() && s.len() <= MAX_KEY && s.len() - body.len() <= 2;
    fits && body.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}
/// The key without its PEM frame. None if the frame could not be put back exactly: the
/// directory compares keys as text.
fn bare(key: &str) -> Option<String> {
    let body: String = key.replace("-----BEGIN PUBLIC KEY-----", "").replace("-----END PUBLIC KEY-----", "").split_whitespace().collect();
    (is_base64(&body) && framed(&body) == key).then_some(body)
}
fn framed(body: &str) -> String {
    let lines: Vec<&str> = (0..body.len()).step_by(64).map(|i| &body[i..body.len().min(i + 64)]).collect();
    format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----", lines.join("\n"))
}
/// Ids that make sense, always with `$publicinfos`. None if there are none.
pub fn requested_keys(v: &Value) -> Option<Vec<String>> {
    let ok = |id: &str| (1..=128).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"_$.-".contains(&b));
    let mut out: Vec<String> = vec![];
    for id in v.as_array()?.iter().filter_map(Value::as_str).map(str::trim).filter(|id| ok(id)) {
        if out.len() < 32 && !out.iter().any(|o| o == id) {
            out.push(id.into());
        }
    }
    if !out.is_empty() && !out.iter().any(|o| o == PUBLIC_INFOS_KEY) {
        out.insert(0, PUBLIC_INFOS_KEY.into());
    }
    Some(out).filter(|o| !o.is_empty())
}

impl JoinRequest {
    pub fn to_uri(&self) -> Result<String> {
        let optional = |k: &Option<String>| k.as_deref().map(|k| bare(k).ok_or(())).transpose();
        let keys = (bare(&self.signing_public_key), bare(&self.encryption_public_key));
        let person = (optional(&self.user_public_key), optional(&self.device_self_grant_public_key));
        let ((Some(s), Some(e)), (Ok(k), Ok(g))) = (keys, person) else {
            return uri::encode(REQUEST, &serde_json::to_value(self)?);
        };
        let mut v = json!({ "v": COMPACT, "s": s, "e": e });
        let named = |t: &Option<String>, max| t.as_ref().and_then(|t| text(&json!(t), max));
        for (field, value) in [("u", named(&self.username, 512)), ("l", named(&self.label, 256)), ("k", k), ("g", g)] {
            if let Some(value) = value {
                v[field] = json!(value);
            }
        }
        if let Some(ids) = requested_keys(&json!(self.requested_doc_key_ids)) {
            v["d"] = json!(ids);
        }
        uri::encode(REQUEST, &v)
    }
    /// Also the longer form of older clients.
    pub fn from_uri(text: &str) -> Result<Self> {
        let link = uri::decode_as(REQUEST, text)?;
        Self::read(&link.content, link.version)
    }
    fn read(v: &Value, version: u64) -> Result<Self> {
        let compact = match version {
            COMPACT => true,
            1 | 2 => false,
            _ => bail!("Unsupported join request version {version}. Update this client to accept it."),
        };
        let name = |short: &'static str, long: &'static str| if compact { short } else { long };
        let key = |field: &str| {
            let k =
                v[field].as_str().filter(|k| !k.trim().is_empty()).ok_or_else(|| anyhow!("Invalid join request: missing \"{field}\""))?;
            if !compact {
                return Ok(k.to_string());
            }
            ensure!(is_base64(k), "Invalid join request: \"{field}\" is not a base64 public key body");
            Ok(framed(k))
        };
        let optional = |field: &str| match compact {
            true => v[field].as_str().filter(|k| !k.is_empty()).map(|_| key(field)).transpose(),
            false => Ok(text(&v[field], 2 * MAX_KEY)),
        };
        let username = text(&v[name("u", "username")], 512);
        Ok(Self {
            v: if !compact { version } else { 2 - u64::from(username.is_some()) },
            username,
            signing_public_key: key(name("s", "signingPublicKey"))?,
            encryption_public_key: key(name("e", "encryptionPublicKey"))?,
            label: text(&v[name("l", "label")], 256),
            user_public_key: optional(name("k", "userPublicKey"))?,
            device_self_grant_public_key: optional(name("g", "deviceSelfGrantPublicKey"))?,
            requested_doc_key_ids: requested_keys(&v[name("d", "requestedDocKeyIds")]),
        })
    }
}

impl PrivateUserId {
    pub fn join_request(&self, label: Option<&str>) -> JoinRequest {
        let clean = |t: &str| Some(t.trim().to_string()).filter(|t| !t.is_empty());
        let username = clean(&self.username);
        JoinRequest {
            v: if username.is_some() { 1 } else { 2 },
            username,
            signing_public_key: self.user_signing_key_pair.public_key.clone(),
            encryption_public_key: self.user_encryption_key_pair.public_key.clone(),
            label: label.and_then(clean),
            user_public_key: self.user_key_pair.as_ref().map(|k| k.public_key.clone()),
            device_self_grant_public_key: self.device_self_grant_key_pair.as_ref().map(|k| k.public_key.clone()),
            requested_doc_key_ids: None,
        }
    }
    /// An empty key bag for this user.
    pub fn new_key_bag(&self, password: &str) -> Result<KeyBag> {
        Ok(KeyBag::new(WrappingKey::derive(&self.user_encryption_key_pair.private_key, password)?))
    }
}

/// The answer to a [`JoinRequest`]. Only the device that asked can use it.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JoinResponse {
    /// 3. In version 2 the keys were encrypted with a password.
    pub v: u64,
    pub tenant_id: String,
    pub admin_signing_public_key: String,
    #[serde(default)]
    pub admin_encryption_public_key: String,
    /// The name on the grant, which may be another than the one asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    pub encrypted_doc_keys: Vec<SharedKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_label: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SharedKey {
    pub key_id: String,
    pub versions: Vec<SharedVersion>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SharedVersion {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<i64>,
    /// Encrypted for the device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrapped_key: Option<String>,
    /// Encrypted with a password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted_key: Option<EncryptedPrivateKey>,
}
/// The tenants on a server that a device is in.
pub fn discover(server: &str, who: &Identity) -> Result<Vec<Delivery>> {
    let base = server.trim_end_matches('/');
    let post = |what: &str, body: Value| -> Result<Value> {
        let url = format!("{base}/device/{what}");
        let a = Transport::default().post(&url, "application/json", None, body.to_string().as_bytes())?;
        let text = String::from_utf8_lossy(&a.body);
        let why = || format!("Device discovery failed (HTTP {}): {}", a.status, text.chars().take(500).collect::<String>());
        ensure!(a.status != 429, RateLimited { message: why(), wait: a.wait() });
        ensure!(![401, 403].contains(&a.status), SignInRefused(why()));
        ensure!((200..300).contains(&a.status), Failed { status: a.status, message: why() });
        Ok(serde_json::from_slice(&a.body)?)
    };
    let r = post("challenge", json!({ "signingPublicKey": who.signing_public_pem }))?;
    let challenge = r["challenge"].as_str().ok_or_else(|| anyhow!("Device discovery: the server sent no challenge"))?;
    let signature = b64(&who.sign(&challenge_bytes(challenge)?));
    let mut r = post("discover", json!({ "challenge": challenge, "signature": signature }))?;
    Ok(serde_json::from_value(r["tenants"].take()).unwrap_or_default())
}

impl JoinResponse {
    pub fn to_uri(&self) -> Result<String> {
        uri::encode(RESPONSE, &serde_json::to_value(self)?)
    }
    pub fn from_uri(text: &str) -> Result<Self> {
        ensure!(uri::is_uri(text), "Invalid join response: expected a JoinResponse object or a mdb://join-response/... URI string");
        serde_json::from_value(uri::decode_as(RESPONSE, text)?.content)
            .context("Invalid join response: expected a v2 or v3 encryptedDocKeys payload")
    }
}

impl SharedKey {
    fn check(&self) -> Result<()> {
        let whole = !self.key_id.is_empty() && !self.versions.is_empty();
        ensure!(whole, "Invalid join response: encryptedDocKeys entries must include a keyId and versions");
        Ok(())
    }
}
impl JoinResponse {
    /// Keys that were encrypted for the device `who`.
    pub(crate) fn import(tenant: &str, shared: &[SharedKey], who: &Identity, keys: &mut KeyBag) -> Result<()> {
        for k in shared {
            k.check()?;
            for v in &k.versions {
                let wrapped = v.wrapped_key.as_deref();
                let wrapped = wrapped.ok_or_else(|| anyhow!("Invalid join response: v3 versions must include wrappedKey"))?;
                let key = unb64(wrapped).and_then(|w| who.rsa_unwrap(&w)).with_context(|| not_for_us("decrypt join response"))?;
                keys.set(tenant, &k.key_id, key, v.created_at)?;
            }
        }
        Ok(())
    }
}

/// What a device that finds the tenant on a server learns from its grant. Encrypted for
/// that device, as the server must not see names.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Welcome {
    pub username: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_username: Option<String>,
}
/// What a server hands to a device that is on a grant.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Delivery {
    pub tenant_id: String,
    pub admin_signing_public_key: String,
    #[serde(default)]
    pub admin_encryption_public_key: String,
    pub wrapped_public_infos_key: String,
    /// All versions, newest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wrapped_public_infos_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrapped_join_response: Option<String>,
    #[serde(default, rename = "username_hash", skip_serializing_if = "Option::is_none")]
    pub username_hash: Option<String>,
    /// All names the person has or had.
    #[serde(default, rename = "identity_hashes", skip_serializing_if = "Vec::is_empty")]
    pub identity_hashes: Vec<String>,
}

/// A new tenant.
pub struct NewTenant<'a> {
    pub id: &'a str,
    pub label: Option<&'a str>,
    /// Signs the directory. Must not be the identity to work with.
    pub admin: &'a PrivateUserId,
    pub admin_password: &'a str,
    pub user: &'a PrivateUserId,
    pub password: &'a str,
    /// With the keys of other tenants if the user has some.
    pub keys: KeyBag,
    pub at: Location,
    /// The user must ask an administrator for each further device of theirs.
    pub admin_adds_devices: bool,
    /// Accepts entries of clients from before entries were signed as a whole.
    pub accept_old_entries: bool,
}

/// How an administrator answers a request.
#[derive(Clone, Copy, Debug, Default)]
pub struct Approval<'a> {
    /// Instead of the one in the request. An existing name adds a device to that person.
    pub username: Option<&'a str>,
    pub label: Option<&'a str>,
    /// Told to the new user, who cannot look it up.
    pub admin_username: Option<&'a str>,
    pub tenant_label: Option<&'a str>,
    pub server_url: Option<&'a str>,
    /// Document keys to hand out. Without a choice the tenant's.
    pub keys: Option<&'a [&'a str]>,
    /// The person may add more devices themselves.
    pub allow_self_grant: bool,
    /// For a service, such as a mail gateway.
    pub personal_rights: PersonalRights<'a>,
    /// Of the administrator the tenant is anchored in, if only their signing key is at hand.
    pub root_encryption_key: Option<&'a str>,
}

fn not_for_us(what: &str) -> String {
    format!("Cannot {what}: it is bound to a different device's encryption key")
}

impl Tenant {
    /// Sets up the directory with the user and an administrator. The user's identity may
    /// have got keys of the person; save it with [`Tenant::private_user`].
    pub fn create(n: NewTenant) -> Result<Self> {
        validate::tenant_id(n.id)?;
        let admin = n.admin.unlock(n.admin_password)?;
        let mut keys = n.keys;
        // Deliveries tell the versions of a key apart by this time.
        let now = now_ms();
        keys.create(n.id, DEFAULT_KEY, Some(now))?;
        keys.create(n.id, PUBLIC_INFOS_KEY, Some(now))?;
        let t = Self::open(n.id, &admin.signing_public_pem, n.user, n.password, keys, n.at)?;
        let name = &n.user.username;
        t.register_user(&admin, &n.user.to_public(), Some("First device"))?;
        if let Some(pair) = n.user.device_self_grant_key_pair.as_ref().filter(|_| !n.admin_adds_devices) {
            t.set_device_self_grant(&admin, name, Some(&pair.public_key))?;
        }
        t.note_user_directory_fetched();
        // First: a key that does not open must not be replaced by a new one.
        t.ensure_user_key()?;
        t.reconcile_user_keys(true)?;
        t.share_keys_with(&admin, name, &[DEFAULT_KEY])?;
        if !n.accept_old_entries {
            // Only this, without switching access control on.
            let since = json!(clock::now());
            t.set_policy(
                &admin,
                None,
                &[
                    ("disableAllAccessChecksAndPolicies", json!(true)),
                    ("requireMetadataSignatureSince", since.clone()),
                    ("requireUserKeyGenerationSignatureSince", since),
                ],
            )?;
        }
        if let Some(label) = n.label.map(str::trim).filter(|l| !l.is_empty()) {
            t.set_label(&admin, label)?;
        }
        t.add_administrator(&admin, &n.admin.username, &[t.root_device(&admin)?])?;
        Ok(t)
    }

    /// The administrator the tenant is anchored in. `approver` is the one who is asked.
    pub(crate) fn root_device(&self, approver: &Identity) -> Result<Device> {
        let root = self.root_admin();
        if norm(&approver.signing_public_pem) == norm(root) {
            return Ok(Device::new(root, &approver.encryption_public_pem()?, None));
        }
        let mut known = self.administrators()?.into_iter().flat_map(|a| a.devices);
        known.find(|d| norm(&d.signing_public_key) == norm(root)).ok_or_else(|| anyhow!("the tenant's administrator is not on record"))
    }

    /// Puts a device on a grant and answers its request.
    pub fn approve_join(&self, admin: &Identity, r: &JoinRequest, a: &Approval) -> Result<JoinResponse> {
        fn clean(t: Option<&str>) -> Option<&str> {
            t.map(str::trim).filter(|t| !t.is_empty())
        }
        let Some(name) = clean(a.username).or(clean(r.username.as_deref())) else {
            bail!("Cannot approve join request: it carries no username and none was supplied via options.username");
        };
        let Some(label) = clean(a.label).or(clean(r.label.as_deref())) else { bail!("Device label is required when granting access") };
        let person = clean(r.user_public_key.as_deref());
        ensure!(
            person.is_some() || self.published_user_key(name)?.is_some(),
            "Cannot approve join request: it carries no userPublicKey and the person has no published User-Key. Generate a User-Key on the joining device first."
        );
        let user = PublicUserId {
            username: name.into(),
            user_signing_public_key: r.signing_public_key.clone(),
            user_encryption_public_key: r.encryption_public_key.clone(),
        };
        self.register_user_with(admin, &user, Some(label), Some(&[]))?;
        let p = &a.personal_rights;
        if p.deposit.or(p.access).is_some() || !p.deposit_ids.is_empty() || !p.deposit_dbs.is_empty() {
            self.set_personal_rights(admin, name, p)?;
        }
        if let Some(key) = person {
            self.create_pending_user_key(admin, name, key)?;
            // A further device brings a key that nobody else has.
            let is_first = self.published_user_key(name)?.is_some_and(|p| p.public_key == key);
            let own = clean(r.device_self_grant_public_key.as_deref());
            if let Some(own) = own.filter(|_| is_first && a.allow_self_grant) {
                self.set_device_self_grant(admin, name, Some(own))?;
            }
        }
        if a.keys.is_none_or(|k| k.contains(&DEFAULT_KEY)) {
            self.share_keys_with(admin, name, &[DEFAULT_KEY])?;
        }
        if names::equal(&self.my_name()?, name) {
            // Without the person's key here, another of their devices can still do it.
            if let Some(own) = self.own_user_key()? {
                _ = self.give_user_key(own, &r.encryption_public_key, Some(label));
            }
        }
        let root = match a.root_encryption_key {
            Some(key) => Device::new(self.root_admin(), key, None),
            None => self.root_device(admin)?,
        };
        let tenant_label = clean(a.tenant_label).map(String::from).or_else(|| self.label().ok().flatten());
        let admin_username = clean(a.admin_username).map(String::from);
        let welcome = Welcome { username: name.into(), tenant_label: tenant_label.clone(), admin_username: admin_username.clone() };
        let sealed = b64(&seal_for(&r.encryption_public_key, &serde_json::to_vec(&welcome)?)?);
        self.attach_welcome(admin, name, &r.signing_public_key, &sealed)?;
        if let Some(admin_name) = admin_username.as_deref().filter(|_| norm(&admin.signing_public_pem) == norm(self.root_admin())) {
            // Tenants from before administrators were recorded.
            let known =
                self.administrators()?.into_iter().flat_map(|a| a.devices).any(|d| norm(&d.signing_public_key) == norm(self.root_admin()));
            if !known {
                self.add_administrator(admin, admin_name, std::slice::from_ref(&root))?;
            }
        }
        Ok(JoinResponse {
            v: 3,
            tenant_id: self.id().into(),
            admin_signing_public_key: self.root_admin().into(),
            admin_encryption_public_key: root.encryption_public_key,
            username: Some(name.into()),
            encrypted_doc_keys: vec![self.share_versions(PUBLIC_INFOS_KEY, &r.encryption_public_key)?],
            server_url: a.server_url.filter(|u| !u.is_empty()).map(String::from),
            admin_username,
            tenant_label,
        })
    }

    /// All versions of a document key, encrypted for a device.
    pub(crate) fn share_versions(&self, key_id: &str, encryption_key: &str) -> Result<SharedKey> {
        let versions: Vec<_> = self.keys().versions(self.id(), key_id).into_iter().cloned().collect();
        let wrap = |v: &crate::keys::Version| {
            let wrapped_key = Some(b64(&rsa_wrap(encryption_key, &v.key)?));
            Ok(SharedVersion { created_at: v.created_at, wrapped_key, encrypted_key: None })
        };
        Ok(SharedKey { key_id: key_id.into(), versions: versions.iter().map(wrap).collect::<Result<_>>()? })
    }

    /// Opens the tenant on the device that asked. `keys` gets the keys from the answer.
    /// `share_password` is only for answers of version 2.
    pub fn join(
        r: &JoinResponse,
        user: &PrivateUserId,
        password: &str,
        mut keys: KeyBag,
        share_password: Option<&str>,
        at: impl Into<Location>,
    ) -> Result<Self> {
        ensure!(matches!(r.v, 2 | 3), "Invalid join response: expected a v2 or v3 encryptedDocKeys payload");
        let has = r.encrypted_doc_keys.iter().any(|k| k.key_id == PUBLIC_INFOS_KEY);
        ensure!(has, "Invalid join response: missing required \"{PUBLIC_INFOS_KEY}\" document key");
        let who = user.unlock(password)?;
        if r.v == 3 {
            JoinResponse::import(&r.tenant_id, &r.encrypted_doc_keys, &who, &mut keys)?;
        }
        for k in r.encrypted_doc_keys.iter().filter(|_| r.v == 2) {
            k.check()?;
            for v in &k.versions {
                let share = share_password.filter(|p| !p.is_empty());
                let share = share.ok_or_else(|| anyhow!("This join response requires a sharePassword (legacy v2)"))?;
                let sealed = v.encrypted_key.as_ref();
                let sealed = sealed.ok_or_else(|| anyhow!("Invalid join response: v2 versions must include encryptedKey"))?;
                let sealed = EncryptedPrivateKey { created_at: v.created_at.or(sealed.created_at), ..sealed.clone() };
                keys.import(&r.tenant_id, &k.key_id, &sealed, share)?;
            }
        }
        Self::open_as(&r.tenant_id, &r.admin_signing_public_key, user, r.username.as_deref(), password, keys, at)
    }
    /// Opens it under the name on the grant: under another nothing would be allowed.
    fn open_as(
        id: &str,
        admin: &str,
        user: &PrivateUserId,
        name: Option<&str>,
        password: &str,
        keys: KeyBag,
        at: impl Into<Location>,
    ) -> Result<Self> {
        let name = name.map(str::trim).filter(|n| !n.is_empty()).unwrap_or(&user.username);
        let user = PrivateUserId { username: name.into(), ..user.clone() };
        Self::open(id, admin, &user, password, keys, at)
    }
    /// The same with what a server handed out. Sync the directory next.
    pub fn from_delivery(
        d: &Delivery,
        user: &PrivateUserId,
        password: &str,
        mut keys: KeyBag,
        at: impl Into<Location>,
    ) -> Result<(Self, Option<Welcome>)> {
        let whole = !d.tenant_id.is_empty() && !d.wrapped_public_infos_key.is_empty();
        ensure!(whole, "Invalid device delivery: tenantId and wrappedPublicInfosKey are required");
        validate::tenant_id(&d.tenant_id)?;
        let who = user.unlock(password)?;
        let one = std::slice::from_ref(&d.wrapped_public_infos_key);
        let all = if d.wrapped_public_infos_keys.is_empty() { one } else { &d.wrapped_public_infos_keys };
        for w in all {
            let key = unb64(w).and_then(|w| who.rsa_unwrap(&w)).with_context(|| not_for_us("unwrap device discovery delivery"))?;
            // Their times are not known; the order says which is newest.
            keys.set(&d.tenant_id, PUBLIC_INFOS_KEY, key, None)?;
        }
        let sealed = d.wrapped_join_response.as_deref().map(str::trim).filter(|w| !w.is_empty());
        let open = |w: &str| -> Result<Welcome> { Ok(serde_json::from_slice(&who.open_sealed(&unb64(w)?)?)?) };
        let welcome = sealed.map(open).transpose().with_context(|| not_for_us("unwrap device join bootstrap"))?;
        let name = welcome.as_ref().map(|w| w.username.as_str());
        Ok((Self::open_as(&d.tenant_id, &d.admin_signing_public_key, user, name, password, keys, at)?, welcome))
    }
}
