//! Invitations into a tenant (docs/invitations.md in the TypeScript repo): the link, what
//! an administrator keeps about the people invited, and the proofs that go with a request.
//!
//! An invitation is a document in the directory with a key pair of its own. Its public
//! half is for the requests; the private one and the list of people are sealed to the
//! administrators. The server sees neither who is invited nor who asks.
//! `join_inbox` has what comes after the link: the request, and its way to the administrator.
use crate::crypto::{aes_open, aes_seal, b64, b64url, fingerprint, hkdf, pem_der, random, rsa_wrap, unb64, unb64url, Identity};
use crate::db::NewDoc;
use crate::join::JoinRequest;
use crate::keys::PUBLIC_INFOS_KEY;
use crate::transport::{Answer, Transport};
use crate::trust::{norm, DIRECTORY_DB, HEAD};
use crate::user::OpenPair;
use crate::{clock, names, Tenant};
use anyhow::{anyhow, bail, ensure, Context, Result};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{btree_map::Entry, BTreeMap};

pub(crate) const PREFIX: &str = "invite_";
const FORM: &str = "invitation";
const LIFETIME_MS: i64 = 30 * 24 * 60 * 60 * 1000;
const NONCE_HASH: &str = "mindoodb-invite-nonce/v1";
const REQUEST_PROOF: &str = "mindoodb-joinrequest-hmac/v1";
const INVITEE: &str = "mindoodb-invite-prefill/v1";
const MAX_LABEL: usize = 80;
const MAX_FIELD: usize = 256;

// ---- ids, hashes and proofs

/// Base32 in lower case without padding, which document ids allow.
fn base32(bytes: &[u8]) -> String {
    let (mut out, mut value, mut bits) = (String::new(), 0u32, 0);
    let digit = |v: u32| char::from(b"abcdefghijklmnopqrstuvwxyz234567"[(v & 31) as usize]);
    for b in bytes {
        value = value << 8 | u32::from(*b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(digit(value >> bits));
        }
    }
    if bits > 0 {
        out.push(digit(value << (5 - bits)));
    }
    out
}
pub fn new_invitation_id() -> String {
    base32(&random::<10>())
}
pub fn new_request_id() -> String {
    format!("jr_{}", base32(&random::<16>()))
}
/// The secret in the link of one person.
pub fn new_nonce() -> String {
    b64url(&random::<16>())
}
pub fn is_invitation_id(id: &str) -> bool {
    (8..=32).contains(&id.len()) && is_base32(id)
}
pub(crate) fn is_base32(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
}
fn is_token(s: &str) -> bool {
    (16..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// `domain` keeps what is signed or hashed here apart from everything else.
pub(crate) fn in_domain(domain: &str, content: &[u8]) -> Vec<u8> {
    [domain.as_bytes(), &[0], content].concat()
}
/// What the server knows of a nonce.
pub fn nonce_hash(nonce: &str) -> String {
    b64url(&Sha256::digest(in_domain(NONCE_HASH, nonce.as_bytes())))
}
/// Goes into the link, so that a server cannot hand out a key of its own.
pub fn key_fingerprint(public_pem: &str) -> Result<String> {
    Ok(b64url(&Sha256::digest(pem_der(public_pem)?)[..16]))
}

/// A request in one tenant for one invitation.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RequestHash(pub [u8; 32]);
impl RequestHash {
    /// Both ids are empty for a request that came without an invitation.
    pub fn of(tenant: &str, invitation: &str, r: &JoinRequest) -> Self {
        let key = |k: &str| Some(norm(k)).filter(|k| !k.is_empty());
        let content = json!([
            "v1",
            tenant,
            invitation,
            key(&r.signing_public_key),
            key(&r.encryption_public_key),
            r.user_public_key.as_deref().and_then(key),
            r.device_self_grant_public_key.as_deref().and_then(key),
            r.username,
            r.label,
        ]);
        Self(Sha256::digest(content.to_string()).into())
    }
    fn mac(&self, nonce: &str) -> Result<Hmac<Sha256>> {
        let mut m = Hmac::new_from_slice(&unb64url(nonce)?).map_err(|e| anyhow!("{e}"))?;
        m.update(&in_domain(REQUEST_PROOF, &self.0));
        Ok(m)
    }
    /// Shows that whoever asks has the personal link.
    pub fn proof(&self, nonce: &str) -> Result<String> {
        Ok(b64(&self.mac(nonce)?.finalize().into_bytes()))
    }
    pub fn is_proven_by(&self, nonce: &str, proof: &str) -> bool {
        self.mac(nonce).ok().zip(unb64(proof).ok()).is_some_and(|(m, p)| m.verify_slice(&p).is_ok())
    }
    /// For two people to compare, where no personal link proves anything.
    pub fn code(&self) -> String {
        let n = u32::from_be_bytes([self.0[0], self.0[1], self.0[2], self.0[3]]) % 1_000_000;
        format!("{:03} {:03}", n / 1000, n % 1000)
    }
}

// ---- the link

/// What follows the `#` of an invitation link. Browsers do not send that part anywhere.
#[derive(Clone, Debug, PartialEq)]
pub struct InvitationLink {
    pub server_url: String,
    pub tenant_id: String,
    pub invitation_id: String,
    /// None in a link that several people share.
    pub nonce: Option<String>,
    pub key_fingerprint: String,
    /// What the tenant is called. Nothing vouches for it.
    pub tenant_label: Option<String>,
}

pub(crate) fn without_slash(url: &str) -> &str {
    url.strip_suffix('/').unwrap_or(url)
}
fn clean_label(label: &str) -> Option<String> {
    let text: String = label.chars().map(|c| if c.is_ascii_control() { ' ' } else { c }).collect();
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    Some(text.chars().take(MAX_LABEL).collect()).filter(|t: &String| !t.is_empty())
}
/// For a query or a part of a path.
pub(crate) fn escape(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'*' | b'-' | b'.' | b'_' => out.push(b.into()),
            _ if b.is_ascii_alphanumeric() => out.push(b.into()),
            _ => out += &format!("%{b:02X}"),
        }
    }
    out
}
fn unescape(s: &str) -> String {
    let (s, mut out, mut i) = (s.as_bytes(), vec![], 0);
    while i < s.len() {
        let hex = |at: usize| s.get(at).and_then(|b| char::from(*b).to_digit(16));
        match (s[i], hex(i + 1), hex(i + 2)) {
            (b'%', Some(a), Some(b)) => {
                out.push((a * 16 + b) as u8);
                i += 2;
            }
            (b'+', ..) => out.push(b' '),
            (b, ..) => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

impl InvitationLink {
    pub fn fragment(&self) -> String {
        let label = self.tenant_label.as_deref().and_then(clean_label);
        let parts = [
            ("s", Some(without_slash(&self.server_url))),
            ("t", Some(&self.tenant_id)),
            ("i", Some(&self.invitation_id)),
            ("n", self.nonce.as_deref().filter(|n| !n.is_empty())),
            ("f", Some(&self.key_fingerprint)),
            ("l", label.as_deref()),
        ];
        let part = |(k, v): (&str, Option<&str>)| Some(format!("{k}={}", escape(v?).replace("%20", "+")));
        parts.into_iter().filter_map(part).collect::<Vec<_>>().join("&")
    }
    /// Also a whole address, or a fragment with its `#`. None if it is no invitation.
    pub fn parse(text: &str) -> Option<Self> {
        let fragment = text.split_once('#').map_or(text, |(_, f)| f);
        let field = |name: &str| {
            let found = fragment.split('&').map(|p| p.split_once('=').unwrap_or((p, ""))).find(|(k, _)| *k == name);
            found.map(|(_, v)| unescape(v).trim().to_string()).filter(|v| !v.is_empty())
        };
        let (server, id, key_fingerprint) = (field("s")?, field("i")?, field("f")?);
        let scheme = server.split_once("://")?.0.to_lowercase();
        let nonce = field("n");
        let ok = ["http", "https"].contains(&scheme.as_str())
            && is_invitation_id(&id)
            && is_token(&key_fingerprint)
            && nonce.as_deref().is_none_or(is_token);
        ok.then_some(Self {
            server_url: without_slash(&server).into(),
            tenant_id: field("t")?.to_lowercase(),
            invitation_id: id,
            nonce,
            key_fingerprint,
            tenant_label: field("l").as_deref().and_then(clean_label),
        })
    }
}

// ---- for the invited person

/// What the administrator entered about a person, for the form they fill in.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Invitee {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
}
impl Invitee {
    /// Only who has the link can open it. The server keeps it.
    pub fn seal(&self, nonce: &str) -> Result<String> {
        let mut v = serde_json::to_value(self)?;
        v["v"] = json!(1);
        let iv = random::<12>();
        Ok(b64(&[&iv[..], &aes_seal(&hkdf(nonce.as_bytes(), INVITEE), &iv, v.to_string().as_bytes())?].concat()))
    }
    /// None if it is for someone else or says nothing.
    pub fn open(nonce: &str, sealed: &str) -> Option<Self> {
        let data = unb64(sealed).ok()?;
        let (iv, data) = data.split_first_chunk::<12>()?;
        let v: Value = serde_json::from_slice(&aes_open(&hkdf(nonce.as_bytes(), INVITEE), iv, data).ok()?).ok()?;
        let field = |name: &str| clean(v[name].as_str()).map(|s| s.chars().take(MAX_FIELD).collect());
        let i = Self { first_name: field("firstName"), last_name: field("lastName"), username: field("username"), email: field("email") };
        Some(i).filter(|i| *i != Self::default())
    }
}
fn clean(s: Option<&str>) -> Option<String> {
    s.map(str::trim).filter(|s| !s.is_empty()).map(String::from)
}

// ---- for administrators

/// Something every administrator can open with their own key.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AdminSeal {
    v: u64,
    ciphertext: String,
    /// The key of the content for each administrator, by the fingerprint of theirs.
    pub wraps: BTreeMap<String, String>,
}
/// What was in a seal, and the key to seal it again with.
pub struct Opened {
    pub content: Vec<u8>,
    key: Vec<u8>,
    wraps: BTreeMap<String, String>,
}
impl AdminSeal {
    pub fn new(content: &[u8], admins: &[String]) -> Result<Self> {
        Self::with(content, admins, &random::<32>(), BTreeMap::new())
    }
    fn with(content: &[u8], admins: &[String], key: &[u8], mut wraps: BTreeMap<String, String>) -> Result<Self> {
        for a in admins {
            if let Entry::Vacant(e) = wraps.entry(fingerprint(a)) {
                e.insert(b64(&rsa_wrap(a, key)?));
            }
        }
        let iv = random::<12>();
        Ok(Self { v: 1, ciphertext: b64(&[&iv[..], &aes_seal(key, &iv, content)?].concat()), wraps })
    }
    /// None if it is not sealed to this administrator.
    pub fn open(&self, admin: &Identity) -> Result<Option<Opened>> {
        let Some(wrap) = self.wraps.get(&fingerprint(&admin.encryption_public_pem()?)) else { return Ok(None) };
        let (key, data) = (admin.rsa_unwrap(&unb64(wrap)?)?, unb64(&self.ciphertext)?);
        let (iv, data) = data.split_first_chunk::<12>().context("the seal is cut off")?;
        Ok(Some(Opened { content: aes_open(&key, iv, data)?, wraps: self.wraps.clone(), key }))
    }
}
impl Opened {
    /// Whoever could open it before still can.
    pub fn seal(&self, content: &[u8], admins: &[String]) -> Result<AdminSeal> {
        AdminSeal::with(content, admins, &self.key, self.wraps.clone())
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum LinkKind {
    /// A link for each person. The request proves that it comes from there.
    Personal,
    /// One link for all. The administrator compares a code with the person.
    Open,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RowStatus {
    #[default]
    New,
    Sent,
    Requested,
    Admitted,
    Rejected,
}
/// One invited person.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Row {
    pub row_id: String,
    #[serde(flatten)]
    pub person: Invitee,
    /// How they will sign in: `domino`, `email` or `entra`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub login_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub login_value: Option<String>,
    pub status: RowStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce_hash: Option<String>,
    /// The request that came through the link.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub join_request_doc_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<i64>,
}
/// What an administrator enters about a person.
#[derive(Clone, Debug, Default)]
pub struct NewRow<'a> {
    /// Of a row that is there already. It keeps its link.
    pub row_id: Option<&'a str>,
    pub first_name: Option<&'a str>,
    pub last_name: Option<&'a str>,
    /// Also the short form, `Anna Muster/Schule`.
    pub username: Option<&'a str>,
    pub email: Option<&'a str>,
    pub login_type: Option<&'a str>,
    pub login_value: Option<&'a str>,
    pub status: Option<RowStatus>,
}
#[derive(Clone, Copy, Debug, Default)]
pub struct RowChange<'a> {
    pub row_id: &'a str,
    pub status: RowStatus,
    pub join_request_doc_id: Option<&'a str>,
}
#[derive(Clone, Copy, Debug)]
pub struct NewInvitation<'a> {
    pub kind: LinkKind,
    /// The server that takes the requests. It must have this tenant.
    pub server_url: &'a str,
    pub rows: &'a [NewRow<'a>],
    pub label: Option<&'a str>,
    /// Without it 30 days.
    pub expires_at: Option<i64>,
    /// As many devices may ask through a shared link.
    pub max_uses: Option<u64>,
    /// Asked for at the server if it is not given.
    pub server_signing_key: Option<&'a str>,
}
impl<'a> NewInvitation<'a> {
    pub fn new(kind: LinkKind, server_url: &'a str) -> Self {
        Self { kind, server_url, rows: &[], label: None, expires_at: None, max_uses: None, server_signing_key: None }
    }
}

/// The sealed part.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Content {
    v: u64,
    /// PKCS#8
    private_key: String,
    rows: Vec<Row>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    label: Option<String>,
}
#[derive(Clone, Debug)]
pub struct Invitation {
    pub id: String,
    pub kind: LinkKind,
    pub public_key: String,
    pub key_fingerprint: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub ended: bool,
    pub max_uses: Option<u64>,
    pub server_url: Option<String>,
    pub server_signing_key: Option<String>,
    pub nonce_hashes: Vec<String>,
    /// By the hash of the nonce, for [`Invitee::open`]. None in old invitations.
    pub prefills: Option<BTreeMap<String, String>>,
    sealed: String,
    /// None if the administrator cannot open the sealed part.
    pub rows: Option<Vec<Row>>,
    pub label: Option<String>,
}
impl Invitation {
    pub(crate) fn read(v: &Value) -> Option<Self> {
        let text = |k: &str| v[k].as_str().map(String::from);
        let time = |k: &str| v[k].as_f64().unwrap_or_default() as i64;
        let strings = |v: &Value| v.as_array().into_iter().flatten().filter_map(|s| s.as_str().map(String::from)).collect();
        let sealed = |m: &Map<String, Value>| m.iter().filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string()))).collect();
        Some(Self {
            id: text("invitationId").filter(|_| v["form"] == FORM)?,
            kind: if v["kind"] == "personal" { LinkKind::Personal } else { LinkKind::Open },
            public_key: text("publicKey")?,
            key_fingerprint: text("keyFingerprint").unwrap_or_default(),
            created_at: time("createdAt"),
            expires_at: time("expiresAt"),
            ended: v["ended"] == true,
            max_uses: v["maxUses"].as_f64().map(|n| n as u64),
            server_url: text("serverUrl").filter(|u| !u.is_empty()),
            server_signing_key: text("serverSigningPublicKey").filter(|k| !k.is_empty()),
            nonce_hashes: strings(&v["nonceHashes"]),
            prefills: v["prefills"].as_object().map(sealed),
            sealed: text("sealed").unwrap_or_default(),
            rows: None,
            label: None,
        })
    }
    fn fields(&self) -> Vec<(&'static str, Value)> {
        let mut all = vec![
            ("sealed", json!(self.sealed)),
            ("nonceHashes", json!(self.nonce_hashes)),
            ("ended", json!(self.ended)),
            ("expiresAt", json!(self.expires_at)),
        ];
        all.extend(self.prefills.as_ref().map(|p| ("prefills", json!(p))));
        all.extend(self.max_uses.map(|n| ("maxUses", json!(n))));
        all
    }
    pub fn is_readable(&self) -> bool {
        self.rows.is_some()
    }
    /// None if it is not sealed to this administrator or cannot be read.
    fn open(&self, admin: &Identity) -> Option<(Content, Opened)> {
        let opened = serde_json::from_str::<AdminSeal>(&self.sealed).ok()?.open(admin).ok()??;
        Some((serde_json::from_slice(&opened.content).ok()?, opened))
    }
    /// The private key and the rows, for the requests.
    pub(crate) fn secrets(&self, admin: &Identity) -> Option<(Vec<u8>, Vec<Row>, Option<String>)> {
        let (c, _) = self.open(admin)?;
        Some((unb64(&c.private_key).ok()?, c.rows, c.label))
    }
    fn set_content(&mut self, c: Content) -> Result<()> {
        self.nonce_hashes = c.rows.iter().filter_map(|r| r.nonce_hash.clone()).collect();
        if self.kind == LinkKind::Personal {
            let known = c.rows.iter().filter(|r| r.person != Invitee::default());
            let sealed = known.filter_map(|r| Some((r.nonce_hash.clone()?, r.person.seal(r.nonce.as_deref()?))));
            self.prefills = Some(sealed.map(|(h, s)| Ok((h, s?))).collect::<Result<_>>()?);
        }
        (self.rows, self.label) = (Some(c.rows), c.label);
        Ok(())
    }
    /// For one person, or without a row for all.
    pub fn link(&self, tenant_id: &str, row: Option<&Row>, tenant_label: Option<&str>) -> Result<InvitationLink> {
        Ok(InvitationLink {
            server_url: self.server_url.clone().context("No server URL for this invitation")?,
            tenant_id: tenant_id.into(),
            invitation_id: self.id.clone(),
            nonce: row.and_then(|r| r.nonce.clone()),
            key_fingerprint: self.key_fingerprint.clone(),
            tenant_label: tenant_label.map(String::from),
        })
    }
}

fn rows(kind: LinkKind, new: &[NewRow], before: &[Row]) -> Vec<Row> {
    let row = |n: &NewRow| {
        let old = n.row_id.and_then(|id| before.iter().find(|r| r.row_id == id));
        let nonce = (kind == LinkKind::Personal).then(|| old.and_then(|o| o.nonce.clone()).unwrap_or_else(new_nonce));
        Row {
            row_id: n.row_id.map_or_else(|| base32(&random::<8>()), String::from),
            person: Invitee {
                first_name: clean(n.first_name),
                last_name: clean(n.last_name),
                username: clean(n.username).map(|u| names::expand(&u)),
                email: clean(n.email),
            },
            login_type: n.login_type.map(String::from),
            login_value: clean(n.login_value),
            status: n.status.or(old.map(|o| o.status)).unwrap_or_default(),
            nonce_hash: nonce.as_deref().map(nonce_hash),
            nonce,
            join_request_doc_id: old.and_then(|o| o.join_request_doc_id.clone()),
            updated_at: Some(clock::now()),
        }
    };
    new.iter().map(row).collect()
}
pub(crate) fn signing_key_of(server_url: &str) -> Result<String> {
    let url = format!("{}/.well-known/mindoodb-server-info", without_slash(server_url));
    let Answer { status, body, .. } = Transport::default().get(&url, None)?;
    ensure!((200..300).contains(&status), "Server info not available (HTTP {status})");
    let info: Value = serde_json::from_slice(&body)?;
    clean(info["signingPublicKey"].as_str()).context("Server info carries no signing key")
}

impl Tenant {
    /// The encryption keys of all administrators.
    fn admin_recipients(&self, admin: &Identity) -> Result<Vec<String>> {
        let mut all = vec![self.root_device(admin)?.encryption_public_key];
        all.extend(self.admin_keys_at(HEAD)?.into_iter().filter(|a| a.is_active()).map(|a| a.encryption_public_key));
        all.retain(|k| !k.is_empty());
        Ok(all)
    }

    /// Makes an invitation here. The link works once the directory is on the server.
    pub fn create_invitation(&self, admin: &Identity, n: &NewInvitation) -> Result<Invitation> {
        let (pair, now) = (OpenPair::rsa()?, clock::now());
        let content = Content { v: 1, private_key: b64(&pair.private), rows: rows(n.kind, n.rows, &[]), label: clean(n.label) };
        let mut i = Invitation {
            id: new_invitation_id(),
            kind: n.kind,
            key_fingerprint: key_fingerprint(&pair.public_key)?,
            public_key: pair.public_key,
            created_at: now,
            expires_at: n.expires_at.unwrap_or(now + LIFETIME_MS),
            ended: false,
            max_uses: n.max_uses.filter(|m| *m > 0),
            server_url: Some(without_slash(n.server_url).into()),
            server_signing_key: Some(n.server_signing_key.map_or_else(|| signing_key_of(n.server_url), |k| Ok(k.into()))?),
            nonce_hashes: vec![],
            prefills: None,
            sealed: serde_json::to_string(&AdminSeal::new(&serde_json::to_vec(&content)?, &self.admin_recipients(admin)?)?)?,
            rows: None,
            label: None,
        };
        i.set_content(content)?;
        let kind = if n.kind == LinkKind::Personal { "personal" } else { "open" };
        let mut values = i.fields();
        values.extend([
            ("form", json!(FORM)),
            ("invitationId", json!(i.id)),
            ("kind", json!(kind)),
            ("publicKey", json!(i.public_key)),
            ("keyFingerprint", json!(i.key_fingerprint)),
            ("createdAt", json!(now)),
            ("serverSigningPublicKey", json!(i.server_signing_key)),
            ("serverUrl", json!(i.server_url)),
        ]);
        let id = format!("{PREFIX}{}", i.id);
        self.open_db(DIRECTORY_DB)?.create_docs(&[NewDoc {
            id: Some(&id),
            assume_unique_id: true,
            key_id: Some(PUBLIC_INFOS_KEY),
            values: values.into_iter().map(|(k, v)| (k.to_string(), v)).collect(),
            signer: Some(admin),
            ..Default::default()
        }])?;
        Ok(i)
    }
    /// The newest first. `admin` also sees who is invited.
    pub fn invitations(&self, admin: Option<&Identity>) -> Result<Vec<Invitation>> {
        let d = self.directory()?;
        let mut all: Vec<Invitation> = d.invitations.iter().filter_map(|(_, v)| Invitation::read(v)).collect();
        for i in &mut all {
            if let Some((c, _)) = admin.and_then(|a| i.open(a)) {
                (i.rows, i.label) = (Some(c.rows), c.label);
            }
        }
        all.sort_by_key(|i| std::cmp::Reverse(i.created_at));
        Ok(all)
    }
    pub fn invitation(&self, id: &str) -> Result<Option<Invitation>> {
        let doc = format!("{PREFIX}{id}");
        let d = self.directory()?;
        let found = d.invitations.iter().find(|(i, _)| *i == doc).and_then(|(_, v)| Invitation::read(v));
        Ok(found.filter(|i| i.id == id))
    }

    fn change_invitation(&self, admin: &Identity, id: &str, change: impl FnOnce(&mut Invitation, &mut Content)) -> Result<Invitation> {
        let Some(mut i) = self.invitation(id)? else { bail!("Invitation {id} not found") };
        let Some((mut content, opened)) = i.open(admin) else {
            bail!("This admin key cannot open the invitation; another admin has to re-seal it first");
        };
        change(&mut i, &mut content);
        i.sealed = serde_json::to_string(&opened.seal(&serde_json::to_vec(&content)?, &self.admin_recipients(admin)?)?)?;
        i.set_content(content)?;
        let db = self.open_db(DIRECTORY_DB)?;
        db.change_as(admin, &mut db.get(&format!("{PREFIX}{id}"))?, &i.fields())?;
        Ok(i)
    }
    /// The whole list. People who are on it already keep their links.
    pub fn set_invitation_rows(&self, admin: &Identity, id: &str, new: &[NewRow], label: Option<&str>) -> Result<Invitation> {
        self.change_invitation(admin, id, |i, c| {
            c.rows = rows(i.kind, new, &c.rows);
            if label.is_some() {
                c.label = clean(label);
            }
        })
    }
    pub fn set_invitation_status(&self, admin: &Identity, id: &str, changes: &[RowChange]) -> Result<Invitation> {
        self.change_invitation(admin, id, |_, c| {
            for change in changes {
                let Some(row) = c.rows.iter_mut().find(|r| r.row_id == change.row_id) else { continue };
                row.status = change.status;
                if let Some(doc) = change.join_request_doc_id {
                    row.join_request_doc_id = Some(doc.into());
                }
                row.updated_at = Some(clock::now());
            }
        })
    }
    /// It takes no more requests. Those that came before stay.
    pub fn end_invitation(&self, admin: &Identity, id: &str) -> Result<Invitation> {
        self.change_invitation(admin, id, |i, _| i.ended = true)
    }
    /// Lets administrators open the invitations who were added later. Returns which ones
    /// were changed.
    pub fn reseal_invitations(&self, admin: &Identity) -> Result<Vec<String>> {
        let wanted: Vec<String> = self.admin_recipients(admin)?.iter().map(|k| fingerprint(k)).collect();
        let mut out = vec![];
        for i in self.invitations(Some(admin))? {
            let Ok(seal) = serde_json::from_str::<AdminSeal>(&i.sealed) else { continue };
            let no_prefills = i.kind == LinkKind::Personal && !i.nonce_hashes.is_empty() && i.prefills.is_none();
            if i.is_readable() && (no_prefills || wanted.iter().any(|w| !seal.wraps.contains_key(w))) {
                self.change_invitation(admin, &i.id, |_, _| {})?;
                out.push(i.id);
            }
        }
        Ok(out)
    }
}
