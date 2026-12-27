//! Requests to join that come through an invitation (`invitations`): how a device sends
//! one to the server, and how an administrator gets, checks and admits them.
//!
//! The server keeps each request in `joinrequests`, signed with its own key. It can read
//! only the envelope. Whether to admit someone is up to the administrator.
use crate::crypto::{b64, b64url, fingerprint, open_sealed_with, seal_for, unb64, verify_ed25519, Identity};
use crate::invitations::{escape, in_domain, key_fingerprint, nonce_hash, without_slash};
use crate::invitations::{InvitationLink, Invitee, LinkKind, RequestHash, Row, RowChange, RowStatus};
use crate::join::{Approval, JoinRequest};
use crate::rights::JOIN_REQUESTS_DB;
use crate::sync::HttpClient;
use crate::transfer::Peer;
use crate::transport::{Answer, Transport};
use crate::trust::norm;
use crate::{clock, names, Tenant};
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const REQUEST_PREFIX: &str = "jr_";
pub const REQUEST_FORM: &str = "joinrequest";
const DOMAIN: &str = "mindoodb-joinrequest/v1";
const MAX_MESSAGE: usize = 1000;

fn signed(statement: Value) -> Vec<u8> {
    in_domain(DOMAIN, statement.to_string().as_bytes())
}
pub fn withdrawal_bytes(tenant: &str, request: &str, at: i64) -> Vec<u8> {
    signed(json!(["withdraw-v1", tenant, request, at]))
}
pub fn summary_bytes(tenant: &str, at: i64) -> Vec<u8> {
    signed(json!(["summary-v1", tenant, at]))
}
/// Whether the owner of a key signed this. An unusable key signed nothing.
pub fn is_signed(key: &str, content: &[u8], signature: &str) -> bool {
    unb64(signature).is_ok_and(|s| verify_ed25519(key, content, &s).unwrap_or(false))
}

/// The envelope that a device sends.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Submission {
    pub v: u64,
    pub tenant_id: String,
    pub invitation_id: String,
    /// Only of a personal link.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce_hash: Option<String>,
    pub device_signing_public_key: String,
    pub created_at: i64,
    pub sealed_request: String,
    pub signature: String,
}
impl Submission {
    fn bytes(&self) -> Vec<u8> {
        let content = b64url(&Sha256::digest(&self.sealed_request));
        let key = norm(&self.device_signing_public_key);
        signed(json!(["v1", self.tenant_id, self.invitation_id, self.nonce_hash, key, self.created_at, content]))
    }
    pub fn is_signed(&self) -> bool {
        is_signed(&self.device_signing_public_key, &self.bytes(), &self.signature)
    }
}
/// What only administrators read.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Inner {
    v: u64,
    tenant_id: String,
    invitation_id: String,
    join_request: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hmac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    message: Option<String>,
    created_at: i64,
}

// ---- the device that wants to join

/// The server says no. Find it with `Error::downcast_ref`.
#[derive(Clone, Debug, PartialEq)]
pub struct InvitationRefused {
    pub status: u16,
    /// Such as `nonce_used` or `invitation_ended`.
    pub code: Option<String>,
    pub message: String,
}
impl std::error::Error for InvitationRefused {}
impl std::fmt::Display for InvitationRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
fn answer(a: Answer) -> Result<Value> {
    let (status, body) = (a.status, a.body);
    let v: Value = serde_json::from_slice(&body).unwrap_or_default();
    if (200..300).contains(&status) {
        return Ok(v);
    }
    let message = v["error"].as_str().map_or_else(|| format!("HTTP {status}"), String::from);
    Err(InvitationRefused { status, code: v["code"].as_str().map(String::from), message }.into())
}
fn post(url: &str, body: &Value) -> Result<Value> {
    answer(Transport::default().post(url, "application/json", None, body.to_string().as_bytes())?)
}
fn requests_url(server: &str, tenant: &str) -> String {
    format!("{}/{}/join-requests", without_slash(server), escape(tenant))
}
/// Signed by a device, with its key and the time.
fn signed_body(who: &Identity, bytes: impl FnOnce(i64) -> Vec<u8>) -> Value {
    let at = clock::now();
    json!({ "deviceSigningPublicKey": who.signing_public_pem, "createdAt": at, "signature": b64(&who.sign(&bytes(at))) })
}

/// What everyone with the link may know.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicInvitation {
    pub tenant_id: String,
    pub invitation_id: String,
    pub kind: String,
    pub public_key: String,
    pub key_fingerprint: String,
    pub expires_at: i64,
    pub ended: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_uses: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefill: Option<String>,
    /// From `prefill`. Never sent.
    #[serde(skip)]
    pub invitee: Option<Invitee>,
}
/// A request that is on the server.
#[derive(Clone, Debug, PartialEq)]
pub struct Sent {
    pub id: String,
    pub expires_at: i64,
    /// To compare with the administrator, if the link was not a personal one.
    pub code: String,
}
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestState {
    /// `pending`, `accepted`, `rejected`, `withdrawn`, `expired`, `replaced` or `unknown`.
    pub status: String,
    #[serde(default)]
    pub expires_at: Option<i64>,
}

impl InvitationLink {
    /// Fails if the server has another key than the link says: it could read the request.
    pub fn fetch(&self) -> Result<PublicInvitation> {
        let query = self.nonce.as_deref().map(|n| format!("?nonceHash={}", nonce_hash(n))).unwrap_or_default();
        let (server, tenant) = (without_slash(&self.server_url), escape(&self.tenant_id));
        let url = format!("{server}/{tenant}/invitations/{}{query}", escape(&self.invitation_id));
        let mut i: PublicInvitation = serde_json::from_value(answer(Transport::default().get(&url, None)?)?)?;
        if key_fingerprint(&i.public_key)? != self.key_fingerprint || i.key_fingerprint != self.key_fingerprint {
            let message = "The invitation key does not match the link".into();
            return Err(InvitationRefused { status: 409, code: Some("key_mismatch".into()), message }.into());
        }
        i.invitee = self.nonce.as_deref().zip(i.prefill.as_deref()).and_then(|(n, p)| Invitee::open(n, p));
        Ok(i)
    }
    /// Asks to join. `who` is the device that the request is for.
    pub fn send(&self, who: &Identity, request: &JoinRequest, message: Option<&str>) -> Result<Sent> {
        self.send_to(&self.fetch()?, who, request, message)
    }
    /// The same after `fetch`.
    pub fn send_to(&self, to: &PublicInvitation, who: &Identity, request: &JoinRequest, message: Option<&str>) -> Result<Sent> {
        let link = request.to_uri()?;
        // As the administrator will read it.
        let hash = RequestHash::of(&self.tenant_id, &self.invitation_id, &JoinRequest::from_uri(&link)?);
        let message = message.map(str::trim).filter(|m| !m.is_empty());
        let inner = Inner {
            v: 1,
            tenant_id: self.tenant_id.clone(),
            invitation_id: self.invitation_id.clone(),
            join_request: link,
            hmac: self.nonce.as_deref().map(|n| hash.proof(n)).transpose()?,
            message: message.map(|m| m.chars().take(MAX_MESSAGE).collect()),
            created_at: clock::now(),
        };
        let mut s = Submission {
            v: 1,
            tenant_id: self.tenant_id.clone(),
            invitation_id: self.invitation_id.clone(),
            nonce_hash: self.nonce.as_deref().map(nonce_hash),
            device_signing_public_key: request.signing_public_key.clone(),
            created_at: inner.created_at,
            sealed_request: b64(&seal_for(&to.public_key, &serde_json::to_vec(&inner)?)?),
            signature: String::new(),
        };
        s.signature = b64(&who.sign(&s.bytes()));
        let r = post(&requests_url(&self.server_url, &self.tenant_id), &serde_json::to_value(s)?)?;
        let id = r["id"].as_str().unwrap_or_default().to_string();
        ensure!(!id.is_empty(), "the server sent no id for the request");
        Ok(Sent { id, expires_at: r["expiresAt"].as_i64().unwrap_or_default(), code: hash.code() })
    }
}
/// The code of a request that came some other way.
pub fn verification_code(request: &JoinRequest) -> String {
    RequestHash::of("", "", request).code()
}
/// What became of a request.
pub fn request_state(server: &str, tenant: &str, id: &str) -> Result<RequestState> {
    let url = format!("{}/{}", requests_url(server, tenant), escape(id));
    Ok(serde_json::from_value(answer(Transport::default().get(&url, None)?)?)?)
}
/// Only the device that sent it can take it back.
pub fn withdraw_request(server: &str, tenant: &str, id: &str, who: &Identity) -> Result<()> {
    let tenant = tenant.to_lowercase();
    let body = signed_body(who, |at| withdrawal_bytes(&tenant, id, at));
    post(&format!("{}/{}/withdraw", requests_url(server, &tenant), escape(id)), &body).map(|_| ())
}
/// How many requests wait, for any member of the tenant.
pub fn waiting_requests(server: &str, tenant: &str, who: &Identity) -> Result<u64> {
    let tenant = tenant.to_lowercase();
    let r = post(&format!("{}/summary", requests_url(server, &tenant)), &signed_body(who, |at| summary_bytes(&tenant, at)))?;
    Ok(r["pending"].as_u64().unwrap_or_default())
}

// ---- the administrator

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Match {
    /// It comes through the link of the person in `row`.
    Proven,
    /// Through a shared link: compare the code with the person.
    Unverified,
    /// Something is wrong, see `problems`.
    Invalid,
}
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Decision {
    Accepted,
    Rejected,
    Withdrawn,
}
impl Decision {
    pub fn name(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
            Self::Withdrawn => "withdrawn",
        }
    }
}
/// A request as an administrator sees it.
#[derive(Clone, Debug)]
pub struct Received {
    pub doc_id: String,
    pub status: String,
    pub received_at: i64,
    pub expires_at: i64,
    pub invitation_id: String,
    pub invitation_label: Option<String>,
    pub kind: Option<LinkKind>,
    pub device_fingerprint: String,
    pub matches: Match,
    /// Such as `bad_link_proof`.
    pub problems: Vec<&'static str>,
    pub code: Option<String>,
    pub row: Option<Row>,
    pub request: Option<JoinRequest>,
    pub message: Option<String>,
    /// From the list, or else from the request.
    pub username: Option<String>,
}
#[derive(Clone, Copy, Debug, Default)]
pub struct Admit<'a> {
    pub server_url: Option<&'a str>,
    /// Document keys to hand out. Without a choice the tenant's.
    pub keys: Option<&'a [&'a str]>,
    pub allow_self_grant: bool,
    /// Names for requests, by their document.
    pub usernames: &'a [(&'a str, &'a str)],
}
#[derive(Clone, Debug, PartialEq)]
pub struct Admitted {
    pub doc_id: String,
    pub username: Option<String>,
    /// None if it worked.
    pub error: Option<String>,
}

struct Opened {
    invitation: crate::invitations::Invitation,
    secrets: Option<(Vec<u8>, Vec<Row>, Option<String>)>,
}

impl Tenant {
    /// Sends decisions, fetches new requests and forgets those that the server erased.
    pub fn sync_join_requests(&self, server: &str, admin: &Identity) -> Result<()> {
        let remote = HttpClient::connect_with_key(server, self.id(), JOIN_REQUESTS_DB, admin);
        let db = self.open_db(JOIN_REQUESTS_DB)?;
        db.push_to(&remote, &Default::default())?;
        db.pull_from(&remote, &Default::default())?;
        let ids = db.store().all_ids()?;
        if ids.is_empty() {
            return Ok(());
        }
        let there = remote.has(&ids)?;
        for id in ids.iter().filter(|id| !there.contains(*id)) {
            let meta = db.store().get_meta(id)?;
            if let Some(m) = meta.filter(|m| m.entry_type == "doc_create") {
                db.purge(&m.doc_id)?;
            }
        }
        Ok(())
    }

    /// Requests on this device, the oldest first. `all`: also decided and expired ones.
    pub fn join_requests(&self, admin: &Identity, all: bool) -> Result<Vec<Received>> {
        let open = |i: crate::invitations::Invitation| (i.id.clone(), Opened { secrets: i.secrets(admin), invitation: i });
        let invitations: BTreeMap<String, Opened> = self.invitations(None)?.into_iter().map(open).collect();
        let (db, now) = (self.open_db(JOIN_REQUESTS_DB)?, clock::now());
        let mut out = vec![];
        for id in db.doc_ids(&[REQUEST_PREFIX.trim_end_matches('_')])? {
            let Some(doc) = db.find(&id)? else { continue };
            let v = doc.to_json()?;
            if all || (v["status"] == "pending" && time(&v["expiresAt"]) > now) {
                out.push(self.check_request(id, &v, &invitations));
            }
        }
        out.sort_by_key(|r| r.received_at);
        Ok(out)
    }
    fn check_request(&self, doc_id: String, v: &Value, invitations: &BTreeMap<String, Opened>) -> Received {
        let text = |k: &str| v[k].as_str().unwrap_or_default().to_string();
        let mut r = Received {
            doc_id,
            status: text("status"),
            received_at: time(&v["receivedAt"]),
            expires_at: time(&v["expiresAt"]),
            invitation_id: text("invitationId"),
            invitation_label: None,
            kind: None,
            device_fingerprint: text("deviceKeyFingerprint"),
            matches: Match::Invalid,
            problems: vec![],
            code: None,
            row: None,
            request: None,
            message: None,
            username: None,
        };
        let Some(Opened { invitation, secrets }) = invitations.get(&r.invitation_id) else {
            r.problems.push("unknown_invitation");
            return r;
        };
        r.kind = Some(invitation.kind);
        let Some((key, rows, label)) = secrets else {
            r.problems.push("invitation_not_readable");
            return r;
        };
        r.invitation_label.clone_from(label);
        let envelope = Submission {
            v: 1,
            tenant_id: self.id().into(),
            invitation_id: r.invitation_id.clone(),
            nonce_hash: v["nonceHash"].as_str().map(String::from),
            device_signing_public_key: text("deviceSigningPublicKey"),
            created_at: time(&v["createdAt"]),
            sealed_request: text("sealedRequest"),
            signature: text("signature"),
        };
        if !envelope.is_signed() {
            r.problems.push("bad_device_signature");
        }
        let plain = unb64(&envelope.sealed_request).and_then(|s| open_sealed_with(key, &s));
        let Some(inner) = plain.ok().and_then(|p| serde_json::from_slice::<Inner>(&p).ok()) else {
            r.problems.push("cannot_decrypt");
            return r;
        };
        let Ok(request) = JoinRequest::from_uri(&inner.join_request) else {
            r.problems.push("bad_join_request");
            return r;
        };
        r.message = inner.message.map(|m| m.chars().take(MAX_MESSAGE).collect()).filter(|m: &String| !m.is_empty());
        if inner.tenant_id != self.id() || inner.invitation_id != r.invitation_id {
            r.problems.push("wrong_scope");
        }
        if norm(&request.signing_public_key) != norm(&envelope.device_signing_public_key) {
            r.problems.push("device_key_mismatch");
        }
        if fingerprint(&request.signing_public_key) != r.device_fingerprint {
            r.problems.push("device_fingerprint_mismatch");
        }
        let hash = RequestHash::of(self.id(), &r.invitation_id, &request);
        r.code = Some(hash.code());
        if invitation.kind == LinkKind::Personal {
            let row = rows.iter().find(|row| row.nonce_hash.is_some() && row.nonce_hash == envelope.nonce_hash);
            match row.and_then(|row| Some((row, row.nonce.as_deref()?))) {
                None => r.problems.push("unknown_link"),
                Some((row, nonce)) if inner.hmac.is_some_and(|p| hash.is_proven_by(nonce, &p)) => r.row = Some(row.clone()),
                Some(_) => r.problems.push("bad_link_proof"),
            }
        }
        r.username = r.row.as_ref().and_then(|row| row.person.username.clone()).or(request.username.clone());
        r.request = Some(request);
        r.matches = match invitation.kind {
            _ if !r.problems.is_empty() => Match::Invalid,
            LinkKind::Personal => Match::Proven,
            LinkKind::Open => Match::Unverified,
        };
        r
    }

    /// The server erases a decided request once it hears of it.
    pub fn decide_join_request(&self, admin: &Identity, doc_id: &str, decision: Decision) -> Result<()> {
        let db = self.open_db(JOIN_REQUESTS_DB)?;
        let fields = [("status", json!(decision.name())), ("decidedAt", json!(clock::now()))];
        db.change_as(admin, &mut db.get(doc_id)?, &fields)
    }
    /// Puts the devices on grants. They find the tenant once the directory is on the
    /// server. Requests with problems are left out.
    pub fn admit_join_requests(&self, admin: &Identity, requests: &[Received], o: &Admit) -> Result<Vec<Admitted>> {
        let (mut out, mut rows) = (vec![], BTreeMap::<&str, Vec<RowChange>>::new());
        for r in requests {
            let no = |why: String| Admitted { doc_id: r.doc_id.clone(), username: None, error: Some(why) };
            let Some(request) = r.request.as_ref().filter(|_| r.matches != Match::Invalid) else {
                out.push(no(if r.problems.is_empty() { "invalid".into() } else { r.problems.join(", ") }));
                continue;
            };
            let chosen = o.usernames.iter().find(|(id, _)| *id == r.doc_id).map(|(_, name)| *name);
            let Some(name) = chosen.or(r.username.as_deref()).map(str::trim).filter(|n| !n.is_empty()) else {
                out.push(no("missing_username".into()));
                continue;
            };
            let name = names::expand(name);
            let approval = Approval {
                username: Some(&name),
                server_url: o.server_url,
                admin_username: Some(admin.username.as_str()).filter(|n| !n.is_empty()),
                keys: o.keys,
                allow_self_grant: o.allow_self_grant,
                ..Default::default()
            };
            let done = self.approve_join(admin, request, &approval);
            let done = done.and_then(|_| self.decide_join_request(admin, &r.doc_id, Decision::Accepted));
            if let (Ok(()), Some(row)) = (&done, &r.row) {
                let change = RowChange { row_id: &row.row_id, status: RowStatus::Admitted, join_request_doc_id: Some(&r.doc_id) };
                rows.entry(&r.invitation_id).or_default().push(change);
            }
            out.push(Admitted { doc_id: r.doc_id.clone(), username: Some(name), error: done.err().map(|e| e.to_string()) });
        }
        for (invitation, changes) in rows {
            self.set_invitation_status(admin, invitation, &changes)?;
        }
        Ok(out)
    }
    /// Erases decided and expired requests here. Returns which ones.
    pub fn purge_decided_requests(&self) -> Result<Vec<String>> {
        let (db, now) = (self.open_db(JOIN_REQUESTS_DB)?, clock::now());
        let mut out = vec![];
        for id in db.doc_ids(&[])? {
            let v = db.find(&id)?.map(|d| d.to_json()).transpose()?;
            if v.is_none_or(|v| v["status"] != "pending" || time(&v["expiresAt"]) <= now) {
                db.purge(&id)?;
                out.push(id);
            }
        }
        Ok(out)
    }
}
pub(crate) fn time(v: &Value) -> i64 {
    v.as_f64().unwrap_or_default() as i64
}
