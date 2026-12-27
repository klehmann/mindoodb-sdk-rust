//! What a client with its own idea of a tenant asks about the user themselves: their keys, devices
//! and ways back, and what they encrypt or sign. The calls and answers of `MindooTenant` in the
//! TypeScript variant, as JSON; see `directory.rs` for the rest of the tenant.
use super::directory::{answer as directory, Call};
use super::App;
use crate::admins::{AdminApproval, AdminRequest};
use crate::certificates::Certificate;
use crate::crypto::{b64, unb64, Identity};
use crate::join::{Approval, JoinRequest};
use crate::keys::DEFAULT_KEY;
use crate::person::Half;
use crate::recovery::{Options, Setup};
use crate::rescue::RecoveryError;
use crate::sealed::{Reader, ReaderOptions};
use crate::shares::{Delegate, PublishedKeys};
use crate::{uri, Tenant};
use anyhow::{bail, Context, Result};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct WayBack {
    rescue_device_label: Option<String>,
    label: Option<String>,
    withdraw_rescue_devices: Vec<String>,
    allow_admin_approval: Option<bool>,
}
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Admitting {
    username: Option<String>,
    label: Option<String>,
    admin_username: Option<String>,
    tenant_label: Option<String>,
    server_url: Option<String>,
    shared_doc_key_ids: Option<Vec<String>>,
    allow_device_self_grant: bool,
    deposit_prefixes: Vec<String>,
    access_prefixes: Vec<String>,
    /// "uri", or the answer as an object
    format: Option<String>,
    root_encryption_key: Option<String>,
    /// Only for administrators: their name, and from when on.
    name: Option<String>,
    valid_from: Option<i64>,
}
#[derive(Default, Deserialize)]
#[serde(default)]
struct Shares {
    #[serde(rename = "depositKeys")]
    deposit_keys: Option<PublishedKeys>,
    delegates: Option<Vec<Delegate>>,
}
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(super) struct Sealing {
    pub include_self: Option<bool>,
    pub strict: bool,
}

fn setup<T: Serialize>(s: &Setup<T>, kind: &str) -> Value {
    let mut payload = json!(s.content);
    for (k, v) in [("form", json!("userdirectory")), ("type", json!(kind)), ("schemaVersion", json!(1))] {
        payload[k] = v;
    }
    json!({ "docId": s.doc_id, "payload": payload })
}
fn certificate(c: &Certificate) -> Value {
    json!({ "docId": c.doc_id, "fingerprint": c.fingerprint(), "certificate": c.record })
}
fn half(h: Option<&Half>) -> Value {
    h.map_or(Value::Null, |h| json!({ "publicKey": h.public_key, "private": h.private.as_ref().map(|p| b64(p)) }))
}
pub(super) fn refs(all: &[String]) -> Vec<&str> {
    all.iter().map(String::as_str).collect()
}
pub(super) fn reader(v: &Value) -> Result<Reader> {
    let text = |k: &str| v[k].as_str().map(String::from);
    Ok(match (v.as_str().map(String::from).or(text("user")), text("device"), text("devicePem")) {
        (Some(user), ..) => Reader::User(user),
        (_, Some(fingerprint), _) => Reader::Device { fingerprint, label: text("label") },
        (.., Some(pem)) => Reader::Key { pem, label: text("label").unwrap_or_default() },
        _ => bail!("not a recipient: {v}"),
    })
}

impl App {
    /// Answers one call with `{ "value" }`, or with `{ "failed": { "code", "message", "usernames" } }`
    /// if a way back could not be set up. `None`: this call does not exist here.
    pub fn person(&self, request: &str) -> Result<Option<String>> {
        let c: Call = serde_json::from_str(request).context("the request is not valid")?;
        let out = match answer(&self.tenant, &c.call, &c.args, c.admin(&self.tenant)?.as_ref()) {
            Ok(None) => return Ok(None),
            Ok(Some(value)) => json!({ "value": value }),
            Err(e) => match e.downcast_ref::<RecoveryError>() {
                Some(r) => json!({ "failed": { "code": r.problem, "message": r.text, "usernames": r.usernames } }),
                None => return Err(e),
            },
        };
        Ok(Some(out.to_string()))
    }
}

fn answer(t: &Tenant, call: &str, args: &[Value], admin: Option<&Identity>) -> Result<Option<Value>> {
    fn arg<T: DeserializeOwned>(args: &[Value], i: usize) -> Result<T> {
        serde_json::from_value(args.get(i).cloned().unwrap_or_default()).with_context(|| format!("argument {} is not valid", i + 1))
    }
    let text = |i: usize| arg::<String>(args, i);
    let maybe = |i: usize| arg::<Option<String>>(args, i);
    let bytes = |i: usize| -> Result<Vec<u8>> {
        unb64(args.get(i).and_then(|v| v["value"].as_str()).with_context(|| format!("argument {} is not bytes", i + 1))?)
    };
    let raw = |b: &[u8]| json!({ "$mindoo": "bytes", "value": b64(b) });
    let signer = || admin.context("this needs the key of an administrator");
    let done = |_: ()| Value::Null;
    Ok(Some(match call {
        // ---- the keys of the person
        "userDirectoryFetched" => {
            t.note_user_directory_fetched();
            Value::Null
        }
        "personKeys" => {
            let held = t.held();
            json!({ "userKey": half(held.user_key.as_ref()), "selfGrant": half(held.self_grant.as_ref()) })
        }
        // A client that opens its identity in several steps has them later.
        "takePersonKeys" => {
            let given: Value = arg(args, 0)?;
            let read = |k: &str| -> Result<Option<Half>> {
                let (Some(public_key), Some(private)) = (given[k]["publicKey"].as_str(), given[k]["private"].as_str()) else {
                    return Ok(None);
                };
                Ok(Some(Half { public_key: public_key.into(), private: Some(unb64(private)?) }))
            };
            let (user_key, self_grant) = (read("userKey")?, read("selfGrant")?);
            let mut held = t.held();
            held.user_key = user_key.or(held.user_key.take());
            held.self_grant = self_grant.or(held.self_grant.take());
            Value::Null
        }
        // Encrypted with a password, to keep them with the identity.
        "identity" => {
            let user = t.private_user(&text(0)?)?;
            json!({ "username": user.username, "userKeyPair": user.user_key_pair, "deviceSelfGrantKeyPair": user.device_self_grant_key_pair })
        }
        "reconcileUserKeys" => {
            let o = arg::<Value>(args, 0)?;
            json!(t.reconcile_user_keys(o["allowSelfCreate"] == true)?)
        }
        "getUserKeyEnrollmentStatus" => json!(t.enrollment()?),
        "rotateUserKey" => done(t.rotate_user_key()?),
        "publishedUserKeyFor" => {
            let of =
                |k: crate::person::PublicUserKey| json!({ "publicKey": k.public_key, "fingerprint": k.fingerprint, "pending": k.pending });
            t.published_user_key(&text(0)?)?.map_or(Value::Null, of)
        }
        "deletePublishedUserKeyFor" => done(t.delete_user_key(signer()?, &text(0)?)?),
        "reconcileKeyDistributionsForCurrentUser" => {
            let was_nameless = t.user().username.trim().is_empty();
            let d = t.reconcile_keys()?;
            let mut v = json!({ "imported": d.imported, "removed": d.removed });
            let name = if was_nameless && d.imported.iter().any(|k| k == DEFAULT_KEY) { t.my_name()? } else { String::new() };
            if !name.is_empty() {
                v["adoptedUsername"] = json!(name);
            }
            v
        }
        "dropKeys" => {
            let mut keys = t.keys();
            arg::<Vec<String>>(args, 0)?.iter().for_each(|id| keys.delete(t.id(), id));
            Value::Null
        }

        // ---- devices
        "listPendingUserKeyDevices" => {
            let mut all = json!(t.pending_user_key_devices()?);
            all.as_array_mut().into_iter().flatten().for_each(|d| _ = d.as_object_mut().map(|d| d.remove("status")));
            all
        }
        "listUserKeyDevices" => json!(t.user_key_devices()?),
        "approveUserKeyDevice" => done(t.approve_device(&text(0)?)?),
        "declineUserKeyDevice" => done(t.decline_device(&text(0)?)?),
        "undoDeclineUserKeyDevice" => done(t.undo_decline_device(&text(0)?)?),
        "getDeviceSelfGrantPublicKey" => json!(t.device_self_grant_key()?),
        "findPublishedDeviceSelfGrantKey" => {
            let of = |g: crate::certificates::PublishedSelfGrant| json!({ "docId": g.doc_id, "deviceSigningPublicKey": g.device, "selfGrantPublicKey": g.key, "publishedAt": g.published_at });
            t.published_self_grant(&text(0)?)?.map_or(Value::Null, of)
        }
        "canIssueDeviceCertificates" => json!(t.can_certify_devices()?),
        "issueDeviceCertificate" => {
            let d: Value = arg(args, 0)?;
            let key = |k: &str| d[k].as_str().with_context(|| format!("the device has no {k}"));
            let c = t.certify_device(key("signingPublicKey")?, key("encryptionPublicKey")?, maybe(1)?.as_deref())?;
            json!({ "docId": c.doc_id, "certificate": c.record })
        }
        "revokeOwnDeviceCertificate" => json!(t.withdraw_certificate(&text(0)?)?),
        "listOwnDeviceCertificates" => t.own_device_certificates()?.iter().map(certificate).collect(),
        "approveJoinRequest" => approve(t, signer()?, arg(args, 0)?, &arg(args, 1)?)?,
        "approveAdminRequest" => appoint(t, signer()?, arg(args, 0)?, &arg(args, 1)?)?,

        // ---- ways back
        "setupRecoveryContacts" => {
            let (names, o): (Vec<String>, Option<WayBack>) = (arg(args, 0)?, arg(args, 1)?);
            let o = o.unwrap_or_default();
            let withdraw = refs(&o.withdraw_rescue_devices);
            let without_admin = o.allow_admin_approval == Some(false);
            let (s, todo) = t.setup_recovery_contacts(
                &refs(&names),
                &Options { label: o.rescue_device_label.as_deref(), without_admin, withdraw: &withdraw },
            )?;
            let mut v = setup(&s, "recoverycontacts");
            v["rescueDevicesToRemove"] = json!(todo.remove);
            if let Some(uri) = todo.join_request_uri {
                v["joinRequestUri"] = json!(uri);
            }
            v
        }
        "getRecoveryContactsSetup" => t.recovery_contacts()?.map_or(Value::Null, |s| setup(&s, "recoverycontacts")),
        "getRecoveryContactsStatus" => json!(t.recovery_contacts_status()?),
        "removeRecoveryContacts" => {
            let o = arg::<Option<WayBack>>(args, 0)?.unwrap_or_default();
            json!(t.remove_recovery_contacts(&refs(&o.withdraw_rescue_devices))?)
        }
        "listRecoveryContactRequests" => json!(t.recovery_contact_requests()?),
        "createRecoveryHelperPackage" => {
            let o: Value = arg(args, 1)?;
            json!(t.recovery_helper_package(&text(0)?, o["serverUrl"].as_str())?)
        }
        "listRescueDeviceSigningKeys" => {
            let one = |(username, key): (String, String)| json!({ "username": username, "signingPublicKey": key });
            t.rescue_signing_keys()?.into_iter().map(one).collect()
        }
        "createPaperRescueDevice" => {
            let o = arg::<Option<WayBack>>(args, 0)?.unwrap_or_default();
            let without_admin = o.allow_admin_approval == Some(false);
            let (sheet, todo) = t.create_paper_rescue(&Options { label: o.label.as_deref(), without_admin, withdraw: &[] })?;
            let mut v = json!(sheet);
            v["rescueDevicesToRemove"] = json!(todo.remove);
            if let Some(uri) = todo.join_request_uri {
                v["joinRequestUri"] = json!(uri);
            }
            v
        }
        "listPaperRescueDevices" => t.paper_rescues()?.iter().map(|s| setup(s, "paperrescue")).collect(),
        "getPaperRescueStatus" => json!(t.paper_rescue_status()?),
        "removePaperRescueDevices" => json!(t.remove_paper_rescues()?),
        "approveOwnRescueDevices" => json!(t.approve_own_rescue_devices()?),
        "getRecoveryProtectionState" => json!(t.recovery_protection()?),

        // ---- what they share
        "getOwnGrantDocId" => json!(t.own_grant()?),
        "getOwnPersonalShares" => match t.own_grant()? {
            Some(grant) => return directory(t, "getPersonalShares", &[json!(grant)], None),
            None => Value::Null,
        },
        "publishPersonalShares" => {
            let s: Shares = arg(args, 0)?;
            let mut v = json!(t.share(s.deposit_keys, s.delegates)?);
            v["form"] = json!("personalshares");
            v
        }
        "publishTeamShares" => {
            let mut v = json!(t.share_team_keys(&text(0)?, arg(args, 1)?)?);
            v["form"] = json!("teamshares");
            v
        }
        "createGuestShareKey" => {
            let (id, key) = t.create_guest_share_key()?;
            json!({ "keyId": id, "contentKey": key })
        }
        "importGuestShareKey" => done(t.import_guest_share_key(&text(0)?, &text(1)?)?),

        // ---- encrypting and signing
        "encryptPayload" => raw(&t.encrypt(&bytes(0)?, &text(1)?)?),
        "decryptPayload" => raw(&t.decrypt(&bytes(0)?, &text(1)?)?),
        "signPayload" => raw(&t.sign(&bytes(0)?)),
        "verifySignature" => json!(t.verify(&bytes(0)?, &bytes(1)?, &text(2)?)?),
        "signDomainStatement" => raw(&t.sign_statement(&text(0)?, &bytes(1)?)?),
        "verifyDomainStatement" => json!(crate::statement::verify_statement(&text(0)?, &bytes(1)?, &bytes(2)?, &text(3)?)?),
        "sealValue" => {
            let to = arg::<Vec<Value>>(args, 1)?.iter().map(reader).collect::<Result<Vec<_>>>()?;
            let o = arg::<Option<Sealing>>(args, 2)?.unwrap_or_default();
            let how = ReaderOptions { without_me: o.include_self == Some(false), strict: o.strict, ..Default::default() };
            t.seal_value(&bytes(0)?, &to, &how)?
        }
        "openSealedValue" => t.open_value(&arg(args, 0)?)?.map_or(Value::Null, |b| raw(&b)),
        _ => return Ok(None),
    }))
}

fn appoint(t: &Tenant, root: &Identity, request: Value, o: &Admitting) -> Result<Value> {
    let request = match request.as_str() {
        Some(link) => AdminRequest::from_uri(link)?,
        None => serde_json::from_value(request).context("Invalid admin request")?,
    };
    let r = t.approve_admin(
        root,
        &request,
        &AdminApproval {
            name: o.name.as_deref(),
            label: o.label.as_deref(),
            tenant_label: o.tenant_label.as_deref(),
            server_url: o.server_url.as_deref(),
            from: o.valid_from,
            root_encryption_key: o.root_encryption_key.as_deref(),
        },
    )?;
    Ok(if o.format.as_deref() == Some("uri") { json!(r.to_uri()?) } else { json!(r) })
}

fn approve(t: &Tenant, admin: &Identity, request: Value, o: &Admitting) -> Result<Value> {
    let request = match request.as_str() {
        Some(link) if !uri::is_uri(link) => {
            bail!("Invalid join request: expected a JoinRequest object or a mdb://join-request/... URI string")
        }
        Some(link) => JoinRequest::from_uri(link)?,
        None => serde_json::from_value(request).context("Invalid join request")?,
    };
    let (deposit, access) = (refs(&o.deposit_prefixes), refs(&o.access_prefixes));
    let keys = o.shared_doc_key_ids.as_deref().map(refs);
    let r = t.approve_join(
        admin,
        &request,
        &Approval {
            username: o.username.as_deref(),
            label: o.label.as_deref(),
            admin_username: o.admin_username.as_deref(),
            tenant_label: o.tenant_label.as_deref(),
            server_url: o.server_url.as_deref(),
            keys: keys.as_deref(),
            allow_self_grant: o.allow_device_self_grant,
            personal_rights: crate::personal::PersonalRights {
                deposit: Some(&*deposit).filter(|p| !p.is_empty()),
                access: Some(&*access).filter(|p| !p.is_empty()),
                ..Default::default()
            },
            root_encryption_key: o.root_encryption_key.as_deref(),
        },
    )?;
    Ok(if o.format.as_deref() == Some("uri") { json!(r.to_uri()?) } else { json!(r) })
}
