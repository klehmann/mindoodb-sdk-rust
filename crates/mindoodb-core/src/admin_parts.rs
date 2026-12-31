//! An administrator's key in parts on several devices of one person, of which any two open it, and a sheet of
//! paper with two. In the format of Haven (`adminKeyShares.ts`).
//!
//! The identity is encrypted with a random secret, and that one is split. What devices need of it is in the user
//! directory: the encrypted identity (`adminkey`), a part for each device that only it can open (`adminpart`), and
//! the way one device asks another for its part (`adminrequest`, `adminanswer`). All of them are only for the person,
//! and to servers they are like the other personal documents with this prefix.
//!
//! Entries stay in the history when a document is deleted. So a device gets one part at most of a secret, and an
//! answer is encrypted with a key that only the memory of the device that asked has: otherwise a stolen device
//! could collect two.
use crate::crypto::{b64, b64url, fingerprint, hkdf_salted, open_sealed_with, random, seal_for, unb64, unb64url};
use crate::db::{Db, NewDoc};
use crate::people::Device;
use crate::rights::USER_DIRECTORY_DB;
use crate::trust::{norm, HEAD};
use crate::user::{OpenPair, PrivateUserId};
use crate::{clock, shamir, Tenant};
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

const PREFIX: &str = "wks";
const SHEET: &str = "mdb://admin-key/";
const KEY: &str = "adminkey";
const PART: &str = "adminpart";
const REQUEST: &str = "adminrequest";
const ANSWER: &str = "adminanswer";
/// Places of the parts on the sheet, and of the others. Haven's first device has 1 and 2.
const ON_SHEET: [u8; 2] = [250, 251];
const OF_DEVICES: std::ops::RangeInclusive<u8> = 3..=249;
/// So long a request waits.
pub const PATIENCE_MS: i64 = 10 * 60_000;

/// One part. Alone it says nothing about the secret.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "Plain", into = "Plain")]
pub struct Part {
    /// Its place, from 1 to 255.
    pub x: u8,
    y: Vec<u8>,
}
#[derive(Serialize, Deserialize)]
struct Plain {
    x: u8,
    y: String,
}
impl From<Part> for Plain {
    fn from(p: Part) -> Self {
        Self { x: p.x, y: b64(&p.y) }
    }
}
impl TryFrom<Plain> for Part {
    type Error = anyhow::Error;
    fn try_from(p: Plain) -> Result<Self> {
        let y = unb64(&p.y)?;
        ensure!(p.x > 0 && !y.is_empty(), "this is no part of an administrator's key");
        Ok(Self { x: p.x, y })
    }
}

/// A new secret to encrypt an administrator's identity with.
pub fn new_secret() -> String {
    crate::crypto::hex(&random::<32>())
}
/// The parts at these places. The same secret always gives the same ones, so that more can be made later. That
/// needs a secret nobody can guess, never a password.
pub fn parts(secret: &str, places: &[u8]) -> Result<Vec<Part>> {
    ensure!(!secret.is_empty(), "the secret must not be empty");
    ensure!(!places.contains(&0), "a part cannot be at 0");
    let factors = hkdf_salted(b"haven-admin-key-shares-v1", secret.as_bytes(), "coefficient", secret.len());
    let at = |x: &u8| Part { x: *x, y: secret.bytes().zip(&factors).map(|(b, f)| b ^ shamir::mul(*f, *x)).collect() };
    Ok(places.iter().map(at).collect())
}
/// From two different ones. Those of different secrets give a wrong one, which only its use shows.
pub fn combine(parts: &[Part]) -> Result<String> {
    let first = parts.first().context("two different parts are needed")?;
    let second = parts.iter().find(|p| p.x != first.x).context("two different parts are needed")?;
    let share = |p: &Part| [&p.y[..], &[p.x]].concat();
    let secret = shamir::combine(&[share(first), share(second)])?;
    String::from_utf8(secret).map_err(|_| anyhow!("the parts do not belong together"))
}

/// What to print or to keep as a QR code. Whoever has it is administrator, if they can also sign in as the person.
pub fn sheet(admin: &str, secret: &str) -> Result<String> {
    let parts: Vec<_> = parts(secret, &ON_SHEET)?.iter().map(|p| json!([p.x, b64(&p.y)])).collect();
    Ok(format!("{SHEET}{}", b64url(json!({ "v": 1, "u": admin, "s": parts }).to_string().as_bytes())))
}
/// The administrator's name and the secret.
pub fn read_sheet(text: &str) -> Result<(String, String)> {
    let text: String = text.split_whitespace().collect();
    let code = text.strip_prefix(SHEET).context("this is not the code of an administrator's sheet")?;
    let read = || -> Option<(String, Vec<Part>)> {
        let v: Value = serde_json::from_slice(&unb64url(code).ok()?).ok()?;
        let part = |p: &Value| serde_json::from_value(json!({ "x": p[0], "y": p[1] })).ok();
        let all = v["s"].as_array()?.iter().map(part).collect::<Option<Vec<Part>>>()?;
        (v["v"] == 1 && all.len() >= 2).then_some((v["u"].as_str()?.into(), all))
    };
    let (name, parts) = read().context("the code of the sheet is damaged")?;
    Ok((name, combine(&parts)?))
}

/// An administrator whose key the person's devices have in parts.
#[derive(Clone, Debug)]
pub struct Shared {
    pub doc_id: String,
    /// Encrypted with the secret.
    pub admin: PrivateUserId,
}
/// A device with a part.
#[derive(Clone, Debug, PartialEq)]
pub struct Holder {
    pub doc_id: String,
    /// Of its encryption key.
    pub fingerprint: String,
    pub label: String,
    pub x: u8,
}
/// Another device of the person wants to act as administrator.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Request {
    pub id: String,
    /// The label of that device.
    pub device: String,
    /// What for, as that device says.
    pub reason: String,
    pub at: i64,
}
/// What this device asked. Only it can read the answer, and only as long as this exists.
pub struct Asked {
    pub request: String,
    shared: String,
    at: i64,
    key: Vec<u8>,
}
pub enum Answer {
    Part(Part),
    Refused,
}
fn opens(secret: &str, admin: &PrivateUserId) -> Result<()> {
    // No password that somebody typed in.
    admin.unlock(secret).ok().context("the secret does not open the administrator's identity").map(|_| ())
}

impl Tenant {
    fn write_admin_doc(&self, kind: &str, fields: Value) -> Result<String> {
        ensure!(self.own_user_key()?.is_some(), "this person has no published key yet");
        let mut values: Map<String, Value> = fields.as_object().cloned().unwrap_or_default();
        let fixed = json!({ "form": USER_DIRECTORY_DB, "type": kind, "schemaVersion": 1, "createdAt": clock::now() });
        values.extend(fixed.as_object().cloned().unwrap_or_default());
        let new = NewDoc { id_prefix: Some(PREFIX), readers: Some(vec![]), values, ..Default::default() };
        Ok(self.open_db(USER_DIRECTORY_DB)?.create_docs(&[new])?.remove(0).id)
    }
    /// Those that a device of this person made, with the signing key of that device.
    fn admin_docs(&self, kind: &str) -> Result<Vec<(String, Value, String)>> {
        let (db, d) = (self.open_db(USER_DIRECTORY_DB)?, self.directory()?);
        let mut out = vec![];
        for id in db.doc_ids(&[PREFIX])? {
            // Unreadable ones are none.
            let Some(v) = db.find(&id)?.and_then(|d| d.to_json().ok()).filter(|v| v["type"] == kind) else { continue };
            let metas = db.valid_metas(&id)?;
            let Some(m) = metas.iter().find(|m| m.entry_type == "doc_create") else { continue };
            // Every device of the person may change it. A stolen one must not put its own key into a request of
            // another, or the answer would go to it.
            if metas.iter().any(|o| norm(&o.created_by_public_key) != norm(&m.created_by_public_key)) {
                continue;
            }
            // The person may have lost the device since.
            if d.is_same_person((&m.created_by_public_key, m.trusted_time(HEAD)), (&self.who.signing_public_pem, HEAD)) {
                out.push((id, v, m.created_by_public_key.clone()));
            }
        }
        out.sort_by_key(|(id, v, _)| (std::cmp::Reverse(v["createdAt"].as_f64().unwrap_or_default() as i64), id.clone()));
        Ok(out)
    }
    /// The newest one for each administrator.
    pub fn shared_admins(&self) -> Result<Vec<Shared>> {
        let mut out: Vec<Shared> = vec![];
        for (doc_id, v, _) in self.admin_docs(KEY)? {
            let Ok(admin) = serde_json::from_value::<PrivateUserId>(v["admin"].clone()) else { continue };
            let key = |a: &PrivateUserId| norm(&a.user_signing_key_pair.public_key);
            if out.iter().all(|s| key(&s.admin) != key(&admin)) {
                out.push(Shared { doc_id, admin });
            }
        }
        Ok(out)
    }
    /// From now on this one counts instead of an earlier one. `admin` is encrypted with `secret`. The parts of
    /// an earlier secret still open what was encrypted with that one, which others may have kept. `devices` get a part each: this device has to be among them if
    /// it shall have one.
    pub fn share_admin(&self, admin: &PrivateUserId, secret: &str, devices: &[Device]) -> Result<Shared> {
        opens(secret, admin)?;
        let key = norm(&admin.user_signing_key_pair.public_key);
        let mut old = vec![];
        for (id, v, _) in self.admin_docs(KEY)? {
            if v["admin"]["userSigningKeyPair"]["publicKey"].as_str().is_some_and(|k| norm(k) == key) {
                old.push(id);
            }
        }
        let doc_id = self.write_admin_doc(KEY, json!({ "adminUsername": admin.username, "admin": admin }))?;
        let shared = Shared { doc_id, admin: admin.clone() };
        for d in devices {
            self.write_part(&shared, secret, d)?;
        }
        // Not sooner: after a failure above the earlier ones still work.
        let db = self.open_db(USER_DIRECTORY_DB)?;
        for kind in [PART, REQUEST, ANSWER, KEY] {
            for (id, v, _) in self.admin_docs(kind)? {
                if old.contains(&id) || v["key"].as_str().is_some_and(|k| old.iter().any(|o| o == k)) {
                    db.delete(&id)?;
                }
            }
        }
        Ok(shared)
    }
    pub fn admin_part_holders(&self, shared: &Shared) -> Result<Vec<Holder>> {
        let mut out: Vec<Holder> = vec![];
        for (doc_id, v, _) in self.admin_docs(PART)?.into_iter().rev().filter(|(_, v, _)| v["key"] == shared.doc_id) {
            let Some((print, x)) = v["device"].as_str().zip(v["x"].as_f64()) else { continue };
            if out.iter().all(|h| h.fingerprint != print) {
                out.push(Holder { doc_id, fingerprint: print.into(), label: v["label"].as_str().unwrap_or_default().into(), x: x as u8 });
            }
        }
        Ok(out)
    }
    /// A device that has a part keeps it. Only for one that the person has just looked at: a stolen device can add
    /// others, and with the part of one of those it would have two.
    pub fn give_admin_part(&self, shared: &Shared, secret: &str, device: &Device) -> Result<()> {
        opens(secret, &shared.admin)?;
        self.write_part(shared, secret, device)
    }
    fn write_part(&self, shared: &Shared, secret: &str, device: &Device) -> Result<()> {
        let (print, all) = (fingerprint(&device.encryption_public_key), self.admin_part_holders(shared)?);
        if all.iter().any(|h| h.fingerprint == print) {
            return Ok(());
        }
        // Not random: if two devices do this at the same time, both write the same part and not two.
        let start = crate::crypto::sha256(print.as_bytes())[0];
        let mut places = (0..=255).map(|n| start.wrapping_add(n)).filter(|x| OF_DEVICES.contains(x));
        let x = places.find(|x| all.iter().all(|h| h.x != *x)).context("too many devices have a part")?;
        let part = parts(secret, &[x])?.remove(0);
        let sealed = b64(&seal_for(&device.encryption_public_key, &serde_json::to_vec(&part)?)?);
        let label = device.label.clone().unwrap_or_default();
        self.write_admin_doc(PART, json!({ "key": shared.doc_id, "device": print, "label": label, "x": x, "sealed": sealed }))?;
        Ok(())
    }
    /// That of this device.
    pub fn my_admin_part(&self, shared: &Shared) -> Result<Option<Part>> {
        let me = self.my_fingerprint();
        for (_, v, _) in self.admin_docs(PART)?.into_iter().rev() {
            if v["key"] == shared.doc_id && v["device"] == me.as_str() {
                let sealed = unb64(v["sealed"].as_str().unwrap_or_default())?;
                return Ok(Some(serde_json::from_slice(&self.who.open_sealed(&sealed)?)?));
            }
        }
        Ok(None)
    }

    // ---- one device asks the others

    /// Goes to the others with the user directory.
    pub fn ask_for_admin_part(&self, shared: &Shared, reason: &str) -> Result<Asked> {
        let pair = OpenPair::rsa()?;
        let reason: String = reason.chars().take(500).collect();
        let request = self.write_admin_doc(REQUEST, json!({ "key": shared.doc_id, "reason": reason, "answerTo": pair.public_key }))?;
        Ok(Asked { request, shared: shared.doc_id.clone(), at: clock::now(), key: pair.private })
    }
    fn open_admin_requests(&self) -> Result<Vec<(Request, Value)>> {
        let (me, answers) = (norm(&self.who.signing_public_pem), self.admin_docs(ANSWER)?);
        let mut devices = self.devices_with_user_key()?;
        devices.retain(|d| norm(&d.signing_public_key) != me);
        let mut out = vec![];
        for (id, v, by) in self.admin_docs(REQUEST)? {
            let at = v["createdAt"].as_f64().unwrap_or_default() as i64;
            // The clocks of the devices may differ.
            let is_new = (clock::now() - at).abs() < PATIENCE_MS;
            let Some(d) = devices.iter().find(|d| norm(&d.signing_public_key) == norm(&by)) else { continue };
            if is_new && answers.iter().all(|(_, a, _)| a["request"] != id.as_str()) {
                let device = d.label.clone().unwrap_or_default();
                out.push((Request { id, device, reason: v["reason"].as_str().unwrap_or_default().into(), at }, v));
            }
        }
        Ok(out)
    }
    /// Of other devices of the person, for which this one has a part and nobody has answered yet.
    pub fn admin_part_requests(&self) -> Result<Vec<Request>> {
        let mut mine = vec![];
        for s in self.shared_admins()? {
            if self.my_admin_part(&s)?.is_some() {
                mine.push(s.doc_id);
            }
        }
        let all = self.open_admin_requests()?.into_iter();
        Ok(all.filter(|(_, v)| mine.iter().any(|m| v["key"] == m.as_str())).map(|(r, _)| r).collect())
    }
    /// Only after the person at this device has agreed.
    pub fn answer_admin_request(&self, id: &str, allow: bool) -> Result<()> {
        let found = self.open_admin_requests()?.into_iter().find(|(r, _)| r.id == id);
        let (_, v) = found.context("this request is not waiting any more")?;
        let sealed = if allow {
            let shared = self.shared_admins()?.into_iter().find(|s| v["key"] == s.doc_id.as_str());
            let part = shared.map(|s| self.my_admin_part(&s)).transpose()?.flatten().context("this device has no part of that key")?;
            Some(b64(&seal_for(v["answerTo"].as_str().unwrap_or_default(), &serde_json::to_vec(&part)?)?))
        } else {
            None
        };
        self.write_admin_doc(ANSWER, json!({ "key": v["key"], "request": id, "sealed": sealed })).map(|_| ())
    }
    /// None as long as nobody has answered. It fails when nobody will any more.
    pub fn admin_answer(&self, asked: &Asked) -> Result<Option<Answer>> {
        let all = self.admin_docs(ANSWER)?;
        let of_it = || all.iter().filter(|(_, v, _)| v["request"] == asked.request.as_str());
        if let Some(sealed) = of_it().find_map(|(_, v, _)| v["sealed"].as_str()) {
            return Ok(Some(Answer::Part(serde_json::from_slice(&open_sealed_with(&asked.key, &unb64(sealed)?)?)?)));
        }
        if of_it().next().is_some() {
            return Ok(Some(Answer::Refused));
        }
        if clock::now() - asked.at > PATIENCE_MS || !self.is_shared(&asked.shared)? {
            bail!("no other device has answered");
        }
        Ok(None)
    }
    fn is_shared(&self, id: &str) -> Result<bool> {
        Ok(self.shared_admins()?.iter().any(|s| s.doc_id == id))
    }
    /// Takes the question and its answers away.
    pub fn forget_admin_request(&self, asked: &Asked) -> Result<()> {
        let db: Db = self.open_db(USER_DIRECTORY_DB)?;
        for (id, v, _) in self.admin_docs(ANSWER)? {
            if v["request"] == asked.request.as_str() {
                db.delete(&id)?;
            }
        }
        db.delete(&asked.request)
    }
}
