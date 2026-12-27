//! Links for guests: `v1.` and JSON as base64url, behind the `#` of an address so that no
//! web server sees it (reference: `guest/guestLink.ts`, `guest/guestKeyWrap.ts`).
use crate::crypto::{aes_open_with, aes_seal_with, b64, b64url, pem, pem_der, random, unb64, unb64url};
use crate::pin::{argon2id, normalize, Cost};
use crate::policy::web_address;
use anyhow::{anyhow, ensure, Result};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

const CONTEXT: &[u8] = b"mindoodb-guest-kw-v1";

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LinkMode {
    /// Hand something in.
    Upload,
    /// Read one document.
    Read,
    /// Join a call.
    Meet,
    /// Read a document and, with `deposit`, hand something in.
    Folder,
}

/// A key that a password opens.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WrappedKey {
    #[serde(rename = "s")]
    pub salt: String,
    #[serde(rename = "i")]
    pub iv: String,
    #[serde(rename = "c")]
    pub key: String,
    #[serde(rename = "m")]
    pub memory_kib: u32,
    #[serde(rename = "t")]
    pub iterations: u32,
}
impl WrappedKey {
    /// `content_key`: 32 bytes as base64url, as in the link.
    pub fn new(content_key: &str, password: &str, cost: Cost) -> Result<Self> {
        let (salt, iv) = (random::<16>(), random::<12>());
        let mut out =
            Self { salt: b64url(&salt), iv: b64url(&iv), key: String::new(), memory_kib: cost.memory_kib, iterations: cost.iterations };
        out.key = b64url(&aes_seal_with(&out.password_key(password)?, &iv, &unb64url(content_key)?, CONTEXT)?);
        Ok(out)
    }
    pub fn open(&self, password: &str) -> Result<String> {
        ensure!(self.is_valid(), "guest link: the wrapped key is malformed");
        let key = self.password_key(password)?;
        let plain = aes_open_with(&key, &unb64url(&self.iv)?, &unb64url(&self.key)?, CONTEXT);
        plain.map(|k| b64url(&k)).map_err(|_| anyhow!("guest link: the secret does not open the content key"))
    }
    fn password_key(&self, password: &str) -> Result<Vec<u8>> {
        let cost = Cost { memory_kib: self.memory_kib, iterations: self.iterations, parallelism: 1 };
        argon2id(normalize(password).as_bytes(), &unb64url(&self.salt)?, cost, 32)
    }
    /// Also keeps a link from costing the guest's device too much.
    fn is_valid(&self) -> bool {
        let is = |s: &str, min: usize, max: usize| {
            (min..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        };
        let cost = Cost { memory_kib: self.memory_kib, iterations: self.iterations, parallelism: 1 };
        is(&self.salt, 16, 64) && is(&self.iv, 16, 16) && is(&self.key, 60, 80) && cost.is_acceptable()
    }
}

/// A ticket for handing something in.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LinkDeposit {
    #[serde(rename = "k")]
    pub ticket_id: String,
    /// PKCS#8 as base64url
    #[serde(rename = "p")]
    pub private_key: String,
    #[serde(rename = "d")]
    pub db_id: String,
    #[serde(rename = "x", with = "short_pem")]
    pub deposit_key: String,
    /// In Mindoo Mail: the account and the folder in which the message arrives.
    #[serde(rename = "i", default, deserialize_with = "short", skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    #[serde(rename = "b", default, deserialize_with = "short", skip_serializing_if = "Option::is_none")]
    pub mailbox_id: Option<String>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LinkRead {
    #[serde(rename = "k")]
    pub ticket_id: String,
    #[serde(rename = "p")]
    pub private_key: String,
    #[serde(rename = "d")]
    pub db_id: String,
    #[serde(rename = "o")]
    pub doc_id: String,
    /// Opens the document, 32 bytes as base64url. Left out of the link with `wrapped_key`.
    #[serde(rename = "c", default, deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub content_key: Option<String>,
    #[serde(rename = "kw", default, deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub wrapped_key: Option<WrappedKey>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LinkMeet {
    #[serde(rename = "k")]
    pub ticket_id: String,
    #[serde(rename = "p")]
    pub private_key: String,
    #[serde(rename = "d")]
    pub db_id: String,
    /// The knock is encrypted for it.
    #[serde(rename = "l", with = "short_pem")]
    pub lobby_key: String,
    #[serde(rename = "g")]
    pub gateway_url: String,
    #[serde(rename = "n", default, deserialize_with = "short", skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(rename = "q", default, deserialize_with = "flag", serialize_with = "one", skip_serializing_if = "std::ops::Not::not")]
    pub needs_pin: bool,
    #[serde(rename = "x", default, deserialize_with = "duration", skip_serializing_if = "Option::is_none")]
    pub max_call_ms: Option<i64>,
}
/// A page of the app for this link.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LinkPage {
    #[serde(rename = "a")]
    pub app: String,
    #[serde(rename = "e")]
    pub entry: String,
    #[serde(rename = "o")]
    pub origin: String,
    #[serde(rename = "p")]
    pub path: String,
}
impl LinkPage {
    fn is_valid(&self) -> bool {
        let is = |s: &str, max: usize, more: &[u8]| {
            (1..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || more.contains(&b))
        };
        is(&self.app, 120, b"._-") && is(&self.entry, 60, b"._-") && is(&self.path, 300, b"._~/-") && {
            !self.path.starts_with('/') && !self.path.split('/').any(|p| p == ".." || p == ".")
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct GuestLink {
    #[serde(rename = "m")]
    pub mode: LinkMode,
    #[serde(rename = "s")]
    pub server_url: String,
    #[serde(rename = "t")]
    pub tenant_id: String,
    /// Shown before the guest signs in.
    #[serde(rename = "n")]
    pub display_name: String,
    #[serde(rename = "h", skip_serializing_if = "Option::is_none")]
    pub pin_hint: Option<String>,
    /// The PIN is a date, to be sent as `YYYY-MM-DD`.
    #[serde(rename = "f", serialize_with = "date", skip_serializing_if = "std::ops::Not::not")]
    pub pin_is_date: bool,
    #[serde(rename = "rd", skip_serializing_if = "Option::is_none")]
    pub remember_days: Option<i64>,
    #[serde(rename = "u", skip_serializing_if = "Option::is_none")]
    pub deposit: Option<LinkDeposit>,
    #[serde(rename = "r", skip_serializing_if = "Option::is_none")]
    pub read: Option<LinkRead>,
    /// For answering what was read.
    #[serde(rename = "a", skip_serializing_if = "Option::is_none")]
    pub reply: Option<LinkDeposit>,
    #[serde(rename = "w", skip_serializing_if = "Option::is_none")]
    pub page: Option<LinkPage>,
    #[serde(rename = "c", skip_serializing_if = "Option::is_none")]
    pub meet: Option<LinkMeet>,
}
impl GuestLink {
    pub fn new(mode: LinkMode, server_url: &str, tenant_id: &str, display_name: &str) -> Self {
        Self {
            mode,
            server_url: server_url.into(),
            tenant_id: tenant_id.into(),
            display_name: display_name.into(),
            pin_hint: None,
            pin_is_date: false,
            remember_days: None,
            deposit: None,
            read: None,
            reply: None,
            page: None,
            meet: None,
        }
    }
    /// What follows the `#`.
    pub fn encode(&self) -> Result<String> {
        let mut v = serde_json::to_value(self)?;
        v["v"] = 1.into();
        if self.read.as_ref().is_some_and(|r| r.wrapped_key.is_some()) {
            v["r"].as_object_mut().and_then(|r| r.remove("c"));
        }
        Ok(format!("v1.{}", b64url(v.to_string().as_bytes())))
    }
    /// None if it is no link. Parts that make no sense are left out, as long as the rest
    /// does without them.
    pub fn decode(fragment: &str) -> Option<Self> {
        let text = fragment.strip_prefix('#').unwrap_or(fragment).strip_prefix("v1.")?;
        let v: Value = serde_json::from_slice(&unb64url(text.trim_end_matches('=')).ok()?).ok()?;
        let text = |k: &str| v[k].as_str().map(String::from);
        if v["v"] != 1 {
            return None;
        }
        let (origin, path) = web_address(v["s"].as_str()?)?;
        let mut link = Self {
            pin_hint: text("h").map(cut),
            pin_is_date: v["f"] == "date",
            remember_days: v["rd"].as_i64().filter(|d| (1..=30).contains(d)),
            deposit: part(&v["u"]),
            read: part(&v["r"]),
            reply: part(&v["a"]),
            page: part(&v["w"]).filter(LinkPage::is_valid),
            meet: part(&v["c"]),
            ..Self::new(part(&v["m"])?, &format!("{origin}{path}"), &text("t")?, &cut(text("n")?))
        };
        if let Some(r) = &mut link.read {
            r.wrapped_key = r.wrapped_key.take().filter(|k| r.content_key.is_none() && k.is_valid());
        }
        link.read = link.read.filter(|r| r.content_key.is_some() || r.wrapped_key.is_some());
        link.page = link.page.and_then(|p| Some(LinkPage { origin: origin_of(&p.origin)?, ..p }));
        link.meet = link.meet.and_then(|m| Some(LinkMeet { gateway_url: web_address(&m.gateway_url)?.0, ..m }));
        let complete = match link.mode {
            LinkMode::Meet => link.meet.is_some(),
            LinkMode::Upload => link.deposit.is_some(),
            LinkMode::Read | LinkMode::Folder => link.read.is_some(),
        };
        complete.then_some(link)
    }
}
fn origin_of(url: &str) -> Option<String> {
    web_address(url).filter(|(_, path)| path.is_empty()).map(|(origin, _)| origin)
}
fn part<T: DeserializeOwned>(v: &Value) -> Option<T> {
    serde_json::from_value(v.clone()).ok()
}
fn cut(s: String) -> String {
    s.chars().take(200).collect()
}

/// Something of another kind counts as left out.
fn lenient<'d, D: Deserializer<'d>, T: DeserializeOwned>(d: D) -> Result<Option<T>, D::Error> {
    Value::deserialize(d).map(|v| part(&v))
}
fn short<'d, D: Deserializer<'d>>(d: D) -> Result<Option<String>, D::Error> {
    lenient(d).map(|s| s.map(cut))
}
fn duration<'d, D: Deserializer<'d>>(d: D) -> Result<Option<i64>, D::Error> {
    lenient(d).map(|n| n.filter(|n: &f64| *n > 0.0).map(|n| n as i64))
}
fn flag<'d, D: Deserializer<'d>>(d: D) -> Result<bool, D::Error> {
    Value::deserialize(d).map(|v| v == 1)
}
fn one<S: Serializer>(_: &bool, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_u8(1)
}
fn date<S: Serializer>(_: &bool, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str("date")
}
/// Public keys without the lines around them.
mod short_pem {
    use super::*;
    pub fn serialize<S: Serializer>(key: &str, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&b64(&pem_der(key).map_err(serde::ser::Error::custom)?))
    }
    pub fn deserialize<'d, D: Deserializer<'d>>(d: D) -> Result<String, D::Error> {
        let der = unb64(&String::deserialize(d)?).map_err(serde::de::Error::custom)?;
        Ok(pem(&der))
    }
}
