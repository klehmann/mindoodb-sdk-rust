//! A field of a document knows more than JSON: numbers that add up what several people count, texts that merge,
//! words that do not, dates and bytes.
use base64::{prelude::BASE64_STANDARD, Engine};
use mindoodb_core::value::{iso, parse_iso};
use serde::de::Error as _;
use serde::ser::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{json, Value};
use std::fmt;
use std::ops::Deref;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn tagged(kind: &str, value: impl Into<Value>) -> Value {
    json!({ "$mindoo": kind, "value": value.into() })
}
/// What was tagged, for values that did not come from the database.
fn untagged(v: Value) -> Value {
    match v {
        Value::Object(mut o) if o.contains_key("$mindoo") => o.remove("value").unwrap_or_default(),
        v => v,
    }
}

/// A word that is replaced as a whole, such as a status or an id. Other strings are texts, in which the changes of
/// several people come together letter by letter. Also for an enum whose values are written as strings:
/// `state: Atomic<State>`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Atomic<T = String>(pub T);
impl<T: Serialize> Serialize for Atomic<T> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let v = serde_json::to_value(&self.0).map_err(S::Error::custom)?;
        if v.is_string() { tagged("atomic", v) } else { v }.serialize(s)
    }
}
impl<'de, T: serde::de::DeserializeOwned> Deserialize<'de> for Atomic<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        serde_json::from_value(untagged(Value::deserialize(d)?)).map(Self).map_err(D::Error::custom)
    }
}
impl<T> Deref for Atomic<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}
impl From<&str> for Atomic {
    fn from(s: &str) -> Self {
        Self(s.into())
    }
}
impl<T> From<T> for Atomic<T> {
    fn from(v: T) -> Self {
        Self(v)
    }
}

/// A number that several people count up and down at the same time; see [`Edits::add`](crate::Edits::add).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Counter(pub i64);
impl Serialize for Counter {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        tagged("counter", self.0).serialize(s)
    }
}
impl<'de> Deserialize<'de> for Counter {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = untagged(Value::deserialize(d)?);
        // Counted in JavaScript it may read 3.0.
        let whole = |f: &f64| f.fract() == 0.0 && f.abs() < 9e15;
        v.as_i64()
            .or_else(|| v.as_f64().filter(whole).map(|f| f as i64))
            .map(Self)
            .ok_or_else(|| D::Error::custom("a counter is a whole number"))
    }
}
impl Deref for Counter {
    type Target = i64;
    fn deref(&self) -> &i64 {
        &self.0
    }
}
impl From<i64> for Counter {
    fn from(n: i64) -> Self {
        Self(n)
    }
}

/// A date with its time, in milliseconds since 1970. As text it is `2026-01-31T00:00:00.000Z`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Timestamp(pub i64);
impl Timestamp {
    pub fn now() -> Self {
        SystemTime::now().into()
    }
    /// None if it is no such text.
    pub fn parse(text: &str) -> Option<Self> {
        parse_iso(text).map(Self)
    }
}
impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&iso(self.0))
    }
}
impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        tagged("timestamp", self.0).serialize(s)
    }
}
impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = untagged(Value::deserialize(d)?);
        let at = v.as_i64().map(Self).or_else(|| v.as_str().and_then(Self::parse));
        at.ok_or_else(|| D::Error::custom("a date is a text such as 2026-01-31T00:00:00.000Z"))
    }
}
impl From<SystemTime> for Timestamp {
    fn from(t: SystemTime) -> Self {
        Self(match t.duration_since(UNIX_EPOCH) {
            Ok(d) => d.as_millis() as i64,
            Err(e) => -(e.duration().as_millis() as i64),
        })
    }
}
impl From<Timestamp> for SystemTime {
    fn from(t: Timestamp) -> Self {
        let d = Duration::from_millis(t.0.unsigned_abs());
        if t.0 < 0 {
            UNIX_EPOCH - d
        } else {
            UNIX_EPOCH + d
        }
    }
}

/// A few bytes, such as an icon. Larger ones are better off as a file of the document.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bytes(pub Vec<u8>);
impl Serialize for Bytes {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        tagged("bytes", BASE64_STANDARD.encode(&self.0)).serialize(s)
    }
}
impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        // They come as numbers from 0 to 255.
        match untagged(Value::deserialize(d)?) {
            Value::String(s) => BASE64_STANDARD.decode(s).map(Self).map_err(D::Error::custom),
            v => serde_json::from_value(v).map(Self).map_err(D::Error::custom),
        }
    }
}
impl Deref for Bytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}
impl From<Vec<u8>> for Bytes {
    fn from(b: Vec<u8>) -> Self {
        Self(b)
    }
}

/// What a model made of a text or a picture, for [`Near`](crate::Near) in a query.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Vector(pub Vec<f32>);
impl Serialize for Vector {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        Bytes(self.0.iter().flat_map(|n| n.to_le_bytes()).collect()).serialize(s)
    }
}
impl<'de> Deserialize<'de> for Vector {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let bytes = Bytes::deserialize(d)?;
        if bytes.len() % 4 != 0 {
            return Err(D::Error::custom("a vector has four bytes for each number"));
        }
        Ok(Self(bytes.chunks_exact(4).map(|b| f32::from_le_bytes([b[0], b[1], b[2], b[3]])).collect()))
    }
}
impl From<Vec<f32>> for Vector {
    fn from(v: Vec<f32>) -> Self {
        Self(v)
    }
}
