//! Document values. JSON has no counters, dates, bytes or strings that are only
//! replaced as a whole, so such values are written as `{"$mindoo": kind, "value": …}`
//! (reference: `values.ts`; "bytes" is an addition, base64). Plain strings become
//! text that merges character by character.
use crate::crypto::{b64, unb64};
use anyhow::{anyhow, bail, ensure, Result};
use automerge::{transaction::Transactable, AutoCommit, ObjId, ObjType, Prop, ReadDoc, ScalarValue, ValueRef};
use serde_json::{json, Map, Value};

pub const TAG: &str = "$mindoo";
/// Plain strings from this length on (UTF-16 units) are atomic: text costs one
/// operation per character.
pub const LARGE_STRING: usize = 64 * 1024;
const MAX_SAFE: i64 = (1 << 53) - 1;
const MAX_DEPTH: usize = 100;

/// A string that is only replaced as a whole.
pub fn atomic(s: impl Into<String>) -> Value {
    json!({ TAG: "atomic", "value": s.into() })
}
/// A number whose concurrent increments add up.
pub fn counter(n: i64) -> Value {
    json!({ TAG: "counter", "value": n })
}
/// Milliseconds since 1970.
pub fn timestamp(ms: i64) -> Value {
    json!({ TAG: "timestamp", "value": ms })
}
/// Text that merges, whatever its length.
pub fn text(s: impl Into<String>) -> Value {
    json!({ TAG: "text", "value": s.into() })
}
pub fn bytes(b: &[u8]) -> Value {
    json!({ TAG: "bytes", "value": b64(b) })
}

pub(crate) fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}
/// The beginning, no longer than this.
pub(crate) fn clip(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut left = max;
    let end = s.char_indices().find(|(_, c)| {
        let fits = c.len_utf16() <= left;
        left = left.saturating_sub(c.len_utf16());
        !fits
    });
    &s[..end.map_or(s.len(), |(i, _)| i)]
}

/// The integer a JSON number stands for, if JavaScript holds it exactly.
pub(crate) fn safe_integer(v: &Value) -> Option<i64> {
    let n = v.as_i64().or_else(|| v.as_f64().filter(|f| f.fract() == 0.0 && f.abs() <= MAX_SAFE as f64).map(|f| f as i64))?;
    (n.abs() <= MAX_SAFE).then_some(n)
}

/// What a JSON value is stored as.
pub(crate) enum Stored<'a> {
    Scalar(ScalarValue),
    Text(&'a str),
    List(&'a [Value]),
    Map(&'a Map<String, Value>),
}

pub(crate) fn stored(v: &Value) -> Result<Stored<'_>> {
    Ok(Stored::Scalar(match v {
        Value::Null => ScalarValue::Null,
        Value::Bool(b) => ScalarValue::Boolean(*b),
        // Readers in JavaScript lose precision from 2^53 - 1 on, so a float it is.
        Value::Number(n) => match safe_integer(v) {
            Some(i) if i.abs() < MAX_SAFE => ScalarValue::Int(i),
            _ => ScalarValue::F64(n.as_f64().unwrap_or(0.0)),
        },
        Value::String(s) if s.len() >= LARGE_STRING && utf16_len(s) >= LARGE_STRING => ScalarValue::Str(s.into()),
        Value::String(s) => return Ok(Stored::Text(s)),
        Value::Array(l) => return Ok(Stored::List(l)),
        Value::Object(m) => {
            let Some(kind) = m.get(TAG) else { return Ok(Stored::Map(m)) };
            let value = m.get("value").unwrap_or(&Value::Null);
            let string = |kind: &str| value.as_str().ok_or_else(|| anyhow!("Typed value \"{kind}\" needs a string value"));
            match kind.as_str() {
                Some("atomic") => ScalarValue::Str(string("atomic")?.into()),
                Some("text") => return Ok(Stored::Text(string("text")?)),
                Some("counter") => {
                    ScalarValue::counter(safe_integer(value).ok_or_else(|| anyhow!("Typed value \"counter\" must be a safe integer"))?)
                }
                Some("timestamp") => ScalarValue::Timestamp(to_ms(value).ok_or_else(|| {
                    anyhow!("Typed value \"timestamp\" must be a Date, epoch milliseconds or an ISO 8601 date-time string")
                })?),
                Some("bytes") => ScalarValue::Bytes(unb64(string("bytes")?)?),
                _ => bail!("Unknown typed value {kind}; the \"{TAG}\" key is reserved for MindooValue.atomic/counter/timestamp/text"),
            }
        }
    }))
}

/// Fails for what cannot be stored, before anything is written.
pub fn check(v: &Value) -> Result<()> {
    fn at(v: &Value, depth: usize) -> Result<()> {
        ensure!(depth <= MAX_DEPTH, "Document value is nested too deeply");
        match stored(v)? {
            Stored::List(l) => l.iter().try_for_each(|v| at(v, depth + 1)),
            Stored::Map(m) => m.values().try_for_each(|v| at(v, depth + 1)),
            _ => Ok(()),
        }
    }
    at(v, 0)
}

/// Writes a value in place of what was there, or as a new list element.
pub(crate) fn put(am: &mut AutoCommit, at: &ObjId, key: Prop, v: &Value, insert: bool) -> Result<()> {
    let value = stored(v)?;
    let kind = match &value {
        Stored::Scalar(s) => {
            match key {
                Prop::Seq(i) if insert => am.insert(at, i, s.clone())?,
                key => am.put(at, key, s.clone())?,
            }
            return Ok(());
        }
        Stored::Text(_) => ObjType::Text,
        Stored::List(_) => ObjType::List,
        Stored::Map(_) => ObjType::Map,
    };
    let id = match key {
        Prop::Seq(i) if insert => am.insert_object(at, i, kind)?,
        key => am.put_object(at, key, kind)?,
    };
    match value {
        Stored::Text(s) => am.splice_text(&id, 0, 0, s)?,
        Stored::List(l) => {
            for (i, v) in l.iter().enumerate() {
                put(am, &id, Prop::Seq(i), v, true)?;
            }
        }
        Stored::Map(m) => {
            for (k, v) in m {
                put(am, &id, Prop::from(k.as_str()), v, false)?;
            }
        }
        Stored::Scalar(_) => {}
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum As {
    /// Counters as numbers, dates as ISO strings.
    Plain,
    /// Typed values with their tag, so that writing the result changes nothing.
    Typed,
    /// Only what someone would search for: no dates and no bytes.
    Words,
}

pub(crate) fn read_scalar(s: &ScalarValue, how: As) -> Value {
    let typed = how == As::Typed;
    match s {
        ScalarValue::Timestamp(_) | ScalarValue::Bytes(_) if how == As::Words => Value::Null,
        ScalarValue::Str(s) if typed => atomic(s.as_str()),
        ScalarValue::Str(s) => s.as_str().into(),
        ScalarValue::Int(n) => (*n).into(),
        ScalarValue::Uint(n) => (*n).into(),
        // JavaScript knows one kind of number: 2.0 reads as 2.
        ScalarValue::F64(f) if f.fract() == 0.0 && f.abs() <= MAX_SAFE as f64 => (*f as i64).into(),
        ScalarValue::F64(f) => (*f).into(),
        ScalarValue::Counter(c) if typed => counter(c.into()),
        ScalarValue::Counter(c) => i64::from(c).into(),
        ScalarValue::Timestamp(t) if typed => timestamp(*t),
        ScalarValue::Timestamp(t) => iso(*t).into(),
        ScalarValue::Boolean(b) => (*b).into(),
        ScalarValue::Bytes(b) if typed => bytes(b),
        ScalarValue::Bytes(b) => b.clone().into(),
        _ => Value::Null,
    }
}

pub(crate) fn read(am: &AutoCommit, at: &ObjId, kind: ObjType, how: As) -> Result<Value> {
    let one = |v: ValueRef, id: ObjId| match v {
        ValueRef::Object(kind) => read(am, &id, kind, how),
        ValueRef::Scalar(s) => Ok(read_scalar(&s.into(), how)),
    };
    Ok(match kind {
        ObjType::Text => {
            let s = am.text(at)?;
            // Without its tag it would come back as an atomic string.
            if how == As::Typed && s.len() >= LARGE_STRING {
                text(s)
            } else {
                s.into()
            }
        }
        ObjType::List => am.list_range(at, ..).map(|i| one(i.value.clone(), i.id())).collect::<Result<_>>()?,
        _ => Value::Object(am.map_range(at, ..).map(|i| Ok((i.key.to_string(), one(i.value.clone(), i.id())?))).collect::<Result<_>>()?),
    })
}

pub(crate) const DAY: i64 = 86_400_000;

/// Year, month and day of a number of days since 1970.
pub(crate) fn date(days: i64) -> (i64, i64, i64) {
    // Counting years from March (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}
/// The other way round.
pub(crate) fn day_of(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let yoe = y.rem_euclid(400);
    y.div_euclid(400) * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}

/// `2026-10-01T12:00:00.000Z`
pub fn iso(ms: i64) -> String {
    let ((y, m, d), rest) = (date(ms.div_euclid(DAY)), ms.rem_euclid(DAY));
    let year = match y {
        0..=9999 => format!("{y:04}"),
        _ => format!("{}{:06}", if y < 0 { '-' } else { '+' }, y.abs()),
    };
    let (h, min, s, milli) = (rest / 3_600_000, rest / 60_000 % 60, rest / 1000 % 60, rest % 1000);
    format!("{year}-{m:02}-{d:02}T{h:02}:{min:02}:{s:02}.{milli:03}Z")
}

/// Milliseconds of an ISO 8601 date or date-time. Without a zone it is UTC.
pub fn parse_iso(s: &str) -> Option<i64> {
    let s = s.trim();
    let num = |s: &str, len: usize| (s.len() == len && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse::<i64>().ok()).flatten();
    let (date, time) = s.split_once(['T', 't', ' ']).map_or((s, None), |(d, t)| (d, Some(t)));
    let (sign, date) = match date.strip_prefix('-') {
        Some(d) => (-1, d),
        None => (1, date.strip_prefix('+').unwrap_or(date)),
    };
    let mut parts = date.split('-');
    let year = parts.next()?;
    let year = sign * num(year, if s.starts_with(['+', '-']) { 6 } else { 4 })?;
    let month = parts.next().map_or(Some(1), |m| num(m, 2)).filter(|m| (1..=12).contains(m))?;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let last = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month as usize - 1];
    let day = parts.next().map_or(Some(1), |d| num(d, 2)).filter(|d| (1..=last).contains(d))?;
    if parts.next().is_some() {
        return None;
    }
    let mut ms = day_of(year, month, day) * DAY;
    if let Some(t) = time {
        let zone = t.find(['Z', 'z', '+', '-']).unwrap_or(t.len());
        let (clock, zone) = t.split_at(zone);
        let (clock, fraction) = clock.split_once('.').map_or((clock, None), |(c, f)| (c, Some(f)));
        let mut c = clock.split(':');
        let h = num(c.next()?, 2)?;
        let min = num(c.next()?, 2).filter(|m| *m < 60)?;
        let sec = c.next().map_or(Some(0), |s| num(s, 2)).filter(|s| *s < 60)?;
        if c.next().is_some() {
            return None;
        }
        let milli = match fraction {
            Some(f) if !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()) => format!("{f:0<3}")[..3].parse().ok()?,
            Some(_) => return None,
            None => 0,
        };
        // 24:00 is the end of the day.
        if h > 24 || (h == 24 && (min, sec, milli) != (0, 0, 0)) {
            return None;
        }
        ms += ((h * 60 + min) * 60 + sec) * 1000 + milli;
        if let Some(z) = zone.strip_prefix(['+', '-']) {
            let (h, m) = z.split_once(':').or_else(|| z.split_at_checked(2))?;
            let offset = (num(h, 2)? * 60 + num(m, 2)?) * 60_000;
            ms += if zone.starts_with('+') { -offset } else { offset };
        } else if zone.len() > 1 {
            return None;
        }
    }
    in_range(ms)
}
/// The range of a JavaScript date.
fn in_range(ms: i64) -> Option<i64> {
    (ms.abs() <= 8_640_000_000_000_000).then_some(ms)
}
fn to_ms(v: &Value) -> Option<i64> {
    match v {
        Value::String(s) => parse_iso(s),
        Value::Number(_) => in_range(v.as_i64().or_else(|| v.as_f64().map(|f| f as i64))?),
        _ => None,
    }
}
