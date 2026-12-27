//! Addresses of endpoints: `iroh:` with a ticket or, as a name only, with an endpoint's id.
use anyhow::{bail, Result};
use std::fmt::Write;

const SCHEME: &str = "iroh:";
const PREFIX: &str = "endpoint";

#[derive(Clone, Debug, PartialEq)]
pub struct Locator {
    /// What it takes to connect; empty if only the id is known.
    pub ticket: String,
    pub endpoint_id: Option<String>,
}
fn without_scheme(s: &str) -> &str {
    let s = s.trim();
    match s.get(..SCHEME.len()) {
        Some(start) if start.eq_ignore_ascii_case(SCHEME) => &s[SCHEME.len()..],
        _ => s,
    }
}
fn is_id(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}
impl Locator {
    pub fn is_one(s: &str) -> bool {
        let s = s.trim();
        s.starts_with(SCHEME) || s.starts_with(PREFIX)
    }
    /// A ticket with or without `iroh:`, or `iroh:` and an id.
    pub fn parse(s: &str) -> Result<Self> {
        let rest = without_scheme(s);
        if s.trim().is_empty() {
            bail!("Enter an Iroh ticket first.");
        }
        if rest.len() < s.trim().len() && is_id(rest) {
            return Ok(Self { ticket: String::new(), endpoint_id: Some(rest.to_lowercase()) });
        }
        if !rest.starts_with(PREFIX) || rest.len() < PREFIX.len() + 8 || !rest.bytes().all(|b| b.is_ascii_alphanumeric()) {
            bail!("Enter a valid Iroh endpoint ticket (or iroh:<ticket>).");
        }
        Ok(Self { ticket: rest.into(), endpoint_id: id_in(rest) })
    }
    /// Names the endpoint; the same for all of its tickets.
    pub fn name(&self) -> String {
        format!("{SCHEME}{}", self.endpoint_id.as_ref().unwrap_or(&self.ticket))
    }
    /// The endpoint's id in any of these forms or by itself.
    pub fn id_of(s: &str) -> Option<String> {
        let rest = without_scheme(s);
        if is_id(rest) {
            return Some(rest.to_lowercase());
        }
        id_in(rest)
    }
}
/// A ticket starts with the id.
fn id_in(ticket: &str) -> Option<String> {
    let (mut bits, mut have, mut id, mut n) = (0u32, 0, String::new(), 0);
    for c in ticket.strip_prefix(PREFIX)?.bytes() {
        let v = match c.to_ascii_lowercase() {
            c @ b'a'..=b'z' => c - b'a',
            c @ b'2'..=b'7' => c - b'2' + 26,
            _ => return None,
        };
        bits = bits << 5 | v as u32;
        have += 5;
        if have >= 8 && n < 32 {
            have -= 8;
            write!(id, "{:02x}", bits >> have & 0xff).expect("a string");
            n += 1;
        } else if have >= 8 {
            have -= 8;
        }
    }
    (n == 32).then_some(id)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    pub fn base32(b: &[u8]) -> String {
        let bits: Vec<u8> = b.iter().flat_map(|b| (0..8).rev().map(move |i| b >> i & 1)).collect();
        let digit = |c: &[u8]| (0..5).fold(0, |n, i| n << 1 | *c.get(i).unwrap_or(&0));
        bits.chunks(5).map(|c| b"abcdefghijklmnopqrstuvwxyz234567"[digit(c) as usize] as char).collect()
    }

    // ts: IrohServerRpc › parses iroh: tickets and raw endpoint tickets
    #[test]
    fn forms_of_an_address() {
        let key: [u8; 32] = std::array::from_fn(|i| (i * 7 + 3) as u8);
        let id: String = key.iter().map(|b| format!("{b:02x}")).collect();
        let ticket = format!("endpoint{}", base32(&[&key[..], b"more"].concat()));
        for s in [ticket.clone(), format!("iroh:{ticket}"), format!("  iroh:{ticket} ")] {
            assert!(Locator::is_one(&s));
            let l = Locator::parse(&s).unwrap();
            assert_eq!((l.ticket.as_str(), l.endpoint_id.as_deref()), (ticket.as_str(), Some(id.as_str())));
            assert_eq!(l.name(), format!("iroh:{id}"));
            assert_eq!(Locator::id_of(&s).as_ref(), Some(&id));
        }
        let l = Locator::parse(&format!("iroh:{}", id.to_uppercase())).unwrap();
        assert_eq!((l.ticket.as_str(), l.name()), ("", format!("iroh:{id}")));
        assert_eq!(Locator::id_of(&id), Some(id.clone()));
        for bad in ["", " ", &id, "iroh:", "iroh:endpoint", "https://example.com", "iroh:endpointabcdefgh/x", "ü"] {
            assert!(Locator::parse(bad).is_err(), "{bad}");
        }
        assert_eq!(Locator::id_of("endpointabc1"), None);
    }
}
