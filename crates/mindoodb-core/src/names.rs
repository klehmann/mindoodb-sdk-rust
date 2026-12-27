//! Notes-style user names, `cn=Jane Doe/ou=Sales/o=Acme` or `Jane Doe/Sales/Acme`
//! (reference: `userid/canonicalUsername.ts`).
use anyhow::{bail, ensure, Result};
use unicode_normalization::UnicodeNormalization;

/// Trims what JavaScript's `trim` does, so that both sides agree on every name.
fn trim(s: &str) -> &str {
    s.trim_matches(|c: char| c == '\u{feff}' || (c.is_whitespace() && c != '\u{85}'))
}
fn segments(name: &str) -> impl Iterator<Item = &str> {
    name.split('/').map(trim).filter(|p| !p.is_empty())
}
/// `key=value` of one segment; the value can be empty.
fn pair(segment: &str) -> Option<(&str, &str)> {
    let (k, v) = segment.split_once('=')?;
    let (k, v) = (trim(k), trim(v));
    (!k.is_empty() && !v.contains(['\n', '\r', '\u{2028}', '\u{2029}'])).then_some((k, v))
}

/// Every segment is a `key=value` with both parts.
pub fn is_canonical(name: &str) -> bool {
    let mut all = segments(name).peekable();
    all.peek().is_some() && all.all(|s| pair(s).is_some_and(|(_, v)| !v.is_empty()))
}

/// `cn=Jane/o=Acme` to `Jane/Acme`; anything else stays as it is.
pub fn abbreviate(name: &str) -> String {
    if !is_canonical(name) {
        return trim(name).into();
    }
    segments(name).filter_map(pair).map(|(_, v)| v).collect::<Vec<_>>().join("/")
}

/// `Jane/Acme` to `cn=Jane/o=Acme`. A single segment stays as it is.
pub fn expand(name: &str) -> String {
    let parts: Vec<&str> = segments(name).collect();
    if is_canonical(name) || parts.len() < 2 {
        return trim(name).into();
    }
    let key = |i: usize| match i {
        0 => "cn",
        _ if i == parts.len() - 1 => "o",
        _ => "ou",
    };
    let one = |(i, p): (usize, &&str)| if pair(p).is_some() { p.to_string() } else { format!("{}={p}", key(i)) };
    parts.iter().enumerate().map(one).collect::<Vec<_>>().join("/")
}

#[derive(Debug, Default, PartialEq)]
pub struct Parts {
    pub cn: String,
    /// Several units are joined with `/`.
    pub ou: String,
    pub o: String,
}

/// Without the characters that separate segments and keys.
pub fn sanitize(part: &str) -> String {
    part.replace(['/', '='], "")
}

/// Empty without a common name.
pub fn build(p: &Parts) -> String {
    let clean = |s: &str| trim(&sanitize(s)).to_string();
    let (cn, ou, o) = (clean(&p.cn), clean(&p.ou), clean(&p.o));
    if cn.is_empty() {
        return cn;
    }
    let rest: String = [("ou", ou), ("o", o)].iter().filter(|(_, v)| !v.is_empty()).map(|(k, v)| format!("/{k}={v}")).collect();
    format!("cn={cn}{rest}")
}

pub fn parse(name: &str) -> Parts {
    let mut out = Parts::default();
    let mut units = vec![];
    for (k, v) in segments(&expand(name)).filter_map(pair).filter(|(_, v)| !v.is_empty()) {
        match k.to_lowercase().as_str() {
            "cn" if out.cn.is_empty() => out.cn = v.into(),
            "o" if out.o.is_empty() => out.o = v.into(),
            "ou" => units.push(v.to_string()),
            _ => {}
        }
    }
    out.ou = units.join("/");
    out
}

/// For lists and labels; `fallback` when there is no name.
pub fn display(name: Option<&str>, fallback: &str) -> String {
    match name.map(abbreviate) {
        Some(n) if !n.is_empty() => n,
        _ => fallback.into(),
    }
}

/// The name as given, abbreviated, and its first part, without repetition.
pub fn variants(name: &str) -> Vec<String> {
    let short = abbreviate(name);
    let first = trim(short.split('/').next().unwrap_or_default()).to_string();
    let mut out: Vec<String> = vec![];
    for v in [trim(name).to_string(), short.clone(), if first.is_empty() { short } else { first }] {
        if !v.is_empty() && !out.contains(&v) {
            out.push(v);
        }
    }
    out
}

pub fn comparison_key(name: &str) -> String {
    trim(&abbreviate(name)).to_lowercase()
}

pub fn equal(a: &str, b: &str) -> bool {
    let key = |s: &str| comparison_key(&s.nfkc().collect::<String>());
    !key(a).is_empty() && key(a) == key(b)
}

fn rdns(name: &str) -> Result<Vec<(String, String)>> {
    // NFKC first, so that look-alike characters do not make a second user.
    let normal: String = trim(name).nfkc().collect();
    ensure!(!normal.is_empty(), "Username must not be empty");
    let full = expand(&normal);
    let mut out = vec![];
    for s in segments(&full) {
        match pair(s) {
            Some((k, v)) if !v.is_empty() => out.push((k.to_string(), v.to_string())),
            _ => bail!("Username must include an organization (O=...): got \"{}\"", trim(name)),
        }
    }
    ensure!(out.iter().any(|(k, _)| k.to_lowercase() == "o"), "Username must include an organization (O=...): got \"{}\"", trim(name));
    Ok(out)
}
fn join(rdns: &[(String, String)], one: impl Fn(&str, &str) -> String) -> String {
    rdns.iter().map(|(k, v)| one(k, v)).collect::<Vec<_>>().join("/")
}

/// The form that is stored and hashed: `CN=jane doe/O=acme`.
pub fn canonicalize(name: &str) -> Result<String> {
    Ok(join(&rdns(name)?, |k, v| format!("{}={}", k.to_uppercase(), v.to_lowercase())))
}
/// The form that is shown: `cn=Jane Doe/o=Acme`.
pub fn label(name: &str) -> Result<String> {
    Ok(join(&rdns(name)?, |k, v| format!("{}={v}", k.to_lowercase())))
}

/// The full name for what an operator types at setup (`server1/acme`). None
/// without a common name or an organization: such a name fails later.
pub fn setup(input: &str) -> Option<String> {
    let name = expand(input);
    let p = parse(&name);
    (!p.cn.is_empty() && !p.o.is_empty()).then_some(name)
}
