//! What an administrator may write as a rule or policy, and the parts of the tenant's
//! policy that name services: language models, calls and event websites
//! (docs/accesscontrol.md §6.2, §6.3, §6.9 in the TypeScript repo).
//!
//! Writing is strict, reading is lenient: a malformed part is left out, the rest counts.
use crate::access::is_rule_type;
use crate::validate;
use anyhow::{bail, ensure, Result};
use serde_json::{json, Map, Value};

const OPERATORS: [&str; 13] = [
    "equals",
    "notEquals",
    "contains",
    "containsAny",
    "containsAll",
    "exists",
    "notExists",
    "gt",
    "gte",
    "lt",
    "lte",
    "unchanged",
    "memberOfFieldGroup",
];
const PLACEHOLDERS: [&str; 3] = ["${user.username}", "${user.usernames}", "${user.groups}"];
/// Settings of the tenant that a single database cannot have.
const TENANT_ONLY: [&str; 4] = ["personalDatabasePrefixes", "llm", "media", "events"];
const MAX_DEPOSIT_RECIPIENTS: i64 = 100;

fn is_placeholder(v: &Value) -> bool {
    v.as_str().is_some_and(|s| PLACEHOLDERS.contains(&s))
}

/// Checks one condition on a field of a document for a rule about `op`.
pub fn check_clause(clause: &Value, op: &str) -> Result<()> {
    ensure!(clause["key"].as_str().is_some_and(|k| !k.is_empty()), "withfields clause requires a non-empty string `key`");
    let (does, value) = (clause["op"].as_str().unwrap_or_default(), &clause["value"]);
    ensure!(OPERATORS.contains(&does), "withfields clause has unknown operator \"{does}\"");
    if let Some(v) = value.as_str().filter(|v| v.starts_with("${") && !is_placeholder(value)) {
        bail!("withfields clause uses unknown placeholder \"{v}\"");
    }
    let when = clause.get("when").filter(|w| !w.is_null());
    ensure!(when.is_none_or(|w| w == "before" || w == "after"), "withfields clause has invalid `when` {}", clause["when"]);
    ensure!(
        op != "doc_create" || when.is_none_or(|w| w != "before"),
        "doc_create rules cannot use `when: \"before\"` (no before state exists)"
    );
    ensure!(
        does != "unchanged" || when.is_none(),
        "withfields operator \"unchanged\" compares the before and after states and does not accept `when`"
    );
    if does == "memberOfFieldGroup" {
        let Some(template) = value.as_str().filter(|_| !is_placeholder(value)) else {
            bail!("withfields operator \"memberOfFieldGroup\" requires a group-name template string as `value`, e.g. \"roomapprovers-{{value}}\"")
        };
        ensure!(
            template.matches("{value}").count() == 1,
            "withfields operator \"memberOfFieldGroup\" requires `value` to contain \"{{value}}\" exactly once (got \"{template}\")"
        );
    }
    Ok(())
}

pub(crate) fn doc_id_prefixes(v: &Value, what: &str) -> Result<()> {
    let Some(all) = v.as_array() else { bail!("{what} must be an array of strings") };
    let ok = |c: char| c.is_ascii_alphanumeric() || "_-".contains(c);
    for p in all {
        let good = p.as_str().is_some_and(|p| (1..=64).contains(&p.len()) && p.chars().all(ok));
        ensure!(good, "{what}: {p} is not a valid document-id prefix");
    }
    Ok(())
}

/// Checks a rule in the form in which the directory stores it.
pub fn check_rule(rule: &Value) -> Result<()> {
    let given = |k: &str| rule.get(k).filter(|v| !v.is_null());
    let op = rule["type"].as_str().unwrap_or_default();
    ensure!(is_rule_type(op), "rule has unknown type \"{op}\"");
    let action = &rule["action"];
    ensure!(action == "allow" || action == "deny", "rule has invalid action {action} (expected \"allow\" or \"deny\")");
    let db = rule["dbid"].as_str().unwrap_or_default();
    ensure!(!db.is_empty(), "rule requires a non-empty `dbid` (or \"*\")");
    ensure!(rule["users_hashes"].as_array().is_some_and(|h| !h.is_empty()), "rule requires a non-empty `users_hashes` array");
    let clauses = given("withfields").and_then(Value::as_array).map_or(&[][..], Vec::as_slice);
    let llm = op == "llm_use" || op == "llm_voice";
    if ["doc_read", "doc_read_all", "doc_deposit"].contains(&op) {
        ensure!(clauses.is_empty(), "{op} rules are database-level and cannot use `withfields`");
    }
    if op == "doc_deposit" {
        if let Some(n) = given("maxRecipients") {
            let ok = n.as_i64().is_some_and(|n| (1..=MAX_DEPOSIT_RECIPIENTS).contains(&n));
            ensure!(ok, "doc_deposit maxRecipients must be an integer from 1 to {MAX_DEPOSIT_RECIPIENTS}");
        }
        given("docIdPrefixes").map_or(Ok(()), |p| doc_id_prefixes(p, "doc_deposit docIdPrefixes"))?;
    } else {
        let pattern = db != "*" && db.ends_with('*');
        ensure!(op == "doc_read" || !pattern, "only doc_deposit and doc_read rules may use a dbid prefix pattern ending in \"*\"");
        for k in ["maxRecipients", "docIdPrefixes"] {
            ensure!(given(k).is_none(), "{k} is only valid on doc_deposit rules");
        }
    }
    if llm {
        ensure!(db == "*", "{op} rules are tenant-wide and require dbid \"*\"");
        ensure!(clauses.is_empty(), "{op} rules cannot use `withfields`");
    }
    clauses.iter().try_for_each(|c| check_clause(c, op))
}

/// Checks fields of the tenant's policy, or with `of_db` those of one database.
pub fn check_policy(fields: &Value, of_db: bool) -> Result<()> {
    let given = |k: &str| fields.get(k).filter(|v| !v.is_null());
    if of_db {
        for k in TENANT_ONLY {
            ensure!(given(k).is_none(), "{k} is a tenant-level setting; set it on the default policy");
        }
    }
    let gates = ["off", "members", "rules"];
    let choices: [(&str, &[&str]); 10] = [
        ("internalMail", &gates),
        ("freeBusy", &gates),
        ("mailDelegation", &gates),
        ("guestTickets", &gates),
        ("guestMeetings", &gates[..2]),
        ("guestChats", &gates[..2]),
        ("calendarShareMax", &["busy", "business", "all"]),
        ("calendarShareDefault", &["none", "busy", "business", "all"]),
        ("docReadScope", &["all", "own"]),
        ("databaseCreationPolicy", &["open", "directory-restricted"]),
    ];
    for (k, all) in choices {
        let Some(v) = given(k) else { continue };
        ensure!(v.as_str().is_some_and(|v| all.contains(&v)), "{k} {v} must be one of {}", all.join(", "));
    }
    let positive = |v: &Value| v.as_f64().is_some_and(|n| n >= 1.0 && n.fract() == 0.0);
    let limits = [("guestTicketLimits", ["maxLifetimeMs", "maxBytes"]), ("internalMailLimits", ["maxBytesPerMail", "maxMailsPerHour"])];
    for (k, known) in limits {
        for (name, v) in given(k).and_then(Value::as_object).into_iter().flatten() {
            ensure!(known.contains(&name.as_str()), "{k}.{name} is unknown");
            ensure!(v.is_null() || positive(v), "{k}.{name} must be a positive integer");
        }
    }
    if let Some(v) = given("freeBusyWeeksAhead") {
        ensure!(positive(v) && v.as_f64() <= Some(52.0), "freeBusyWeeksAhead must be an integer from 1 to 52");
    }
    if let Some(v) = given("personalDatabasePrefixes") {
        let ok = |p: &Value| p.as_str().is_some_and(is_db_prefix);
        ensure!(
            v.as_array().is_some_and(|a| a.iter().all(ok)),
            "personalDatabasePrefixes must be prefixes like \"notes_\" (lowercase letters and digits, ending in \"_\")"
        );
    }
    if let Some(v) = given("allowedDbIds") {
        let Some(ids) = v.as_array() else { bail!("allowedDbIds must be an array of database ids") };
        ids.iter().try_for_each(|id| validate::database_id(id.as_str().unwrap_or_default()))?;
    }
    for k in ["requireMetadataSignatureSince", "requireUserKeyGenerationSignatureSince"] {
        // Null is no way to lift them.
        ensure!(fields.get(k).is_none_or(|t| t.as_f64().is_some_and(|t| t >= 0.0)), "{k} must be a non-negative time in milliseconds");
    }
    given("llm").map_or(Ok(()), check_llm)?;
    given("media").map_or(Ok(()), check_media)?;
    given("events").map_or(Ok(()), check_events)
}
fn is_db_prefix(p: &str) -> bool {
    p.strip_suffix('_').is_some_and(|name| {
        name.starts_with(|c: char| c.is_ascii_lowercase()) && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    })
}

/// The fields of a block, which may only have known ones.
fn block<'a>(v: &'a Value, name: &str, known: &[&str]) -> Result<impl Fn(&str) -> Option<&'a Value>> {
    let Some(map) = v.as_object() else { bail!("{name} must be an object") };
    if let Some(k) = map.keys().find(|k| !known.contains(&k.as_str())) {
        bail!("{name}.{k} is not a known field");
    }
    Ok(|k: &str| map.get(k).filter(|v| !v.is_null()))
}
fn list<'a>(v: &'a Value, name: &str, what: &str, most: usize) -> Result<&'a [Value]> {
    let Some(all) = v.as_array() else { bail!("{name} must be an array of {what}") };
    ensure!(all.len() <= most, "{name} may list at most {most} {what}");
    Ok(all)
}

const LLM: [&str; 4] = ["allowedEndpoints", "defaultEndpoint", "denyUse", "voice"];
const VOICE: [&str; 5] = ["allowedProviders", "allowedEndpoints", "allowedRegions", "localOnly", "denyUse"];

/// Which language models clients may send data to.
pub fn check_llm(v: &Value) -> Result<()> {
    let get = block(v, "llm", &LLM)?;
    get("allowedEndpoints").map_or(Ok(()), |v| endpoint_patterns(v, "llm.allowedEndpoints"))?;
    get("voice").map_or(Ok(()), check_voice)?;
    ensure!(
        get("defaultEndpoint").is_none_or(|v| v.as_str().is_some_and(is_endpoint)),
        "llm.defaultEndpoint must be an http(s) URL without credentials, query or fragment"
    );
    ensure!(get("denyUse").is_none_or(Value::is_boolean), "llm.denyUse must be a boolean");
    Ok(())
}
pub fn check_voice(v: &Value) -> Result<()> {
    let get = block(v, "llm.voice", &VOICE)?;
    let words = |k: &str, what: &str, one: &str, ok: fn(&str) -> bool| -> Result<()> {
        let (Some(v), name) = (get(k), format!("llm.voice.{k}")) else { return Ok(()) };
        for w in list(v, &name, what, 50)? {
            ensure!(w.as_str().is_some_and(ok), "{name} entry {w} is not a valid {one}");
        }
        Ok(())
    };
    words("allowedProviders", "provider kinds", "provider kind", is_provider)?;
    words("allowedRegions", "region tokens", "region token", is_region)?;
    get("allowedEndpoints").map_or(Ok(()), |v| endpoint_patterns(v, "llm.voice.allowedEndpoints"))?;
    for k in ["localOnly", "denyUse"] {
        ensure!(get(k).is_none_or(Value::is_boolean), "llm.voice.{k} must be a boolean");
    }
    Ok(())
}
fn endpoint_patterns(v: &Value, name: &str) -> Result<()> {
    for p in list(v, name, "URL patterns", 100)? {
        let ok = |p: &str| p == "*" || p.len() <= 2048 && http(p).is_some_and(|r| !r.is_empty()) && !p.contains(char::is_whitespace);
        ensure!(p.as_str().is_some_and(ok), "{name} entry {p} must be * or an http(s) URL pattern without spaces");
    }
    Ok(())
}
fn is_provider(s: &str) -> bool {
    let ok = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
    s.len() <= 40 && s.starts_with(ok) && s.chars().all(|c| ok(c) || c == '-')
}
fn is_region(s: &str) -> bool {
    (2..=12).contains(&s.len()) && s.chars().all(|c| c.is_ascii_lowercase())
}
/// What follows `http://` or `https://`.
fn http(url: &str) -> Option<&str> {
    let (scheme, rest) = url.split_once("://")?;
    ["http", "https"].contains(&scheme.to_ascii_lowercase().as_str()).then_some(rest)
}
fn is_endpoint(url: &str) -> bool {
    let Some(rest) = http(url).filter(|r| !r.contains(|c: char| "?#\\".contains(c) || c.is_whitespace())) else { return false };
    let host = rest.split('/').next().unwrap_or_default().to_ascii_lowercase();
    split_port(&host).is_some_and(|(h, _)| is_host(h))
}

/// The host and the port of `host:port`.
fn split_port(s: &str) -> Option<(&str, Option<u16>)> {
    let at = s.rfind(':').filter(|i| s.rfind(']').is_none_or(|end| end < *i));
    let Some(i) = at else { return Some((s, None)) };
    let port: u16 = s[i + 1..].parse().ok()?;
    (port.to_string() == s[i + 1..]).then_some((&s[..i], Some(port)))
}
/// A host name or address in the form in which browsers write it.
fn is_host(h: &str) -> bool {
    if let Some(v6) = h.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        return v6.parse::<std::net::Ipv6Addr>().is_ok_and(|a| a.to_string() == v6 && !v6.contains('.'));
    }
    let ok = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
    let last = h.trim_end_matches('.').rsplit('.').next().unwrap_or_default();
    // A browser reads a name that ends in a number as an IPv4 address.
    let numeric = last.starts_with("0x") || !last.is_empty() && last.chars().all(|c| c.is_ascii_digit());
    let address = || h.parse::<std::net::Ipv4Addr>().is_ok();
    h.starts_with(ok) && h.ends_with(ok) && h.chars().all(|c| ok(c) || ".-".contains(c)) && (!numeric || address())
}
/// An address without path, credentials, query or fragment. Unencrypted (`plain`) only
/// for hosts that never leave the machine.
fn is_origin(url: &str, plain: &[&str], secure: &[&str], local: impl Fn(&str) -> bool) -> bool {
    let Some((scheme, rest)) = url.split_once("://") else { return false };
    let Some((host, port)) = split_port(rest) else { return false };
    let default = if ["https", "wss"].contains(&scheme) { 443 } else { 80 };
    is_host(host) && port != Some(default) && (secure.contains(&scheme) || plain.contains(&scheme) && local(host))
}
fn is_loopback(host: &str) -> bool {
    ["localhost", "127.0.0.1", "[::1]"].contains(&host)
}
/// `https://host/path` in the form in which browsers write it, as address of the host and
/// path without `/` at the end. Unencrypted only on this machine; None with anything else.
pub(crate) fn web_address(url: &str) -> Option<(String, &str)> {
    let (scheme, rest) = url.split_once("://").filter(|_| !url.contains(|c: char| "?#\\@".contains(c) || c.is_whitespace()))?;
    let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let (scheme, host) = (scheme.to_ascii_lowercase(), host.to_ascii_lowercase());
    let host = host.strip_suffix(if scheme == "https" { ":443" } else { ":80" }).unwrap_or(&host);
    let origin = format!("{scheme}://{host}");
    is_media_gateway(&origin).then(|| (origin, path.trim_end_matches('/')))
}
pub fn is_media_gateway(url: &str) -> bool {
    is_origin(url, &["http"], &["https"], is_loopback)
}
pub fn is_media_server(url: &str) -> bool {
    is_origin(url, &["ws", "http"], &["wss", "https"], is_loopback)
}
/// Also for the websites of a gateway, which locally are `*.localhost`.
pub fn is_event_gateway(url: &str) -> bool {
    is_origin(url, &["http"], &["https"], |h| is_loopback(h) || h.ends_with(".localhost"))
}

const EVENTS: [&str; 3] = ["gatewayUrl", "eventsUrl", "bookingUrl"];

/// The gateway for calls and the servers it may name.
pub fn check_media(v: &Value) -> Result<()> {
    let get = block(v, "media", &["gatewayUrl", "mediaUrls"])?;
    let form = "without path, credentials, query or fragment";
    let ok = get("gatewayUrl").is_none_or(|v| v.as_str().is_some_and(is_media_gateway));
    ensure!(ok, "media.gatewayUrl must be an https origin (http on localhost) {form}");
    let Some(urls) = get("mediaUrls") else { return Ok(()) };
    let urls = list(urls, "media.mediaUrls", "origins", 10)?;
    for u in urls {
        let ok = u.as_str().is_some_and(is_media_server);
        ensure!(ok, "media.mediaUrls entry {u} must be a wss or https origin (ws/http on localhost) {form}");
    }
    ensure!(urls.is_empty() || get("gatewayUrl").is_some(), "media.mediaUrls needs media.gatewayUrl");
    Ok(())
}
/// The gateway for event and booking websites and their addresses.
pub fn check_events(v: &Value) -> Result<()> {
    let get = block(v, "events", &EVENTS)?;
    for k in EVENTS {
        let ok = get(k).is_none_or(|v| v.as_str().is_some_and(is_event_gateway));
        ensure!(ok, "events.{k} must be an https origin (http on localhost or *.localhost) without path, credentials, query or fragment");
    }
    let sites = get("eventsUrl").or(get("bookingUrl")).is_some();
    ensure!(!sites || get("gatewayUrl").is_some(), "events.eventsUrl and events.bookingUrl need events.gatewayUrl");
    Ok(())
}

/// Texts of a list, without blanks and what `keep` rejects.
fn texts(v: &Value, keep: impl Fn(&str) -> bool) -> Option<Value> {
    let trimmed = v.as_array()?.iter().filter_map(Value::as_str).map(str::trim);
    Some(trimmed.filter(|s| !s.is_empty() && keep(s)).collect())
}
fn read(v: &Value, one: impl Fn(&str, &Value) -> Option<Value>) -> Option<Value> {
    let fields: Map<String, Value> = v.as_object()?.iter().filter_map(|(k, v)| Some((k.clone(), one(k, v)?))).collect();
    Some(Value::Object(fields))
}
fn text(v: &Value) -> Option<Value> {
    v.as_str().map(str::trim).filter(|s| !s.is_empty()).map(|s| json!(s))
}
fn flag(v: &Value) -> Option<Value> {
    v.is_boolean().then(|| v.clone())
}

/// The usable parts of an `llm` block. None: there is no such block.
pub fn read_llm(v: &Value) -> Option<Value> {
    read(v, |k, v| match k {
        "allowedEndpoints" => texts(v, |_| true),
        "defaultEndpoint" => text(v),
        "denyUse" => flag(v),
        "voice" => read(v, |k, v| match k {
            "allowedProviders" => texts(v, is_provider),
            "allowedEndpoints" => texts(v, |_| true),
            "allowedRegions" => texts(v, is_region),
            "localOnly" | "denyUse" => flag(v),
            _ => None,
        }),
        _ => None,
    })
}
pub fn read_media(v: &Value) -> Option<Value> {
    read(v, |k, v| match k {
        "gatewayUrl" => text(v),
        "mediaUrls" => texts(v, |_| true),
        _ => None,
    })
}
pub fn read_events(v: &Value) -> Option<Value> {
    read(v, |k, v| text(v).filter(|_| EVENTS.contains(&k)))
}

/// The usable parts of a policy. What a field cannot mean is left out.
pub fn read_policy(v: &Value) -> Value {
    let one_of = |v: &Value, all: &[&str]| v.as_str().filter(|s| all.contains(s)).map(|s| json!(s));
    let number = |v: &Value| v.is_number().then(|| v.clone());
    let positive = |v: &Value| v.as_f64().filter(|n| *n > 0.0 && n.fract() == 0.0).map(|n| json!(n as i64));
    let mut out = read(v, |k, v| match k {
        "disableAllAccessChecksAndPolicies"
        | "denyDocCreate"
        | "denyDocChange"
        | "denyDocDelete"
        | "denyDocUndelete"
        | "denyDocSnapshot"
        | "denyDocRead" => flag(v),
        "docReadScope" => one_of(v, &["own", "all"]),
        "defaultCreateKeyId" => v.is_string().then(|| v.clone()),
        "databaseCreationPolicy" => one_of(v, &["directory-restricted", "open"]),
        "allowedDbIds" => only_texts(v),
        "personalDatabasePrefixes" => Some(v.as_array()?.iter().filter(|p| p.as_str().is_some_and(is_database_prefix)).cloned().collect()),
        "requireMetadataSignatureSince" | "requireUserKeyGenerationSignatureSince" | "freeBusyWeeksAhead" => number(v),
        "llm" => read_llm(v),
        "media" => read_media(v),
        "events" => read_events(v),
        "internalMail" | "freeBusy" | "mailDelegation" | "guestTickets" => one_of(v, &["off", "members", "rules"]),
        "guestMeetings" | "guestChats" => one_of(v, &["off", "members"]),
        "internalMailLimits" => read(v, |k, v| positive(v).filter(|_| ["maxBytesPerMail", "maxMailsPerHour"].contains(&k))),
        "guestTicketLimits" => read(v, |k, v| positive(v).filter(|_| ["maxLifetimeMs", "maxBytes"].contains(&k))),
        "calendarShareMax" => one_of(v, &["busy", "business", "all"]),
        "calendarShareDefault" => one_of(v, &["none", "busy", "business", "all"]),
        _ => None,
    })
    .unwrap_or_else(|| json!({}));
    (out["form"], out["type"]) = (json!("accesscontrol"), json!("defaultpolicy"));
    out
}
fn only_texts(v: &Value) -> Option<Value> {
    Some(v.as_array()?.iter().filter(|s| s.is_string()).cloned().collect())
}
/// Lower-case letters and digits, then `_`.
fn is_database_prefix(p: &str) -> bool {
    let name = p.strip_suffix('_').unwrap_or_default();
    name.starts_with(|c: char| c.is_ascii_lowercase()) && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}
/// The usable parts of a rule.
pub fn read_rule(v: &Value) -> Value {
    let is_deposit = v["type"] == "doc_deposit";
    let mut out = read(v, |k, v| match k {
        "form" | "type" | "ruleId" | "description" => v.is_string().then(|| v.clone()),
        "withfields" => Some(v.as_array()?.iter().filter(|c| c["key"].is_string()).cloned().collect()),
        "maxRecipients" if is_deposit => v.is_number().then(|| v.clone()),
        "docIdPrefixes" if is_deposit => {
            Some(v.as_array()?.iter().filter(|p| p.as_str().is_some_and(|p| !p.is_empty())).cloned().collect())
        }
        _ => None,
    })
    .unwrap_or_else(|| json!({}));
    out["dbid"] = json!(v["dbid"].as_str().unwrap_or("*"));
    out["users_hashes"] = only_texts(&v["users_hashes"]).unwrap_or_else(|| json!([]));
    out["users_encrypted"] = json!(v["users_encrypted"].as_str().unwrap_or_default());
    out["action"] = json!(if v["action"] == "deny" { "deny" } else { "allow" });
    out
}
