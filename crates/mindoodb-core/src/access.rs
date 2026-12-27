//! What a trusted author may do: policies and rules of the directory
//! (docs/accesscontrol.md §6 and §7 in the TypeScript repo; reference:
//! `accesscontrol/evaluate.ts`).
//!
//! A decision is a pure function of the rules at one point in time, the author
//! and, for rules about fields, the document before and after the change.
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use unicode_normalization::UnicodeNormalization;

pub const EVERYONE: &str = "$everyone";
pub const ADMIN: &str = "$admin";
/// Who created the document.
pub const AUTHOR: &str = "$author";
const RULE_TYPES: [&str; 10] = [
    "doc_create",
    "doc_change",
    "doc_delete",
    "doc_undelete",
    "doc_snapshot",
    "doc_read",
    "doc_read_all",
    "doc_deposit",
    "llm_use",
    "llm_voice",
];

pub fn is_rule_type(kind: &str) -> bool {
    RULE_TYPES.contains(&kind)
}

/// Policies and rules in force at one point in time, as directory documents.
#[derive(Clone, Debug, Default)]
pub struct Rules {
    /// None: the tenant has no access control.
    pub default: Option<Value>,
    pub databases: HashMap<String, Value>,
    pub rules: Vec<Value>,
}

/// The author as rules see one. A server knows only the hashes.
#[derive(Clone, Debug, Default)]
pub struct Who {
    pub username: String,
    /// The name and its wildcard forms.
    pub usernames: Vec<String>,
    pub groups: Vec<String>,
    /// Of names and groups, plus the pseudo names that apply.
    pub hashes: HashSet<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Decision {
    pub allowed: bool,
    pub reason: String,
    pub rule: Option<String>,
    /// Decided by a rule about fields.
    pub by_fields: bool,
}
fn decision(allowed: bool, reason: String) -> Decision {
    Decision { allowed, reason, rule: None, by_fields: false }
}

/// The document as far as the caller can read it.
#[derive(Clone, Copy, Debug)]
pub enum Content<'a> {
    /// A server cannot read documents. Rules about fields are left to the clients.
    Unknown,
    Known {
        before: Option<&'a Value>,
        after: Option<&'a Value>,
    },
}

impl Rules {
    /// The database's own setting, else the tenant's.
    pub(crate) fn setting<'a, T>(&'a self, db: &str, key: &str, read: impl Fn(&'a Value) -> Option<T>) -> Option<T> {
        self.databases.get(db).and_then(|v| read(&v[key])).or_else(|| read(&self.default.as_ref()?[key]))
    }
    pub(crate) fn is(&self, db: &str, key: &str, otherwise: bool) -> bool {
        self.setting(db, key, Value::as_bool).unwrap_or(otherwise)
    }
    /// Some: everything is allowed, and why.
    pub(crate) fn open(&self, db: &str) -> Option<Decision> {
        if self.default.is_none() {
            return Some(decision(true, "access control not enabled (no default policy)".into()));
        }
        self.is(db, "disableAllAccessChecksAndPolicies", false).then(|| decision(true, "access control disabled by master switch".into()))
    }
    /// Rules of one kind that name the user. `prefixes`: `mail_*` matches too.
    fn matching<'a>(&'a self, op: &'a str, db: &'a str, who: &'a Who, prefixes: bool) -> impl Iterator<Item = &'a Value> {
        let named = |r: &Value| strings(&r["users_hashes"]).any(|h| who.hashes.contains(h));
        self.rules.iter().filter(move |r| r["type"] == op && is_about(r, db, prefixes) && named(r))
    }

    /// Whether a decision may depend on what is in the document.
    pub(crate) fn looks_at_fields(&self, op: &str, db: &str) -> bool {
        self.rules.iter().any(|r| r["type"] == op && is_about(r, db, true) && clauses(r).next().is_some())
    }
    /// The key for new documents, if the policy names one.
    pub(crate) fn default_key(&self, db: &str) -> Option<String> {
        self.open(db).is_none().then(|| self.setting(db, "defaultCreateKeyId", Value::as_str).map(String::from))?
    }

    /// `op` is an entry type, `doc_read` or `doc_deposit`. A deny beats every allow.
    pub fn decide(&self, op: &str, db: &str, who: &Who, content: Content) -> Decision {
        if let Some(open) = self.open(db) {
            return open;
        }
        let denied = match op {
            "doc_create" => self.is(db, "denyDocCreate", false),
            "doc_change" => self.is(db, "denyDocChange", false),
            "doc_delete" => self.is(db, "denyDocDelete", false),
            "doc_undelete" => self.is(db, "denyDocUndelete", false),
            "doc_snapshot" => self.is(db, "denyDocSnapshot", true),
            "doc_read" => self.is(db, "denyDocRead", false),
            "doc_deposit" => true,
            _ => false,
        };
        let (mut allow, mut may_allow, mut may_deny) = (None, false, false);
        for rule in self.matching(op, db, who, true) {
            let deny = rule["action"] == "deny";
            let by_fields = clauses(rule).next().is_some();
            if by_fields {
                let Content::Known { before, after } = content else {
                    if deny {
                        may_deny = true
                    } else {
                        may_allow = true
                    }
                    continue;
                };
                if !clauses(rule).all(|c| passes(c, op, before, after, who)) {
                    continue;
                }
            }
            let d = by_rule(!deny, rule, by_fields);
            if deny {
                return d;
            }
            allow.get_or_insert(d);
        }
        if let Some(d) = allow {
            return d;
        }
        if denied && may_allow {
            return decision(true, "baseline deny may be overridden by a Tier 2 allow (deferred to client)".into());
        }
        if !denied && may_deny {
            return decision(true, "baseline allow; Tier 2 deny deferred to client".into());
        }
        baseline(!denied, op)
    }

    /// Whether the user sees other people's documents too.
    pub fn decide_read_all(&self, db: &str, who: &Who) -> Decision {
        if let Some(open) = self.open(db) {
            return open;
        }
        let scope = self.setting(db, "docReadScope", |v| v.as_str().filter(|s| ["own", "all"].contains(s)));
        if scope != Some("own") {
            return decision(true, format!("docReadScope of {db} is \"all\""));
        }
        self.plain("doc_read_all", db, who).unwrap_or_else(|| decision(false, format!("docReadScope of {db} is \"own\"")))
    }
    /// Tenant-wide, and independent of the master switch.
    pub fn decide_llm_use(&self, who: &Who) -> Decision {
        let denied = self.default.as_ref().is_some_and(|d| d["llm"]["denyUse"] == true);
        self.plain("llm_use", "*", who).unwrap_or_else(|| baseline(!denied, "llm_use"))
    }
    pub fn decide_llm_voice(&self, who: &Who) -> Decision {
        let using = self.decide_llm_use(who);
        if !using.allowed {
            return using;
        }
        let denied = self.default.as_ref().is_some_and(|d| d["llm"]["voice"]["denyUse"] == true);
        self.plain("llm_voice", "*", who).unwrap_or_else(|| baseline(!denied, "llm_voice"))
    }
    /// Kinds of rules that cannot look at fields; one that does is ignored.
    fn plain(&self, op: &str, db: &str, who: &Who) -> Option<Decision> {
        let rules: Vec<_> = self.matching(op, db, who, false).filter(|r| clauses(r).next().is_none()).collect();
        let deny = rules.iter().find(|r| r["action"] == "deny");
        deny.map(|r| by_rule(false, r, false)).or(rules.first().map(|r| by_rule(true, r, false)))
    }

    /// Whether the tenant uses this database at all. Administrators may always.
    pub fn is_listed(&self, db: &str) -> bool {
        let Some(d) = &self.default else { return true };
        d["databaseCreationPolicy"] != "directory-restricted" || strings(&d["allowedDbIds"]).any(|id| id == db)
    }
}

fn is_about(rule: &Value, db: &str, prefixes: bool) -> bool {
    let of = rule["dbid"].as_str().unwrap_or("*");
    of == "*" || of == db || prefixes && of.len() > 1 && of.strip_suffix('*').is_some_and(|p| db.starts_with(p))
}
/// Whether it says who may write in this database.
pub(crate) fn is_write_rule(rule: &Value, db: &str) -> bool {
    let op = rule["type"].as_str().unwrap_or_default();
    op.starts_with("doc_") && is_about(rule, db, true)
}
/// The part of a policy that decides about writing.
pub(crate) fn decisive(policy: &Value) -> String {
    let keys = ["disableAllAccessChecksAndPolicies", "denyDocCreate", "denyDocChange", "denyDocDelete", "denyDocUndelete"];
    keys.map(|k| policy[k].to_string()).join(" ")
}
fn baseline(allowed: bool, op: &str) -> Decision {
    decision(allowed, format!("{} by baseline policy for {op}", if allowed { "allowed" } else { "denied" }))
}
fn by_rule(allowed: bool, rule: &Value, by_fields: bool) -> Decision {
    let id = rule["ruleId"].as_str().unwrap_or_default();
    let reason = format!("{} by rule {id}", if allowed { "allowed" } else { "denied" });
    Decision { allowed, reason, rule: Some(id.into()), by_fields }
}
fn strings(v: &Value) -> impl Iterator<Item = &str> {
    v.as_array().into_iter().flatten().filter_map(Value::as_str)
}
fn clauses(rule: &Value) -> impl Iterator<Item = &Value> {
    rule["withfields"].as_array().into_iter().flatten().filter(|c| c["key"].is_string())
}

/// The state a clause looks at if it does not say. For a change it is the one
/// before: nobody may add themselves to the editors and use that right at once.
pub fn default_when(op: &str) -> &'static str {
    if op == "doc_create" {
        "after"
    } else {
        "before"
    }
}

fn passes(clause: &Value, op: &str, before: Option<&Value>, after: Option<&Value>, who: &Who) -> bool {
    let key = clause["key"].as_str().unwrap_or_default();
    if clause["op"] == "unchanged" {
        let Some(after) = after else { return false };
        if op == "doc_create" {
            return at(after, key).is_none();
        }
        return before.is_some_and(|before| match (at(before, key), at(after, key)) {
            (None, None) => true,
            (Some(a), Some(b)) => deep_equal(a, b),
            _ => false,
        });
    }
    let when = clause["when"].as_str().unwrap_or(default_when(op));
    let field = (if when == "after" { after } else { before }).and_then(|d| at(d, key));
    let value = clause.get("value").unwrap_or(&Value::Null);
    // A placeholder or a list has no single value.
    let one: Option<Value> = match value.as_str() {
        Some("${user.username}") => Some(who.username.clone().into()),
        Some("${user.usernames}" | "${user.groups}") => None,
        _ if value.is_array() || clause.get("value").is_none() => None,
        _ => Some(value.clone()),
    };
    let list = || -> Vec<Value> {
        match value.as_str() {
            // Of a person whose name is known here, also the groups.
            Some("${user.usernames}") if who.usernames.is_empty() => vec![],
            Some("${user.usernames}") => who.usernames.iter().chain(&who.groups).cloned().map(Into::into).collect(),
            Some("${user.groups}") => who.groups.iter().cloned().map(Into::into).collect(),
            _ => value.as_array().cloned().unwrap_or_else(|| one.clone().into_iter().collect()),
        }
    };
    let same = |a: &Value, b: &Value| !a.is_object() && !a.is_array() && deep_equal(a, b);
    let within = |v: &Value| field.and_then(Value::as_array).is_some_and(|f| f.iter().any(|x| same(x, v)));
    let numbers = || Some((field?.as_f64()?, one.as_ref()?.as_f64()?));
    match clause["op"].as_str().unwrap_or_default() {
        "exists" => field.is_some(),
        "notExists" => field.is_none(),
        "equals" => field.zip(one.as_ref()).is_some_and(|(f, v)| same(f, v)),
        "notEquals" => !field.zip(one.as_ref()).is_some_and(|(f, v)| same(f, v)),
        "contains" => one
            .as_ref()
            .is_some_and(|v| within(v) || field.and_then(Value::as_str).zip(v.as_str()).is_some_and(|(text, part)| text.contains(part))),
        "containsAny" => list().iter().any(within),
        "containsAll" => field.is_some_and(Value::is_array) && list().iter().all(within),
        "gt" => numbers().is_some_and(|(a, b)| a > b),
        "gte" => numbers().is_some_and(|(a, b)| a >= b),
        "lt" => numbers().is_some_and(|(a, b)| a < b),
        "lte" => numbers().is_some_and(|(a, b)| a <= b),
        "memberOfFieldGroup" => member_of_field_group(value, field, who),
        _ => false,
    }
}

/// `approvers-{value}`: the field names the group whose members may.
fn member_of_field_group(template: &Value, field: Option<&Value>, who: &Who) -> bool {
    let parts: Vec<&str> = template.as_str().unwrap_or_default().split("{value}").collect();
    let ([head, tail], Some(field)) = (&parts[..], field) else { return false };
    let groups: HashSet<String> = who.groups.iter().map(|g| group_name(g)).collect();
    let values = field.as_array().map_or(std::slice::from_ref(field), Vec::as_slice);
    let mut names = values.iter().filter_map(Value::as_str).filter(|v| !v.is_empty());
    names.any(|v| groups.contains(&group_name(&format!("{head}{v}{tail}"))))
}

pub(crate) fn group_name(name: &str) -> String {
    name.nfkc().collect::<String>().to_lowercase()
}

/// `a.b` inside nested objects.
fn at<'a>(doc: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.').try_fold(doc, |v, key| match v {
        Value::Array(a) => a.get(key.parse::<usize>().ok()?),
        _ => v.get(key),
    })
}

/// Equal as JSON values; 1 and 1.0 are the same number.
pub fn deep_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => x == y || x.as_f64() == y.as_f64(),
        (Value::Array(x), Value::Array(y)) => x.len() == y.len() && x.iter().zip(y).all(|(x, y)| deep_equal(x, y)),
        (Value::Object(x), Value::Object(y)) => x.len() == y.len() && x.iter().all(|(k, x)| y.get(k).is_some_and(|y| deep_equal(x, y))),
        _ => a == b,
    }
}
