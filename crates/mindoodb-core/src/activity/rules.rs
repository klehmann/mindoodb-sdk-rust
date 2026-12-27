//! Which documents appear in a feed, and as what (reference: `summaryRuleClassifier.ts`).
use crate::query::canonical;
use crate::summary::field_value;
use anyhow::Result;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Each field has this value, or one of these. Null also means that there is no such field.
pub type Match = BTreeMap<String, Value>;
pub(super) type Fields = Map<String, Value>;

/// What an app says about its documents. The first rule that fits counts.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ActivityRules {
    pub subjects: Vec<SubjectRule>,
    pub parts: Vec<PartRule>,
}
/// Documents that people know as one thing: a letter, a deal.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SubjectRule {
    pub id: String,
    #[serde(rename = "match")]
    pub matches: Match,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_prefix: Option<String>,
    /// To be kept with the events, for example for their titles.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
    /// What is told of `create`, `edit`, `delete`, `restore` and the verbs of the parts.
    /// None: everything.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<FieldEvent>,
}
/// Documents that belong to another one: a paragraph, a comment.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PartRule {
    #[serde(rename = "match")]
    pub matches: Match,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_prefix: Option<String>,
    /// The field with the id of the document it belongs to, or of another part.
    pub subject: String,
    /// The verb for all that happens to it. None: `edit`.
    #[serde(rename = "as", skip_serializing_if = "Option::is_none")]
    pub verb: Option<String>,
    /// To be kept with the events, so that they can name the part.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
}
/// An event of its own when a field of the subject changes.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FieldEvent {
    /// The verb.
    pub id: String,
    pub when: When,
    #[serde(skip_serializing_if = "is_false")]
    pub highlight: bool,
}
/// With both `from` and `to` it has to be this very change.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct When {
    pub field: String,
    #[serde(deserialize_with = "also_null", skip_serializing_if = "Option::is_none")]
    pub to: Option<Value>,
    #[serde(deserialize_with = "also_null", skip_serializing_if = "Option::is_none")]
    pub from: Option<Value>,
    #[serde(skip_serializing_if = "is_false")]
    pub changed: bool,
}
pub(super) fn is_false(b: &bool) -> bool {
    !b
}
fn also_null<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(d).map(Some)
}
fn same(a: Option<&Value>, b: Option<&Value>) -> bool {
    let text = |v: Option<&Value>| canonical(v.unwrap_or(&Value::Null));
    text(a) == text(b)
}
/// Gives the fields of documents.
pub(super) type Reader<'r> = dyn Fn(&[String]) -> Result<HashMap<String, Fields>> + 'r;

impl When {
    pub(super) fn is(&self, before: &Fields, after: &Fields) -> bool {
        let (before, after) = (field_value(before, &self.field), field_value(after, &self.field));
        !same(before, after)
            && self.to.as_ref().is_none_or(|to| same(after, Some(to)))
            && self.from.as_ref().is_none_or(|from| same(before, Some(from)))
            && (self.changed || self.to.is_some() || self.from.is_some())
    }
}

/// Parts can belong to parts, but not deeper.
const DEPTH: usize = 3;

/// What a document is in a feed. The numbers are those of the rules.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct Role {
    pub subject: String,
    pub rule: usize,
    /// Only for a part.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verb: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub part: Option<usize>,
}

fn fits(matches: &Match, prefix: &Option<String>, id: &str, fields: &Fields) -> bool {
    prefix.as_ref().is_none_or(|p| id.starts_with(p.as_str()))
        && matches.iter().all(|(f, expected)| {
            let actual = field_value(fields, f);
            match expected {
                Value::Array(any) => any.iter().any(|e| same(actual, Some(e))),
                e => same(actual, Some(e)),
            }
        })
}
/// Those of `names` that have a value.
pub(super) fn pick(fields: &Fields, names: &[String]) -> Fields {
    names.iter().filter_map(|n| Some((n.clone(), field_value(fields, n)?.clone()))).collect()
}

impl ActivityRules {
    /// Those of several apps for the same database, the most important one first.
    pub fn merge(all: &[&Self]) -> Self {
        Self { subjects: all.iter().flat_map(|r| r.subjects.clone()).collect(), parts: all.iter().flat_map(|r| r.parts.clone()).collect() }
    }
    /// The summary of the database has to have these.
    pub fn fields(&self) -> Vec<String> {
        let mut all: BTreeSet<&String> = BTreeSet::new();
        for r in &self.subjects {
            all.extend(r.matches.keys().chain(&r.fields).chain(r.events.iter().map(|e| &e.when.field)));
        }
        for r in &self.parts {
            all.extend(r.matches.keys().chain(&r.fields).chain([&r.subject]));
        }
        all.into_iter().cloned().collect()
    }
    /// Changes with the rules.
    pub(super) fn fingerprint(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }
    pub(super) fn subject(&self, id: &str, fields: &Fields) -> Option<usize> {
        self.subjects.iter().position(|r| fits(&r.matches, &r.id_prefix, id, fields))
    }
    /// None for documents that do not take part. Those that `read` does not know are left
    /// out: they may be known later.
    pub(super) fn roles(&self, ids: &[String], read: &Reader) -> Result<HashMap<String, Option<Role>>> {
        struct Step {
            origin: String,
            at: String,
            verb: Option<String>,
            part: Option<usize>,
        }
        let mut known = read(ids)?;
        let new = |id: &String| Step { origin: id.clone(), at: id.clone(), verb: None, part: None };
        let mut steps: Vec<Step> = ids.iter().filter(|id| known.contains_key(*id)).map(new).collect();
        let mut roles = HashMap::new();
        for depth in 0..=DEPTH {
            let missing: BTreeSet<&String> = steps.iter().map(|s| &s.at).filter(|id| !known.contains_key(*id)).collect();
            if !missing.is_empty() {
                let missing: Vec<String> = missing.into_iter().cloned().collect();
                known.extend(read(&missing)?);
            }
            let mut next = vec![];
            for s in steps {
                let role = known.get(&s.at).and_then(|fields| {
                    if let Some(rule) = self.subject(&s.at, fields) {
                        return Some(Ok(Role { subject: s.at.clone(), rule, verb: s.verb.clone(), part: s.part }));
                    }
                    let i = self.parts.iter().position(|r| fits(&r.matches, &r.id_prefix, &s.at, fields))?;
                    let of = field_value(fields, &self.parts[i].subject)?.as_str().filter(|of| !of.is_empty() && *of != s.origin)?;
                    // What the part next to the changed document says counts.
                    let verb = s.verb.clone().or_else(|| self.parts[i].verb.clone()).or_else(|| Some("edit".into()));
                    Some(Err(Step { origin: s.origin.clone(), at: of.into(), verb, part: s.part.or(Some(i)) }))
                });
                match role {
                    Some(Err(step)) if depth < DEPTH => next.push(step),
                    role => _ = roles.insert(s.origin, role.and_then(Result::ok)),
                }
            }
            steps = next;
        }
        Ok(roles)
    }
}
