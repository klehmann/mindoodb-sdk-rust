//! Drafts for apps, and databases as they were. Such a database has a name like any other one, so that
//! everything that takes a name works in there, too: `draft:ID/NAME` or, read-only, `past:TIME/NAME`
//! with the time in milliseconds. `past.trusted:` goes by the clock of the servers, and what
//! `past.kept:` builds stays for the next start until `App::forget_past`. What is written to
//! `agent:JSON/NAME` says that an agent did it, with an `Attribution` as JSON. NAME can be one of a
//! draft, and the other way round.
use super::App;
use crate::attribution::Attribution;
use crate::db::Db;
use crate::draft::{Difference, Part, TenantDraft};
use crate::tenant::{Kind, SharedStore, Tenant};
use crate::time::TimeBasis;
use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::borrow::Cow;

const DRAFT: &str = "draft:";
const PAST: &str = "past:";
const PAST_TRUSTED: &str = "past.trusted:";
const PAST_KEPT: &str = "past.kept:";
const AGENT: &str = "agent:";

/// The draft and the name in it. None for a live database.
fn split(db: &str) -> Option<(&str, &str)> {
    db.strip_prefix(DRAFT)?.split_once('/')
}
/// What stands before the time, the time and the name.
fn split_past(db: &str) -> Option<(&'static str, &str, &str)> {
    [PAST, PAST_TRUSTED, PAST_KEPT].into_iter().find_map(|p| {
        let (at, name) = db.strip_prefix(p)?.split_once('/')?;
        Some((p, at, name))
    })
}
/// The name without the mark of an agent, and the mark. Of several the first counts, which is the last
/// one that was put on.
fn marked(db: &str) -> Result<(Cow<'_, str>, Option<Attribution>)> {
    let name = split(db).map(|(_, name)| name).or(split_past(db).map(|(.., name)| name)).unwrap_or(db);
    let Some(rest) = name.strip_prefix(AGENT) else { return Ok((db.into(), None)) };
    let mut json = serde_json::Deserializer::from_str(rest).into_iter::<Attribution>();
    let mark = json.next().context("this names no agent")?.context("this is no agent")?;
    let name = rest[json.byte_offset()..].strip_prefix('/').context("the name of the database is missing")?;
    let plain = format!("{}{name}", &db[..db.len() - rest.len() - AGENT.len()]);
    Ok((marked(&plain)?.0.into_owned().into(), Some(mark)))
}
/// The name without the mark of an agent, for reading and for what is kept by name.
pub(super) fn unmarked(db: &str) -> Cow<'_, str> {
    marked(db).map_or(db.into(), |(name, _)| name)
}
/// The name that rules go by: the one of the database itself.
pub(super) fn base(db: &str) -> String {
    let db = unmarked(db);
    split(&db).map(|(_, name)| name).or(split_past(&db).map(|(.., name)| name)).unwrap_or(&db).into()
}
/// Whether it only shows what was there at some time.
pub(super) fn is_past(db: &str) -> bool {
    split_past(&unmarked(db)).is_some()
}
pub(super) fn database<'t>(tenant: &'t Tenant, db: &str) -> Result<Db<'t>> {
    let (db, agent) = marked(db)?;
    let found = plain(tenant, &db)?;
    agent.map_or(Ok(found.clone()), |a| found.attributed(&a))
}
fn plain<'t>(tenant: &'t Tenant, db: &str) -> Result<Db<'t>> {
    if let Some((kind, at, name)) = split_past(db) {
        let at = at.parse().context("this is no time")?;
        return match kind {
            PAST_TRUSTED => tenant.open_db_by(name, at, TimeBasis::Trusted),
            PAST_KEPT => tenant.open_db_at_kept(name, at),
            _ => tenant.open_db_at(name, at),
        };
    }
    match split(db) {
        Some((id, name)) => draft(tenant, id)?.open_db(name),
        None => tenant.open_db(db),
    }
}
/// Where the entries are: a draft has its own on top of those of the live database, the past has none.
pub(super) fn entries(tenant: &Tenant, db: &str, kind: Kind) -> Result<SharedStore> {
    let db = &*unmarked(db);
    match (split(db), split_past(db)) {
        (Some((id, name)), _) => draft(tenant, id)?.store(name, kind),
        (_, Some((_, _, name))) => tenant.store(name, kind),
        _ => tenant.store(db, kind),
    }
}
fn draft<'t>(tenant: &'t Tenant, id: &str) -> Result<TenantDraft<'t>> {
    tenant.draft(id)?.with_context(|| format!("Draft {id} has ended (committed or discarded)"))
}
/// `other` where `db` is: databases that a query in a draft names are those of the draft, and those
/// that one about the past names are as they were then.
pub(super) fn beside(db: &str, other: &str) -> String {
    let (db, other) = (&*unmarked(db), &*unmarked(other));
    if split(other).is_some() || split_past(other).is_some() {
        return other.into();
    }
    if let Some((kind, at, _)) = split_past(db) {
        return format!("{kind}{at}/{other}");
    }
    match split(db) {
        Some((draft, _)) => format!("{DRAFT}{draft}/{other}"),
        _ => other.into(),
    }
}
/// The live database of one in a draft.
pub(super) fn live(db: &str) -> Option<String> {
    split(&unmarked(db)).map(|(_, name)| name.into())
}
fn names(docs: Option<&[impl AsRef<str>]>) -> Option<Vec<&str>> {
    docs.map(|d| d.iter().map(AsRef::as_ref).collect())
}
fn part<'p>(db: Option<&'p str>, docs: Option<&'p [&'p str]>) -> Result<Part<'p>> {
    Ok(match (db, docs) {
        (None, None) => Part::All,
        (Some(db), None) => Part::Db(db),
        (Some(db), Some(docs)) => Part::Docs(db, docs),
        (None, Some(_)) => anyhow::bail!("documents need the name of their database"),
    })
}

impl App {
    pub(super) fn db(&self, db: &str) -> Result<Db<'_>> {
        database(&self.tenant, db)
    }
    fn draft(&self, id: &str) -> Result<TenantDraft<'_>> {
        draft(&self.tenant, id)
    }
    /// Changes that stay on this device until someone has looked at them. Returns the id.
    pub fn create_draft(&self, label: Option<&str>) -> Result<String> {
        Ok(self.tenant.create_draft(label)?.id().into())
    }
    /// `[{ "id", "createdAt", "label", "databases" }]`, the oldest first.
    pub fn drafts(&self) -> Result<String> {
        Ok(serde_json::to_string(&self.tenant.drafts()?)?)
    }
    /// What a draft changed, by database, in the format of the TypeScript variant's `listChanges`.
    pub fn draft_changes(&self, draft: &str, db: Option<&str>) -> Result<String> {
        let one = |c: &crate::draft::ChangedDb| {
            let mut out = serde_json::to_value(c)?;
            for (name, kind) in [("created", Difference::Created), ("changed", Difference::Changed), ("deleted", Difference::Deleted)] {
                out[name] = c.count(kind).into();
            }
            Ok(out)
        };
        let all = self.draft(draft)?.changes(db)?;
        Ok(Value::Array(all.iter().map(one).collect::<Result<_>>()?).to_string())
    }
    /// The fields of a document that differ, in the format of the TypeScript variant's `diff`.
    pub fn draft_diff(&self, draft: &str, db: &str, id: &str) -> Result<String> {
        let diff = self.draft(draft)?.diff(db, id)?;
        let one = |f: &crate::draft::FieldDiff| {
            let kind = match (&f.before, &f.after) {
                (None, _) => "added",
                (_, None) => "removed",
                _ => "changed",
            };
            let mut out = json!({ "field": f.field, "kind": kind });
            for (name, value) in [("before", &f.before), ("after", &f.after)] {
                if let Some(v) = value {
                    out[name] = v.clone();
                }
            }
            out
        };
        let fields: Vec<Value> = diff.fields.iter().map(one).collect();
        Ok(json!({ "dbId": db, "docId": id, "kind": diff.kind, "fields": fields }).to_string())
    }
    /// Moves all changes, those of a database or of some documents into the live ones, where the
    /// next sync finds them. A draft with nothing left ends. Returns `{ "databases", "finished" }`.
    pub fn commit_draft(&self, draft: &str, db: Option<&str>, docs: Option<&[impl AsRef<str>]>) -> Result<String> {
        let docs = names(docs);
        Ok(serde_json::to_string(&self.draft(draft)?.commit(part(db, docs.as_deref())?)?)?)
    }
    /// Deletes what `past.kept:` databases built for this time. The time counts, not the entries.
    pub fn forget_past(&self, db: &str, at: i64) -> Result<()> {
        self.tenant.forget_past(db, at)
    }
    /// Drops them. Without a database the draft ends.
    pub fn discard_draft(&self, draft: &str, db: Option<&str>, docs: Option<&[impl AsRef<str>]>) -> Result<()> {
        let docs = names(docs);
        self.draft(draft)?.discard(part(db, docs.as_deref())?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_with_an_agent() {
        let mark = r#"agent:{"kind":"agent","via":"a/b","runId":"}/"}/"#;
        for (db, plain, base) in [
            (format!("{mark}notes"), "notes", "notes"),
            (format!("{mark}draft:7/notes"), "draft:7/notes", "notes"),
            (format!("draft:7/{mark}notes"), "draft:7/notes", "notes"),
            (format!("past.trusted:5/{mark}notes"), "past.trusted:5/notes", "notes"),
            (format!("{mark}{}notes", mark.replace("a/b", "c")), "notes", "notes"),
        ] {
            let (name, agent) = marked(&db).unwrap();
            assert_eq!((&*name, agent.unwrap().via), (plain, "a/b".into()), "{db}");
            assert_eq!((&*unmarked(&db), super::base(&db)), (plain, base.into()));
        }
        assert!(marked("notes").unwrap().1.is_none());
        assert!([r#"agent:{"kind":"agent","via":"x"}"#, "agent:x/notes", "agent:"].iter().all(|db| marked(db).is_err()));
        assert_eq!(beside(&format!("{mark}draft:7/notes"), "people"), "draft:7/people");
    }
}
