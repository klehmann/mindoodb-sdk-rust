//! Who did what to which document, as people see it (reference: `src/core/activity`,
//! `docs/activity-feed.md`). Made from the entries of a database without reading them; only
//! what the documents are comes from the summary, by the rules of an app. Nothing here is
//! synced, everything can be built again.
mod feed;
mod rules;
use crate::db::Db;
use crate::store::{Cursor, Page};
use crate::summary::file;
use crate::{clock, EntryMeta};
use anyhow::Result;
pub use feed::*;
use rules::{pick, Fields, Role};
pub use rules::{ActivityRules, FieldEvent, Match, PartRule, SubjectRule, When};
use serde::Serialize;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

/// Where a feed gets its entries and what is known of the documents.
pub trait ActivitySource {
    /// Entries behind a place, in the order they arrived here.
    fn scan(&self, after: Option<&Cursor>, limit: usize) -> Result<Page>;
    /// Another one means that the places are others, too.
    fn epoch(&self) -> Result<Option<String>> {
        Ok(None)
    }
    fn has_key(&self, key_id: &str) -> Result<bool>;
    /// Called once before each update.
    fn prepare(&self) -> Result<()> {
        Ok(())
    }
    /// The fields of these documents now, without those that are not known.
    fn fields(&self, ids: &[String]) -> Result<HashMap<String, serde_json::Map<String, serde_json::Value>>>;
    /// The same before the first entry of the feed.
    fn fields_before(&self, _ids: &[String]) -> Result<HashMap<String, serde_json::Map<String, serde_json::Value>>> {
        Ok(HashMap::new())
    }
}

/// A database and its summary. Of a draft only what the draft changed.
pub struct DbSource<'a>(pub Db<'a>);
fn read(db: &Db, ids: &[String]) -> Result<HashMap<String, Fields>> {
    let summary = db.summary()?;
    let one = |id: &String| Ok(summary.get(id)?.map(|e| (id.clone(), e.fields)));
    ids.iter().filter_map(|id| one(id).transpose()).collect()
}
impl ActivitySource for DbSource<'_> {
    fn scan(&self, after: Option<&Cursor>, limit: usize) -> Result<Page> {
        self.0.store().own_scan(after, limit)
    }
    fn epoch(&self) -> Result<Option<String>> {
        Ok(Some(self.0.store().epoch.clone()))
    }
    fn has_key(&self, key_id: &str) -> Result<bool> {
        Ok(self.0.ring([key_id])?.has(key_id))
    }
    fn prepare(&self) -> Result<()> {
        self.0.summary()?.update().map(|_| ())
    }
    fn fields(&self, ids: &[String]) -> Result<HashMap<String, Fields>> {
        read(&self.0, ids)
    }
    fn fields_before(&self, ids: &[String]) -> Result<HashMap<String, Fields>> {
        match self.0.draft {
            None => Ok(HashMap::new()),
            Some(_) => {
                let live = self.0.tenant.open_db(&self.0.id)?;
                live.summary()?.update()?;
                read(&live, ids)
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ActivityUpdate {
    /// Entries read.
    pub scanned: usize,
    /// Those that became part of an event.
    pub added: usize,
    /// Events that are new or have changed.
    pub events: usize,
}

const MINUTE: i64 = 60_000;

/// Keeps one feed up to date.
pub struct ActivityIndex<'a> {
    pub key: String,
    pub source: Box<dyn ActivitySource + 'a>,
    pub rules: ActivityRules,
    pub table: Arc<Activities>,
    /// After a longer break a new event begins.
    pub session_gap_ms: i64,
    /// What is older when the feed is new is left out.
    pub initial_window_ms: i64,
    pub page_size: usize,
}
impl<'a> ActivityIndex<'a> {
    pub fn new(key: &str, source: impl ActivitySource + 'a, rules: ActivityRules, table: &Arc<Activities>) -> Self {
        Self {
            key: key.into(),
            source: Box::new(source),
            rules,
            table: table.clone(),
            session_gap_ms: 15 * MINUTE,
            initial_window_ms: 30 * crate::value::DAY,
            page_size: 500,
        }
    }
    pub fn query(&self, q: &ActivityQuery) -> Result<ActivityPage> {
        self.table.query(&ActivityQuery { feed_keys: Some(vec![self.key.clone()]), ..q.clone() })
    }
    pub fn prune(&self, before: i64) -> Result<usize> {
        self.table.prune(&self.key, before)
    }
    /// Takes in what is new in the source. If it fails, the next one goes on from there.
    pub fn update(&self) -> Result<ActivityUpdate> {
        let done = self.run();
        if done.is_err() {
            let mut feeds = self.table.feeds();
            if let Some(t) = feeds.get_mut(&self.key).filter(|t| t.is_damaged()) {
                t.start_again()?;
                drop(feeds);
                return self.run();
            }
        }
        done
    }
    fn run(&self) -> Result<ActivityUpdate> {
        let mut result = ActivityUpdate::default();
        self.source.prepare()?;
        let epoch = self.source.epoch()?;
        let rules = self.rules.fingerprint();
        let mut keys: HashMap<String, bool> = HashMap::new();
        let mut is_first = true;
        loop {
            let mut feeds = self.table.feeds();
            if !feeds.contains_key(&self.key) {
                feeds.insert(self.key.clone(), Table::new(None)?);
            }
            let feed = feeds.get_mut(&self.key).expect("just made");
            if std::mem::take(&mut is_first) {
                let mut again = epoch.is_some() && feed.state.epoch.is_some() && feed.state.epoch != epoch;
                for k in &feed.state.no_keys {
                    again |= self.source.has_key(k)?;
                }
                feed.write(|t| {
                    if !std::mem::replace(&mut t.state.begun, true) {
                        t.state.since = t.state.since.max(clock::now() - self.initial_window_ms);
                    }
                    if again {
                        // Entries that are in it already are known by their ids.
                        (t.state.cursor, t.state.no_keys) = (None, BTreeSet::new());
                    }
                    t.state.epoch.clone_from(&epoch);
                    if t.state.rules != rules {
                        t.forget_roles()?;
                        t.state.rules.clone_from(&rules);
                    }
                    Ok(())
                })?;
            }
            let page = self.source.scan(feed.state.cursor.as_ref(), self.page_size.max(1))?;
            result.scanned += page.entries.len();
            let more = page.more && page.next.is_some();
            self.take_in(feed, page, &mut keys, &mut result)?;
            if !more {
                return Ok(result);
            }
        }
    }

    /// Asks the source for everything first, so that nothing is done by halves.
    fn take_in(&self, feed: &mut Table, page: Page, keys: &mut HashMap<String, bool>, result: &mut ActivityUpdate) -> Result<()> {
        let metas = &page.entries;
        let mut no_keys = BTreeSet::new();
        let (mut fresh, mut witnessed): (Vec<&EntryMeta>, Vec<(&EntryMeta, Known)>) = (vec![], vec![]);
        for m in metas.iter().filter(|m| base_verb(m).is_some() && !is_technical(&m.doc_id) && time(m) >= feed.state.since) {
            let key = &m.decryption_key_id;
            let readable = match keys.get(key) {
                Some(r) => *r,
                None => *keys.entry(key.clone()).or_insert(self.source.has_key(key)?),
            };
            match feed.entry(&m.id)? {
                _ if !readable => _ = no_keys.insert(key.clone()),
                None => fresh.push(m),
                Some(known) if m.received_at.is_some() && !known.trusted => witnessed.push((m, known)),
                Some(_) => {}
            }
        }

        // What the documents are.
        let read = |ids: &[String]| self.source.fields(ids);
        let docs: BTreeSet<&String> = fresh.iter().map(|m| &m.doc_id).collect();
        let mut roles: HashMap<String, Option<Role>> = HashMap::new();
        let mut unknown = vec![];
        for id in &docs {
            match feed.role(id)? {
                Some(role) => _ = roles.insert(id.to_string(), role),
                None => unknown.push(id.to_string()),
            }
        }
        let new_roles = if unknown.is_empty() { HashMap::new() } else { self.rules.roles(&unknown, &read)? };
        roles.extend(new_roles.clone());
        let role = |id: &String| roles.get(id).and_then(Option::as_ref);
        let subjects: BTreeSet<String> = docs.iter().filter_map(|id| Some(role(id)?.subject.clone())).collect();
        let subjects: Vec<String> = subjects.into_iter().collect();
        // As they are now. Those that were deleted are missing.
        let mut now: HashMap<String, (usize, Fields)> = HashMap::new();
        if !subjects.is_empty() {
            for (id, fields) in read(&subjects)? {
                if let Some(rule) = self.rules.subject(&id, &fields) {
                    now.insert(id, (rule, pick(&fields, &self.rules.subjects[rule].fields)));
                }
            }
        }
        let (mut unseen, mut before) = (vec![], HashMap::new());
        for id in &subjects {
            match feed.subject(id)? {
                Some(fields) => _ = before.insert(id.clone(), fields),
                None => unseen.push(id.clone()),
            }
        }
        if !unseen.is_empty() {
            before.extend(self.source.fields_before(&unseen)?);
        }
        let names = |id: &String| Some(&self.rules.parts[role(id).filter(|r| r.subject != *id)?.part?].fields).filter(|f| !f.is_empty());
        let parts: Vec<String> = docs.iter().filter(|id| names(id).is_some()).map(|id| id.to_string()).collect();
        let mut part_fields = if parts.is_empty() { HashMap::new() } else { read(&parts)? };
        for (id, fields) in &mut part_fields {
            *fields = pick(fields, names(id).map_or(&[], |n| n));
        }

        // Those that change. All of it is written down together.
        let mut events: HashMap<String, ActivityEvent> = HashMap::new();
        for (_, known) in &witnessed {
            if !events.contains_key(&known.event) {
                events.extend(feed.event(&known.event)?.map(|e| (e.id.clone(), e)));
            }
            if let Some(e) = events.get_mut(&known.event) {
                e.untrusted = e.untrusted.saturating_sub(1);
                e.trusted = e.untrusted == 0;
            }
        }
        let mut entries: HashMap<&String, Known> = witnessed.into_iter().map(|(m, k)| (&m.id, Known { trusted: true, ..k })).collect();
        let mut touched: HashSet<String> = events.keys().cloned().collect();
        let oldest = fresh.iter().map(|m| time(m)).min().unwrap_or(0) - self.session_gap_ms;
        let mut near = vec![];
        for e in feed.near(&subjects, oldest)? {
            near.push(e.id.clone());
            events.entry(e.id.clone()).or_insert(e);
        }
        near.sort_unstable();
        for m in &fresh {
            let Some(role) = roles.get(&m.doc_id).cloned().flatten() else { continue };
            let verb = role.verb.as_deref().filter(|_| role.subject != m.doc_id).or(base_verb(m)).unwrap_or("edit");
            if self.rules.subjects[role.rule].report.as_ref().is_some_and(|r| !r.iter().any(|v| v == verb)) {
                continue;
            }
            let t = time(m);
            let fits = |e: &&ActivityEvent| {
                e.subject_doc_id == role.subject
                    && e.actor_key == m.created_by_public_key
                    && !e.is_business()
                    && (e.verb == verb || (e.verb == "create" && verb == "edit"))
                    && t <= e.last_time.saturating_add(self.session_gap_ms)
                    && t >= e.first_time.saturating_sub(self.session_gap_ms)
            };
            let open = near.iter().filter_map(|id| events.get(id)).filter(fits).max_by_key(|e| e.last_time);
            let id = open.map_or_else(|| format!("{}|{}", self.key, m.id), |e| e.id.clone());
            if !events.contains_key(&id) {
                events.insert(id.clone(), self.event(&id, m, role.rule, &role, verb));
                near.push(id.clone());
            }
            let e = events.get_mut(&id).expect("just made");
            let mut own = HashSet::new();
            for dep in &m.dependency_ids {
                let is_own = match entries.get(dep) {
                    Some(k) => k.event == id,
                    None => feed.entry(dep)?.is_some_and(|k| k.event == id),
                };
                if is_own {
                    own.insert(dep);
                }
            }
            add(e, m, |dep| own.contains(dep));
            if let Some(f) = now.get(&role.subject).map(|(_, f)| f).or_else(|| before.get(&role.subject)) {
                e.fields = Some(f.clone());
            }
            entries.insert(&m.id, Known { event: id.clone(), trusted: m.received_at.is_some() });
            touched.insert(id);
            result.added += 1;
        }
        for id in &touched {
            for d in events.get_mut(id).into_iter().flat_map(|e| &mut e.docs) {
                // One that was deleted meanwhile keeps what the event had.
                if let Some(f) = part_fields.get(&d.doc_id) {
                    d.fields = Some(f.clone());
                }
            }
        }

        for (id, (rule, fields)) in &now {
            let last = fresh.iter().rev().find(|m| role(&m.doc_id).is_some_and(|r| r.subject == *id));
            if let Some((before, m)) = before.get(id).zip(last) {
                for r in self.rules.subjects[*rule].events.iter().filter(|r| r.when.is(before, fields)) {
                    let event_id = format!("{}|{}#{}", self.key, m.id, r.id);
                    let role = Role { subject: id.clone(), rule: *rule, verb: None, part: None };
                    let mut e = self.event(&event_id, m, *rule, &role, &r.id);
                    add(&mut e, m, |_| false);
                    (e.fields, e.highlight) = (Some(fields.clone()), r.highlight);
                    touched.insert(event_id.clone());
                    events.insert(event_id, e);
                }
            }
        }
        result.events += touched.len();
        feed.write(|t| {
            t.state.no_keys.extend(no_keys);
            if page.next.is_some() {
                t.state.cursor.clone_from(&page.next);
            }
            new_roles.iter().try_for_each(|(id, r)| t.put_role(id, r))?;
            entries.iter().try_for_each(|(id, k)| t.put_entry(id, k))?;
            now.iter().try_for_each(|(id, (_, f))| t.put_subject(id, f))?;
            touched.iter().filter_map(|id| events.get(id)).try_for_each(|e| t.put_event(e))
        })
    }
    fn event(&self, id: &str, m: &EntryMeta, rule: usize, role: &Role, verb: &str) -> ActivityEvent {
        ActivityEvent {
            id: id.into(),
            feed_key: self.key.clone(),
            subject_doc_id: role.subject.clone(),
            kind: self.rules.subjects[rule].id.clone(),
            verb: verb.into(),
            actor_key: m.created_by_public_key.clone(),
            first_time: time(m),
            last_time: time(m),
            trusted: true,
            ..Default::default()
        }
    }
}

/// None for entries that change nothing.
fn base_verb(m: &EntryMeta) -> Option<&'static str> {
    Some(match m.entry_type.as_str() {
        "doc_create" => "create",
        "doc_change" => "edit",
        "doc_delete" => "delete",
        "doc_undelete" => "restore",
        _ => return None,
    })
}
/// Setup, keys and rules.
fn is_technical(id: &str) -> bool {
    id == crate::draft::SETUP_DOC || id.starts_with('$') || id.starts_with("acl_")
}
fn time(m: &EntryMeta) -> i64 {
    m.received_at.unwrap_or(m.created_at)
}
/// `is_own` says whether an earlier entry belongs to the event.
fn add(e: &mut ActivityEvent, m: &EntryMeta, is_own: impl Fn(&String) -> bool) {
    e.first_time = e.first_time.min(time(m));
    e.last_time = e.last_time.max(time(m));
    e.entry_count += 1;
    if m.received_at.is_none() {
        e.untrusted += 1;
        e.trusted = false;
    }
    let i = e.docs.iter().position(|d| d.doc_id == m.doc_id).unwrap_or_else(|| {
        e.docs.push(EventDoc { doc_id: m.doc_id.clone(), ..Default::default() });
        e.docs.len() - 1
    });
    let d = &mut e.docs[i];
    d.entry_count += 1;
    for dep in &m.dependency_ids {
        if !is_own(dep) && !d.before.contains(dep) {
            d.before.push(dep.clone());
        }
    }
    d.after.retain(|id| !m.dependency_ids.contains(id));
    d.after.push(m.id.clone());
}

pub(crate) const FILE: &str = "activity.cache";
impl<'a> Db<'a> {
    /// The feed of this database, for the rules of an app. The summary has to have the
    /// fields of the rules. `Tenant::activities` holds those of all databases.
    pub fn activity(&self, rules: ActivityRules) -> Result<ActivityIndex<'a>> {
        let key = self.activity_key();
        let mut feeds = self.tenant.activities.feeds();
        if !feeds.contains_key(&key) {
            if let Some(path) = self.activity_file() {
                let key = self.tenant.cache_file_key(&format!("{}/activity", self.id));
                // Without the file it is read again each time.
                feeds.extend(Table::open(&path, &key).ok().map(|t| (self.activity_key(), t)));
            }
            if !feeds.contains_key(&key) {
                feeds.insert(key.clone(), Table::new(self.loose_dir().as_deref())?);
            }
        }
        drop(feeds);
        Ok(ActivityIndex::new(&key, DbSource(self.clone()), rules, &self.tenant.activities))
    }
    /// The tenant and the database.
    fn activity_key(&self) -> String {
        let key = format!("{}/{}", self.tenant.id(), self.id);
        match &self.draft {
            Some(d) => format!("{key}/draft/{d}"),
            None if self.ephemeral => format!("{key}/ephemeral"),
            None => key,
        }
    }
    fn activity_file(&self) -> Option<std::path::PathBuf> {
        file(self, FILE).filter(|_| self.until.is_none())
    }
    /// The document was deleted for good.
    pub(crate) fn forget_activity(&self, doc_id: &str) -> Result<()> {
        let key = self.activity_key();
        if self.activity_file().is_some_and(|p| crate::disk::exists(&p)) {
            self.activity(ActivityRules::default())?;
        }
        self.tenant.activities.feeds().get_mut(&key).map_or(Ok(()), |t| t.forget(doc_id).and_then(|()| t.settle()))
    }
}
impl crate::Tenant {
    /// What `Db::activity` knows, for lists over several databases.
    pub fn activities(&self) -> &Arc<Activities> {
        &self.activities
    }
    pub(crate) fn save_activities(&self) -> Result<()> {
        self.activities.feeds().values().try_for_each(|t| t.settle())
    }
}
