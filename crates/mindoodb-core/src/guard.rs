//! What the rules say about writing, on the device itself: before a change is made,
//! and about changes of others when a document is read. Clients see the content, so
//! here rules about fields count, too (docs/accesscontrol.md §9 and §10 in the
//! TypeScript repo; reference: `maybeMaterializeWithAccessControl`).
//!
//! A change that a rule forbids is left out together with everything that builds on
//! it. All devices with the same entries and the same directory leave out the same.
use crate::access::{Content, Decision, Rules, Who};
use crate::builtin::{self, is_personal_doc};
use crate::clock;
use crate::crypto::{sha256_hex, Identity};
use crate::db::{Db, NewDoc};
use crate::doc::{is_state, Document, Sifted};
use crate::lock::Mutex;
use crate::login::same_key;
use crate::peer_devices::refuse_peer_device;
use crate::rights::{JOIN_REQUESTS_DB, USER_DIRECTORY_DB};
use crate::trust::{Directory, Reason, DIRECTORY_DB, HEAD};
use crate::{foreign, plan, value, Entry, EntryMeta, KeyRing};
use anyhow::{bail, Result};
use automerge::{AutoCommit, ChangeHash, ObjType, ROOT};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Arc;

/// The rules do not let the user write this. Find out with `Error::downcast_ref`.
#[derive(Clone, Debug, PartialEq)]
pub struct AccessDenied {
    /// Type of the entry it would have been.
    pub op: String,
    pub db: String,
    pub decision: Decision,
}
impl fmt::Display for AccessDenied {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let d = &self.decision;
        let rule = d.rule.as_ref().map(|r| format!(" (rule {r})")).unwrap_or_default();
        let tier = if d.by_fields { "tier2" } else { "tier1" };
        write!(f, "[ACL] {} denied in database \"{}\"{rule} [{tier}]: {}", self.op, self.db, d.reason)
    }
}
impl std::error::Error for AccessDenied {}

/// An entry that is stored but left out of its document.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Quarantined {
    pub entry_id: String,
    pub doc_id: String,
    pub dbid: String,
    pub entry_type: String,
    pub reason: Reason,
    pub detail: String,
    pub trusted_time: i64,
    /// When this device noticed.
    pub recorded_at: i64,
    /// The forbidden entry that this one builds on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caused_by_entry_id: Option<String>,
}

/// Where the records are kept, one row for each document.
const LOG: &str = "quarantine/";
const MAX_RECORDS: usize = 200;
const MAX_DOCS: usize = 500;

/// Verdicts that needed the content of the documents, by database and document, with
/// what they were made from.
pub(crate) type Verdicts = Mutex<HashMap<(String, String), (String, Vec<Refused>)>>;

#[derive(Clone, Debug)]
pub(crate) struct Refused {
    id: String,
    reason: Reason,
    detail: String,
    cause: Option<String>,
}

/// See `Court::over_time`. By the numbers of the entries.
pub(crate) enum Counting {
    /// These, too.
    More(Vec<usize>),
    /// Some do not count any more. These are all that do.
    Instead(Vec<usize>),
}

/// Judges the entries of one database. Remembers people for as long as it lives.
pub(crate) struct Court<'d> {
    db: &'d Db<'d>,
    pub directory: Arc<Directory>,
    people: HashMap<(String, i64), Who>,
}

impl<'d> Court<'d> {
    pub fn new(db: &'d Db<'d>) -> Result<Self> {
        Ok(Self { db, directory: db.tenant.directory()?, people: HashMap::new() })
    }
    /// Whether rules decide which entries count.
    fn has_rules(&self) -> bool {
        self.db.id != DIRECTORY_DB && self.directory.is_enforced()
    }

    /// Takes out the entries of a document that do not count. `keys` None: its content
    /// does not matter, or its keys are what is being looked for. `log` writes the
    /// verdict down and needs all entries of the document. No store may be locked.
    pub fn sift(&mut self, keys: Option<&KeyRing>, metas: Vec<EntryMeta>, log: bool) -> Result<Sifted> {
        let mut metas: Vec<EntryMeta> = metas.into_iter().filter(is_state).collect();
        let fixed = self.forbidden(&metas)?;
        if !self.has_rules() {
            let judge = self.db.judge(&self.directory);
            return Sifted::new(metas, |m| Ok(judge(m)?.or(fixed.contains(&m.id).then_some(Reason::Forbidden))));
        }
        let seen = Sifted::seen(&metas);
        metas.sort_by(|a, b| a.replay_order().cmp(&b.replay_order()));
        let refused = self.by_rules(keys, &metas, &fixed)?;
        if log && keys.is_some() {
            self.log(&metas, &refused)?;
        }
        let bad: HashSet<&str> = refused.iter().map(|r| r.id.as_str()).collect();
        metas.retain(|m| !bad.contains(m.id.as_str()));
        Ok(Sifted { metas, refused: refused.into_iter().map(|r| (r.id, r.reason)).collect(), seen, strict: true })
    }

    /// Entries that break the fixed rules of their database. In the user directory the
    /// writer and the server checked all of them already, so what cannot be decided here counts.
    fn forbidden(&self, metas: &[EntryMeta]) -> Result<HashSet<String>> {
        let mut out = HashSet::new();
        let d = &self.directory;
        if self.db.id == JOIN_REQUESTS_DB {
            for m in metas {
                let write = builtin::Write {
                    db: &self.db.id,
                    op: &m.entry_type,
                    doc: &m.doc_id,
                    signer: &m.created_by_public_key,
                    root_admin: &d.root,
                    is_admin: d.is_signed_by_admin(m, &self.db.id)?,
                    by_join_server: d.is_join_server(&m.created_by_public_key),
                    ..Default::default()
                };
                out.extend(builtin::refuse(&write).map(|_| m.id.clone()));
            }
        }
        if self.db.id != USER_DIRECTORY_DB {
            return Ok(out);
        }
        let hash = |m: &EntryMeta| d.user_hash_at(&m.created_by_public_key, HEAD);
        let first = metas.iter().find(|m| m.entry_type == "doc_create");
        for m in metas {
            let ends = matches!(m.entry_type.as_str(), "doc_delete" | "doc_undelete");
            let refused = match (m.entry_type.as_str(), is_personal_doc(&m.doc_id)) {
                ("doc_create", _) | ("doc_undelete", false) => false,
                (_, true) if d.is_signed_by_admin(m, &self.db.id)? => !ends,
                (_, true) => first.and_then(hash).zip(hash(m)).is_some_and(|(owner, by)| owner != by),
                ("doc_delete", false) => !d.is_signed_by_admin(m, &self.db.id)?,
                // The administrator changes only what is about the administrator.
                (_, false) => {
                    d.is_signed_by_admin(m, &self.db.id)? && (hash(m).is_none() || self.db.named_in(first)?.as_deref() != hash(m))
                }
            };
            if refused {
                out.insert(m.id.clone());
            }
        }
        Ok(out)
    }

    fn who(&mut self, m: &EntryMeta, at: i64, is_author: bool) -> Result<Who> {
        let key = (m.created_by_public_key.clone(), at);
        if !self.people.contains_key(&key) {
            self.people.insert(key.clone(), self.db.tenant.who(&key.0, at, false)?);
        }
        let mut who = self.people[&key].clone();
        if is_author {
            who.hashes.insert(crate::access::AUTHOR.into());
        }
        Ok(who)
    }

    /// Goes through the changes in the order they count. Every rule sees the document
    /// as the allowed ones before had left it.
    fn by_rules(&mut self, keys: Option<&KeyRing>, metas: &[EntryMeta], fixed: &HashSet<String>) -> Result<Vec<Refused>> {
        let (db, directory) = (self.db, self.directory.clone());
        let looks = |m: &EntryMeta| m.is_replay() && directory.rules_for(m.trusted_time(HEAD)).looks_at_fields(&m.entry_type, &db.id);
        // Who cannot read the document has no use for a verdict about its content.
        let keys = keys.filter(|k| metas.iter().any(looks) && db.can_read(k, metas));
        let slot = (db.store_name(), metas.first().map(|m| m.doc_id.clone()).unwrap_or_default());
        let stamp = |m: &EntryMeta| format!("{} {} {:?} {:?}\n", m.id, m.content_hash, m.received_at, m.received_date_signature);
        let from = keys.map(|_| sha256_hex(format!("{}\n{}", directory.serial, metas.iter().map(stamp).collect::<String>()).as_bytes()));
        if let Some(from) = &from {
            if let Some((_, known)) = db.tenant.verdicts.lock().unwrap().get(&slot).filter(|(f, _)| f == from) {
                return Ok(known.clone());
            }
        }
        let mut t = Trial {
            state: keys.map(|k| (k, AutoCommit::new())),
            taken: vec![],
            created: None,
            fixed,
            all: metas.iter().map(|m| m.id.as_str()).collect(),
        };
        let mut out: Vec<Refused> = vec![];
        for m in plan::causal_by(metas.to_vec(), |m| m.received_at.unwrap_or(m.created_at)) {
            // Those it builds on were judged before.
            let below = out.iter().find(|r| m.dependency_ids.contains(&r.id)).map(|r| r.cause.clone().unwrap_or(r.id.clone()));
            let verdict = match below {
                Some(cause) => Some((Reason::CascadeDependent, Reason::CascadeDependent.explain().to_string(), Some(cause))),
                None => self.try_one(&mut t, &m)?.map(|(reason, detail)| (reason, detail, None)),
            };
            out.extend(verdict.map(|(reason, detail, cause)| Refused { id: m.id.clone(), reason, detail, cause }));
        }
        if let Some(from) = from {
            db.tenant.verdicts.lock().unwrap().insert(slot, (from, out.clone()));
        }
        Ok(out)
    }
    /// Which entries make up a document in the course of time. `metas` are its changes in
    /// the order in which they became visible, `ends` numbers of them: for each it tells
    /// which count while there are only so many. In the order in which they apply.
    ///
    /// An entry is judged after those that were received before it. As long as entries
    /// become visible in that order, one pass has the verdicts for all times. By the clocks
    /// of the authors one can show up that belongs in between; then those that are visible
    /// are judged again.
    pub fn over_time(&mut self, keys: &KeyRing, metas: &[EntryMeta], ends: &[usize], mut f: impl FnMut(usize, Counting)) -> Result<()> {
        let time = |m: &EntryMeta| m.received_at.unwrap_or(m.created_at);
        let place: HashMap<&str, usize> = metas.iter().enumerate().map(|(i, m)| (m.id.as_str(), i)).collect();
        let order: Vec<usize> = plan::causal_by(metas.to_vec(), time).iter().map(|m| place[m.id.as_str()]).collect();
        let mut rank = vec![0; metas.len()];
        order.iter().enumerate().for_each(|(at, i)| rank[*i] = at);
        let mut refused = |some: &[EntryMeta]| -> Result<HashSet<usize>> {
            let mut some = some.to_vec();
            some.sort_by(|a, b| a.replay_order().cmp(&b.replay_order()));
            let fixed = self.forbidden(&some)?;
            Ok(self.by_rules(Some(keys), &some, &fixed)?.iter().map(|r| place[r.id.as_str()]).collect())
        };
        let all = refused(metas)?;
        // Holds back what builds on something that does not count or is not there yet.
        let take = |counts: &mut HashSet<usize>, waiting: &mut Vec<usize>, refused: &HashSet<usize>| -> Vec<usize> {
            waiting.sort_by_key(|i| rank[*i]);
            let mut taken = vec![];
            waiting.retain(|i| {
                let known = |d: &String| place.get(d.as_str()).is_some_and(|d| counts.contains(d));
                let counted = !refused.contains(i) && metas[*i].dependency_ids.iter().all(known);
                if counted {
                    counts.insert(*i);
                    taken.push(*i);
                }
                !counted
            });
            taken
        };
        let (mut counts, mut waiting, mut last) = (HashSet::new(), vec![], 0);
        let (mut highest, mut goes_on) = (0, true);
        for &end in ends {
            highest = rank[last..end].iter().fold(highest, |h, r| h.max(r + 1));
            let in_order = highest == end;
            if in_order && goes_on {
                waiting.extend(last..end);
                f(end, Counting::More(take(&mut counts, &mut waiting, &all)));
            } else {
                let mut now = HashSet::new();
                let again = if in_order { None } else { Some(refused(&metas[..end])?) };
                let mut left: Vec<usize> = (0..end).collect();
                let mut taken = take(&mut now, &mut left, again.as_ref().unwrap_or(&all));
                f(
                    end,
                    match counts.is_subset(&now) {
                        true => {
                            taken.retain(|i| !counts.contains(i));
                            Counting::More(taken)
                        }
                        false => Counting::Instead(taken),
                    },
                );
                (counts, waiting) = (now, left);
            }
            (goes_on, last) = (in_order, end);
        }
        Ok(())
    }
    fn try_one(&mut self, t: &mut Trial, m: &EntryMeta) -> Result<Option<(Reason, String)>> {
        let (db, directory) = (self.db, self.directory.clone());
        let no = |r: Reason| Ok(Some((r, r.explain().to_string())));
        if let Some(r) = db.judge(&directory)(m)? {
            return no(r);
        }
        if t.fixed.contains(&m.id) {
            return no(Reason::Forbidden);
        }
        // A snapshot holds only what is allowed anyway, else it is not used.
        if !m.is_replay() {
            return Ok(None);
        }
        let first = m.entry_type == "doc_create";
        if first && t.created.is_some() {
            return no(Reason::OpTypeMismatch);
        }
        let Some((by, created_at)) = t.created.clone().or(first.then(|| (m.created_by_public_key.clone(), m.trusted_time(HEAD)))) else {
            // It builds on something that is missing. Reading leaves it out as well.
            return Ok(None);
        };
        let at = m.trusted_time(HEAD);
        let is_author = first || directory.is_same_person((&by, created_at), (&m.created_by_public_key, at));
        let who = self.who(m, at, is_author)?;
        let rules = directory.rules_for(at);
        let looks = rules.looks_at_fields(&m.entry_type, &db.id);
        let mut back = None;
        let mut content = None;
        if let Some((keys, am)) = &mut t.state {
            let heads = am.get_heads();
            let before = (looks && !first).then(|| to_json(am)).transpose()?;
            // Without the content the clause is left open, as on a server; then the
            // document cannot be read here anyway.
            if let Ok(plain) = db.plain(keys, m) {
                let bad = || Ok(Some((Reason::OpTypeMismatch, "holds something else than the change it names".into())));
                // The id names the one change that is in it. Others would get past the rules.
                let named = m.id.rsplit_once('_').map(|(_, h)| h);
                let Ok(change) = foreign::change(&plain) else { return bad() };
                if Some(change.hash().to_string().as_str()) != named {
                    return bad();
                }
                if change.deps().iter().any(|d| am.get_change_by_hash(d).is_none()) {
                    // One it admits to is missing: then reading leaves it out as well.
                    return if m.dependency_ids.iter().all(|d| t.all.contains(d.as_str())) { bad() } else { Ok(None) };
                }
                let after = foreign::guarded(|| {
                    let loaded = am.load_incremental(&plain).is_ok();
                    let is_it = loaded && am.get_changes_meta(&heads).iter().all(|c| c.hash == change.hash());
                    is_it.then(|| looks.then(|| to_json(am)).transpose()).transpose()
                });
                let Ok(Some(after)) = after else {
                    let panicked = after.is_err();
                    t.back(db, &heads, panicked)?;
                    return bad();
                };
                (back, content) = (Some(heads), Some((before, after)));
            }
        }
        let decision = match &content {
            // It is nobody in the tenant. The fixed rules say what it may do.
            _ if db.id == JOIN_REQUESTS_DB && directory.is_join_server(&m.created_by_public_key) => {
                Decision { allowed: true, reason: "server that takes join requests".into(), rule: None, by_fields: false }
            }
            None => rules.decide(&m.entry_type, &db.id, &who, Content::Unknown),
            Some((b, a)) => rules.decide(&m.entry_type, &db.id, &who, Content::Known { before: b.as_ref(), after: a.as_ref() }),
        };
        if decision.allowed {
            t.created = Some((by, created_at));
            t.taken.extend(back.map(|_| m.clone()));
            return Ok(None);
        }
        if let Some(heads) = back {
            t.back(db, &heads, false)?;
        }
        Ok(Some((if decision.by_fields { Reason::Tier2Denied } else { Reason::Tier1RecheckDenied }, decision.reason)))
    }

    /// Writes down the verdict about one document, unless it is the same as before.
    fn log(&self, metas: &[EntryMeta], refused: &[Refused]) -> Result<()> {
        let db = self.db;
        let Some(first) = metas.first().filter(|_| db.until.is_none() && db.draft.is_none()) else { return Ok(()) };
        let (key, mut store) = (format!("{LOG}{}", first.doc_id), db.store());
        let old = store.meta(&key)?.map(|s| read_log(&s));
        let new = self.records(metas, refused);
        let verdict = |r: &[Quarantined]| r.iter().map(|r| (r.entry_id.clone(), r.reason)).collect::<Vec<_>>();
        match &old {
            None if new.is_empty() => return Ok(()),
            Some(_) if new.is_empty() => return store.delete_meta(&key),
            Some(old) if verdict(old) == verdict(&new) => return Ok(()),
            Some(_) => {}
            None => {
                let known = store.metas_starting(LOG)?;
                let noticed = |v: &str| read_log(v).first().map_or(0, |r| r.recorded_at);
                if let Some((oldest, _)) = known.iter().min_by_key(|(_, v)| noticed(v)).filter(|_| known.len() >= MAX_DOCS) {
                    store.delete_meta(oldest)?;
                }
            }
        }
        store.set_meta(&key, &serde_json::to_string(&new)?)
    }
    fn records(&self, metas: &[EntryMeta], refused: &[Refused]) -> Vec<Quarantined> {
        let by_id: HashMap<&str, &EntryMeta> = metas.iter().map(|m| (m.id.as_str(), m)).collect();
        let record = |r: &Refused| {
            let m = by_id.get(r.id.as_str())?;
            Some(Quarantined {
                entry_id: r.id.clone(),
                doc_id: m.doc_id.clone(),
                dbid: self.db.id.clone(),
                entry_type: m.entry_type.clone(),
                reason: r.reason,
                detail: r.detail.clone(),
                trusted_time: m.received_at.unwrap_or(m.created_at),
                recorded_at: clock::now(),
                caused_by_entry_id: r.cause.clone(),
            })
        };
        refused.iter().filter_map(record).take(MAX_RECORDS).collect()
    }
}
/// What is known while going through a document's changes.
struct Trial<'k> {
    /// The allowed ones so far. None if nobody asks for the content.
    state: Option<(&'k KeyRing, AutoCommit)>,
    /// What is in there.
    taken: Vec<EntryMeta>,
    /// By whom and when.
    created: Option<(String, i64)>,
    fixed: &'k HashSet<String>,
    all: HashSet<&'k str>,
}
impl Trial<'_> {
    /// Without what was added after `heads`.
    fn back(&mut self, db: &Db, heads: &[ChangeHash], anew: bool) -> Result<()> {
        let Some((keys, am)) = &mut self.state else { return Ok(()) };
        let before = if anew { None } else { foreign::fork_at(am, heads).ok() };
        *am = match before {
            Some(am) => am,
            None => {
                let mut am = AutoCommit::new();
                for m in &self.taken {
                    foreign::add(&mut am, &db.plain(keys, m)?)?;
                }
                am
            }
        };
        Ok(())
    }
}
fn read_log(s: &str) -> Vec<Quarantined> {
    serde_json::from_str(s).unwrap_or_default()
}
fn to_json(am: &AutoCommit) -> Result<Value> {
    value::read(am, &ROOT, ObjType::Map, value::As::Plain)
}

impl Db<'_> {
    /// The same database, but writing does not ask the tenant's rules first. What they
    /// forbid is still refused by servers and left out by everyone who reads it.
    pub fn without_precheck(&self) -> Self {
        Self { unchecked: true, ..self.clone() }
    }
    /// See `Court::sift`.
    pub(crate) fn sift(&self, keys: Option<&KeyRing>, metas: Vec<EntryMeta>, log: bool) -> Result<Sifted> {
        Court::new(self)?.sift(keys, metas, log)
    }
    fn store_name(&self) -> String {
        format!("{}/{}/{}", self.id, self.draft.as_deref().unwrap_or_default(), self.ephemeral)
    }

    /// Entries of this database that are left out, as far as their documents were read
    /// or listed. Empty without access control.
    pub fn quarantine_log(&self) -> Result<Vec<Quarantined>> {
        if self.id == DIRECTORY_DB || !self.tenant.directory()?.is_enforced() {
            return Ok(vec![]);
        }
        let mut docs: Vec<Vec<Quarantined>> = self.store().metas_starting(LOG)?.iter().map(|(_, v)| read_log(v)).collect();
        docs.sort_by_key(|d| d.first().map(|r| r.recorded_at));
        Ok(docs.into_iter().flatten().collect())
    }
    pub(crate) fn forget_quarantine(&self, doc_id: &str) -> Result<()> {
        self.store().delete_meta(&format!("{LOG}{doc_id}"))
    }

    // ---- the fixed rules

    /// The person a document of the user directory names in its first entry.
    pub(crate) fn named_in(&self, first: Option<&EntryMeta>) -> Result<Option<String>> {
        let Some(m) = first else { return Ok(None) };
        let Some(e) = self.store().get(std::slice::from_ref(&m.id))?.pop() else { return Ok(None) };
        Ok(self.named(&e))
    }
    fn named(&self, e: &Entry) -> Option<String> {
        let plain = self.tenant.ring().decrypt(&e.meta.decryption_key_id, &e.data).ok()?;
        builtin::username_hash(&plain).ok()?
    }
    /// The signing key that made the document.
    pub(crate) fn creator(&self, doc_id: &str) -> Result<Option<String>> {
        Ok(self.first_entry(doc_id)?.map(|m| m.created_by_public_key))
    }
    pub(crate) fn first_entry(&self, doc_id: &str) -> Result<Option<EntryMeta>> {
        let mut metas = self.store().doc_metas(doc_id)?;
        metas.retain(|m| m.entry_type == "doc_create");
        Ok(metas.into_iter().min_by(|a, b| a.replay_order().cmp(&b.replay_order())))
    }
    /// Why the fixed rules forbid a write. `first` is the first entry of a document that
    /// is not stored yet, `named` the person it is about.
    fn breaks_fixed_rules(
        &self,
        (by, is_admin): (&str, bool),
        op: &str,
        doc_id: &str,
        named: Option<String>,
        first: Option<&EntryMeta>,
    ) -> Result<Option<&'static str>> {
        if ![DIRECTORY_DB, USER_DIRECTORY_DB, JOIN_REQUESTS_DB].contains(&self.id.as_str()) {
            return Ok(None);
        }
        let d = self.tenant.directory()?;
        let (mut creator, mut doc_hash) = (None, named);
        if self.id == USER_DIRECTORY_DB && op != "doc_create" {
            let stored = self.first_entry(doc_id)?;
            if is_personal_doc(doc_id) {
                creator = stored.as_ref().or(first).and_then(|m| d.creator_hash_at(&m.created_by_public_key, HEAD));
            } else if stored.is_some() {
                // One that is stored counts more than what somebody claims.
                doc_hash = self.named_in(stored.as_ref())?;
            }
        }
        Ok(builtin::refuse(&builtin::Write {
            db: &self.id,
            op,
            doc: doc_id,
            signer: by,
            root_admin: self.tenant.root_admin(),
            is_admin,
            signer_hash: d.user_hash_at(by, HEAD),
            doc_hash: doc_hash.as_deref(),
            creator_hash: creator,
            by_join_server: self.id == JOIN_REQUESTS_DB && d.is_join_server(by),
        }))
    }
    /// Fails if the user must not write this, whatever the tenant's rules say.
    pub(crate) fn check_fixed_rules(
        &self,
        who: &Identity,
        op: &str,
        doc_id: &str,
        new: Option<(&EntryMeta, Option<String>)>,
    ) -> Result<()> {
        let by = &who.signing_public_pem;
        let is_admin = self.tenant.directory()?.is_admin_at(by, HEAD);
        let (first, named) = new.unzip();
        self.breaks_fixed_rules((by, is_admin), op, doc_id, named.flatten(), first)?.map_or(Ok(()), |why| bail!(why))
    }
    /// Why an entry that came from another device, and not from a server, must not be
    /// stored: nobody has checked it. `batch` is what came with it; the first entry of a
    /// document tells whose it is. Without an answer to that it is refused as well.
    pub fn refuses_from_peer(&self, e: &Entry, batch: &[Entry]) -> Result<Option<&'static str>> {
        let m = &e.meta;
        let is_first = |b: &&Entry| b.meta.entry_type == "doc_create" && b.meta.doc_id == m.doc_id && b.verify().is_ok();
        let first = if m.entry_type == "doc_create" { Some(e) } else { batch.iter().find(is_first) };
        let named = first.and_then(|f| self.named(f));
        // Without a receipt a delegated administrator is nobody here.
        let by = &m.created_by_public_key;
        let stamped = m.receipt_time().is_some() || same_key(by, self.tenant.root_admin());
        let is_admin = stamped && self.tenant.directory()?.is_signed_by_admin(m, &self.id)?;
        let why = self.breaks_fixed_rules((by, is_admin), &m.entry_type, &m.doc_id, named, first.map(|f| &f.meta))?;
        Ok(why.or_else(|| if self.id == USER_DIRECTORY_DB { refuse_peer_device(m) } else { None }))
    }

    // ---- the tenant's rules

    /// None: there are none for this database.
    fn rules(&self) -> Result<Option<Arc<Rules>>> {
        let d = self.tenant.directory()?;
        Ok((self.id != DIRECTORY_DB && d.is_enforced()).then(|| d.rules_for(HEAD)))
    }
    fn is_author(&self, by: &str, doc_id: &str) -> Result<bool> {
        let Some(first) = self.first_entry(doc_id)? else { return Ok(false) };
        let d = self.tenant.directory()?;
        Ok(d.is_same_person((&first.created_by_public_key, first.trusted_time(HEAD)), (by, HEAD)))
    }
    fn may(&self, by: &str, op: &str, is_author: bool, before: Option<&Value>, after: Option<&Value>) -> Result<Decision> {
        let Some(rules) = self.rules()? else {
            return Ok(Decision { allowed: true, reason: "access control not enforced".into(), rule: None, by_fields: false });
        };
        let who = self.tenant.who(by, HEAD, is_author)?;
        Ok(rules.decide(op, &self.id, &who, Content::Known { before, after }))
    }
    /// Asks the rules about the change that was just made to `doc`, which is not stored
    /// yet. `before` is the state it was made to; none for a new document. `is_new`: the
    /// first entry is not stored either.
    pub(crate) fn check_rules(
        &self,
        who: &Identity,
        op: &str,
        doc: &mut Document,
        before: Option<&[ChangeHash]>,
        is_new: bool,
    ) -> Result<()> {
        let Some(rules) = self.rules()?.filter(|_| !self.unchecked) else { return Ok(()) };
        // Reading the document twice is only worth it if a rule looks at fields.
        let looks = rules.looks_at_fields(op, &self.id);
        let old = before.filter(|_| looks).map(|heads| to_json(&foreign::fork_at(&mut doc.am, heads)?)).transpose()?;
        let new = looks.then(|| doc.to_json()).transpose()?;
        let by = &who.signing_public_pem;
        let decision = self.may(by, op, is_new || self.is_author(by, &doc.id)?, old.as_ref(), new.as_ref())?;
        if !decision.allowed {
            return Err(AccessDenied { op: op.into(), db: self.id.clone(), decision }.into());
        }
        Ok(())
    }

    fn signer<'k>(&'k self, signer: Option<&'k Identity>) -> &'k str {
        &signer.unwrap_or(&self.tenant.who).signing_public_pem
    }
    /// Whether the rules let the user create this document. Writes nothing; the same for
    /// the next ones.
    pub fn can_create(&self, new: &NewDoc) -> Result<Decision> {
        let mut values = new.values.clone();
        values.retain(|k, _| !k.starts_with('_'));
        values.insert("_attachments".into(), json!([]));
        self.may(self.signer(new.signer), "doc_create", true, None, Some(&values.into()))
    }
    /// `after` is the whole document as it would be.
    pub fn can_change(&self, doc: &Document, after: &Value, signer: Option<&Identity>) -> Result<Decision> {
        self.can("doc_change", doc, Some(after), signer)
    }
    pub fn can_delete(&self, doc: &Document, signer: Option<&Identity>) -> Result<Decision> {
        self.can("doc_delete", doc, None, signer)
    }
    pub fn can_undelete(&self, doc: &Document, signer: Option<&Identity>) -> Result<Decision> {
        self.can("doc_undelete", doc, None, signer)
    }
    fn can(&self, op: &str, doc: &Document, after: Option<&Value>, signer: Option<&Identity>) -> Result<Decision> {
        let (by, now) = (self.signer(signer), doc.to_json()?);
        self.may(by, op, self.is_author(by, &doc.id)?, Some(&now), Some(after.unwrap_or(&now)))
    }
}
