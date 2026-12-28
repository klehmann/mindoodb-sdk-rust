//! What another device of the tenant brings is checked here as a server would do it. No server
//! has looked at it yet, and a device may have been changed to send anything (reference: Haven's
//! `peerIngestGate.ts`). Used in both directions: for what a device sends and what is fetched.
use crate::bloom::BloomSummary;
use crate::db::Db;
use crate::entry::{Entry, EntryMeta};
use crate::personal::Access;
use crate::store::Cursor;
use crate::tenant::Kind;
use crate::transfer::{
    put_verified, verified, Ack, Class, Head, Options, Outcome, Peer, Rejected, Scan, WithoutPurged, PURGE_REQUEST_PREFIX,
};
use crate::trust::{DIRECTORY_DB, HEAD};
use crate::{now_ms, rights};
use anyhow::Result;
use std::collections::{HashMap, HashSet};

type Why = Option<(Class, String)>;

/// Lets only entries into a store that a server would take, too.
pub(crate) struct Checked<'a> {
    db: &'a Db<'a>,
    to: &'a dyn Peer,
}
impl<'a> Checked<'a> {
    pub fn new(db: &'a Db<'a>, to: &'a dyn Peer) -> Self {
        Self { db, to }
    }
    fn refuse(&self, e: &Entry, batch: &[Entry], has_receipt: bool, authors: &mut HashMap<String, (Access, bool)>) -> Result<Why> {
        let (m, id, tenant) = (&e.meta, self.db.id.as_str(), self.db.tenant);
        let (by, d) = (m.created_by_public_key.as_str(), tenant.directory()?);
        let no = |class, why: String| Ok(Some((class, why)));
        if !tenant.is_trusted(by)? {
            // A guest's entry counts by the receipt of the server that let it in.
            let from_guest = has_receipt && id != DIRECTORY_DB && tenant.is_guest_entry(m, id)?;
            return if from_guest { Ok(None) } else { no(Class::UntrustedKey, "was not signed by a trusted user".into()) };
        }
        if id != DIRECTORY_DB && m.metadata_signature.is_none() && d.needs_metadata_signature(now_ms()) {
            return no(Class::Signature, "must carry a v2 metadata signature".into());
        }
        if let Some(why) = self.db.refuses_from_peer(e, batch)? {
            return no(Class::Policy, format!("denied: {why}"));
        }
        if id == DIRECTORY_DB || has_receipt {
            // A server has asked the rules, those of that time.
            return Ok(None);
        }
        if m.doc_id.starts_with(PURGE_REQUEST_PREFIX) {
            return no(Class::Policy, "asks for erasing, which only a server passes on".into());
        }
        if !authors.contains_key(by) {
            authors.insert(by.into(), (tenant.db_access(by, id)?, tenant.is_limited_to_own(by, id)?));
        }
        let (access, only_own) = &authors[by];
        if let Some(why) = access.refuses_write(id, &m.doc_id) {
            return no(Class::Policy, format!("denied: {why}"));
        }
        // What is stored counts more than what came along.
        let first = match self.db.first_entry(&m.doc_id)? {
            Some(first) => Some(first),
            None => batch.iter().map(|b| &b.meta).find(|b| b.entry_type == "doc_create" && b.doc_id == m.doc_id).cloned(),
        };
        let created = first.as_ref().map(|f| (f.created_by_public_key.as_str(), f.trusted_time(HEAD)));
        let may = tenant.may_write(&d.rules_for(HEAD), e, id, created)?;
        if !may.allowed {
            return no(Class::Policy, format!("denied by the tenant's rules: {}", may.reason));
        }
        if *only_own && created.is_some_and(|c| !d.is_same_person(c, (by, HEAD))) {
            return no(Class::Policy, "belongs to a document of somebody else, which its author may not see".into());
        }
        Ok(None)
    }
}
impl Peer for Checked<'_> {
    fn identity(&self) -> Result<String> {
        self.to.identity()
    }
    fn holds(&self) -> Option<(String, Kind)> {
        self.to.holds()
    }
    fn head(&self) -> Result<Head> {
        self.to.head()
    }
    fn scan(&self, cursor: Option<&Cursor>, limit: usize) -> Result<Scan> {
        self.to.scan(cursor, limit)
    }
    fn bloom(&self) -> Result<BloomSummary> {
        self.to.bloom()
    }
    fn has(&self, ids: &[String]) -> Result<HashSet<String>> {
        self.to.has(ids)
    }
    fn get(&self, metas: &[EntryMeta]) -> Result<Vec<Entry>> {
        self.to.get(metas)
    }
    fn put(&self, mut entries: Vec<Entry>) -> Result<Ack> {
        let d = self.db.tenant.directory()?;
        let mut proven = HashSet::new();
        for m in entries.iter_mut().map(|e| &mut e.meta) {
            if d.proven_time(m, &self.db.id)?.is_some() {
                proven.insert(m.id.clone());
            } else {
                // Anybody can write down a time.
                (m.received_at, m.received_by_public_key, m.received_date_signature) = (None, None, None);
            }
        }
        let (mut rejected, mut authors) = (vec![], HashMap::new());
        for e in &entries {
            if let Some((class, why)) = self.refuse(e, &entries, proven.contains(&e.meta.id), &mut authors)? {
                rejected.push(Rejected { reason: format!("Entry {} {why}", e.meta.id), id: e.meta.id.clone(), class });
            }
        }
        if !rejected.is_empty() {
            let out: HashSet<&str> = rejected.iter().map(|r| r.id.as_str()).collect();
            entries.retain(|e| !out.contains(e.meta.id.as_str()));
        }
        // The store looks at signature and content.
        let mut ack = if entries.is_empty() { Ack::default() } else { self.to.put(entries)? };
        ack.rejected.extend(rejected);
        Ok(ack)
    }
    fn needed(&self) -> Result<Vec<String>> {
        self.to.needed()
    }
    fn by_id(&self, ids: &[String]) -> Result<Vec<Entry>> {
        self.to.by_id(ids)
    }
    fn receipts(&self, _: &[EntryMeta]) -> Result<()> {
        // A device is no witness.
        Ok(())
    }
}

impl Db<'_> {
    /// As `pull_from`, but from a device: each entry is checked as a server would do it.
    pub fn pull_from_device(&self, from: &dyn Peer, o: &Options) -> Result<Outcome> {
        self.pull(from, o, true)
    }
    /// Takes what another device sends.
    pub fn take_from_device<T>(&self, kind: Kind, f: impl FnOnce(&dyn Peer) -> Result<T>) -> Result<T> {
        let store = self.peer(kind)?;
        let checked = Checked::new(self, &*store);
        let out = f(&WithoutPurged { to: &checked, purged: self.all_purged()? })?;
        self.after_pull(kind)?;
        Ok(out)
    }
    /// Takes entries that came another way, from somebody who checked them, as from a server.
    /// In a draft it is what the draft had when somebody else kept it.
    pub fn take_entries(&self, kind: Kind, mut entries: Vec<Entry>) -> Result<Ack> {
        let store = self.peer(kind)?;
        if self.draft.is_some() {
            let purged = self.tenant.purged_docs(&self.id)?;
            entries.retain(|e| !purged.contains(&e.meta.doc_id));
            let checked = verified(entries);
            return put_verified(&mut store.lock().unwrap(), checked);
        }
        let ack = WithoutPurged { to: &*store, purged: self.all_purged()? }.put(entries)?;
        self.after_pull(kind)?;
        Ok(ack)
    }
    /// Why a device with this key gets nothing of the database from another device.
    pub fn refuses_device(&self, pem: &str) -> Result<Option<String>> {
        let t = self.tenant;
        if self.id == rights::JOIN_REQUESTS_DB {
            return Ok(Some("join requests are only for the server".into()));
        }
        let access = t.db_access(pem, &self.id)?;
        if !access.reads() {
            return Ok(Some(access.reason));
        }
        // A server leaves out what somebody may not see. Here it is all or nothing.
        if t.is_limited_to_own(pem, &self.id)? {
            return Ok(Some("this user sees only some documents of it, which takes a server".into()));
        }
        if self.id == DIRECTORY_DB {
            return Ok(None);
        }
        let revoked = t.revoked_keys(pem)?;
        if !revoked.is_empty() {
            for kind in [Kind::Docs, Kind::Attachments] {
                let (store, mut cursor) = (self.peer(kind)?, None);
                loop {
                    let page = store.scan(cursor.as_ref(), 1000)?;
                    if page.entries.iter().any(|m| revoked.contains(&m.decryption_key_id)) {
                        return Ok(Some("a key was taken away from this user, which takes a server".into()));
                    }
                    cursor = page.next_cursor;
                    if !page.has_more {
                        break;
                    }
                }
            }
        }
        Ok(None)
    }
}
