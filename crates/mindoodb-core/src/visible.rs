//! What a device may see of a database: a server and a device that answers another one leave out
//! the same entries. People may have lost a document key, or see only documents of their own.
use crate::crypto::sha256_hex;
use crate::entry::EntryMeta;
use crate::lock::Mutex;
use crate::store::Store;
use crate::tenant::{Kind, Tenant};
use crate::trust::{Directory, DIRECTORY_DB, HEAD};
use anyhow::Result;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// Who created a document and when it counts from. Attachments name their document, which is in
/// the other store. That one is always locked second.
pub struct Creators(Option<Arc<Mutex<Store>>>);
impl Creators {
    /// For entries of the store of this kind.
    pub fn new(tenant: &Tenant, db: &str, kind: Kind) -> Result<Self> {
        Ok(Self(if kind == Kind::Attachments { Some(tenant.store(db, Kind::Docs)?) } else { None }))
    }
    /// `store`: where the entry in question is.
    pub fn of(&self, store: &Store, doc: &str) -> Result<Option<(String, i64)>> {
        match &self.0 {
            Some(docs) => docs.lock().unwrap().creator(doc),
            None => store.creator(doc),
        }
    }
}

/// The entries of a store that a device may see. By default all.
#[derive(Default)]
pub struct Visible {
    /// Document keys the person has lost.
    revoked: HashSet<String>,
    /// Only documents of the person's own.
    own: Option<Own>,
}
/// Which documents belong to the person behind a device (`docReadScope: "own"`).
struct Own {
    key: String,
    directory: Arc<Directory>,
    creators: Creators,
    decided: Mutex<HashMap<String, bool>>,
}
impl Own {
    fn is_mine(&self, creator: (&str, i64)) -> bool {
        self.directory.is_same_person(creator, (&self.key, HEAD))
    }
    /// No for a document whose first entry is not here.
    fn has(&self, doc: &str, creator: impl FnOnce() -> Result<Option<(String, i64)>>) -> Result<bool> {
        if let Some(known) = self.decided.lock().unwrap().get(doc) {
            return Ok(*known);
        }
        let mine = creator()?.is_some_and(|(key, at)| self.is_mine((&key, at)));
        self.decided.lock().unwrap().insert(doc.into(), mine);
        Ok(mine)
    }
}
impl Visible {
    /// Without the limit to the person's own documents.
    pub fn of_anybody(self) -> Self {
        Self { own: None, ..self }
    }
    /// Nothing is left out.
    pub fn is_all(&self) -> bool {
        self.revoked.is_empty() && self.own.is_none()
    }
    pub fn is_limited_to_own(&self) -> bool {
        self.own.is_some()
    }
    pub fn has_revoked(&self) -> bool {
        !self.revoked.is_empty()
    }
    /// Whether the person has lost the key of an entry.
    pub fn is_revoked(&self, m: &EntryMeta) -> bool {
        self.revoked.contains(&m.decryption_key_id)
    }
    /// Whether this is who created a document. Yes if the person sees all.
    pub fn is_mine(&self, creator: (&str, i64)) -> bool {
        self.own.as_ref().is_none_or(|own| own.is_mine(creator))
    }
    /// `store` is the one the entry is in.
    pub fn shows(&self, store: &Store, m: &EntryMeta) -> Result<bool> {
        let own = |o: &Own| o.has(&m.doc_id, || o.creators.of(store, &m.doc_id));
        Ok(!self.is_revoked(m) && self.own.as_ref().map_or(Ok(true), own)?)
    }
    /// Those of `metas` that it shows. Never holds two stores at a time.
    pub(crate) fn only(&self, store: &Mutex<Store>, mut metas: Vec<EntryMeta>) -> Result<Vec<EntryMeta>> {
        metas.retain(|m| !self.is_revoked(m));
        let Some(own) = &self.own else { return Ok(metas) };
        let docs = own.creators.0.as_deref().unwrap_or(store);
        let has = |m: &EntryMeta| own.has(&m.doc_id, || docs.lock().unwrap().creator(&m.doc_id));
        metas.into_iter().filter_map(|m| has(&m).map(|ok| ok.then_some(m)).transpose()).collect()
    }
    /// What a device tells another one for the epoch of its store. It is another one whenever more or
    /// less is left out, so that the other starts over instead of missing what it was not shown.
    pub(crate) fn epoch(&self, epoch: &str) -> String {
        if self.is_all() {
            return epoch.into();
        }
        let mut revoked: Vec<&str> = self.revoked.iter().map(String::as_str).collect();
        revoked.sort_unstable();
        let scope = if self.own.is_some() { "own" } else { "all" };
        format!("{epoch}:scope:{scope}:{}", &sha256_hex(revoked.join("\n").as_bytes())[..16])
    }
}

impl Tenant {
    /// What the device with this key may see of a database that it may read.
    pub fn visible_to(&self, pem: &str, db: &str, kind: Kind) -> Result<Visible> {
        let revoked = if db == DIRECTORY_DB { HashSet::new() } else { self.revoked_keys(pem)? };
        let own = self.is_limited_to_own(pem, db)?.then(|| -> Result<Own> {
            let creators = Creators::new(self, db, kind)?;
            Ok(Own { key: pem.into(), directory: self.directory()?, creators, decided: Mutex::default() })
        });
        Ok(Visible { revoked, own: own.transpose()? })
    }
}
