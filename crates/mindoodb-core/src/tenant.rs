//! An open tenant: one user's identity and keys, the databases and the directory
//! that says whom to trust (reference: `BaseMindooTenant.ts`).
use crate::crypto::{unlock_key, verify_ed25519, Identity, KeyRing};
use crate::db::Db;
use crate::guests::Guests;
use crate::keys::{KeyBag, PUBLIC_INFOS_KEY};
use crate::lock::{Mutex, MutexGuard};
use crate::person::{Half, Held};
use crate::rights::{JOIN_REQUESTS_DB, USER_DIRECTORY_DB};
use crate::sealed::SealedCache;
use crate::store::{Location, Stores};
use crate::time::{TimeBasis, Until};
use crate::trust::{norm, Directory, Docs, DIRECTORY_DB, HEAD};
use crate::user::{KeyPair, PrivateUserId, PublicUserId, SELF_GRANT, USER_KEY};
use crate::{validate, Store};
use anyhow::{anyhow, bail, ensure, Result};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub(crate) use crate::store::SharedStore;

pub(crate) const GONE: &str = "the tenant was deleted from this device";

/// For `directory` and `userdirectory`: the last entry and how often some were deleted.
type Positions = [(i64, u64); 2];

pub struct Tenant {
    id: String,
    root_admin_pem: String,
    user: PublicUserId,
    /// With locked keys, for saving it again.
    pub(crate) identity: PrivateUserId,
    held: Mutex<Held>,
    pub(crate) sealed: Mutex<SealedCache>,
    pub(crate) reconciling: Mutex<()>,
    /// What documents of persons said after each of their changes.
    pub(crate) person_states: Mutex<HashMap<String, crate::person::Known>>,
    pub(crate) verdicts: crate::guard::Verdicts,
    pub(crate) changing_readers: Mutex<()>,
    pub(crate) who: Identity,
    keys: Mutex<KeyBag>,
    /// None keeps everything in memory.
    /// For caches.
    pub(crate) dir: Option<PathBuf>,
    pub(crate) places: Box<dyn Stores>,
    pub(crate) stores: Mutex<HashMap<(String, Kind), SharedStore>>,
    /// Who listens to databases that were deleted here, for the case that they come back.
    left: Mutex<HashMap<(String, Kind), Vec<crate::watch::Watcher>>>,
    /// Everything of it was deleted from this device.
    gone: AtomicBool,
    /// Without whitespace: the user's key and those of administrators who wrote here.
    signers: Mutex<HashSet<String>>,
    /// With what it was read from.
    directory: Mutex<Option<(Positions, Arc<Directory>)>>,
    directory_docs: Mutex<Docs>,
    pub(crate) summaries: crate::summary::Summaries,
    pub(crate) timelines: crate::timeline::Timelines,
    pub(crate) texts: crate::fulltext::Indexes,
    pub(crate) doc_caches: crate::cache::DocCaches,
    pub(crate) doc_cache_config: Mutex<crate::cache::DocCacheConfig>,
    pub(crate) cache_store: Mutex<Option<Arc<dyn crate::cache::CacheStore>>>,
    pub(crate) activities: Arc<crate::activity::Activities>,
    pub(crate) collation: Mutex<crate::collate::Collation>,
    pub(crate) views: Mutex<Option<crate::view::Views>>,
    /// In place of one that cannot be read.
    listed: Option<Arc<Directory>>,
}

/// Each database has two stores.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Docs,
    Attachments,
}
impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Docs => "docs",
            Kind::Attachments => "attachments",
        }
    }
    pub fn named(name: &str) -> Option<Self> {
        [Kind::Docs, Kind::Attachments].into_iter().find(|k| k.name() == name)
    }
}

/// The administrator has taken this device out of the tenant.
#[derive(Clone, Debug, PartialEq)]
pub struct DeviceAccessRevoked {
    pub username: String,
    /// They also want [`Tenant::wipe`].
    pub wipe_requested: bool,
}
const REVOKED: &str = "Device access revoked: the tenant admin revoked this device's access for";
impl std::fmt::Display for DeviceAccessRevoked {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let more = if self.wipe_requested { " and requested that its local tenant data be deleted" } else { "" };
        write!(f, "{REVOKED} \"{}\"{more}.", self.username)
    }
}
impl std::error::Error for DeviceAccessRevoked {}
impl DeviceAccessRevoked {
    /// The same where only the text of an error is left.
    pub fn is_in(text: &str) -> bool {
        text.contains(REVOKED)
    }
}

impl Tenant {
    /// `user` works in the tenant and must not be its administrator: that key is
    /// only for changes to the directory.
    pub fn open(
        id: &str,
        root_admin_pem: &str,
        user: &PrivateUserId,
        password: &str,
        keys: KeyBag,
        at: impl Into<Location>,
    ) -> Result<Self> {
        ensure!(keys.get(id, PUBLIC_INFOS_KEY).is_some(), "Missing required directory access key {PUBLIC_INFOS_KEY} of tenant {id}");
        Self::new(id, root_admin_pem, user, password, keys, at.into(), None)
    }
    /// For a server that cannot read the directory. Exactly these signing keys, and the
    /// administrator's, are trusted.
    pub fn open_listed(
        id: &str,
        root_admin_pem: &str,
        user: &PrivateUserId,
        password: &str,
        keys: KeyBag,
        at: impl Into<Location>,
        trusted: Vec<String>,
    ) -> Result<Self> {
        Self::new(id, root_admin_pem, user, password, keys, at.into(), Some(Arc::new(Directory::of_keys(root_admin_pem, &trusted))))
    }
    fn new(
        id: &str,
        root_admin_pem: &str,
        user: &PrivateUserId,
        password: &str,
        keys: KeyBag,
        at: Location,
        listed: Option<Arc<Directory>>,
    ) -> Result<Self> {
        ensure!(
            norm(root_admin_pem) != norm(&user.user_signing_key_pair.public_key),
            "Invalid openTenant configuration: currentUser must not be the administration identity"
        );
        let open = |pair: &Option<KeyPair>, purpose| {
            let half = |p: &KeyPair| Half { public_key: p.public_key.clone(), private: unlock_key(&p.private_key, password, purpose).ok() };
            pair.as_ref().map(half)
        };
        let held = Held {
            user_key: open(&user.user_key_pair, USER_KEY),
            self_grant: open(&user.device_self_grant_key_pair, SELF_GRANT),
            ..Default::default()
        };
        Self::unlocked(id, root_admin_pem, user, user.unlock(password)?, held, keys, at, listed)
    }
    /// For an app that keeps the keys itself, unlocked. `user` has only the public ones.
    pub(crate) fn open_with(
        id: &str,
        root_admin_pem: &str,
        user: &PrivateUserId,
        who: Identity,
        held: Held,
        keys: KeyBag,
        at: Location,
    ) -> Result<Self> {
        ensure!(keys.get(id, PUBLIC_INFOS_KEY).is_some(), "Missing required directory access key {PUBLIC_INFOS_KEY} of tenant {id}");
        ensure!(norm(root_admin_pem) != norm(&who.signing_public_pem), "the user must not be the administration identity");
        Self::unlocked(id, root_admin_pem, user, who, held, keys, at, None)
    }
    #[allow(clippy::too_many_arguments)]
    fn unlocked(
        id: &str,
        root_admin_pem: &str,
        user: &PrivateUserId,
        who: Identity,
        held: Held,
        keys: KeyBag,
        at: Location,
        listed: Option<Arc<Directory>>,
    ) -> Result<Self> {
        let places = at.stores(|| who.store_key(id))?;
        Ok(Self {
            places,
            id: id.into(),
            root_admin_pem: root_admin_pem.into(),
            user: user.to_public(),
            who,
            identity: user.clone(),
            held: Mutex::new(held),
            sealed: Mutex::default(),
            reconciling: Mutex::default(),
            person_states: Mutex::default(),
            verdicts: Default::default(),
            changing_readers: Mutex::default(),
            keys: Mutex::new(keys),
            dir: at.dir,
            stores: Mutex::default(),
            left: Mutex::default(),
            gone: AtomicBool::default(),
            signers: Mutex::new([norm(&user.user_signing_key_pair.public_key)].into()),
            directory: Mutex::default(),
            directory_docs: Mutex::default(),
            summaries: Mutex::default(),
            timelines: Mutex::default(),
            texts: Mutex::default(),
            doc_caches: std::sync::Mutex::default(),
            doc_cache_config: Mutex::default(),
            cache_store: Mutex::default(),
            activities: Default::default(),
            collation: Mutex::default(),
            views: Mutex::default(),
            listed,
        })
    }

    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn root_admin(&self) -> &str {
        &self.root_admin_pem
    }
    pub fn user(&self) -> &PublicUserId {
        &self.user
    }
    /// The bag, for adding and removing keys. Holds a lock.
    #[track_caller]
    pub fn keys(&self) -> MutexGuard<'_, KeyBag> {
        self.keys.lock().unwrap()
    }
    #[track_caller]
    pub(crate) fn held(&self) -> MutexGuard<'_, Held> {
        self.held.lock().unwrap()
    }
    /// Keeps the entries elsewhere. Before any database is opened.
    pub fn with_stores(self, places: Box<dyn Stores>) -> Self {
        Self { places, ..self }
    }
    /// The store if there is one already, without making its files.
    fn existing_store(&self, db_id: &str) -> Result<Option<SharedStore>> {
        let open = self.stores.lock().unwrap().get(&(db_id.to_string(), Kind::Docs)).cloned();
        let on_disk = self.places.has(db_id, Kind::Docs);
        match open {
            None if on_disk => self.store(db_id, Kind::Docs).map(Some),
            open => Ok(open),
        }
    }
    /// Without the keys of sealed documents; see `Db::ring`.
    pub(crate) fn ring(&self) -> KeyRing {
        self.keys().ring(&self.id)
    }

    pub fn encrypt(&self, plain: &[u8], key_id: &str) -> Result<Vec<u8>> {
        self.ring().encrypt(key_id, plain)
    }
    pub fn decrypt(&self, data: &[u8], key_id: &str) -> Result<Vec<u8>> {
        self.ring().decrypt(key_id, data)
    }
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.who.sign(message)
    }
    /// False also for a correct signature of someone the tenant does not trust now.
    pub fn verify(&self, message: &[u8], signature: &[u8], pem: &str) -> Result<bool> {
        Ok(self.is_trusted(pem)? && verify_ed25519(pem, message, signature)?)
    }
    /// The administrator or a device with a grant, as of now.
    pub fn is_trusted(&self, pem: &str) -> Result<bool> {
        let d = self.directory()?;
        Ok(d.is_admin_at(pem, HEAD) || d.is_granted_at(pem, HEAD))
    }

    /// The entries of a database, whether or not the user may open it. For servers;
    /// others use `open_db`.
    pub fn store(&self, db_id: &str, kind: Kind) -> Result<SharedStore> {
        validate::database_id(db_id)?;
        let mut stores = self.stores.lock().unwrap();
        let key = (db_id.to_string(), kind);
        if let Some(s) = stores.get(&key) {
            return Ok(s.clone());
        }
        ensure!(!self.is_gone(), GONE);
        let mut store = Store::new(self.places.open(db_id, kind)?)?;
        self.left.lock().unwrap().remove(&key).into_iter().flatten().for_each(|w| store.watch(w));
        let store = Arc::new(Mutex::new(store));
        stores.insert(key, store.clone());
        Ok(store)
    }
    /// All databases that are on this device. Not what drafts keep, which nobody else may get.
    pub fn db_ids(&self) -> Result<BTreeSet<String>> {
        let mut dbs = self.all_db_ids()?;
        dbs.retain(|id| validate::database_id(id).is_ok() && !crate::draft::is_of_draft(id));
        Ok(dbs)
    }
    fn all_db_ids(&self) -> Result<BTreeSet<String>> {
        let mut dbs: BTreeSet<String> = self.stores.lock().unwrap().keys().map(|(db, _)| db.clone()).collect();
        dbs.extend(self.places.db_ids()?);
        Ok(dbs)
    }
    /// Deletes everything of the tenant on this device, also its keys. Save the key bag
    /// afterwards; it may have the keys of other tenants.
    pub fn wipe(&self) -> Result<()> {
        for db in self.all_db_ids()? {
            for kind in [Kind::Docs, Kind::Attachments] {
                self.store(&db, kind)?.lock().unwrap().clear()?;
            }
            self.wipe_caches(&db)?;
        }
        self.summaries.lock().unwrap().clear();
        self.texts.lock().unwrap().clear();
        self.timelines.lock().unwrap().clear();
        self.activities.keys().iter().try_for_each(|k| self.activities.clear(k))?;
        self.wipe_views()?;
        *self.directory.lock().unwrap() = None;
        *self.sealed.lock().unwrap() = Default::default();
        self.verdicts.lock().unwrap().clear();
        self.keys().delete_tenant(&self.id);
        Ok(())
    }
    /// What was made from the documents of a database.
    fn wipe_caches(&self, db: &str) -> Result<()> {
        self.forget_all_past(db)?;
        self.wipe_docs(db)?;
        self.wipe_summaries(db)?;
        self.wipe_texts(db)?;
        self.wipe_timelines(db)?;
        self.activities.clear(&format!("{}/{db}", self.id))?;
        self.dir.as_ref().map_or(Ok(()), |dir| crate::sqlite::delete(&dir.join(db).join(crate::activity::FILE)))
    }
    /// Deletes a database from this device, with what drafts changed in it. Others keep theirs, and
    /// it can be fetched again. Nothing can be written with what is still open of it.
    pub fn delete_db(&self, db_id: &str) -> Result<()> {
        validate::database_id(db_id)?;
        ensure!(db_id != DIRECTORY_DB && db_id != USER_DIRECTORY_DB, "the tenant does not work without its {db_id}");
        for d in self.drafts()? {
            if let Some(draft) = self.draft(&d.id)? {
                draft.forget_db(db_id)?;
            }
        }
        for kind in [Kind::Docs, Kind::Attachments] {
            let store = self.store(db_id, kind)?;
            let mut store = store.lock().unwrap();
            store.closed = Some("the database was deleted from this device");
            store.clear()?;
            self.left.lock().unwrap().insert((db_id.into(), kind), store.take_watchers());
        }
        self.wipe_caches(db_id)?;
        // Views may have rows of it.
        self.wipe_views()?;
        self.remove_stores(db_id)
    }
    /// The files of a database that nobody needs any more.
    pub(crate) fn remove_stores(&self, id: &str) -> Result<()> {
        // Until they are away, nobody opens it again.
        let mut stores = self.stores.lock().unwrap();
        self.close_in(&mut stores, id);
        // Windows keeps files that somebody has open. They are empty.
        let _ = self.places.remove(id);
        if let Some(dir) = &self.dir {
            let _ = crate::disk::delete_dir(&dir.join(id));
        }
        Ok(())
    }
    /// `wipe`, and nothing can be opened any more.
    pub(crate) fn wipe_for_good(&self) -> Result<()> {
        let all = self.all_db_ids()?;
        self.wipe()?;
        self.gone.store(true, Ordering::Relaxed);
        all.iter().try_for_each(|db| self.remove_stores(db))
    }
    pub(crate) fn is_gone(&self) -> bool {
        self.gone.load(Ordering::Relaxed)
    }
    /// Wipes the tenant if an administrator asked this device to. False: nobody did.
    pub fn wipe_if_requested(&self) -> Result<bool> {
        let asked = self.wipe_doc(&self.who.signing_public_pem)?.is_some();
        if asked {
            self.wipe()?;
        }
        Ok(asked)
    }
    /// The same database for the same id, as long as the tenant is open. Fails for
    /// one the tenant's rules keep the user out of.
    pub fn open_db(&self, db_id: &str) -> Result<Db<'_>> {
        validate::database_id(db_id)?;
        if db_id == JOIN_REQUESTS_DB && self.directory()?.is_join_server(&self.who.signing_public_pem) {
            return Ok(self.db(db_id, self.store(db_id, Kind::Docs)?, false));
        }
        if let Some(why) = self.data_access(&self.who.signing_public_pem, db_id)?.refusal(db_id) {
            return Err(crate::transfer::AccessDenied(why).into());
        }
        if let Some(why) = self.denies_me(db_id)? {
            return Err(why);
        }
        if db_id == USER_DIRECTORY_DB {
            self.held().opened = true;
        }
        Ok(self.db(db_id, self.store(db_id, Kind::Docs)?, false))
    }
    /// The own device needs a grant or a certificate. One that was revoked is told so.
    fn denies_me(&self, db_id: &str) -> Result<Option<anyhow::Error>> {
        let me = &self.who.signing_public_pem;
        if db_id == DIRECTORY_DB || db_id == USER_DIRECTORY_DB || self.is_trusted(me)? {
            return Ok(None);
        }
        let name = &self.user.username;
        let keys = self.device_keys(name)?;
        let has = |list: &[String]| list.iter().any(|k| norm(k) == norm(me));
        let wipe_requested = has(&keys.wipe);
        Ok(Some(if wipe_requested || has(&keys.revoked) {
            DeviceAccessRevoked { username: name.clone(), wipe_requested }.into()
        } else {
            anyhow!("User \"{name}\" does not have tenant access yet; the tenant admin must grant access first.")
        }))
    }
    pub(crate) fn db(&self, db_id: &str, store: SharedStore, ephemeral: bool) -> Db<'_> {
        Db {
            tenant: self,
            id: db_id.into(),
            store,
            until: None,
            chunk: crate::files::CHUNK_BYTES,
            snapshots: Default::default(),
            message: None,
            draft: None,
            ephemeral,
            keep_past: false,
            unchecked: false,
        }
    }
    /// A database that is never written to disk, apart from the one of the same id, for
    /// what must not stay on this device. The same one until `close_ephemeral_db`.
    pub fn open_ephemeral_db(&self, db_id: &str) -> Result<Db<'_>> {
        ensure!(db_id != DIRECTORY_DB, "ephemeral opens are not available for the directory");
        // Opened without the live one, which would create its files.
        validate::database_id(db_id)?;
        if let Some(why) = self.data_access(&self.who.signing_public_pem, db_id)?.refusal(db_id) {
            bail!(why);
        }
        Ok(self.db(db_id, self.ephemeral_store(db_id, Kind::Docs)?, true))
    }
    pub(crate) fn ephemeral_store(&self, db_id: &str, kind: Kind) -> Result<SharedStore> {
        // No database id has a colon.
        let key = (format!("{db_id}::ephemeral"), kind);
        let mut stores = self.stores.lock().unwrap();
        if let Some(s) = stores.get(&key) {
            return Ok(s.clone());
        }
        let store = Arc::new(Mutex::new(Store::in_memory()?));
        stores.insert(key, store.clone());
        Ok(store)
    }
    /// Lets go of a database's files; it can be opened again. Nothing can be written with
    /// what is still open of it. Returns whether it was open.
    pub fn close_db(&self, db_id: &str) -> Result<bool> {
        validate::database_id(db_id)?;
        ensure!(db_id != DIRECTORY_DB, "the directory stays open as long as the tenant");
        ensure!(self.places.are_durable(), "database {db_id:?} exists only in memory: closing would delete it");
        Ok(self.close(db_id))
    }
    /// Deletes what is in it. Returns whether it was open.
    pub fn close_ephemeral_db(&self, db_id: &str) -> bool {
        self.close(&format!("{db_id}::ephemeral"))
    }
    fn close(&self, key: &str) -> bool {
        self.close_in(&mut self.stores.lock().unwrap(), key)
    }
    fn close_in(&self, stores: &mut HashMap<(String, Kind), SharedStore>, key: &str) -> bool {
        self.doc_caches.lock().unwrap().remove(&key.strip_suffix("::ephemeral").map_or(key.to_string(), |id| format!("ephemeral:{id}")));
        self.activities.close(&format!("{}/{}", self.id, key.replace("::", "/")));
        let mut open = false;
        for kind in [Kind::Docs, Kind::Attachments] {
            if let Some(s) = stores.remove(&(key.to_string(), kind)) {
                self.summaries.lock().unwrap().retain(|_, summary| !summary.is_of(&s));
                self.texts.lock().unwrap().retain(|_, text| !text.is_of(&s));
                self.timelines.lock().unwrap().retain(|_, t| !t.is_of(&s));
                s.lock().unwrap().closed.get_or_insert("the database was closed");
                open = true;
            }
        }
        open
    }
    /// Read-only view of what authors had written before `at`.
    pub fn open_db_at(&self, db_id: &str, at: i64) -> Result<Db<'_>> {
        self.open_db_by(db_id, at, TimeBasis::Author)
    }
    /// The same with the clock of your choice.
    pub fn open_db_by(&self, db_id: &str, before: i64, basis: TimeBasis) -> Result<Db<'_>> {
        Ok(self.open_db(db_id)?.past(Until { before, basis }))
    }
    /// The same, and `save_caches` keeps its summary, for a time that is opened again and
    /// again. `forget_past` deletes it.
    pub fn open_db_at_kept(&self, db_id: &str, at: i64) -> Result<Db<'_>> {
        self.open_db_at(db_id, at)?.kept()
    }

    /// Changes whenever this device may have other keys of its person.
    pub(crate) fn key_state(&self) -> Result<String> {
        self.directory()?;
        let at = self.directory.lock().unwrap().as_ref().map(|(at, _)| *at);
        let held = self.held();
        let own = held.user_key.as_ref().map(|k| (&k.public_key, k.private.is_some()));
        Ok(format!("{at:?} {own:?} {} {}", held.fetched, held.opened))
    }

    /// Who is trusted, up to the last stored directory entry.
    /// What this administrator writes here counts here before a server has received it.
    pub(crate) fn note_signer(&self, pem: &str) {
        if self.signers.lock().unwrap().insert(norm(pem)) {
            *self.directory.lock().unwrap() = None;
        }
    }
    pub fn directory(&self) -> Result<Arc<Directory>> {
        if let Some(d) = &self.listed {
            return Ok(d.clone());
        }
        let store = self.store(DIRECTORY_DB, Kind::Docs)?;
        let personal = self.existing_store(USER_DIRECTORY_DB)?;
        let store = store.lock().unwrap();
        let personal = personal.as_ref().map(|p| p.lock().unwrap());
        let mut cached = self.directory.lock().unwrap();
        let place = |s: &Store| (s.max_order(), s.removals());
        let at = [place(&store), personal.as_ref().map_or((-1, 0), |p| place(p))];
        match &*cached {
            Some((seen, d)) if *seen == at => Ok(d.clone()),
            _ => {
                let (keys, own) = (self.ring(), self.signers.lock().unwrap().clone());
                let mut docs = self.directory_docs.lock().unwrap();
                let mut d = Directory::load_for(&store, personal.as_deref(), &keys, &self.root_admin_pem, own, &mut docs)?;
                if let Some(p) = &personal {
                    d.guests = Guests::load(self, &d, p, &keys)?;
                }
                let d = Arc::new(d);
                *cached = Some((at, d.clone()));
                Ok(d)
            }
        }
    }
}
