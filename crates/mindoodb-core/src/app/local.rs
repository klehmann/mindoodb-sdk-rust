//! What is on this device: which databases, and deleting them here.
use super::{Account, App, SyncRun, ACCOUNT, KEYS, NEXT_KEYS, REQUEST, STORAGE};
use crate::rights::{JOIN_REQUESTS_DB, USER_DIRECTORY_DB};
use crate::store::{Cursor, ScanFilter};
use crate::sync::HttpClient;
use crate::tenant::Kind;
use crate::transfer::{place_key, Places};
use crate::trust::DIRECTORY_DB;
use anyhow::{ensure, Result};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::atomic::Ordering;

/// Databases that were deleted here, in the directory's store: a `sync` does not bring them back.
const DELETED: &str = "deleted:";
const PAGE: usize = 1000;

/// A database of which there is something on this device.
#[derive(Clone, Debug, PartialEq)]
pub struct LocalDatabase {
    pub name: String,
    /// So many changes of documents and files are not on the server, also those in drafts.
    pub unsent: usize,
}
/// Deleting would lose something for good.
#[derive(Debug)]
pub struct OnlyHere(pub String);
impl std::fmt::Display for OnlyHere {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for OnlyHere {}

/// What `sync` fails with after an administrator asked this device to delete the tenant, and it did.
#[derive(Debug)]
pub struct Wiped;
impl std::fmt::Display for Wiped {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("an administrator had the tenant deleted from this device")
    }
}
impl std::error::Error for Wiped {}

fn is_base(db: &str) -> bool {
    db == DIRECTORY_DB || db == USER_DIRECTORY_DB
}

impl App {
    /// The databases of the tenant that this device has something of, by name. There may be more on the server.
    pub fn databases(&self) -> Result<Vec<LocalDatabase>> {
        let mut out = vec![];
        for name in self.names()? {
            let unsent = self.unsent(&name)?;
            // One that was only looked at is empty.
            if unsent > 0 || !self.is_empty(&name)? {
                out.push(LocalDatabase { name, unsent });
            }
        }
        Ok(out)
    }
    fn names(&self) -> Result<BTreeSet<String>> {
        let mut all = self.tenant.db_ids()?;
        all.extend(self.tenant.drafts()?.into_iter().flat_map(|d| d.databases));
        all.retain(|db| !is_base(db) && db != JOIN_REQUESTS_DB);
        Ok(all)
    }
    fn is_empty(&self, db: &str) -> Result<bool> {
        let empty = |kind| Ok::<_, anyhow::Error>(self.tenant.store(db, kind)?.lock().unwrap().max_order() == 0);
        Ok(empty(Kind::Docs)? && empty(Kind::Attachments)?)
    }
    fn unsent(&self, db: &str) -> Result<usize> {
        let mut n = 0;
        for kind in [Kind::Docs, Kind::Attachments] {
            let store = self.tenant.store(db, kind)?;
            let mut at: Option<Cursor> = None;
            if let Some(url) = self.server() {
                let server = HttpClient::connect(&url, self.tenant.id(), db, &self.tenant.who).of(kind);
                at = store.place(&place_key(&*store, &server)?)?.and_then(|p| p.cursor);
            }
            loop {
                let page = store.lock().unwrap().scan_filtered(at.as_ref(), PAGE, &ScanFilter::default())?;
                // One with a receipt was on the server.
                n += page.entries.iter().filter(|m| m.received_at.is_none()).count();
                if !page.more {
                    break;
                }
                at = page.next;
            }
        }
        for d in self.tenant.drafts()? {
            n += self.tenant.draft(&d.id)?.map_or(Ok(0), |draft| draft.count(db))?;
        }
        Ok(n)
    }
    /// Deletes a database from this device, with its files and what drafts have of it. It stays on the
    /// server and with others, and comes back when `sync` gets its name. Fails with
    /// [`OnlyHere`] if there are changes that are not on the server, unless `unsent_too`.
    pub fn delete_database(&self, db: &str, unsent_too: bool) -> Result<()> {
        ensure!(!is_base(db) && db != JOIN_REQUESTS_DB, "the tenant does not work without the database \"{db}\"");
        // A name that is wrong does not make one.
        ensure!(self.names()?.contains(db), "there is no database \"{db}\" on this device");
        let _one = self.without_sync();
        let unsent = if unsent_too { 0 } else { self.unsent(db)? };
        ensure!(unsent == 0, OnlyHere(format!("database \"{db}\" has {unsent} changes that are not on the server")));
        self.directory_mark(db, true)?;
        self.tenant.delete_db(db)
    }
    /// Deletes everything of the tenant from this device, also the person's keys. Nothing works with this
    /// `App` afterwards. The server and others keep what they have. Fails with [`OnlyHere`] if there are
    /// changes that are not on the server or if this device administers the tenant, unless `anyway`.
    pub fn delete_tenant(&self, anyway: bool) -> Result<()> {
        #[cfg(not(target_family = "wasm"))]
        self.stop_direct();
        let _one = self.without_sync();
        if !anyway {
            ensure!(self.admin.is_none(), OnlyHere("only this device has the administrator's keys of the tenant".into()));
            for db in self.names()?.iter().map(String::as_str).chain([USER_DIRECTORY_DB]) {
                let unsent = self.unsent(db)?;
                ensure!(unsent == 0, OnlyHere(format!("database \"{db}\" has {unsent} changes that are not on the server")));
            }
        }
        self.delete_all()
    }
    /// Does what an administrator ordered for this device, also with changes that nobody else has.
    pub(super) fn wipe_if_requested(&self) -> Result<()> {
        if self.tenant.is_gone() || self.tenant.wipe_doc(&self.tenant.who.signing_public_pem)?.is_none() {
            return Ok(());
        }
        #[cfg(not(target_family = "wasm"))]
        self.stop_direct();
        self.delete_all()?;
        Err(Wiped.into())
    }
    /// Deletes what a tenant left in a directory, without its keys or a password. Nobody may have it open.
    pub fn delete_at(dir: &Path) -> Result<()> {
        Self::delete_keys(dir)?;
        crate::disk::delete_dir(&dir.join("data"))?;
        crate::disk::delete(&dir.join(STORAGE))
    }
    /// First: without them there is no tenant, also if this is interrupted.
    fn delete_keys(dir: &Path) -> Result<()> {
        [ACCOUNT, KEYS, NEXT_KEYS, REQUEST].iter().try_for_each(|f| crate::disk::delete(&dir.join(f)))
    }
    fn delete_all(&self) -> Result<()> {
        let account = self.account.lock().unwrap();
        Self::delete_keys(&self.dir)?;
        drop::<crate::lock::MutexGuard<Account>>(account);
        self.tenant.wipe_for_good()?;
        // An app may have files of its own beside it.
        let _ = crate::disk::delete_dir(&self.dir.join("data"));
        crate::disk::delete(&self.dir.join(STORAGE))
    }
    /// Ends the one that is running, and no other one starts.
    #[track_caller]
    fn without_sync(&self) -> crate::lock::MutexGuard<'_, ()> {
        loop {
            self.stop.store(true, Ordering::Relaxed);
            if let Ok(one) = self.syncing.try_lock() {
                return one;
            }
            #[cfg(not(target_family = "wasm"))]
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
    fn directory_mark(&self, db: &str, deleted: bool) -> Result<()> {
        let (store, key) = (self.tenant.store(DIRECTORY_DB, Kind::Docs)?, format!("{DELETED}{db}"));
        let mut store = store.lock().unwrap();
        match (store.meta(&key)?.is_some(), deleted) {
            (false, true) => store.set_meta(&key, "true"),
            (true, false) => store.delete_meta(&key),
            _ => Ok(()),
        }
    }
    /// Whether a `sync` leaves it out: it was deleted here, and nobody named it or wrote to it since then.
    pub(super) fn stays_deleted(&self, db: &str, run: &SyncRun) -> Result<bool> {
        let store = self.tenant.store(DIRECTORY_DB, Kind::Docs)?;
        if is_base(db) || store.lock().unwrap().meta(&format!("{DELETED}{db}"))?.is_none() {
            return Ok(false);
        }
        if !run.asked.iter().any(|a| a == db) && self.is_empty(db)? {
            return Ok(true);
        }
        self.directory_mark(db, false)?;
        Ok(false)
    }
}
