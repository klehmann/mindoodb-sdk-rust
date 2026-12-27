use super::{Backend, Cursor, MemoryBackend, ScanFilter, SqliteBackend};
use crate::disk;
use crate::sqlite::Key;
use crate::tenant::Kind;
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

/// Where a tenant has its stores. The counterpart of `ContentAddressedStoreFactory` in
/// TypeScript. Someone who writes a [`Backend`] gives one of these to
/// [`Tenant::with_stores`](crate::Tenant::with_stores).
pub trait Stores: Send + Sync {
    /// Opens the store or makes it. Called once for each as long as it stays open.
    fn open(&self, db_id: &str, kind: Kind) -> Result<Box<dyn Backend>>;
    /// Whether it was made already.
    fn has(&self, db_id: &str, kind: Kind) -> bool;
    /// The databases with at least one store.
    fn db_ids(&self) -> Result<BTreeSet<String>>;
    /// Deletes both stores of a database, which are closed.
    fn remove(&self, db_id: &str) -> Result<()>;
    /// Whether anything is left after closing a store.
    fn are_durable(&self) -> bool;
}

/// A directory for each database, as on a server: `<db>/docs` and `<db>/attachments`.
struct Dirs(PathBuf);
impl Dirs {
    fn of(&self, db_id: &str, kind: Kind) -> PathBuf {
        self.0.join(db_id).join(kind.name())
    }
    fn has(&self, db_id: &str, kind: Kind) -> bool {
        disk::has_dir(&self.of(db_id, kind))
    }
    fn db_ids(&self) -> Result<BTreeSet<String>> {
        let has_one = |n: &String| [Kind::Docs, Kind::Attachments].iter().any(|k| self.has(n, *k));
        Ok(disk::names(&self.0)?.into_iter().filter(has_one).collect())
    }
    fn remove(&self, db_id: &str) -> Result<()> {
        [Kind::Docs, Kind::Attachments].iter().try_for_each(|kind| disk::delete_dir(&self.of(db_id, *kind)))
    }
}

/// How the entries of a tenant are on this device. Payloads are encrypted in any case.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Storage {
    /// SQLite files that need the user's keys, [`SqliteStores::encrypted`].
    #[default]
    Encrypted,
    /// SQLite files that TypeScript can use too, [`SqliteStores::plain`].
    Plain,
    /// Single files that TypeScript can use too, [`FileStores`].
    Files,
}
/// The directory of a tenant. Nothing is kept without one.
#[derive(Clone, Debug, Default)]
pub struct Location {
    pub dir: Option<PathBuf>,
    pub storage: Storage,
}
impl From<Option<PathBuf>> for Location {
    fn from(dir: Option<PathBuf>) -> Self {
        Self { dir, storage: Storage::default() }
    }
}
impl Location {
    pub(crate) fn stores(&self, key: impl FnOnce() -> Key) -> Result<Box<dyn Stores>> {
        let Some(dir) = &self.dir else { return Ok(Box::new(MemoryStores)) };
        Ok(match self.storage {
            Storage::Encrypted => Box::new(SqliteStores::encrypted(dir, key())),
            Storage::Plain => Box::new(SqliteStores::plain(dir)),
            #[cfg(not(target_family = "wasm"))]
            Storage::Files => Box::new(FileStores::new(dir)),
            #[cfg(target_family = "wasm")]
            Storage::Files => anyhow::bail!("there are no single files in a browser"),
        })
    }
}

/// Some databases are kept in another way than the rest.
pub struct MixedStores {
    pub usual: Box<dyn Stores>,
    pub others: BTreeMap<String, Box<dyn Stores>>,
}
impl MixedStores {
    fn of(&self, db_id: &str) -> &dyn Stores {
        &**self.others.get(db_id).unwrap_or(&self.usual)
    }
}
impl Stores for MixedStores {
    fn open(&self, db_id: &str, kind: Kind) -> Result<Box<dyn Backend>> {
        self.of(db_id).open(db_id, kind)
    }
    fn has(&self, db_id: &str, kind: Kind) -> bool {
        self.of(db_id).has(db_id, kind)
    }
    fn db_ids(&self) -> Result<BTreeSet<String>> {
        let mut all = self.usual.db_ids()?;
        all.retain(|id| !self.others.contains_key(id));
        for (id, stores) in &self.others {
            all.extend(stores.db_ids()?.contains(id).then(|| id.clone()));
        }
        Ok(all)
    }
    fn remove(&self, db_id: &str) -> Result<()> {
        self.of(db_id).remove(db_id)
    }
    fn are_durable(&self) -> bool {
        self.usual.are_durable() && self.others.values().all(|s| s.are_durable())
    }
}

/// An SQLite file for each store.
pub struct SqliteStores {
    dirs: Dirs,
    key: Option<Key>,
}
impl SqliteStores {
    /// Payloads are encrypted in any case, but others can read which entries there are, of
    /// whom and from when. The Node server can use the same directory.
    pub fn plain(dir: impl Into<PathBuf>) -> Self {
        Self { dirs: Dirs(dir.into()), key: None }
    }
    /// Everything is encrypted. Large payloads are files of their own, named by their hash.
    pub fn encrypted(dir: impl Into<PathBuf>, key: Key) -> Self {
        Self { dirs: Dirs(dir.into()), key: Some(key) }
    }
}
impl Stores for SqliteStores {
    fn open(&self, db_id: &str, kind: Kind) -> Result<Box<dyn Backend>> {
        let dir = self.dirs.of(db_id, kind);
        #[cfg(not(target_family = "wasm"))]
        if self.key.is_none() {
            return super::single_files::open(&dir);
        }
        Ok(Box::new(SqliteBackend::open_dir(dir, self.key.as_ref())?))
    }
    fn has(&self, db_id: &str, kind: Kind) -> bool {
        self.dirs.has(db_id, kind)
    }
    fn db_ids(&self) -> Result<BTreeSet<String>> {
        self.dirs.db_ids()
    }
    fn remove(&self, db_id: &str) -> Result<()> {
        self.dirs.remove(db_id)
    }
    fn are_durable(&self) -> bool {
        true
    }
}

/// A file for each entry and each payload, see [`FileBackend`](super::FileBackend). As readable for others
/// as [`SqliteStores::plain`], and slower. A store that is in SQLite already stays there, like in TypeScript.
#[cfg(not(target_family = "wasm"))]
pub struct FileStores(Dirs);
#[cfg(not(target_family = "wasm"))]
impl FileStores {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self(Dirs(dir.into()))
    }
}
#[cfg(not(target_family = "wasm"))]
impl Stores for FileStores {
    fn open(&self, db_id: &str, kind: Kind) -> Result<Box<dyn Backend>> {
        let dir = self.0.of(db_id, kind);
        if super::single_files::is_sqlite(&dir) {
            return Ok(Box::new(SqliteBackend::open_dir(dir, None)?));
        }
        Ok(Box::new(super::FileBackend::open(dir)?))
    }
    fn has(&self, db_id: &str, kind: Kind) -> bool {
        self.0.has(db_id, kind)
    }
    fn db_ids(&self) -> Result<BTreeSet<String>> {
        self.0.db_ids()
    }
    fn remove(&self, db_id: &str) -> Result<()> {
        self.0.remove(db_id)
    }
    fn are_durable(&self) -> bool {
        true
    }
}

/// Nothing is left when the tenant is closed.
pub struct MemoryStores;
impl Stores for MemoryStores {
    fn open(&self, _: &str, _: Kind) -> Result<Box<dyn Backend>> {
        Ok(Box::new(MemoryBackend::default()))
    }
    fn has(&self, _: &str, _: Kind) -> bool {
        false
    }
    fn db_ids(&self) -> Result<BTreeSet<String>> {
        Ok(BTreeSet::new())
    }
    fn remove(&self, _: &str) -> Result<()> {
        Ok(())
    }
    fn are_durable(&self) -> bool {
        false
    }
}

/// Moves to other stores without anybody noticing: whichever is opened for the first time gets
/// the entries of the old one, which stays as it is (reference: `StoreMigration.ts`).
pub struct MovedStores {
    pub to: Box<dyn Stores>,
    pub from: Box<dyn Stores>,
}
/// The place in the old store up to which entries were copied, until all are.
const COPIED: &str = "copiedUpTo";
const BATCH: usize = 200;
impl Stores for MovedStores {
    fn open(&self, db_id: &str, kind: Kind) -> Result<Box<dyn Backend>> {
        let mut new = self.to.open(db_id, kind)?;
        let interrupted: Option<Cursor> = new.meta(COPIED)?.map(|c| serde_json::from_str(&c)).transpose()?;
        if (new.last_order() > 0 && interrupted.is_none()) || !self.from.has(db_id, kind) {
            return Ok(new);
        }
        let (old, mut at) = (self.from.open(db_id, kind)?, interrupted);
        loop {
            let page = old.scan(at.as_ref(), BATCH, &ScanFilter::default())?;
            let entries = page.entries.iter().filter_map(|m| old.get(&m.id).transpose()).collect::<Result<Vec<_>>>()?;
            ensure!(entries.len() == page.entries.len(), "the old store of {db_id} lacks payloads");
            // Before the entries: what is copied twice is only added once.
            if at.is_none() {
                new.set_meta(COPIED, &serde_json::to_string(&Cursor { receipt_order: 0, id: String::new() })?)?;
            }
            new.put(&entries.iter().collect::<Vec<_>>())?;
            at = page.next;
            if !page.more {
                new.delete_meta(COPIED)?;
                return Ok(new);
            }
            new.set_meta(COPIED, &serde_json::to_string(&at)?)?;
        }
    }
    fn has(&self, db_id: &str, kind: Kind) -> bool {
        self.to.has(db_id, kind) || self.from.has(db_id, kind)
    }
    fn db_ids(&self) -> Result<BTreeSet<String>> {
        Ok(&self.to.db_ids()? | &self.from.db_ids()?)
    }
    /// Also the old ones, or they would come back.
    fn remove(&self, db_id: &str) -> Result<()> {
        self.to.remove(db_id)?;
        self.from.remove(db_id)
    }
    fn are_durable(&self) -> bool {
        self.to.are_durable()
    }
}
