//! Tables that can be built again, together with a small state: in a file of their own, or
//! for as long as they are open.
use super::Loose;
use anyhow::Result;
use rusqlite::Connection;
use serde::{de::DeserializeOwned, Serialize};
use std::cell::Cell;
use std::path::Path;

/// Kept beside the tables and always written together with them.
pub(crate) trait State: Clone + Default + PartialEq + Serialize + DeserializeOwned {
    /// Raise it when the tables or the state change: older files are thrown away.
    const VERSION: u32;
    const SCHEMA: &'static str;
}
pub(crate) struct Kept<S> {
    pub db: Connection,
    pub state: S,
    _loose: Option<super::LooseFile>,
    /// None if it is gone when it is closed.
    file: Option<(super::CacheFile, super::Key)>,
    /// It had a file, which was deleted.
    pub left: bool,
    /// The file turned out to be broken.
    damaged: Cell<bool>,
}
impl<S: State> Kept<S> {
    /// Empty, for as long as it is open, see `Loose`.
    pub fn new(dir: Option<&Path>) -> Result<Self> {
        let k = Self::with(Loose::new(dir)?);
        k.create()?;
        Ok(k)
    }
    fn with(Loose { db, file }: Loose) -> Self {
        Self { db, state: S::default(), _loose: file, file: None, left: false, damaged: Cell::new(false) }
    }
    /// Of a file, which is made if there is none or if it is no good. A copy if someone else
    /// has it open.
    pub fn open(path: &Path, key: &super::Key) -> Result<Self> {
        super::CacheFile::open_or_new(path, || {
            let Some((file, db)) = super::CacheFile::open(path, key)? else {
                let mut k = Self::with(super::CacheFile::copy(path, key)?);
                k.load()?;
                return Ok(k);
            };
            let mut k = Self { file: Some((file, key.clone())), ..Self::with(Loose { db, file: None }) };
            if k.db.prepare("SELECT 1 FROM sqlite_master")?.exists([])? {
                k.load()?;
            } else {
                k.write(|k| k.create())?;
            }
            Ok(k)
        })
    }
    fn create(&self) -> Result<()> {
        self.db.execute_batch(S::SCHEMA)?;
        self.db.execute_batch("CREATE TABLE state (version INTEGER NOT NULL, json TEXT NOT NULL)")?;
        self.keep()
    }
    fn keep(&self) -> Result<()> {
        self.db.prepare_cached("DELETE FROM state")?.execute([])?;
        let json = serde_json::to_string(&self.state)?;
        self.db.prepare_cached("INSERT INTO state VALUES (?,?)")?.execute((S::VERSION, json))?;
        Ok(())
    }
    fn load(&mut self) -> Result<()> {
        let (version, json): (u32, String) = self.db.query_row("SELECT version, json FROM state", [], |r| Ok((r.get(0)?, r.get(1)?)))?;
        anyhow::ensure!(version == S::VERSION, "a file of another version");
        self.state = serde_json::from_str(&json)?;
        Ok(())
    }
    /// For everything that changes the tables or the state: all of it is kept, or nothing.
    pub fn write<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        self.db.prepare_cached("BEGIN")?.execute([])?;
        let before = self.state.clone();
        let done = f(self).and_then(|t| {
            if self.state != before {
                self.keep()?;
            }
            self.db.prepare_cached("COMMIT")?.execute([])?;
            Ok(t)
        });
        if done.is_err() {
            if !self.db.is_autocommit() {
                // The error before is the one that matters.
                let _ = self.db.execute_batch("ROLLBACK");
            }
            self.state = before;
        }
        self.noting(done)
    }
    /// For everything that only reads: remembers if the file is broken.
    pub fn noting<T>(&self, r: Result<T>) -> Result<T> {
        if r.as_ref().is_err_and(super::is_damaged) {
            self.damaged.set(true);
        }
        r
    }
    /// It has to be built again.
    pub fn is_damaged(&self) -> bool {
        self.damaged.get()
    }
    /// Puts the last changes where a loss of power cannot reach them, and leaves nothing of
    /// the older ones.
    pub fn settle(&self) -> Result<()> {
        if self.file.is_some() {
            return super::CacheFile::settle(&self.db);
        }
        Ok(())
    }
    /// Empty, and without its file from now on, which is deleted.
    pub fn leave_file(&mut self) -> Result<()> {
        if let Some((file, _)) = self.file.take() {
            // The connection has to be closed before.
            *self = Self { left: true, ..Self::new(None)? };
            return file.delete();
        }
        Ok(())
    }
    /// Empty, for one that is damaged. A file is made again.
    pub fn start_again(&mut self) -> Result<()> {
        if let Some((file, key)) = self.file.take() {
            *self = Self::new(None)?;
            let path = file.path.clone();
            file.delete()?;
            *self = Self::open(&path, &key)?;
            return Ok(());
        }
        *self = Self::new(None)?;
        Ok(())
    }
    /// With another state, for as long as it is open.
    pub fn copy(&mut self, state: S, dir: Option<&Path>) -> Result<Self> {
        Ok(Self { state, ..Self::with(Loose::copy(&mut self.db, dir)?) })
    }
}
