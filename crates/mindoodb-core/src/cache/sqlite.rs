use super::CacheStore;
use crate::disk;
use crate::lock::{Mutex, MutexGuard};
use anyhow::{ensure, Context, Result};
use rusqlite::{params, params_from_iter, Connection, OptionalExtension};
use std::collections::HashMap;
use std::path::Path;

const FORMAT: i32 = 1;
/// Values that are read at once.
const BATCH: usize = 200;

/// One file for all values.
pub struct SqliteCache(Mutex<Connection>, #[allow(dead_code)] Option<disk::Lock>);
impl SqliteCache {
    /// A file that cannot be used, or is of another version, is started anew.
    pub fn open(path: &Path) -> Result<Self> {
        // SQLite keeps several connections apart, but not in a browser.
        let lock = match cfg!(target_family = "wasm") {
            true => Some(disk::lock(path)?.context("somebody has it open")?),
            false => None,
        };
        ensure!(disk::has_room()? || disk::exists(path), "there is no room for {}", path.display());
        if let Ok(cache) = Self::new(Connection::open(path)?, None) {
            return Ok(Self(cache.0, lock));
        }
        delete(path)?;
        Self::new(Connection::open(path)?, lock)
    }
    pub fn in_memory() -> Result<Self> {
        Self::new(Connection::open_in_memory()?, None)
    }
    fn new(db: Connection, lock: Option<disk::Lock>) -> Result<Self> {
        db.busy_timeout(std::time::Duration::from_secs(5))?;
        // What was written last may be lost with the power, but not the file.
        db.execute_batch("PRAGMA auto_vacuum = INCREMENTAL; PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA secure_delete = ON; PRAGMA journal_size_limit = 4194304;")?;
        let format: i32 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if format != FORMAT {
            db.execute_batch(&format!("DROP TABLE IF EXISTS cache; PRAGMA user_version = {FORMAT};"))?;
        }
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS cache (kind TEXT NOT NULL, id TEXT NOT NULL, value BLOB NOT NULL, PRIMARY KEY (kind, id))",
        )?;
        Ok(Self(Mutex::new(db), lock))
    }
    #[track_caller]
    fn db(&self) -> MutexGuard<'_, Connection> {
        self.0.lock().unwrap()
    }
}
pub(super) fn delete(path: &Path) -> Result<()> {
    for end in ["", "-wal", "-shm"] {
        let mut file = path.as_os_str().to_owned();
        file.push(end);
        disk::delete(Path::new(&file))?;
    }
    Ok(())
}
impl CacheStore for SqliteCache {
    fn get(&self, kind: &str, id: &str) -> Result<Option<Vec<u8>>> {
        let db = self.db();
        let mut q = db.prepare_cached("SELECT value FROM cache WHERE kind = ? AND id = ?")?;
        Ok(q.query_row([kind, id], |r| r.get(0)).optional()?)
    }
    fn get_many(&self, kind: &str, ids: &[String]) -> Result<Vec<Option<Vec<u8>>>> {
        let db = self.db();
        let mut found: HashMap<String, Vec<u8>> = HashMap::new();
        for some in ids.chunks(BATCH) {
            let marks = vec!["?"; some.len()].join(",");
            let mut q = db.prepare_cached(&format!("SELECT id, value FROM cache WHERE kind = ? AND id IN ({marks})"))?;
            let rows = q.query_map(params_from_iter(std::iter::once(kind).chain(some.iter().map(String::as_str))), |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
            for row in rows {
                let (id, value) = row?;
                found.insert(id, value);
            }
        }
        Ok(ids.iter().map(|id| found.get(id).cloned()).collect())
    }
    fn put(&self, kind: &str, id: &str, value: &[u8]) -> Result<()> {
        self.db().prepare_cached("INSERT OR REPLACE INTO cache VALUES (?, ?, ?)")?.execute(params![kind, id, value])?;
        Ok(())
    }
    fn delete(&self, kind: &str, id: &str) -> Result<()> {
        self.db().prepare_cached("DELETE FROM cache WHERE kind = ? AND id = ?")?.execute([kind, id])?;
        Ok(())
    }
    fn list(&self, kind: &str, prefix: &str) -> Result<Vec<String>> {
        let db = self.db();
        // Nothing sorts behind the last character.
        let mut q = db.prepare_cached("SELECT id FROM cache WHERE kind = ?1 AND id >= ?2 AND id <= ?2 || char(1114111)")?;
        let ids = q.query_map([kind, prefix], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        Ok(ids)
    }
    fn sizes(&self, kind: &str, prefix: &str) -> Result<Vec<(String, u64)>> {
        let db = self.db();
        let mut q = db
            .prepare_cached("SELECT id, length(value) FROM cache WHERE kind = ?1 AND id >= ?2 AND id <= ?2 || char(1114111) ORDER BY id")?;
        let sizes = q.query_map([kind, prefix], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64)))?.collect::<rusqlite::Result<_>>()?;
        Ok(sizes)
    }
    fn clear(&self) -> Result<()> {
        self.db().execute_batch("DELETE FROM cache; PRAGMA incremental_vacuum;")?;
        Ok(())
    }
}
