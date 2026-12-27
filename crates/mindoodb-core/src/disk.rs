//! Files and directories, apart from what SQLite does with them. A browser has no directories
//! for a worker without waiting, but a pool of files with names: whoever opens it hands it over
//! with `use_pool`. A directory there is what names have in common up to a slash.
use anyhow::Result;
use std::path::Path;

/// It need not be there.
#[cfg(not(target_family = "wasm"))]
fn if_there<T: Default>(r: std::io::Result<T>) -> Result<T> {
    match r {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(T::default()),
        r => Ok(r?),
    }
}
#[cfg(not(target_family = "wasm"))]
mod here {
    use super::*;
    pub fn exists(path: &Path) -> bool {
        path.exists()
    }
    pub fn has_dir(path: &Path) -> bool {
        path.is_dir()
    }
    pub fn make_dir(path: &Path) -> Result<()> {
        Ok(std::fs::create_dir_all(path)?)
    }
    pub fn delete(path: &Path) -> Result<()> {
        if_there(std::fs::remove_file(path))
    }
    pub fn delete_dir(path: &Path) -> Result<()> {
        if_there(std::fs::remove_dir_all(path))
    }
    /// Of files and directories. Nothing if there is no such directory.
    pub fn names(dir: &Path) -> Result<Vec<String>> {
        if !dir.exists() {
            return Ok(vec![]);
        }
        let all = std::fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
        Ok(all.into_iter().filter_map(|e| e.file_name().into_string().ok()).collect())
    }
    /// Whether a new file for something that can be built again may be made.
    pub fn has_room() -> Result<bool> {
        Ok(true)
    }
    /// All of a small file.
    pub fn read(path: &Path) -> Result<Option<Vec<u8>>> {
        if_there(std::fs::read(path).map(Some))
    }
    /// The old or the new content, never half of it.
    pub fn replace(path: &Path, data: &[u8]) -> Result<()> {
        path.parent().map_or(Ok(()), make_dir)?;
        let new = path.with_extension("new");
        std::fs::write(&new, data)?;
        Ok(std::fs::rename(new, path)?)
    }
    /// The same, and it is on the disk before anything after it, also if the power fails.
    pub fn replace_durably(path: &Path, data: &[u8]) -> Result<()> {
        use std::io::Write;
        path.parent().map_or(Ok(()), make_dir)?;
        let new = path.with_extension("new");
        let mut file = std::fs::File::create(&new)?;
        file.write_all(data)?;
        file.sync_all()?;
        Ok(std::fs::rename(new, path)?)
    }
    /// As long as it is there, nobody else gets it, also no other program.
    pub struct Lock(#[allow(dead_code)] std::fs::File);
    pub fn lock(path: &Path) -> Result<Option<Lock>> {
        let file = std::fs::File::create(path)?;
        match file.try_lock() {
            Err(std::fs::TryLockError::WouldBlock) => Ok(None),
            locked => Ok(locked.map(|()| Some(Lock(file)))?),
        }
    }
}

#[cfg(target_family = "wasm")]
mod here {
    use super::*;
    use anyhow::Context;
    use std::cell::RefCell;
    use std::collections::{BTreeSet, HashSet};

    /// The files of this program: only one can have the pool open.
    pub trait Pool {
        fn names(&self) -> Result<Vec<String>>;
        fn delete(&self, name: &str) -> Result<()>;
        /// So many more files can be made. More need time, which opening a database does not have.
        fn free(&self) -> Result<usize>;
    }
    thread_local! {
        static POOL: RefCell<Option<Box<dyn Pool>>> = const { RefCell::new(None) };
        static LOCKED: RefCell<HashSet<String>> = RefCell::default();
    }
    /// Entries that are not anywhere else come first: caches leave so many files to them.
    const FOR_STORES: usize = 32;

    pub fn use_pool(pool: impl Pool + 'static) {
        POOL.with(|p| *p.borrow_mut() = Some(Box::new(pool)));
    }
    fn pool<T>(f: impl FnOnce(&dyn Pool) -> Result<T>) -> Result<T> {
        POOL.with(|p| f(&**p.borrow().as_ref().context("there is no place for files, see use_opfs")?))
    }
    fn name(path: &Path) -> String {
        path.to_string_lossy().into_owned()
    }
    fn below(dir: &Path) -> Result<Vec<String>> {
        let start = format!("{}/", name(dir));
        Ok(pool(|p| p.names())?.iter().filter_map(|n| n.strip_prefix(&start)).map(String::from).collect())
    }
    pub fn exists(path: &Path) -> bool {
        let name = name(path);
        pool(|p| p.names()).is_ok_and(|all| all.contains(&name))
    }
    pub fn has_dir(path: &Path) -> bool {
        below(path).is_ok_and(|all| !all.is_empty())
    }
    pub fn make_dir(_: &Path) -> Result<()> {
        // Fails without a pool: SQLite would silently keep everything in memory.
        pool(|_| Ok(()))
    }
    pub fn delete(path: &Path) -> Result<()> {
        if exists(path) {
            pool(|p| p.delete(&name(path)))?;
        }
        Ok(())
    }
    pub fn delete_dir(path: &Path) -> Result<()> {
        below(path)?.iter().try_for_each(|n| delete(&path.join(n)))
    }
    pub fn names(dir: &Path) -> Result<Vec<String>> {
        let first = |n: &String| n.split('/').next().map(String::from);
        Ok(below(dir)?.iter().filter_map(first).collect::<BTreeSet<_>>().into_iter().collect())
    }
    pub fn has_room() -> Result<bool> {
        Ok(pool(|p| p.free())? > FOR_STORES)
    }
    /// The pool only has room for databases, so a small file is one with a single value.
    fn small(path: &Path) -> Result<rusqlite::Connection> {
        make_dir(path)?;
        let db = rusqlite::Connection::open(path)?;
        db.execute_batch("CREATE TABLE IF NOT EXISTS file(id INTEGER PRIMARY KEY CHECK(id=1), content BLOB NOT NULL)")?;
        Ok(db)
    }
    pub fn read(path: &Path) -> Result<Option<Vec<u8>>> {
        use rusqlite::OptionalExtension;
        if !exists(path) {
            return Ok(None);
        }
        Ok(small(path)?.query_row("SELECT content FROM file", [], |r| r.get(0)).optional()?)
    }
    pub fn replace(path: &Path, data: &[u8]) -> Result<()> {
        small(path)?.execute("INSERT OR REPLACE INTO file VALUES(1, ?)", [data])?;
        Ok(())
    }
    pub fn replace_durably(path: &Path, data: &[u8]) -> Result<()> {
        replace(path, data)
    }
    /// The pool does not keep two connections apart.
    pub struct Lock(String);
    impl Drop for Lock {
        fn drop(&mut self) {
            LOCKED.with(|l| l.borrow_mut().remove(&self.0));
        }
    }
    pub fn lock(path: &Path) -> Result<Option<Lock>> {
        let name = name(path);
        Ok(LOCKED.with(|l| l.borrow_mut().insert(name.clone())).then(|| Lock(name)))
    }
}
pub(crate) use here::{delete, delete_dir, exists, has_dir, has_room, lock, make_dir, names, read, replace, replace_durably, Lock};
#[cfg(target_family = "wasm")]
pub use here::{use_pool, Pool};
