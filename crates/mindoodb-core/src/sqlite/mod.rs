//! SQLite files, encrypted with SQLCipher where there is a key. In the format of version 4,
//! as every other program with SQLCipher and the key would write them.
use crate::disk;
use anyhow::{ensure, Result};
pub(crate) use kept::{Kept, State};
use rusqlite::Connection;
use std::path::{Path, PathBuf};

#[cfg(any(test, target_family = "wasm"))]
mod aes_table;
#[allow(unsafe_op_in_unsafe_fn)]
mod cipher;
mod kept;

/// Of caches. In a browser a log needs a file that only one connection has open, and those of caches are
/// copied while they are open.
const JOURNAL: &str = if cfg!(target_family = "wasm") { "DELETE" } else { "WAL" };
/// So much of a cache is in memory at most.
const CACHE_KB: usize = 8 * 1024;
/// Pages in the write-ahead log before they move into the file. Fewer are slower when a file
/// is built: each time waits for the disk.
const CHECKPOINT: usize = 8000;
/// Behind the name of a file that says who has it.
const LOCK: &str = ".lock";
const PLAIN: &[u8] = b"SQLite format 3\0";

/// Of a file. Random or derived: it is used as it is.
#[derive(Clone)]
pub struct Key([u8; 32]);
impl Key {
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    fn literal(&self) -> String {
        format!("x'{}'", crate::crypto::hex(&self.0))
    }
}
impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("Key")
    }
}
/// The file is encrypted with another key, encrypted although none was given, or damaged.
#[derive(Debug, PartialEq)]
pub struct NotReadable(pub PathBuf);
impl std::fmt::Display for NotReadable {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{} cannot be read: it is encrypted with another key, or damaged", self.0.display())
    }
}
impl std::error::Error for NotReadable {}

/// A file that is not encrypted yet is encrypted first.
pub fn open(path: &Path, key: Option<&Key>) -> Result<Connection> {
    // Keeps the linker from leaving it out: only C code calls it.
    std::hint::black_box(cipher::mindoodb_cipher_setup as *const ());
    // Nothing in a browser was ever without a key.
    if let Some(key) = key.filter(|_| cfg!(not(target_family = "wasm"))) {
        if is_plain(path)? {
            encrypt(path, key)?;
        }
    }
    let db = Connection::open(path)?;
    db.busy_timeout(std::time::Duration::from_secs(5))?;
    if let Some(key) = key {
        unlock(&db, key)?;
    }
    // There is no memory to share with others in a browser. Without this SQLite neither writes a log
    // there, so that all pages are encrypted and written twice, nor opens a file that had one.
    if cfg!(target_family = "wasm") {
        db.execute_batch("PRAGMA locking_mode=EXCLUSIVE")?;
    }
    match db.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0)) {
        Err(rusqlite::Error::SqliteFailure(e, _)) if e.code == rusqlite::ErrorCode::NotADatabase => Err(NotReadable(path.into()).into()),
        done => Ok(done.map(|_| db)?),
    }
}
fn unlock(db: &Connection, key: &Key) -> Result<()> {
    // Files for sorting would not be encrypted.
    Ok(db.execute_batch(&format!("PRAGMA key=\"{}\"; PRAGMA temp_store=MEMORY;", key.literal()))?)
}
fn is_plain(path: &Path) -> Result<bool> {
    use std::io::Read;
    let mut start = vec![];
    match std::fs::File::open(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        file => file?.take(PLAIN.len() as u64).read_to_end(&mut start)?,
    };
    Ok(start == PLAIN)
}
/// Copies it and puts the copy in its place.
fn encrypt(path: &Path, key: &Key) -> Result<()> {
    let new = with_end(path, ".encrypting");
    delete(&new)?;
    {
        let db = Connection::open(path)?;
        db.busy_timeout(std::time::Duration::from_secs(5))?;
        // Nobody may write to the old one from now on.
        db.execute_batch("PRAGMA locking_mode=EXCLUSIVE; PRAGMA journal_mode=DELETE; BEGIN EXCLUSIVE; COMMIT;")?;
        let number = |name: &str| db.query_row(&format!("PRAGMA {name}"), [], |r| r.get::<_, i64>(0));
        let (version, vacuum) = (number("user_version")?, number("auto_vacuum")?);
        let to = new.to_str().ok_or_else(|| anyhow::anyhow!("{} is no text", new.display()))?;
        db.execute(&format!("ATTACH ? AS new KEY \"{}\"", key.literal()), [to])?;
        db.execute_batch(&format!("PRAGMA new.auto_vacuum={vacuum}; PRAGMA new.synchronous=FULL;"))?;
        db.query_row("SELECT sqlcipher_export('new')", [], |_| Ok(()))?;
        db.execute_batch(&format!("PRAGMA new.user_version={version}; DETACH new;"))?;
        ensure!(!is_plain(&new)?, "{} was not encrypted", new.display());
        // An open file cannot be replaced there.
        #[cfg(windows)]
        drop(db);
        std::fs::rename(&new, path)?;
    }
    if let Some(dir) = path.parent() {
        // Not every platform can sync a directory; the rename stays atomic.
        let _ = std::fs::File::open(dir).and_then(|d| d.sync_all());
    }
    Ok(())
}
fn with_end(path: &Path, end: &str) -> PathBuf {
    let mut file = path.as_os_str().to_owned();
    file.push(end);
    file.into()
}
/// The file and what SQLite puts beside it. They need not be there.
pub(crate) fn delete(path: &Path) -> Result<()> {
    ["", "-wal", "-shm", "-journal", LOCK].iter().try_for_each(|end| disk::delete(&with_end(path, end)))
}

/// A file for what can be built again. The last changes may be lost with the power, but not
/// the file. Only one connection writes to it, whoever comes second takes a copy.
pub(crate) struct CacheFile {
    path: PathBuf,
    /// Locked as long as it is open.
    _lock: disk::Lock,
}
impl CacheFile {
    fn lock(path: &Path) -> Result<Option<disk::Lock>> {
        disk::lock(&with_end(path, LOCK))
    }
    /// With `open` for one that may turn out to be no good: then it is made again, unless it is
    /// someone else's.
    pub fn open_or_new<T>(path: &Path, open: impl Fn() -> Result<T>) -> Result<T> {
        open().or_else(|e| {
            let Some(_lock) = Self::lock(path)? else { return Err(e) };
            delete(path)?;
            drop(_lock);
            open()
        })
    }
    /// None if someone else has it.
    pub fn open(path: &Path, key: &Key) -> Result<Option<(Self, Connection)>> {
        if let Some(dir) = path.parent() {
            disk::make_dir(dir)?;
        }
        ensure!(disk::has_room()? || disk::exists(path), "there is no room for {}", path.display());
        let Some(lock) = Self::lock(path)? else { return Ok(None) };
        let db = open(path, Some(key))?;
        db.execute_batch(&format!(
            "PRAGMA journal_mode={JOURNAL}; PRAGMA synchronous=NORMAL; PRAGMA secure_delete=ON;
             PRAGMA cache_size=-{CACHE_KB}; PRAGMA journal_size_limit=4194304; PRAGMA wal_autocheckpoint={CHECKPOINT};"
        ))?;
        Ok(Some((Self { path: path.into(), _lock: lock }, db)))
    }
    /// All of it as it is now, beside the file.
    pub fn copy(path: &Path, key: &Key) -> Result<Loose> {
        ensure!(disk::exists(path), "there is no {}", path.display());
        let loose = Loose::new(path.parent())?;
        let db = &loose.db;
        db.busy_timeout(std::time::Duration::from_secs(5))?;
        db.execute(&format!("ATTACH ? AS file KEY \"{}\"", key.literal()), [text(path)?])?;
        db.query_row("SELECT sqlcipher_export('main', 'file')", [], |_| Ok(()))?;
        let version: i64 = db.query_row("PRAGMA file.user_version", [], |r| r.get(0))?;
        // Tables like those of FTS5 are only written down: the connection has to read that.
        db.execute_batch(&format!("PRAGMA user_version={version}; DETACH file; PRAGMA writable_schema=RESET;"))?;
        Ok(loose)
    }
    pub fn dir(&self) -> Option<&Path> {
        self.path.parent()
    }
    /// Close the connection before.
    pub fn delete(self) -> Result<()> {
        delete(&self.path)
    }
    /// Moves everything into the file itself, so that nothing older is left beside it.
    pub fn settle(db: &Connection) -> Result<()> {
        Ok(db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?)
    }
}
/// A database for as long as it is open. In a file that only this program can read, so that
/// it may be large, or in memory where there is no place for one.
pub(crate) struct Loose {
    pub db: Connection,
    pub file: Option<LooseFile>,
}
/// Deleted with it.
pub(crate) struct LooseFile(PathBuf);
impl Drop for LooseFile {
    fn drop(&mut self) {
        // Already gone, except on Windows.
        let _ = std::fs::remove_file(&self.0);
    }
}
#[cfg(not(target_family = "wasm"))]
const LOOSE: &str = ".loose-";
impl Loose {
    fn in_memory() -> Result<Self> {
        Ok(Self { db: Connection::open_in_memory()?, file: None })
    }
    /// Somewhere in this directory.
    pub fn new(dir: Option<&Path>) -> Result<Self> {
        #[cfg(not(target_family = "wasm"))]
        if let Some(dir) = dir {
            let (path, key) = Self::place(dir)?;
            return Self::open(path, &key);
        }
        let _ = dir;
        Self::in_memory()
    }
    #[cfg(not(target_family = "wasm"))]
    fn place(dir: &Path) -> Result<(PathBuf, Key)> {
        std::fs::create_dir_all(dir)?;
        // Those of programs that ended too early. One in use cannot be deleted there.
        #[cfg(windows)]
        for e in std::fs::read_dir(dir)?.flatten().filter(|e| e.file_name().to_string_lossy().starts_with(LOOSE)) {
            let _ = std::fs::remove_file(e.path());
        }
        Ok((dir.join(format!("{LOOSE}{}", crate::ids::uuid_v4())), Key::new(crate::crypto::random())))
    }
    #[cfg(not(target_family = "wasm"))]
    fn open(path: PathBuf, key: &Key) -> Result<Self> {
        let db = open(&path, Some(key));
        // Nobody else needs its name, and nothing is left if the program ends.
        #[cfg(unix)]
        std::fs::remove_file(&path)?;
        let (db, file) = (db?, LooseFile(path));
        db.execute_batch(&format!(
            "PRAGMA main.locking_mode=EXCLUSIVE; PRAGMA main.journal_mode=MEMORY; PRAGMA main.synchronous=OFF; PRAGMA main.cache_size=-{CACHE_KB};"
        ))?;
        Ok(Self { db, file: Some(file) })
    }
    /// With the same content as another one.
    pub fn copy(from: &mut Connection, dir: Option<&Path>) -> Result<Self> {
        #[cfg(not(target_family = "wasm"))]
        if let Some(dir) = dir {
            let (path, key) = Self::place(dir)?;
            let copy = || -> Result<()> {
                from.execute(&format!("ATTACH ? AS copy KEY \"{}\"", key.literal()), [text(&path)?])?;
                let version: i64 = from.query_row("PRAGMA main.user_version", [], |r| r.get(0))?;
                let done = from
                    .execute_batch("PRAGMA copy.synchronous=OFF")
                    .and_then(|()| from.query_row("SELECT sqlcipher_export('copy', 'main')", [], |_| Ok(())))
                    .and_then(|()| from.execute_batch(&format!("PRAGMA copy.user_version={version}")));
                from.execute_batch("DETACH copy")?;
                Ok(done?)
            };
            if let Err(e) = copy() {
                delete(&path)?;
                return Err(e);
            }
            return Self::open(path, &key);
        }
        let _ = dir;
        let bytes = from.serialize(rusqlite::MAIN_DB)?;
        let mut to = Self::in_memory()?;
        to.db.deserialize_read_exact(rusqlite::MAIN_DB, &bytes[..], bytes.len(), false)?;
        Ok(to)
    }
}
fn text(path: &Path) -> Result<&str> {
    path.to_str().ok_or_else(|| anyhow::anyhow!("{} is no text", path.display()))
}
/// The file is broken, not what was asked of it.
pub(crate) fn is_damaged(e: &anyhow::Error) -> bool {
    use rusqlite::ErrorCode::{DatabaseCorrupt, NotADatabase};
    e.chain().any(
        |c| matches!(c.downcast_ref(), Some(rusqlite::Error::SqliteFailure(e, _)) if [DatabaseCorrupt, NotADatabase].contains(&e.code)),
    )
}

#[cfg(all(test, not(target_family = "wasm")))]
mod tests;
