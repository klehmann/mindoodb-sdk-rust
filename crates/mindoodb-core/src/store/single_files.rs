//! Older servers kept a store in single files: `entries/<id>.json` and `content/<hash>.bin`.
//! They are moved into SQLite when the store is first opened, with the same traces as the Node
//! server leaves (`ServerSqliteStore.ts`), so either can go on where the other was stopped.
use super::{Backend, Cursor, SqliteBackend};
use crate::entry::{Entry, EntryMeta};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

pub(super) const MARKER: &str = "store-backend.json";
const STATE: &str = "sqlite-migration.json";
/// Where the files go afterwards. Nothing reads them there.
const OLD: &str = "legacy-file-store";
const PARTS: [&str; 6] = ["entries", "content", "metadata-index.json", "metadata-segments", "store-epoch.json", "files-index.db"];
const BATCH: usize = 200;
/// After so many failures the files stay in use. Without `sqlite-migration.json` it starts again.
const ATTEMPTS: u32 = 3;
/// So many contents are compared at the end.
const SAMPLE: usize = 200;

#[derive(Default, Serialize, Deserialize)]
struct State {
    attempts: u32,
    checkpoint: Option<Checkpoint>,
}
#[derive(Serialize, Deserialize)]
struct Checkpoint {
    cursor: Option<Cursor>,
    copied: usize,
}

fn read(path: &Path) -> Option<Value> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}
pub(super) fn is_sqlite(dir: &Path) -> bool {
    read(&dir.join(MARKER)).is_some_and(|m| m["backend"] == "sqlite")
}
pub(super) fn are_in(dir: &Path) -> bool {
    dir.join("entries").exists()
}

struct Files<'a> {
    dir: &'a Path,
    /// In the order of arrival, with the number of it.
    all: Vec<(i64, String, PathBuf)>,
}
impl<'a> Files<'a> {
    fn open(dir: &'a Path) -> Result<Self> {
        let mut found = vec![];
        for f in std::fs::read_dir(dir.join("entries"))? {
            let path = f?.path();
            // Others are left of an interrupted write.
            if path.extension().is_some_and(|e| e == "json") {
                let m = Self::meta(&path)?;
                found.push((m.receipt_order, m.created_at, m.id, path));
            }
        }
        // The first servers did not number them.
        let are_numbered = found.iter().all(|f| f.0.is_some());
        let place = |f: &(Option<i64>, i64, String, PathBuf)| (if are_numbered { f.0.unwrap_or(0) } else { f.1 }, f.2.clone());
        found.sort_by_cached_key(place);
        let number =
            |(i, f): (usize, (Option<i64>, i64, String, PathBuf))| (f.0.filter(|_| are_numbered).unwrap_or(i as i64 + 1), f.2, f.3);
        Ok(Self { dir, all: found.into_iter().enumerate().map(number).collect() })
    }
    fn meta(path: &Path) -> Result<EntryMeta> {
        serde_json::from_slice(&std::fs::read(path)?).with_context(|| format!("{} is damaged", path.display()))
    }
    fn entry(&self, path: &Path) -> Result<Entry> {
        let meta = Self::meta(path)?;
        // Hashes come from other machines and must not become arbitrary paths.
        let is_name = meta.content_hash.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
        ensure!(is_name && !meta.content_hash.is_empty(), "invalid content hash");
        let file = self.dir.join("content").join(format!("{}.bin", meta.content_hash));
        let data = std::fs::read(&file).with_context(|| format!("the content of {} is missing", meta.id))?;
        Ok(Entry { meta, data })
    }
}

/// Opens the store in this directory in SQLite. If its files cannot be moved, say because one is damaged,
/// it goes on with them, so that whoever needs the other entries has them.
pub(super) fn open(dir: &Path) -> Result<Box<dyn Backend>> {
    if is_sqlite(dir) || !are_in(dir) {
        return Ok(Box::new(SqliteBackend::open_dir(dir, None)?));
    }
    let state: Option<State> = read(&dir.join(STATE)).and_then(|v| serde_json::from_value(v).ok());
    let attempts = state.map_or(0, |s| s.attempts);
    if attempts >= ATTEMPTS {
        crate::log!(Error, "{} stays in single files, moving it failed {attempts} times. To try again, delete {STATE}", dir.display());
    } else {
        match SqliteBackend::open_dir(dir, None) {
            Ok(store) => return Ok(Box::new(store)),
            // It was moved, and something else is wrong.
            Err(e) if is_sqlite(dir) => return Err(e),
            Err(e) => crate::log!(Error, "going on with single files: {e:#}"),
        }
    }
    Ok(Box::new(super::FileBackend::open(dir)?))
}
/// `open` opens the SQLite store in this directory. If something fails, the files are as before.
pub(super) fn move_into(dir: &Path, open: impl FnOnce() -> Result<SqliteBackend>) -> Result<SqliteBackend> {
    let state_file = dir.join(STATE);
    let save = |state: &State| crate::disk::replace(&state_file, &serde_json::to_vec(state)?);
    let mut state: State = read(&state_file).and_then(|v| serde_json::from_value(v).ok()).unwrap_or_default();
    state.attempts += 1;
    if state.checkpoint.is_none() {
        // What an earlier attempt left cannot be trusted.
        remove_new(dir)?;
    }
    save(&state)?;
    let copied = copy(dir, open, &mut state, &save);
    if copied.is_err() {
        save(&State { checkpoint: None, ..state })?;
        remove_new(dir)?;
    }
    let (store, n) =
        copied.with_context(|| format!("moving the store of single files in {} into SQLite; nothing was changed", dir.display()))?;
    // From here on the directory belongs to SQLite.
    let marker = json!({ "backend": "sqlite", "migratedFrom": "file", "entries": n, "migratedAt": crate::now_ms() });
    crate::disk::replace(&dir.join(MARKER), marker.to_string().as_bytes())?;
    crate::disk::delete(&state_file)?;
    put_away(dir)?;
    crate::log!(Info, "moved {n} entries in {} into SQLite, the old files are in {OLD}", dir.display());
    Ok(store)
}
fn remove_new(dir: &Path) -> Result<()> {
    for name in ["store.db", "store.db-wal", "store.db-shm"] {
        crate::disk::delete(&dir.join(name))?;
    }
    match std::fs::remove_dir_all(dir.join("blobs")) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}
/// Also after it was interrupted just before this.
pub(super) fn put_away(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir.join(OLD))?;
    for part in PARTS.iter().filter(|p| dir.join(p).exists()) {
        std::fs::rename(dir.join(part), dir.join(OLD).join(part))?;
    }
    Ok(())
}
fn copy(
    dir: &Path,
    open: impl FnOnce() -> Result<SqliteBackend>,
    state: &mut State,
    save: &dyn Fn(&State) -> Result<()>,
) -> Result<(SqliteBackend, usize)> {
    let (files, mut store) = (Files::open(dir)?, open()?);
    let (from, mut copied) = match &state.checkpoint {
        Some(c) => (c.cursor.as_ref().map(|c| (c.receipt_order, c.id.clone())), c.copied),
        None => (None, 0),
    };
    let first = files.all.partition_point(|(n, id, _)| from.as_ref().is_some_and(|f| (*n, id) <= (f.0, &f.1)));
    for part in files.all[first..].chunks(BATCH) {
        let entries = part.iter().map(|(_, _, path)| files.entry(path)).collect::<Result<Vec<_>>>()?;
        store.put(&entries.iter().collect::<Vec<_>>())?;
        copied += entries.len();
        let cursor = part.last().map(|(n, id, _)| Cursor { receipt_order: *n, id: id.clone() });
        state.checkpoint = Some(Checkpoint { cursor, copied });
        save(state)?;
    }
    // Are all there, in the same order and readable?
    let (mut at, mut n) = (None, 0);
    loop {
        let page = store.scan(at.as_ref(), 1000, &Default::default())?;
        for m in &page.entries {
            ensure!(files.all.get(n).is_some_and(|f| f.1 == m.id), "entry {n} is another one after the move");
            n += 1;
        }
        at = page.next;
        if !page.more {
            break;
        }
    }
    ensure!(n == files.all.len(), "{} of {} entries arrived", n, files.all.len());
    for (_, id, path) in files.all.iter().step_by((n / SAMPLE).max(1)) {
        let there = store.get(id)?.with_context(|| format!("{id} did not arrive"))?;
        ensure!(there.data == files.entry(path)?.data, "the content of {id} is another one after the move");
    }
    Ok((store, n))
}
