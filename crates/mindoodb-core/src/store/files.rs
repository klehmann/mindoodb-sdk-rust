//! Entries as single files, in the format of `BasicOnDiskContentAddressedStore.ts`: one JSON file for
//! each entry in `entries/`, one file for each payload in `content/`. Both implementations can go on
//! where the other one stopped, but not work in the same directory at the same time.
//!
//! The files are what counts. TypeScript lists them in memory; here an SQLite file beside them
//! (`files-index.db`) has the metadata, so the memory does not grow with the entries. It is brought up to
//! date when the store is opened, and made again if it is lost. TypeScript does not look at it, and what it
//! keeps to start faster itself (`metadata-index.json`, `metadata-segments/`) is deleted before the first
//! change, because it would be outdated. It makes that again from the files.
use super::sqlite::{sync_dir, write_file_only as write_file, Blobs};
use super::{Backend, Cursor, Page, Part, ScanFilter, Sizes, SqliteBackend, Stats};
use crate::entry::{Entry, EntryMeta};
use crate::parallel;
use crate::time::Until;
use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fmt::Write;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

const INDEX: &str = "files-index.db";
const EPOCH: &str = "store-epoch.json";
/// The note with the state of the directory when this program was done with it.
const SEEN: &str = "filesSeen";
/// So many files are read at once.
const BATCH: usize = 500;

pub struct FileBackend {
    dir: PathBuf,
    index: SqliteBackend,
    /// What TypeScript keeps to start faster is gone.
    is_ours: bool,
    /// The state of the directory that the index has. None if something failed halfway: the files
    /// have to be compared again before the next change.
    seen: Option<String>,
}

/// In the files.
#[derive(Default)]
struct Found {
    /// How many entries the index has of those that were looked at.
    known: usize,
    without_number: bool,
    /// The lowest one of an entry that is new or changed.
    numbers_from: i64,
}

/// Like `encodeURIComponent`.
fn file_name(id: &str) -> String {
    let mut out = String::with_capacity(id.len() + 5);
    for b in id.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')' => out.push(b as char),
            _ => _ = write!(out, "%{b:02X}"),
        }
    }
    out + ".json"
}
/// Another one after each change of the file or, for a directory, of its list of files.
fn stamp(path: &Path) -> Result<String> {
    let m = std::fs::metadata(path)?;
    let time = m.modified()?.duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    #[cfg(unix)]
    let number = std::os::unix::fs::MetadataExt::ino(&m);
    #[cfg(not(unix))]
    let number = 0;
    Ok(format!("{time} {} {number}", if m.is_dir() { 0 } else { m.len() }))
}
fn remove(path: &Path) -> Result<()> {
    match if path.is_dir() { std::fs::remove_dir_all(path) } else { std::fs::remove_file(path) } {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e).with_context(|| format!("deleting {}", path.display())),
        _ => Ok(()),
    }
}

fn write_meta(entries: &Path, m: &EntryMeta) -> Result<()> {
    write_file(&entries.join(file_name(&m.id)), &serde_json::to_vec(m)?)
}

impl FileBackend {
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self> {
        let dir = dir.into();
        for part in ["entries", "content", "metadata-segments"] {
            std::fs::create_dir_all(dir.join(part))?;
        }
        Self::open_once(&dir).or_else(|e| {
            crate::log!(Warn, "the index in {} is made again: {e:#}", dir.display());
            Self::remove_index(&dir)?;
            Self::open_once(&dir)
        })
    }
    fn open_once(dir: &Path) -> Result<Self> {
        let mut s = Self { dir: dir.into(), index: Self::open_index(dir)?, is_ours: false, seen: None };
        s.look()?;
        Ok(s)
    }
    fn remove_index(dir: &Path) -> Result<()> {
        ["", "-wal", "-shm"].iter().try_for_each(|end| remove(&dir.join(format!("{INDEX}{end}"))))
    }
    fn open_index(dir: &Path) -> Result<SqliteBackend> {
        let index = SqliteBackend::open_with(&dir.join(INDEX), Blobs::Flat(dir.join("content")))?;
        index.db.execute_batch("CREATE TABLE IF NOT EXISTS file (id TEXT PRIMARY KEY NOT NULL, stamp TEXT NOT NULL) WITHOUT ROWID")?;
        Ok(index)
    }
    fn entries(&self) -> PathBuf {
        self.dir.join("entries")
    }
    fn path(&self, id: &str) -> PathBuf {
        self.entries().join(file_name(id))
    }

    // ---- what others did

    /// Brings the index to the state of the files.
    fn look(&mut self) -> Result<()> {
        let epoch = std::fs::read(self.dir.join(EPOCH)).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok());
        let epoch = epoch.and_then(|e| e["epoch"].as_str().filter(|e| !e.is_empty()).map(String::from));
        let now = stamp(&self.entries())?;
        if epoch.is_some() && epoch == self.index.meta("epoch")? && self.index.meta(SEEN)?.as_ref() == Some(&now) {
            self.seen = Some(now);
            return Ok(());
        }
        self.index.delete_meta(SEEN)?;
        match epoch {
            Some(e) if self.index.meta("epoch")?.as_ref() == Some(&e) => {}
            // The numbers mean something else now.
            Some(e) => self.reset(&e)?,
            None => self.new_epoch()?,
        }
        let last = self.index.last_order();
        let mut found = Found { numbers_from: i64::MAX, ..Default::default() };
        let mut part = vec![];
        for f in std::fs::read_dir(self.entries())? {
            let path = f?.path();
            // Others are left of an interrupted write.
            if path.extension().is_none_or(|e| e != "json") {
                continue;
            }
            part.push(path);
            if part.len() == BATCH {
                self.take_in(&std::mem::take(&mut part), &mut found)?;
            }
        }
        self.take_in(&part, &mut found)?;
        if found.without_number {
            return self.number_all();
        }
        // TypeScript gives the number of the last entry again if that one was deleted. Whoever saw
        // everything up to there would not notice the new one.
        if found.numbers_from <= last {
            self.new_epoch()?;
            return self.look();
        }
        if found.known < self.index.count()? as usize {
            self.forget_gone()?;
        }
        self.seen = Some(now);
        Ok(())
    }
    fn take_in(&mut self, files: &[PathBuf], found: &mut Found) -> Result<()> {
        let stamps = files.iter().map(|f| Ok((f, stamp(f)?))).collect::<Result<Vec<_>>>()?;
        let mut new = vec![];
        {
            // By name, so that a file that did not change need not be read.
            let mut q = self.index.db.prepare_cached("SELECT 1 FROM file WHERE id=? AND stamp=?")?;
            for (path, stamp) in stamps {
                let name = path.file_name().and_then(|n| n.to_str()).context("a file name that is no text")?;
                match q.exists([name, &stamp])? {
                    true => found.known += 1,
                    false => new.push((path, name.to_string(), stamp)),
                }
            }
        }
        let read = parallel::map(&new, |(path, ..)| {
            let m: EntryMeta = serde_json::from_slice(&std::fs::read(path)?).with_context(|| format!("{} is damaged", path.display()))?;
            Ok::<_, anyhow::Error>(m)
        });
        let mut metas = vec![];
        for ((path, name, stamp), m) in new.into_iter().zip(read) {
            match m {
                Ok(m) if name == file_name(&m.id) => {
                    found.without_number |= m.receipt_order.is_none();
                    found.numbers_from = found.numbers_from.min(m.receipt_order.unwrap_or(0));
                    metas.push((m, name, stamp));
                }
                Ok(_) => crate::log!(Warn, "{} has the entry of another file and is left out", path.display()),
                Err(e) => crate::log!(Warn, "an entry is left out: {e:#}"),
            }
        }
        found.known += metas.len();
        self.index.adopt(&metas)
    }
    /// The first servers did not number them. As TypeScript does it: by time, and cursors are void.
    fn number_all(&mut self) -> Result<()> {
        let mut all: Vec<(i64, String)> = vec![];
        super::backend::each(&self.index, None, &ScanFilter::default(), &mut |m| {
            all.push((m.created_at, m.id));
            Ok(())
        })?;
        all.sort();
        self.release()?;
        let entries = self.entries();
        for (i, part) in all.chunks(BATCH).enumerate() {
            let place = |n: usize| (i * BATCH + n + 1) as i64;
            let numbered: Vec<_> = part.iter().enumerate().map(|(n, (_, id))| (place(n), id)).collect();
            parallel::map(&numbered, |(n, id)| {
                let mut m: EntryMeta = serde_json::from_slice(&std::fs::read(entries.join(file_name(id)))?)?;
                m.receipt_order = Some(*n);
                write_meta(&entries, &m)
            })
            .into_iter()
            .collect::<Result<()>>()?;
        }
        sync_dir(&self.entries());
        self.new_epoch()?;
        self.look()
    }
    fn forget_gone(&mut self) -> Result<()> {
        let mut gone = vec![];
        self.index.each_id(&mut |id| {
            if !self.path(id).exists() {
                gone.push(id.to_string());
            }
        })?;
        self.forget(&gone)
    }
    fn forget(&mut self, ids: &[String]) -> Result<()> {
        for part in ids.chunks(BATCH) {
            self.index.delete(part)?;
            for id in part {
                self.index.db.prepare_cached("DELETE FROM file WHERE id=?")?.execute([file_name(id)])?;
            }
        }
        Ok(())
    }

    /// Damage inside of the index shows when that part is read. It is made again the next time.
    fn checked<T>(&self, r: Result<T>) -> Result<T> {
        if r.as_ref().is_err_and(crate::sqlite::is_damaged) {
            crate::log!(Error, "the index in {} is damaged and made again when it is opened", self.dir.display());
            // The error before is the one that matters.
            let _ = Self::remove_index(&self.dir);
        }
        r
    }

    // ---- writing

    fn new_epoch(&mut self) -> Result<()> {
        let epoch = crate::ids::uuid_v4();
        write_file(&self.dir.join(EPOCH), json!({ "epoch": epoch }).to_string().as_bytes())?;
        self.reset(&epoch)
    }
    fn reset(&mut self, epoch: &str) -> Result<()> {
        self.index.reset(epoch)?;
        self.index.db.execute("DELETE FROM file", [])?;
        Ok(())
    }
    fn change<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        let done = self.begin().and_then(|()| f(self));
        self.checked(done)
    }
    /// Before a change.
    fn begin(&mut self) -> Result<()> {
        // Someone else may have been here, too.
        if self.seen.as_ref() != Some(&stamp(&self.entries())?) {
            self.look()?;
        }
        self.release()?;
        self.index.delete_meta(SEEN)
    }
    fn release(&mut self) -> Result<()> {
        if !self.is_ours {
            remove(&self.dir.join("metadata-index.json"))?;
            remove(&self.dir.join("metadata-segments"))?;
            std::fs::create_dir_all(self.dir.join("metadata-segments"))?;
            sync_dir(&self.dir);
            self.is_ours = true;
        }
        Ok(())
    }
    /// The files of these entries, and then the index.
    fn write(&mut self, metas: Vec<EntryMeta>) -> Result<()> {
        self.seen = None;
        let entries = self.entries();
        parallel::map(&metas, |m| write_meta(&entries, m)).into_iter().collect::<Result<()>>()?;
        sync_dir(&self.entries());
        let all = metas.into_iter().map(|m| {
            let stamp = stamp(&self.path(&m.id))?;
            let name = file_name(&m.id);
            Ok((m, name, stamp))
        });
        self.index.adopt(&all.collect::<Result<Vec<_>>>()?)?;
        self.seen = Some(stamp(&self.entries())?);
        Ok(())
    }
    fn put_all(&mut self, entries: &[&Entry]) -> Result<usize> {
        let ids: Vec<String> = entries.iter().map(|e| e.meta.id.clone()).collect();
        let (mut seen, mut contents) = (self.index.present(&ids)?, HashSet::new());
        let (mut metas, mut data) = (vec![], vec![]);
        for e in entries.iter().filter(|e| seen.insert(e.meta.id.clone())) {
            metas.push(EntryMeta { receipt_order: Some(self.last_order() + 1 + metas.len() as i64), ..e.meta.clone() });
            let path = self.index.blob(&e.meta.content_hash)?;
            if contents.insert(&e.meta.content_hash) && !path.exists() {
                data.push((path, &e.data));
            }
        }
        // The payloads first: a crash leaves an unused file, never an entry without its payload.
        let done: Result<()> = parallel::map(&data, |(path, data)| write_file(path, data)).into_iter().collect();
        let n = metas.len();
        let done = done.and_then(|()| {
            sync_dir(&self.dir.join("content"));
            self.write(metas.clone())
        });
        if let Err(e) = done {
            // All or nothing.
            metas.iter().for_each(|m| _ = std::fs::remove_file(self.path(&m.id)));
            data.iter().for_each(|(path, _)| _ = std::fs::remove_file(path));
            return Err(e);
        }
        Ok(n)
    }
    fn replace_all(&mut self, metas: Vec<EntryMeta>) -> Result<()> {
        let first = self.last_order() + 1;
        let there = self.index.present(&metas.iter().map(|m| m.id.clone()).collect::<Vec<_>>())?;
        let metas = metas.into_iter().filter(|m| there.contains(&m.id)).enumerate();
        self.write(metas.map(|(i, m)| EntryMeta { receipt_order: Some(first + i as i64), ..m }).collect())
    }
    fn delete_all(&mut self, ids: &[String]) -> Result<usize> {
        let there: Vec<String> = self.index.present(ids)?.into_iter().collect();
        self.seen = None;
        there.iter().try_for_each(|id| remove(&self.path(id)))?;
        sync_dir(&self.entries());
        self.forget(&there)?;
        self.seen = Some(stamp(&self.entries())?);
        Ok(there.len())
    }
    fn clear_all(&mut self) -> Result<()> {
        self.seen = None;
        for part in ["entries", "content"] {
            remove(&self.dir.join(part))?;
            std::fs::create_dir_all(self.dir.join(part))?;
        }
        self.new_epoch()?;
        self.seen = Some(stamp(&self.entries())?);
        Ok(())
    }
}
impl Drop for FileBackend {
    fn drop(&mut self) {
        if let Some(seen) = &self.seen {
            let _ = self.index.set_meta(SEEN, seen);
        }
    }
}

impl Backend for FileBackend {
    fn epoch(&self) -> Result<String> {
        self.index.epoch()
    }
    fn last_order(&self) -> i64 {
        self.index.last_order()
    }
    fn meta(&self, key: &str) -> Result<Option<String>> {
        self.index.meta(key)
    }
    fn set_meta(&mut self, key: &str, value: &str) -> Result<()> {
        self.index.set_meta(key, value)
    }
    fn delete_meta(&mut self, key: &str) -> Result<()> {
        self.index.delete_meta(key)
    }
    fn metas_starting(&self, prefix: &str) -> Result<Vec<(String, String)>> {
        self.index.metas_starting(prefix)
    }

    fn put(&mut self, entries: &[&Entry]) -> Result<usize> {
        self.change(|s| s.put_all(entries))
    }
    fn replace(&mut self, metas: Vec<EntryMeta>) -> Result<()> {
        self.change(|s| s.replace_all(metas))
    }
    fn delete(&mut self, ids: &[String]) -> Result<usize> {
        self.change(|s| s.delete_all(ids))
    }
    fn clear(&mut self) -> Result<()> {
        self.change(|s| s.clear_all())
    }

    fn get(&self, id: &str) -> Result<Option<Entry>> {
        self.checked(self.index.get(id))
    }
    fn get_meta(&self, id: &str) -> Result<Option<EntryMeta>> {
        self.checked(self.index.get_meta(id))
    }
    fn scan(&self, cursor: Option<&Cursor>, limit: usize, filter: &ScanFilter) -> Result<Page> {
        self.checked(self.index.scan(cursor, limit, filter))
    }
    fn present(&self, ids: &[String]) -> Result<HashSet<String>> {
        self.checked(self.index.present(ids))
    }
    fn scan_json(&self, cursor: Option<&Cursor>, limit: usize) -> Result<Vec<String>> {
        self.checked(self.index.scan_json(cursor, limit))
    }
    fn doc_entries(&self, doc_id: &str) -> Result<Vec<Entry>> {
        self.checked(self.index.doc_entries(doc_id))
    }
    fn replay_ids(&self, doc_id: &str) -> Result<Vec<String>> {
        self.checked(self.index.replay_ids(doc_id))
    }
    fn count_changes(&self, doc_id: &str) -> Result<usize> {
        self.checked(self.index.count_changes(doc_id))
    }
    fn has_doc(&self, doc_id: &str) -> Result<bool> {
        self.checked(self.index.has_doc(doc_id))
    }
    fn doc_ids(&self, after: &str, limit: usize) -> Result<Vec<String>> {
        self.checked(self.index.doc_ids(after, limit))
    }
    fn doc_place(&self, doc_id: &str) -> Result<Option<i64>> {
        self.checked(self.index.doc_place(doc_id))
    }
    fn changed_docs(&self, after: i64, until: Option<Until>) -> Result<Vec<(String, i64)>> {
        self.checked(self.index.changed_docs(after, until))
    }
    fn changed_part(&self, after: i64, limit: usize) -> Result<Part> {
        self.checked(self.index.changed_part(after, limit))
    }
    fn places(&self, after: &str, limit: usize) -> Result<Vec<(String, i64)>> {
        self.checked(self.index.places(after, limit))
    }
    fn gaps(&self) -> Result<Option<i64>> {
        self.checked(self.index.gaps())
    }
    fn each_id(&self, f: &mut dyn FnMut(&str)) -> Result<()> {
        self.checked(self.index.each_id(f))
    }
    fn count(&self) -> Result<i64> {
        self.checked(self.index.count())
    }
    fn stats(&self) -> Result<Stats> {
        self.checked(self.index.stats())
    }
    fn sizes(&self) -> Result<Sizes> {
        self.checked(self.index.sizes())
    }
}
