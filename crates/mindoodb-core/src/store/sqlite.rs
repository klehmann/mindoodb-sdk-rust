//! Entries in SQLite. Same tables as `SqliteDriver.ts` (component "store", schema 1), so both
//! implementations can open the file.
#[cfg(not(target_family = "wasm"))]
use super::single_files;
use super::{Backend, Cursor, Page, Part, ScanFilter, Sizes, Stats};
use crate::entry::{Entry, EntryMeta};
use crate::schema::{self, Step};
use crate::sqlite::{self, Key};
use crate::time::{TimeBasis, Until};
use anyhow::{bail, ensure, Context, Result};
use rusqlite::{params, params_from_iter, Connection, OptionalExtension};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Payloads from this size on are files in a store directory.
const BLOB_BYTES: usize = 64 * 1024;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS store_meta (key TEXT PRIMARY KEY NOT NULL, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS entries (
  id TEXT PRIMARY KEY NOT NULL, doc_id TEXT NOT NULL, entry_type TEXT NOT NULL, created_at INTEGER NOT NULL,
  content_hash TEXT NOT NULL, receipt_order INTEGER NOT NULL, metadata_json TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_entries_doc ON entries(doc_id);
CREATE INDEX IF NOT EXISTS idx_entries_scan ON entries(receipt_order, id);
CREATE INDEX IF NOT EXISTS idx_entries_type_created ON entries(entry_type, created_at);
CREATE TABLE IF NOT EXISTS content (content_hash TEXT PRIMARY KEY NOT NULL, bytes BLOB NOT NULL, ref_count INTEGER NOT NULL);
";

fn marks(n: usize) -> String {
    vec!["?"; n].join(",")
}

/// Where payloads are files, named by their hash.
#[derive(Clone)]
#[cfg_attr(target_family = "wasm", allow(dead_code))]
pub(super) enum Blobs {
    /// Two levels of directories, only for large ones.
    Nested(PathBuf),
    /// All in this directory, see `files.rs`.
    Flat(PathBuf),
}
impl Blobs {
    fn root(&self) -> &Path {
        let (Self::Nested(root) | Self::Flat(root)) = self;
        root
    }
    fn path(&self, hash: &str) -> Result<PathBuf> {
        // Hashes come from other machines and must not become arbitrary paths.
        ensure!(hash.len() >= 4 && hash.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'), "invalid content hash");
        Ok(match self {
            Self::Nested(root) => root.join(&hash[..2]).join(&hash[2..4]).join(hash),
            Self::Flat(root) => root.join(format!("{hash}.bin")),
        })
    }
}

pub struct SqliteBackend {
    pub(super) db: Connection,
    /// For a store that is a directory.
    blobs: Option<Blobs>,
    next_order: i64,
}

impl SqliteBackend {
    /// Everything in one file.
    pub fn open(path: impl AsRef<Path>, key: Option<&Key>) -> Result<Self> {
        Self::init(sqlite::open(path.as_ref(), key)?, None, key.is_some())
    }
    /// The layout of the server: `store.db`, large payloads in `blobs/ab/cd/<hash>`.
    pub fn open_dir(dir: impl AsRef<Path>, key: Option<&Key>) -> Result<Self> {
        let dir = dir.as_ref();
        crate::disk::make_dir(dir)?;
        #[cfg(not(target_family = "wasm"))]
        match (single_files::is_sqlite(dir), single_files::are_in(dir)) {
            (false, true) => return single_files::move_into(dir, || Self::open_files(dir, key)),
            // Tells the Node server that this directory is no store of single files.
            (false, false) => std::fs::write(dir.join(single_files::MARKER), "{\n  \"backend\": \"sqlite\"\n}")?,
            (true, true) => single_files::put_away(dir)?,
            (true, false) => {}
        }
        Self::open_files(dir, key)
    }
    fn open_files(dir: &Path, key: Option<&Key>) -> Result<Self> {
        let db = sqlite::open(&dir.join("store.db"), key)?;
        // Only takes effect before the first table exists.
        db.execute_batch("PRAGMA auto_vacuum=INCREMENTAL")?;
        // Large payloads stay in it in a browser: only databases can be read there without waiting.
        let blobs = cfg!(not(target_family = "wasm")).then(|| Blobs::Nested(dir.join("blobs")));
        Self::init(db, blobs, key.is_some())
    }
    #[cfg(not(target_family = "wasm"))]
    /// The descriptions of entries whose payloads are all in files.
    pub(super) fn open_with(path: &Path, blobs: Blobs) -> Result<Self> {
        Self::init(sqlite::open(path, None)?, Some(blobs), false)
    }
    #[cfg(not(target_family = "wasm"))]
    /// The file of a payload.
    pub(super) fn blob(&self, hash: &str) -> Result<PathBuf> {
        self.blobs.as_ref().context("this store has no files")?.path(hash)
    }
    #[cfg(not(target_family = "wasm"))]
    /// Entries that are in files already, with their numbers, and the name and state of each file.
    pub(super) fn adopt(&mut self, entries: &[(EntryMeta, String, String)]) -> Result<()> {
        let tx = write(&mut self.db)?;
        let mut next = self.next_order;
        for (m, name, stamp) in entries {
            let order = m.receipt_order.unwrap_or(0);
            next = next.max(order + 1);
            let json = serde_json::to_string(m)?;
            let there = tx
                .prepare_cached("UPDATE entries SET metadata_json=?, receipt_order=?, created_at=? WHERE id=?")?
                .execute(params![json, order, m.created_at, m.id])?;
            if there == 0 {
                tx.prepare_cached(
                    "INSERT INTO entries(id,doc_id,entry_type,created_at,content_hash,receipt_order,metadata_json) VALUES(?,?,?,?,?,?,?)",
                )?
                .execute(params![m.id, m.doc_id, m.entry_type, m.created_at, m.content_hash, order, json])?;
                tx.prepare_cached(
                    "INSERT INTO content(content_hash,bytes,ref_count) VALUES(?,x'',1)
                     ON CONFLICT(content_hash) DO UPDATE SET ref_count=ref_count+1",
                )?
                .execute([&m.content_hash])?;
                tx.prepare_cached("INSERT OR IGNORE INTO content_external VALUES(?)")?.execute([&m.content_hash])?;
            }
            tx.prepare_cached("INSERT OR REPLACE INTO file VALUES(?,?)")?.execute([name, stamp])?;
        }
        set_next(&tx, next)?;
        tx.commit()?;
        self.next_order = next;
        Ok(())
    }
    /// Without the files.
    pub(super) fn reset(&mut self, epoch: &str) -> Result<()> {
        let tx = write(&mut self.db)?;
        tx.execute_batch("DELETE FROM entries; DELETE FROM content; DELETE FROM store_meta;")?;
        if self.blobs.is_some() {
            tx.execute("DELETE FROM content_external", [])?;
        }
        tx.execute("INSERT INTO store_meta VALUES('epoch',?)", [epoch])?;
        set_next(&tx, 1)?;
        tx.commit()?;
        self.next_order = 1;
        Ok(())
    }
    pub fn in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?, None, false)
    }

    fn init(db: Connection, blobs: Option<Blobs>, encrypted: bool) -> Result<Self> {
        // Fixed upper bounds, no mmap. In a browser nothing else keeps pages, and decrypting takes long there.
        // The log may be longer there, too: moving it into the file waits for the disk twice.
        let (cache, log) = if cfg!(target_family = "wasm") { (8000, 4000) } else { (2000, 1000) };
        db.execute_batch(&format!(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA cache_size=-{cache}; PRAGMA mmap_size=0; PRAGMA wal_autocheckpoint={log};
             PRAGMA journal_size_limit=4194304;"
        ))?;
        if !encrypted {
            db.execute_batch("PRAGMA temp_store=FILE")?;
        }
        schema::migrate(&db, "", "store", &[Step { breaking: false, run: |db| Ok(db.execute_batch(SCHEMA)?) }], None)?;
        if blobs.is_some() {
            db.execute_batch("CREATE TABLE IF NOT EXISTS content_external (content_hash TEXT PRIMARY KEY NOT NULL)")?;
        } else if db.prepare("SELECT 1 FROM sqlite_master WHERE name='content_external'")?.exists([])?
            && db.prepare("SELECT 1 FROM content_external")?.exists([])?
        {
            // Reading on would return large payloads as empty.
            bail!("this store keeps payloads in files, open its directory instead");
        }
        let mut s = Self { db, blobs, next_order: 1 };
        s.next_order = s.meta("nextReceiptOrder")?.and_then(|v| v.parse().ok()).unwrap_or(1);
        if s.meta("epoch")?.is_none() {
            s.set_meta("epoch", &crate::ids::uuid_v4())?;
        }
        Ok(s)
    }
    fn entry(&self, json: &str, mut data: Vec<u8>) -> Result<Entry> {
        let meta: EntryMeta = serde_json::from_str(json)?;
        if let (true, Some(blobs)) = (data.is_empty(), &self.blobs) {
            if self.db.prepare_cached("SELECT 1 FROM content_external WHERE content_hash=?")?.exists([&meta.content_hash])? {
                data = std::fs::read(blobs.path(&meta.content_hash)?).with_context(|| format!("payload file of {}", meta.id))?;
            }
        }
        Ok(Entry { meta, data })
    }
}

impl Backend for SqliteBackend {
    fn epoch(&self) -> Result<String> {
        self.meta("epoch")?.context("the store has no epoch")
    }
    fn last_order(&self) -> i64 {
        self.next_order - 1
    }
    fn meta(&self, key: &str) -> Result<Option<String>> {
        Ok(self.db.query_row("SELECT value FROM store_meta WHERE key=?", [key], |r| r.get(0)).optional()?)
    }
    fn set_meta(&mut self, key: &str, value: &str) -> Result<()> {
        self.db
            .execute("INSERT INTO store_meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", [key, value])?;
        Ok(())
    }

    fn delete_meta(&mut self, key: &str) -> Result<()> {
        self.db.execute("DELETE FROM store_meta WHERE key=?", [key])?;
        Ok(())
    }
    fn metas_starting(&self, prefix: &str) -> Result<Vec<(String, String)>> {
        let mut q = self.db.prepare("SELECT key, value FROM store_meta WHERE substr(key,1,?)=? ORDER BY key")?;
        let rows = q.query_map(params![prefix.chars().count() as i64, prefix], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    fn put(&mut self, entries: &[&Entry]) -> Result<usize> {
        let blobs = self.blobs.clone();
        let tx = write(&mut self.db)?;
        let mut order = self.next_order;
        let mut added = 0;
        {
            let mut known = tx.prepare_cached("SELECT 1 FROM entries WHERE id=?")?;
            let mut content = tx.prepare_cached(
                "INSERT INTO content(content_hash,bytes,ref_count) VALUES(?,?,1)
                 ON CONFLICT(content_hash) DO UPDATE SET ref_count=ref_count+1",
            )?;
            let mut insert = tx.prepare_cached(
                "INSERT INTO entries(id,doc_id,entry_type,created_at,content_hash,receipt_order,metadata_json) VALUES(?,?,?,?,?,?,?)",
            )?;
            for e in entries {
                if known.exists([&e.meta.id])? {
                    continue;
                }
                let mut m = e.meta.clone();
                m.receipt_order = Some(order);
                match &blobs {
                    Some(blobs) if e.data.len() >= BLOB_BYTES => {
                        // The file first: a crash leaves an unused file, never a row without its payload.
                        if !tx.prepare_cached("SELECT 1 FROM content WHERE content_hash=?")?.exists([&m.content_hash])? {
                            write_file(&blobs.path(&m.content_hash)?, &e.data)?;
                        }
                        content.execute(params![m.content_hash, [0u8; 0]])?;
                        tx.execute("INSERT OR IGNORE INTO content_external VALUES(?)", [&m.content_hash])?;
                    }
                    _ => drop(content.execute(params![m.content_hash, e.data])?),
                }
                insert.execute(params![m.id, m.doc_id, m.entry_type, m.created_at, m.content_hash, order, serde_json::to_string(&m)?])?;
                order += 1;
                added += 1;
            }
            set_next(&tx, order)?;
        }
        tx.commit()?;
        self.next_order = order;
        Ok(added)
    }
    fn replace(&mut self, metas: Vec<EntryMeta>) -> Result<()> {
        let mut order = self.next_order;
        let tx = write(&mut self.db)?;
        for mut m in metas {
            m.receipt_order = Some(order);
            tx.execute("UPDATE entries SET metadata_json=?, receipt_order=? WHERE id=?", params![serde_json::to_string(&m)?, order, m.id])?;
            order += 1;
        }
        set_next(&tx, order)?;
        tx.commit()?;
        self.next_order = order;
        Ok(())
    }
    fn delete(&mut self, ids: &[String]) -> Result<usize> {
        let tx = write(&mut self.db)?;
        let mut n = 0;
        let mut files = vec![];
        for id in ids {
            let hash: Option<String> =
                tx.query_row("DELETE FROM entries WHERE id=? RETURNING content_hash", [id], |r| r.get(0)).optional()?;
            if let Some(h) = hash {
                tx.execute("UPDATE content SET ref_count=ref_count-1 WHERE content_hash=?", [&h])?;
                let gone = tx.execute("DELETE FROM content WHERE content_hash=? AND ref_count<=0", [&h])? > 0;
                if gone && self.blobs.is_some() && tx.execute("DELETE FROM content_external WHERE content_hash=?", [&h])? > 0 {
                    files.push(h);
                }
                n += 1;
            }
        }
        tx.commit()?;
        if let Some(blobs) = &self.blobs {
            for h in files {
                match std::fs::remove_file(blobs.path(&h)?) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                    _ => {}
                }
            }
        }
        Ok(n)
    }
    fn clear(&mut self) -> Result<()> {
        self.reset(&crate::ids::uuid_v4())?;
        match self.blobs.as_ref().map(|b| std::fs::remove_dir_all(b.root())) {
            Some(Err(e)) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }

    fn get(&self, id: &str) -> Result<Option<Entry>> {
        let mut q = self.db.prepare_cached(
            "SELECT e.metadata_json, c.bytes FROM entries e JOIN content c ON c.content_hash=e.content_hash WHERE e.id=?",
        )?;
        let row = q.query_row([id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))).optional()?;
        row.map(|(json, data)| self.entry(&json, data)).transpose()
    }
    fn get_meta(&self, id: &str) -> Result<Option<EntryMeta>> {
        let json: Option<String> =
            self.db.prepare_cached("SELECT metadata_json FROM entries WHERE id=?")?.query_row([id], |r| r.get(0)).optional()?;
        Ok(json.map(|j| serde_json::from_str(&j)).transpose()?)
    }
    fn present(&self, ids: &[String]) -> Result<HashSet<String>> {
        let mut out = HashSet::new();
        for part in ids.chunks(500) {
            let mut q = self.db.prepare(&format!("SELECT id FROM entries WHERE id IN ({})", marks(part.len())))?;
            for id in q.query_map(params_from_iter(part), |r| r.get(0))? {
                out.insert(id?);
            }
        }
        Ok(out)
    }
    fn scan(&self, cursor: Option<&Cursor>, limit: usize, f: &ScanFilter) -> Result<Page> {
        let mut sql = "SELECT metadata_json FROM entries WHERE (receipt_order,id)>(?,?)".to_string();
        let mut args: Vec<rusqlite::types::Value> = match cursor {
            Some(c) => vec![c.receipt_order.into(), c.id.clone().into()],
            None => vec![(-1).into(), String::new().into()],
        };
        let conditions = [
            (" AND doc_id=?", f.doc_id.clone().map(Into::into)),
            (" AND created_at>=?", f.created_from.map(Into::into)),
            (" AND created_at<?", f.created_until.map(Into::into)),
        ];
        for (condition, value) in conditions {
            if let Some(v) = value {
                sql += condition;
                args.push(v);
            }
        }
        if !f.entry_types.is_empty() {
            sql += &format!(" AND entry_type IN ({})", marks(f.entry_types.len()));
            args.extend(f.entry_types.iter().cloned().map(Into::into));
        }
        // One more than asked for tells whether there are further entries.
        let limit = limit.min(i64::MAX as usize - 1);
        sql += " ORDER BY receipt_order,id LIMIT ?";
        args.push((limit as i64 + 1).into());
        let mut q = self.db.prepare_cached(&sql)?;
        let rows = q.query_map(params_from_iter(args), |r| r.get::<_, String>(0))?;
        let mut entries: Vec<EntryMeta> = rows.map(|r| Ok(serde_json::from_str(&r?)?)).collect::<Result<_>>()?;
        let more = entries.len() > limit;
        entries.truncate(limit);
        let next = match entries.last() {
            Some(m) => Some(Cursor { receipt_order: m.receipt_order.unwrap_or(0), id: m.id.clone() }),
            None => cursor.cloned(),
        };
        Ok(Page { entries, next, more })
    }
    /// Raw metadata JSON in receipt order after `cursor`.
    fn scan_json(&self, cursor: Option<&Cursor>, limit: usize) -> Result<Vec<String>> {
        let (order, id) = cursor.map_or((-1, ""), |c| (c.receipt_order, c.id.as_str()));
        let mut q =
            self.db.prepare_cached("SELECT metadata_json FROM entries WHERE (receipt_order,id)>(?,?) ORDER BY receipt_order,id LIMIT ?")?;
        let rows = q.query_map(params![order, id, limit as i64], |r| r.get(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
    fn doc_entries(&self, doc_id: &str) -> Result<Vec<Entry>> {
        let mut q = self.db.prepare_cached(
            "SELECT e.metadata_json, c.bytes FROM entries e JOIN content c ON c.content_hash=e.content_hash
             WHERE e.doc_id=? ORDER BY e.receipt_order, e.id",
        )?;
        let rows = q.query_map([doc_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        rows.map(|r| {
            let (json, data) = r?;
            self.entry(&json, data)
        })
        .collect()
    }
    fn replay_ids(&self, doc_id: &str) -> Result<Vec<String>> {
        let mut q = self.db.prepare_cached(
            "SELECT id FROM entries WHERE doc_id=? AND entry_type IN ('doc_create','doc_change','doc_delete','doc_undelete')",
        )?;
        let rows = q.query_map([doc_id], |r| r.get(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
    fn has_doc(&self, doc_id: &str) -> Result<bool> {
        let mut q = self.db.prepare_cached(
            "SELECT 1 FROM entries WHERE doc_id=? AND entry_type IN ('doc_create','doc_change','doc_delete','doc_undelete','doc_snapshot')",
        )?;
        Ok(q.exists([doc_id])?)
    }
    fn doc_ids(&self, after: &str, limit: usize) -> Result<Vec<String>> {
        let mut q = self.db.prepare_cached("SELECT DISTINCT doc_id FROM entries WHERE doc_id>? ORDER BY doc_id LIMIT ?")?;
        let rows = q.query_map(params![after, limit as i64], |r| r.get(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    fn changed_docs(&self, after: i64, until: Option<Until>) -> Result<Vec<(String, i64)>> {
        // See `EntryMeta::trusted_time`.
        let time = match until.map(|u| u.basis) {
            Some(TimeBasis::Trusted) => {
                "coalesce(json_extract(metadata_json, '$.receivedAt'),
                          iif(coalesce(json_extract(metadata_json, '$.entryVersion'), json_extract(metadata_json, '$.metadataSignature')) IS NULL,
                              created_at, ?3))"
            }
            _ => "iif(?3 IS NULL, NULL, created_at)",
        };
        // Without the hint SQLite goes through all entries by their type, for every query again.
        let mut q = self.db.prepare_cached(&format!(
            "SELECT doc_id, coalesce(max(CASE WHEN entry_type<>'doc_snapshot' THEN receipt_order END), max(receipt_order)) AS place
             FROM entries e INDEXED BY idx_entries_scan WHERE receipt_order>?1 AND (?2 IS NULL OR {time}<?2)
               AND entry_type IN ('doc_create','doc_change','doc_delete','doc_undelete','doc_snapshot')
             GROUP BY doc_id
             HAVING max(entry_type<>'doc_snapshot') OR NOT EXISTS (SELECT 1 FROM entries r WHERE r.doc_id=e.doc_id
               AND r.entry_type IN ('doc_create','doc_change','doc_delete','doc_undelete'))
             ORDER BY place, doc_id",
        ))?;
        let rows = q.query_map(params![after, until.map(|u| u.before), crate::clock::now()], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
    fn changed_part(&self, after: i64, limit: usize) -> Result<Part> {
        let mut q = self.db.prepare_cached(
            "SELECT doc_id, receipt_order FROM entries INDEXED BY idx_entries_scan WHERE receipt_order>?
               AND entry_type IN ('doc_create','doc_change','doc_delete','doc_undelete','doc_snapshot') ORDER BY receipt_order LIMIT ?",
        )?;
        let one_more = i64::try_from(limit).unwrap_or(i64::MAX).saturating_add(1);
        let rows = q.query_map([after, one_more], |r| Ok((r.get(0)?, r.get(1)?)))?;
        let mut all = rows.collect::<Result<Vec<_>, _>>()?;
        let more = all.len() > limit;
        all.truncate(limit);
        self.last_places(all, more)
    }
    fn places(&self, after: &str, limit: usize) -> Result<Vec<(String, i64)>> {
        let mut q = self.db.prepare_cached(
            "SELECT doc_id, coalesce(max(CASE WHEN entry_type<>'doc_snapshot' THEN receipt_order END), max(receipt_order))
             FROM entries INDEXED BY idx_entries_doc WHERE doc_id>?
               AND entry_type IN ('doc_create','doc_change','doc_delete','doc_undelete','doc_snapshot')
             GROUP BY doc_id ORDER BY doc_id LIMIT ?",
        )?;
        let rows = q.query_map(params![after, i64::try_from(limit).unwrap_or(i64::MAX)], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
    /// Each entry got a number of its own, so every one that is missing was removed or moved.
    fn gaps(&self) -> Result<Option<i64>> {
        Ok(Some(self.last_order() - self.count()?))
    }
    /// How many changes a document has, without snapshots.
    fn count_changes(&self, doc_id: &str) -> Result<usize> {
        let mut q = self.db.prepare_cached(
            "SELECT count(*) FROM entries WHERE doc_id=? AND entry_type IN ('doc_create','doc_change','doc_delete','doc_undelete')",
        )?;
        Ok(q.query_row([doc_id], |r| r.get::<_, i64>(0))? as usize)
    }
    fn doc_place(&self, doc_id: &str) -> Result<Option<i64>> {
        let mut q = self.db.prepare_cached(
            "SELECT coalesce(max(CASE WHEN entry_type<>'doc_snapshot' THEN receipt_order END), max(receipt_order)) FROM entries
             WHERE doc_id=? AND entry_type IN ('doc_create','doc_change','doc_delete','doc_undelete','doc_snapshot')",
        )?;
        Ok(q.query_row([doc_id], |r| r.get(0))?)
    }
    fn each_id(&self, f: &mut dyn FnMut(&str)) -> Result<()> {
        let mut q = self.db.prepare_cached("SELECT id FROM entries ORDER BY receipt_order, id")?;
        let mut rows = q.query([])?;
        while let Some(r) = rows.next()? {
            f(r.get_ref(0)?.as_str()?);
        }
        Ok(())
    }
    fn count(&self) -> Result<i64> {
        Ok(self.db.query_row("SELECT count(*) FROM entries", [], |r| r.get(0))?)
    }
    fn stats(&self) -> Result<Stats> {
        let sql = "SELECT (SELECT count(*) FROM entries), (SELECT count(*) FROM content), (SELECT count(DISTINCT doc_id) FROM entries)";
        Ok(self.db.query_row(sql, [], |r| Ok(Stats { entries: r.get(0)?, contents: r.get(1)?, docs: r.get(2)? }))?)
    }
    fn sizes(&self) -> Result<Sizes> {
        let sql = "SELECT (SELECT total(length(bytes)) FROM content), (SELECT total(octet_length(metadata_json)) FROM entries)";
        let mut sizes =
            self.db.query_row(sql, [], |r| Ok(Sizes { contents: r.get::<_, f64>(0)? as u64, descriptions: r.get::<_, f64>(1)? as u64 }))?;
        if let Some(blobs) = &self.blobs {
            let mut q = self.db.prepare("SELECT content_hash FROM content_external")?;
            for hash in q.query_map([], |r| r.get::<_, String>(0))? {
                // Purged a moment ago by another process, it takes up nothing.
                sizes.contents += std::fs::metadata(blobs.path(&hash?)?).map_or(0, |m| m.len());
            }
        }
        Ok(sizes)
    }
}

/// A transaction that takes the write lock at once. Otherwise SQLite takes it at the
/// first change, and then fails instead of waiting when someone else has it. Even a
/// program that only reads the file has it for a moment now and then.
fn write(db: &mut Connection) -> rusqlite::Result<rusqlite::Transaction<'_>> {
    db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
}

fn set_next(db: &Connection, order: i64) -> Result<()> {
    db.prepare_cached(
        "INSERT INTO store_meta(key,value) VALUES('nextReceiptOrder',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
    )?
    .execute([order.to_string()])?;
    Ok(())
}

/// All of it or nothing. Durable once the directory is synced.
pub(super) fn write_file_only(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    let name = path.file_name().context("no name of a file")?.to_string_lossy();
    let tmp = path.with_file_name(format!("{name}.tmp-{}", crate::ids::uuid_v4()));
    let written = std::fs::File::create(&tmp).and_then(|mut f| f.write_all(data).and_then(|()| f.sync_all()));
    if let Err(e) = written.and_then(|()| std::fs::rename(&tmp, path)) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("writing {}", path.display()));
    }
    Ok(())
}
/// Durable before the row that names it is committed.
fn write_file(path: &Path, data: &[u8]) -> Result<()> {
    let dir = path.parent().context("no directory")?;
    std::fs::create_dir_all(dir)?;
    write_file_only(path, data)?;
    sync_dir(dir);
    Ok(())
}
/// Not every platform can sync a directory; a rename stays atomic.
pub(super) fn sync_dir(dir: &Path) {
    let _ = std::fs::File::open(dir).and_then(|d| d.sync_all());
}
