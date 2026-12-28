//! Attachments: files in encrypted chunks next to the documents that name them
//! (reference: the attachment methods of `BaseMindooDB.ts`, `AttachmentReadPlanner.ts`).
use crate::crypto::{sha256_hex, Identity, KeyRing};
use crate::db::Db;
use crate::doc::Document;
use crate::edit::Draft;
use crate::entry::{AttachmentRef, Entry, EntryMeta};
use crate::lock::Mutex;
use crate::store::MissingDependency;
use crate::tenant::{Kind, SharedStore};
use crate::trust::{Directory, DIRECTORY_DB};
use crate::value::{self, clip, As};
use crate::{clock, ids, now_ms, path, Store};
use anyhow::{anyhow, bail, ensure, Context, Result};
use automerge::{AutoCommit, ReadDoc, ROOT};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::cell::RefCell;
use std::collections::{HashSet, VecDeque};
use std::io::Read;
use std::sync::Arc;

pub const CHUNK_BYTES: usize = 256 * 1024;
/// How much encrypted data waits in memory for one write.
const WRITE_BYTES: usize = 4 * 1024 * 1024;
/// How many chunks a reader fetches at once.
const READ_CHUNKS: usize = 4;
/// The text of a file is part of the document and goes to every device.
pub const EXTRACTED_TEXT_MAX: usize = 100_000;
const LIST: &str = "_attachments";
/// Marks files that are being written, in the store's own settings (never synced).
const UPLOAD: &str = "upload:";

/// A file of a document, as the document names it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Attachment {
    pub attachment_id: String,
    pub file_name: String,
    pub mime_type: String,
    pub size: u64,
    /// Empty for an empty file.
    pub last_chunk_id: String,
    pub decryption_key_id: String,
    pub created_at: i64,
    pub created_by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extracted_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extraction_status: Option<ExtractionStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extraction_engine: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extracted_at: Option<i64>,
}

/// `Failed` and `Skipped` keep other devices from trying again.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExtractionStatus {
    Done,
    Failed,
    Skipped,
}

/// What reading the text of a file led to. The default takes an earlier result away.
#[derive(Clone, Debug, Default)]
pub struct Extraction {
    pub text: Option<String>,
    pub status: Option<ExtractionStatus>,
    pub engine: Option<String>,
    pub at: Option<i64>,
}

/// A file for a new document.
#[derive(Clone, Copy, Debug)]
pub struct NewFile<'a> {
    pub name: &'a str,
    pub mime_type: &'a str,
    pub data: &'a [u8],
}

fn listed(am: &AutoCommit) -> Result<Vec<Value>> {
    let Some((automerge::Value::Object(kind), id)) = am.get(ROOT, LIST)? else { return Ok(vec![]) };
    Ok(match value::read(am, &id, kind, As::Plain)? {
        Value::Array(v) => v,
        _ => vec![],
    })
}
pub(crate) fn attachments(am: &AutoCommit) -> Result<Vec<Attachment>> {
    listed(am)?.into_iter().map(|v| Ok(serde_json::from_value(v)?)).collect()
}
/// What an entry says about the files of its document, so that a server without keys
/// knows which chunks are in use. Sorted, because it is signed.
pub(crate) fn refs(am: &AutoCommit) -> Result<Option<Vec<AttachmentRef>>> {
    let one = |v: Value| {
        let s = |k: &str| v[k].as_str().map(String::from);
        let (attachment_id, last_chunk_id) = (s("attachmentId")?, s("lastChunkId")?);
        Some(AttachmentRef { attachment_id, last_chunk_id, size: v["size"].as_i64()?, extra: Default::default() })
    };
    let mut out: Vec<AttachmentRef> = listed(am)?.into_iter().filter_map(one).collect();
    out.sort_by(|a, b| a.attachment_id.cmp(&b.attachment_id));
    Ok((!out.is_empty()).then_some(out))
}

// ---- writing

/// Chunks written for one change of a document. Without `keep` they go away again,
/// because no document names them.
pub(crate) struct Files<'a> {
    pub store: SharedStore,
    pub keys: &'a KeyRing,
    pub who: &'a Identity,
    pub doc_id: String,
    pub key_id: String,
    pub chunk: usize,
    /// Attachment id and chunk id.
    pub written: RefCell<Vec<(String, String)>>,
    pub marks: RefCell<HashSet<String>>,
}

impl<'a> Files<'a> {
    /// For chunks that go to a server instead of a database here.
    pub fn in_memory(keys: &'a KeyRing, who: &'a Identity, doc_id: &str, key_id: &str) -> Result<Self> {
        Ok(Self {
            store: Arc::new(crate::lock::Mutex::new(Store::in_memory()?)),
            keys,
            who,
            doc_id: doc_id.into(),
            key_id: key_id.into(),
            chunk: CHUNK_BYTES,
            written: Default::default(),
            marks: Default::default(),
        })
    }
    /// The chunks in the order in which they were written.
    pub fn entries(&self) -> Result<Vec<Entry>> {
        let ids: Vec<String> = self.written.borrow().iter().map(|(_, id)| id.clone()).collect();
        self.store.lock().unwrap().get(&ids)
    }
}
/// A whole file whose chunks are all here, without asking who wrote them.
pub(crate) fn read_all(store: &Store, keys: &KeyRing, file: &Attachment) -> Result<Vec<u8>> {
    let (chunks, _) = walk(store, file, 0, file.size)?;
    let mut out = vec![];
    for e in store.get(&Vec::from(chunks))? {
        out.extend(keys.decrypt_file(&e.meta.decryption_key_id, &e.data)?);
    }
    ensure!(out.len() as u64 == file.size, "Attachment {} is incomplete", file.attachment_id);
    Ok(out)
}
impl Files<'_> {
    pub fn keep(self) -> Result<()> {
        self.written.take();
        self.unmark()
    }
    fn unmark(&self) -> Result<()> {
        let mut store = self.store.lock().unwrap();
        self.marks.take().iter().try_for_each(|m| store.delete_meta(m))
    }
    fn discard(&self, which: impl Fn(&str) -> bool) -> Result<()> {
        let mut written = self.written.borrow_mut();
        let gone: Vec<String> = written.iter().filter(|(a, _)| which(a)).map(|(_, c)| c.clone()).collect();
        if !gone.is_empty() {
            self.store.lock().unwrap().delete(&gone)?;
            written.retain(|(a, _)| !which(a));
        }
        Ok(())
    }

    /// Returns the last chunk and how many bytes there were.
    fn write(&self, attachment_id: &str, key_id: &str, after: &str, at: i64, mut data: impl Read) -> Result<(String, u64)> {
        let mark = format!("{UPLOAD}{attachment_id}:{at}");
        let (mut last, mut size) = (after.to_string(), 0);
        let (mut batch, mut waiting) = (vec![], 0);
        loop {
            let mut plain = Vec::new();
            (&mut data).take(self.chunk as u64).read_to_end(&mut plain)?;
            let end = plain.is_empty();
            if !batch.is_empty() && (end || waiting >= WRITE_BYTES) {
                let mut store = self.store.lock().unwrap();
                self.marks.borrow_mut().insert(mark.clone());
                store.set_meta(&mark, &json!({ "docId": self.doc_id, "at": at, "touched": now_ms() }).to_string())?;
                self.written.borrow_mut().extend(batch.iter().map(|e: &Entry| (attachment_id.to_string(), e.meta.id.clone())));
                store.put(&batch)?;
                (batch, waiting) = (vec![], 0);
            }
            if end {
                return Ok((last, size));
            }
            let e = self.chunk(attachment_id, key_id, &last, at, &plain)?;
            size += plain.len() as u64;
            waiting += e.data.len();
            last.clone_from(&e.meta.id);
            batch.push(e);
        }
    }
    fn chunk(&self, attachment_id: &str, key_id: &str, after: &str, at: i64, plain: &[u8]) -> Result<Entry> {
        let data = self.keys.encrypt_file(key_id, plain)?;
        let mut e = Entry {
            meta: EntryMeta {
                entry_type: "attachment_chunk".into(),
                id: ids::chunk_id(&self.doc_id, attachment_id, &ids::object_id()),
                content_hash: sha256_hex(&data),
                doc_id: self.doc_id.clone(),
                dependency_ids: if after.is_empty() { vec![] } else { vec![after.into()] },
                created_at: at,
                receipt_order: None,
                created_by_public_key: self.who.signing_public_pem.clone(),
                decryption_key_id: key_id.into(),
                signature: String::new(),
                metadata_signature: None,
                original_size: plain.len() as i64,
                encrypted_size: data.len() as i64,
                received_at: None,
                received_by_public_key: None,
                received_date_signature: None,
                attachment_refs: None,
                provenance: None,
                recipients: None,
                extra: [("entryVersion".to_string(), Value::from(2)), ("attachmentId".to_string(), attachment_id.into())]
                    .into_iter()
                    .collect(),
            },
            data,
        };
        e.sign(self.who)?;
        Ok(e)
    }
}
impl Drop for Files<'_> {
    fn drop(&mut self) {
        // What fails here stays marked, and `reclaim_uploads` finds it.
        if self.discard(|_| true).is_ok() {
            let _ = self.unmark();
        }
    }
}

impl Draft<'_> {
    fn top(&mut self) -> Draft<'_> {
        Draft { am: self.am, root: ROOT, files: self.files }
    }
    fn file(&self, id: &str) -> Result<(usize, Attachment)> {
        let found = self.attachments()?.into_iter().enumerate().find(|(_, a)| a.attachment_id == id);
        found.ok_or_else(|| anyhow!("Attachment {id} not found in the document"))
    }

    /// Including what this draft added so far.
    pub fn attachments(&self) -> Result<Vec<Attachment>> {
        attachments(self.am)
    }
    /// Reads `data` to its end, a chunk at a time, so a file need not fit in memory.
    /// Bytes work, too: `&bytes[..]`.
    pub fn add_attachment(&mut self, file_name: &str, mime_type: &str, data: impl Read) -> Result<Attachment> {
        self.add_attachment_with_key(file_name, mime_type, data, None)
    }
    /// `key_id` None takes the key of the document.
    pub fn add_attachment_with_key(
        &mut self,
        file_name: &str,
        mime_type: &str,
        data: impl Read,
        key_id: Option<&str>,
    ) -> Result<Attachment> {
        self.add_attachment_as(ids::object_id(), file_name, mime_type, data, key_id)
    }
    /// With an id made elsewhere, by the rules of `ids::object_id`, for a caller who needs it before.
    pub(crate) fn add_attachment_as(
        &mut self,
        attachment_id: String,
        file_name: &str,
        mime_type: &str,
        data: impl Read,
        key_id: Option<&str>,
    ) -> Result<Attachment> {
        let is_id = attachment_id.len() == 24 && attachment_id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        ensure!(is_id && self.file(&attachment_id).is_err(), "not an id for a new attachment: {attachment_id}");
        let files = self.files.context("this draft cannot hold files")?;
        let created_at = clock::now();
        let key_id = key_id.unwrap_or(&files.key_id);
        let (last_chunk_id, size) = files.write(&attachment_id, key_id, "", created_at, data)?;
        let new = Attachment {
            attachment_id,
            file_name: file_name.into(),
            mime_type: mime_type.into(),
            size,
            last_chunk_id,
            decryption_key_id: key_id.into(),
            created_at,
            created_by: files.who.signing_public_pem.clone(),
            extracted_text: None,
            extraction_status: None,
            extraction_engine: None,
            extracted_at: None,
        };
        let mut top = self.top();
        if !matches!(top.get(LIST)?, Some(Value::Array(_))) {
            top.set(LIST, json!([]))?;
        }
        top.push(LIST, serde_json::to_value(&new)?)?;
        Ok(new)
    }
    /// The chunks stay, because older states of the document still name them.
    pub fn remove_attachment(&mut self, id: &str) -> Result<()> {
        let (i, file) = self.file(id)?;
        self.top().splice(LIST, i, 1, vec![])?;
        match self.files {
            // Never part of any state.
            Some(f) if !file.last_chunk_id.is_empty() && f.is_new(id) => f.discard(|a| a == id),
            _ => Ok(()),
        }
    }
    pub fn append_to_attachment(&mut self, id: &str, data: impl Read) -> Result<()> {
        let files = self.files.context("this draft cannot hold files")?;
        let (i, file) = self.file(id)?;
        let (last, more) = files.write(id, &file.decryption_key_id, &file.last_chunk_id, clock::now(), data)?;
        let mut top = self.top();
        top.set(path![LIST, i, "lastChunkId"], last)?;
        top.set(path![LIST, i, "size"], file.size + more)
    }
    /// Keeps the text of a file with the document, for searching. Long text is cut.
    pub fn set_extracted_text(&mut self, id: &str, result: Extraction) -> Result<()> {
        let (i, _) = self.file(id)?;
        let mut top = self.top();
        let field = |name: &str| path![LIST, i, name];
        if result.text.is_none() && result.status.is_none() {
            return ["extractedText", "extractionStatus", "extractionEngine", "extractedAt"].iter().try_for_each(|k| top.remove(field(k)));
        }
        match result.text {
            Some(text) => top.set(field("extractedText"), clip(&text, EXTRACTED_TEXT_MAX))?,
            None => top.remove(field("extractedText"))?,
        }
        top.set(field("extractionStatus"), json!(result.status.unwrap_or(ExtractionStatus::Done)))?;
        if let Some(engine) = result.engine {
            top.set(field("extractionEngine"), engine)?;
        }
        top.set(field("extractedAt"), result.at.unwrap_or_else(now_ms))
    }
}
impl Files<'_> {
    /// Whether the attachment began in this change.
    fn is_new(&self, id: &str) -> bool {
        let written = self.written.borrow();
        let Some((_, first)) = written.iter().find(|(a, _)| a == id) else { return false };
        matches!(self.store.lock().unwrap().get_meta(first), Ok(Some(m)) if m.dependency_ids.is_empty())
    }
}

// ---- reading

/// Which chunks hold a part of a file.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReadPlan {
    pub attachment_size: u64,
    pub start_byte: u64,
    pub end_byte_exclusive: u64,
    /// Oldest first.
    pub chunk_plans: VecDeque<PlannedChunk>,
    /// What to skip there.
    pub offset_in_first_chunk: u64,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlannedChunk {
    pub id: String,
    pub start_byte: u64,
    pub end_byte_exclusive: u64,
    pub original_size: u64,
}
/// Goes back from the last chunk and reads metadata only; the size of the chunks does not
/// matter.
pub fn read_plan(store: &Store, last_chunk: &str, size: u64, start: u64, end: u64) -> Result<ReadPlan> {
    ensure!(start <= end, "Invalid byte range: [{start}, {end})");
    ensure!(end <= size, "End byte {end} exceeds attachment size {size}");
    let mut chunks = VecDeque::new();
    let (mut at, mut next, mut from, mut depth) = (size, Some(last_chunk.to_string()), None, 0);
    // Their author decided what they follow.
    let mut seen = HashSet::new();
    while start < end && at > start {
        let id = next.with_context(|| format!("Attachment chunk chain ended before covering declared attachment size {size}"))?;
        let Some(m) = store.get_meta(&id)? else {
            let text = format!(
                "Attachment chunk {id} not found in store. The document metadata exists, but the attachment payload may not be synced locally yet."
            );
            let gap = MissingDependency { start: last_chunk.into(), missing: id, referenced_by: from, depth, resolved: depth };
            return Err(anyhow::Error::new(gap).context(text));
        };
        ensure!(seen.insert(id.clone()), "Attachment chunk {id} follows itself");
        ensure!(m.entry_type == "attachment_chunk", "Entry {id} is not an attachment chunk");
        ensure!(m.dependency_ids.len() <= 1, "Attachment chunk {id} has unexpected dependency fanout");
        ensure!(m.original_size > 0, "Attachment chunk {id} has invalid originalSize {}", m.original_size);
        let begin = at.checked_sub(m.original_size as u64);
        let begin = begin.with_context(|| format!("Attachment chunk {id} exceeds declared attachment size {size}"))?;
        if begin < end {
            chunks.push_front(PlannedChunk { id: id.clone(), start_byte: begin, end_byte_exclusive: at, original_size: at - begin });
        }
        (at, next, from) = (begin, m.dependency_ids.into_iter().next(), Some(id));
        depth += 1;
    }
    let offset_in_first_chunk = chunks.front().map_or(0, |c| start.saturating_sub(c.start_byte));
    Ok(ReadPlan { attachment_size: size, start_byte: start, end_byte_exclusive: end, chunk_plans: chunks, offset_in_first_chunk })
}
fn walk(store: &Store, file: &Attachment, start: u64, end: u64) -> Result<(VecDeque<String>, usize)> {
    let p = read_plan(store, &file.last_chunk_id, file.size, start, end)?;
    Ok((p.chunk_plans.into_iter().map(|c| c.id).collect(), p.offset_in_first_chunk as usize))
}

/// Where the content of a file comes from.
struct Source {
    store: SharedStore,
    keys: KeyRing,
    directory: Arc<Directory>,
    db_id: String,
    file: Attachment,
}
/// Yields a file piece by piece and holds a few chunks at most.
pub struct AttachmentReader {
    from: Source,
    chunks: VecDeque<String>,
    ready: VecDeque<Entry>,
    skip: usize,
    left: u64,
}
impl Source {
    fn open(&self, e: Entry) -> Result<Vec<u8>> {
        let m = &e.meta;
        e.verify().with_context(|| format!("Invalid signature for chunk {}", m.id))?;
        if self.db_id == DIRECTORY_DB {
            let at = m.trusted_time(now_ms());
            ensure!(self.directory.is_admin_at(&m.created_by_public_key, at), "Admin-only DB: chunk {} not signed by admin key", m.id);
        } else if let Some(why) = self.directory.judge(m, &self.db_id)? {
            bail!("chunk {} does not count: {why:?}", m.id);
        }
        let plain = self.keys.decrypt_file(&m.decryption_key_id, &e.data)?;
        ensure!(
            plain.len() as i64 == m.original_size,
            "Attachment chunk {} decrypted to {} bytes, expected {}",
            m.id,
            plain.len(),
            m.original_size
        );
        Ok(plain)
    }
}
impl AttachmentReader {
    fn piece(&mut self) -> Result<Option<Vec<u8>>> {
        if self.left == 0 {
            return Ok(None);
        }
        if self.ready.is_empty() {
            let n = self.chunks.len().min(READ_CHUNKS);
            let ids: Vec<String> = self.chunks.drain(..n).collect();
            let found = self.from.store.lock().unwrap().get(&ids)?;
            ensure!(
                found.len() == ids.len() && !ids.is_empty(),
                "Attachment {} is incomplete: {} of {} chunks are here, {} bytes are missing",
                self.from.file.attachment_id,
                found.len(),
                ids.len(),
                self.left
            );
            self.ready = found.into();
        }
        let e = self.ready.pop_front().context("no chunk")?;
        let mut plain = self.from.open(e)?;
        plain.drain(..std::mem::take(&mut self.skip));
        plain.truncate(self.left.min(plain.len() as u64) as usize);
        self.left -= plain.len() as u64;
        Ok(Some(plain))
    }
}
impl Iterator for AttachmentReader {
    type Item = Result<Vec<u8>>;
    fn next(&mut self) -> Option<Self::Item> {
        let piece = self.piece();
        if piece.is_err() {
            self.left = 0;
        }
        piece.transpose()
    }
}

/// A file that is open for reading anywhere in it. Remembers where its chunks are and the last
/// one it read, so many small reads next to each other are cheap.
pub struct AttachmentFile {
    from: Source,
    chunks: Option<VecDeque<PlannedChunk>>,
    last: Option<(String, Vec<u8>)>,
}
impl AttachmentFile {
    pub fn info(&self) -> &Attachment {
        &self.from.file
    }
    /// At most `len` bytes from `start` on: fewer at the end of the file, none behind it.
    pub fn read_at(&mut self, start: u64, len: u64) -> Result<Vec<u8>> {
        let (size, last) = (self.from.file.size, &self.from.file.last_chunk_id);
        let end = start.saturating_add(len).min(size);
        let mut out = vec![];
        if start >= end {
            return Ok(out);
        }
        let plan = |start, end| Ok::<_, anyhow::Error>(read_plan(&self.from.store.lock().unwrap(), last, size, start, end)?.chunk_plans);
        if self.chunks.is_none() {
            self.chunks = plan(0, size).ok();
        }
        // The first chunks may be missing although these are here.
        let part = if self.chunks.is_none() { Some(plan(start, end)?) } else { None };
        let chunks = part.as_ref().or(self.chunks.as_ref()).context("no chunks")?;
        let first = chunks.partition_point(|c| c.end_byte_exclusive <= start);
        for c in chunks.range(first..).take_while(|c| c.start_byte < end) {
            if self.last.as_ref().is_none_or(|(id, _)| *id != c.id) {
                let e = self.from.store.lock().unwrap().get(std::slice::from_ref(&c.id))?.pop();
                let e =
                    e.with_context(|| format!("Attachment {} is incomplete: chunk {} is not here", self.from.file.attachment_id, c.id))?;
                self.last = Some((c.id.clone(), self.from.open(e)?));
            }
            let (_, plain) = self.last.as_ref().context("no chunk")?;
            let at = |byte: u64| (byte.clamp(c.start_byte, c.end_byte_exclusive) - c.start_byte) as usize;
            out.extend_from_slice(&plain[at(start)..at(end)]);
        }
        Ok(out)
    }
}

impl Document {
    pub fn attachments(&self) -> Result<Vec<Attachment>> {
        attachments(&self.am)
    }
    fn attachment(&self, id: &str) -> Result<Attachment> {
        let found = self.attachments()?.into_iter().find(|a| a.attachment_id == id);
        found.with_context(|| format!("Attachment {id} not found in document {}", self.id))
    }
}

/// What `reclaim_uploads` did.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Reclaimed {
    pub uploads: usize,
    pub chunks: usize,
    /// Interrupted only after the document was written.
    pub kept: usize,
    /// Too young to tell.
    pub recent: usize,
}

impl Db<'_> {
    /// Where the chunks of its files are.
    pub fn files_store(&self) -> Result<Arc<Mutex<Store>>> {
        match &self.draft {
            Some(draft) => self.tenant.draft_store(draft, &self.id, Kind::Attachments),
            None if self.ephemeral => self.tenant.ephemeral_store(&self.id, Kind::Attachments),
            None => self.tenant.store(&self.id, Kind::Attachments),
        }
    }

    pub fn read_attachment(&self, doc: &Document, id: &str) -> Result<Vec<u8>> {
        let file = doc.attachment(id)?;
        self.collect(file.clone(), 0, file.size)
    }
    /// The bytes `start..end`. Fetches only the chunks they are in.
    pub fn read_attachment_range(&self, doc: &Document, id: &str, start: u64, end: u64) -> Result<Vec<u8>> {
        ensure!(start < end, "Invalid byte range: [{start}, {end})");
        self.collect(doc.attachment(id)?, start, end)
    }
    /// The file from `offset` on, for any size.
    pub fn stream_attachment(&self, doc: &Document, id: &str, offset: u64) -> Result<AttachmentReader> {
        let file = doc.attachment(id)?;
        let size = file.size;
        ensure!(offset <= size, "Invalid stream offset {offset} for attachment size {size}");
        self.reader(file, offset, size)
    }
    /// For reading here and there.
    pub fn open_attachment(&self, doc: &Document, id: &str) -> Result<AttachmentFile> {
        Ok(AttachmentFile { from: self.source(doc.attachment(id)?)?, chunks: None, last: None })
    }
    /// What is in chunks of a file that somebody else has and that shall not stay here, one after the other
    /// as in the file. They count like those that are here.
    pub fn read_chunks(&self, doc: &Document, id: &str, chunks: Vec<Entry>) -> Result<Vec<u8>> {
        let mut from = self.source(doc.attachment(id)?)?;
        if let Some(first) = chunks.first() {
            from.keys = self.ring(Some(first.meta.decryption_key_id.as_str()))?;
        }
        let mut out = vec![];
        let mut last: Option<String> = None;
        for e in chunks {
            let m = &e.meta;
            ensure!(m.entry_type == "attachment_chunk", "Entry {} is not an attachment chunk", m.id);
            ensure!(
                last.is_none() || last.as_ref() == m.dependency_ids.first(),
                "Attachment chunk {} does not follow the one before",
                m.id
            );
            last = Some(m.id.clone());
            out.extend(from.open(e)?);
        }
        Ok(out)
    }
    fn collect(&self, file: Attachment, start: u64, end: u64) -> Result<Vec<u8>> {
        // The size is only a claim until the chunks are read, so nothing is reserved for it.
        let mut out = Vec::new();
        for piece in self.reader(file, start, end)? {
            out.extend(piece?);
        }
        Ok(out)
    }
    fn reader(&self, file: Attachment, start: u64, end: u64) -> Result<AttachmentReader> {
        let from = self.source(file)?;
        let (chunks, skip) = walk(&from.store.lock().unwrap(), &from.file, start, end)?;
        Ok(AttachmentReader { from, chunks, ready: VecDeque::new(), skip, left: end - start })
    }
    fn source(&self, file: Attachment) -> Result<Source> {
        let directory = self.tenant.directory()?;
        let store = self.files_store()?;
        // They have the key of the document, unless one was named for the file.
        let key = store.lock().unwrap().get_meta(&file.last_chunk_id)?.map(|m| m.decryption_key_id);
        Ok(Source { store, keys: self.ring(key.as_deref())?, directory, db_id: self.id.clone(), file })
    }

    /// Removes chunks that a crash left behind before their document was written. For
    /// the start of a program: uploads untouched for `min_age_ms` count as abandoned.
    pub fn reclaim_uploads(&self, min_age_ms: i64) -> Result<Reclaimed> {
        let files = self.files_store()?;
        let marks = files.lock().unwrap().metas_starting(UPLOAD)?;
        let mut out = Reclaimed::default();
        for (mark, info) in marks {
            let info: Value = serde_json::from_str(&info)?;
            let (Some(doc_id), Some(at), Some(touched)) = (info["docId"].as_str(), info["at"].as_i64(), info["touched"].as_i64()) else {
                continue;
            };
            if touched > now_ms() - min_age_ms {
                out.recent += 1;
                continue;
            }
            let attachment_id = mark[UPLOAD.len()..].split(':').next().unwrap_or_default();
            // Every state of the document counts, not only the last one.
            let history = self.store().doc_metas(doc_id)?;
            let mut open: Vec<String> = history
                .iter()
                .flat_map(|m| m.attachment_refs.iter().flatten())
                .filter(|r| r.attachment_id == attachment_id)
                .map(|r| r.last_chunk_id.clone())
                .collect();
            let mut store = files.lock().unwrap();
            let mut used = HashSet::new();
            while let Some(id) = open.pop() {
                if let Some(m) = store.get_meta(&id)?.filter(|_| !used.contains(&id)) {
                    open.extend(m.dependency_ids);
                    used.insert(id);
                }
            }
            // The time tells the chunks of this upload from others of the same file.
            let mine = |m: &EntryMeta| m.created_at == at && ids::parse_chunk_id(&m.id).is_some_and(|c| c.attachment_id == attachment_id);
            let mine: Vec<String> = store.doc_metas(doc_id)?.into_iter().filter(mine).map(|m| m.id).collect();
            if mine.iter().any(|id| used.contains(id)) {
                out.kept += 1;
            } else {
                out.chunks += store.delete(&mine)?;
                out.uploads += 1;
            }
            store.delete_meta(&mark)?;
        }
        Ok(out)
    }
}
