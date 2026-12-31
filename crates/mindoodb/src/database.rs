use crate::live::{Live, LiveChannel, Subscription};
use crate::navigator::{MergedList, Navigate, ViewNavigator};
use crate::{AccessOperation, Agent, EditableText, Edits, Error, Object, Place, Query, Result, Timestamp, Value, ViewPage, ViewRows};
use mindoodb_core::app::{self, App};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::Range;
use std::path::Path;
use std::sync::Arc;

/// A document in the result of a query.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct Doc<T> {
    #[serde(rename = "docId")]
    pub id: String,
    pub fields: T,
    /// For [`Near`](crate::Near): 1 has the same direction, 0 has nothing to do with it.
    pub nearness: Option<f64>,
    /// For [`Geo::around`](crate::Geo::around): meters to the point.
    pub distance: Option<f64>,
    /// The documents of `include`, by the names there: a row, null or a list of rows, each with `docId` and `fields`.
    #[serde(default)]
    pub includes: Object,
    /// The numbers of `related`.
    #[serde(default)]
    pub related: Object,
}
#[derive(Deserialize)]
struct Rows<T> {
    rows: Vec<Doc<T>>,
}
/// What [`Database::search`] found.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct Hit {
    #[serde(rename = "docId")]
    pub id: String,
    pub score: f64,
}
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct ChangedDocument<T> {
    #[serde(rename = "docId")]
    pub id: String,
    pub deleted: bool,
    #[serde(rename = "at")]
    pub date: Timestamp,
    /// None if it was deleted, or if its key is not here.
    pub fields: Option<T>,
}
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct ChangedDocuments<T> {
    pub docs: Vec<ChangedDocument<T>>,
    /// For `since` in the next call.
    pub next: String,
    /// There are more right now.
    pub more: bool,
}
/// What [`Database::change_all`] did, by id.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct BulkChange {
    pub changed: Vec<String>,
    /// Missing, deleted, or encrypted with a key that is not here.
    pub skipped: Vec<String>,
}
/// A file of a document.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Attachment {
    #[serde(rename = "attachmentId")]
    pub id: String,
    pub file_name: String,
    pub mime_type: String,
    pub size: u64,
}
/// A change of a document.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct Change {
    pub id: String,
    pub kind: String,
    #[serde(rename = "at")]
    pub date: Timestamp,
    /// Empty if the device is not known here.
    pub by: String,
    pub deleted: bool,
    /// Who wrote it for them, see [`Database::as_agent`].
    #[serde(rename = "attribution")]
    pub agent: Option<Agent>,
}
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct History {
    pub changes: Vec<Change>,
    /// Where the next page starts.
    pub next: Option<usize>,
}
/// Somebody who can read a document that not everybody can read.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Reader {
    /// The name of a person, such as `cn=Anna Smith/o=Acme`, or the key of a device.
    pub id: String,
    pub label: Option<String>,
    pub is_device: bool,
}
/// Two people set the same field without knowing of each other.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct Conflict {
    /// Such as `rows[0].name`.
    pub field: String,
    #[serde(rename = "at")]
    pub date: Timestamp,
    /// The one that the document shows comes first.
    pub values: Vec<Value>,
}
/// A file whose words only the program can read; see [`Database::read_files`].
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnreadFile {
    pub doc_id: String,
    #[serde(rename = "attachmentId")]
    pub id: String,
    pub file_name: String,
    pub mime_type: String,
    pub size: u64,
}
/// How [`Database::create_with`] does it.
#[derive(Clone, Debug, Default)]
pub struct Creating<'a> {
    /// The id starts with it and `_`: small letters and digits, a letter first, at most ten. For databases with several
    /// kinds of documents, see [`Query::id_prefix`].
    pub id_prefix: Option<&'a str>,
    /// As in [`Database::create_for`].
    pub readers: Option<&'a [&'a str]>,
    /// As in [`Database::create_with_key`].
    pub key: Option<&'a str>,
}
/// How [`Database::copy`] does it.
#[derive(Clone, Debug, Default)]
pub struct Copying<'a> {
    /// If it is there already, both are merged.
    pub keep_id: bool,
    /// With all changes, and not only as it is now.
    pub history: bool,
    /// As in [`Database::create_for`].
    pub readers: Option<&'a [&'a str]>,
}

/// A file that is open. It stays as it is now, whatever happens to its document. Can be read by several threads.
pub struct ReadableFile {
    core: app::FileReader,
    at: u64,
}
impl ReadableFile {
    pub fn size(&self) -> u64 {
        self.core.size()
    }
    /// At most so many bytes from `start` on: fewer at the end of the file, none behind it.
    pub fn read_at(&self, start: u64, count: u64) -> Result<Vec<u8>> {
        Ok(self.core.read(start, count)?)
    }
}
impl Read for ReadableFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let piece = self.core.read(self.at, buf.len() as u64).map_err(|e| io::Error::other(format!("{e:#}")))?;
        buf[..piece.len()].copy_from_slice(&piece);
        self.at += piece.len() as u64;
        Ok(piece.len())
    }
}
impl Seek for ReadableFile {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let at = match to {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::Current(n) => self.at.checked_add_signed(n),
            SeekFrom::End(n) => self.size().checked_add_signed(n),
        };
        self.at = at.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "before the start of the file"))?;
        Ok(self.at)
    }
}
/// Takes a file piece by piece, for one that comes from an async source. Without [`finish`](Self::finish) nothing of it
/// stays.
pub struct FileWriter(app::FileWriter);
impl FileWriter {
    /// Waits while earlier pieces are still being written, so nothing piles up.
    pub fn write(&self, bytes: Vec<u8>) -> Result<()> {
        Ok(self.0.write(bytes)?)
    }
    /// Returns the id of the file.
    pub fn finish(self) -> Result<String> {
        Ok(self.0.finish()?)
    }
    pub fn cancel(self) {
        self.0.cancel();
    }
}

/// One database of a tenant. It is there as soon as something is written to it.
#[derive(Clone)]
pub struct Database {
    pub(crate) core: Arc<App>,
    name: String,
}
impl Database {
    pub(crate) fn new(core: Arc<App>, name: String) -> Self {
        Self { core, name }
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    pub(crate) fn ask<T: DeserializeOwned>(&self, request: Value) -> Result<T> {
        Ok(serde_json::from_str(&self.core.documents(&self.name, &request.to_string())?)?)
    }

    // ---- documents

    /// Returns the id of the new document.
    pub fn create(&self, fields: &impl Serialize) -> Result<String> {
        Ok(self.core.create_doc(&self.name, &serde_json::to_string(fields)?)?)
    }
    /// The same with a prefix for the id, readers or a key.
    pub fn create_with(&self, fields: &impl Serialize, how: &Creating) -> Result<String> {
        let fields = serde_json::to_value(fields)?;
        self.ask(json!({ "do": "create", "fields": fields, "idPrefix": how.id_prefix, "readers": how.readers, "key": how.key }))
    }
    /// None if there is no such document.
    pub fn document<T: DeserializeOwned>(&self, id: &str) -> Result<Option<T>> {
        Ok(self.core.doc(&self.name, id)?.map(|d| serde_json::from_str(&d)).transpose()?)
    }
    /// Sets these fields and leaves the others alone. Null takes one away.
    pub fn update(&self, id: &str, fields: &impl Serialize) -> Result<()> {
        Ok(self.core.update_doc(&self.name, id, &serde_json::to_string(fields)?)?)
    }
    /// Several changes as one, all or nothing:
    /// ```no_run
    /// # fn f(films: &mindoodb::Database, id: &str) -> mindoodb::Result<()> {
    /// films.edit(id, |film| {
    ///     film.set("title", "The Sea").add("likes", 1).append("tags", ["blue"]);
    /// })?;
    /// # Ok(()) }
    /// ```
    pub fn edit(&self, id: &str, change: impl FnOnce(&mut Edits)) -> Result<()> {
        self.edit_from(id, None, change)
    }
    /// With the text that was on the screen: what others wrote in the meantime stays.
    pub fn edit_since(&self, id: &str, seen: &EditableText, change: impl FnOnce(&mut Edits)) -> Result<()> {
        self.edit_from(id, Some(&seen.version), change)
    }
    fn edit_from(&self, id: &str, since: Option<&str>, change: impl FnOnce(&mut Edits)) -> Result<()> {
        let mut edits = Edits::default();
        change(&mut edits);
        if let Some(e) = edits.failed {
            return Err(e.into());
        }
        Ok(self.core.edit_doc(&self.name, id, &Value::Array(edits.steps).to_string(), since)?)
    }
    /// A text to be edited. None if there is no such document.
    pub fn text(&self, id: &str, field: impl Into<Place>) -> Result<Option<EditableText>> {
        let text = self.core.text(&self.name, id, &field.into().0.to_string())?;
        Ok(text.map(|t| serde_json::from_str(&t)).transpose()?)
    }
    /// Changes in the format of `applyDocumentUpdate` of the TypeScript variant. [`edit`](Self::edit) is easier.
    pub fn change(&self, id: &str, update: &Value) -> Result<()> {
        Ok(self.core.change_doc(&self.name, id, &update.to_string())?)
    }
    /// The same for many documents, by id, much faster than one by one. They are written in parts, in this order; of a part
    /// where one fails nothing is written.
    pub fn change_all(&self, updates: &[(&str, Value)]) -> Result<BulkChange> {
        let updates: Vec<Value> = updates.iter().map(|(id, update)| json!({ "id": id, "update": update })).collect();
        Ok(serde_json::from_str(&self.core.change_docs(&self.name, &Value::Array(updates).to_string())?)?)
    }
    /// Marks it as deleted; its history stays.
    pub fn delete(&self, id: &str) -> Result<()> {
        Ok(self.core.delete_doc(&self.name, id)?)
    }
    pub fn undelete(&self, id: &str) -> Result<()> {
        Ok(self.core.undelete_doc(&self.name, id)?)
    }
    /// The same for many documents, written like in `change_all`. Skipped are also those that are not deleted.
    pub fn undelete_all(&self, ids: &[&str]) -> Result<BulkChange> {
        Ok(serde_json::from_str(&self.core.undelete_docs(&self.name, &serde_json::to_string(ids)?)?)?)
    }
    /// Whether the person at this device may do it, without doing it: for a button that is missing otherwise.
    /// `Create` with the fields, others with the id of the document, `Change` also with the fields that change. Without
    /// them it is about any document, and rules with conditions are left out.
    pub fn can(&self, what: AccessOperation, id: Option<&str>, fields: Option<&impl Serialize>) -> Result<bool> {
        let fields = match fields.map(serde_json::to_value).transpose()? {
            None => None,
            Some(Value::Object(o)) => Some(o),
            Some(_) => return Err(Error::new("the fields of a document are an object")),
        };
        Ok(self.core.can(what, &self.name, id, fields)?.allowed)
    }

    // ---- who may read

    /// A document that only `readers` and the person at this device can read, not even the administrator. They are people
    /// of the tenant, by their names. Returns its id.
    pub fn create_for(&self, readers: &[&str], fields: &impl Serialize) -> Result<String> {
        self.ask(json!({ "do": "create", "fields": serde_json::to_value(fields)?, "readers": readers }))
    }
    /// A document that only those can read who have this key, see [`Tenant::keys`](crate::Tenant::keys). Returns its id.
    pub fn create_with_key(&self, key: &str, fields: &impl Serialize) -> Result<String> {
        self.ask(json!({ "do": "create", "fields": serde_json::to_value(fields)?, "key": key }))
    }
    /// None if everybody can read it who can read the database.
    pub fn readers(&self, id: &str) -> Result<Option<Vec<Reader>>> {
        self.ask(json!({ "do": "readers", "id": id }))
    }
    /// They can read all of it from now on, with its history and files. Only for documents that have readers.
    pub fn add_readers(&self, id: &str, names: &[&str]) -> Result<()> {
        self.ask(json!({ "do": "addReaders", "id": id, "readers": names }))
    }
    /// They keep what they have, but cannot read what is written from now on.
    pub fn remove_readers(&self, id: &str, names: &[&str]) -> Result<()> {
        self.ask(json!({ "do": "removeReaders", "id": id, "readers": names }))
    }

    // ---- copies

    /// Copies a document into this or another database, also one of another tenant that is open. Returns the id of the
    /// copy.
    pub fn copy(&self, id: &str, to: &Database, how: &Copying) -> Result<String> {
        let tenant = to.core.tenant().id();
        self.ask(json!({
            "do": "copy", "id": id, "to": to.name, "tenant": tenant, "sameId": how.keep_id, "history": how.history, "readers": how.readers,
        }))
    }
    /// Documents with their history and files, for a file of your own. It is not encrypted: whoever has it can read
    /// them.
    pub fn export_documents(&self, ids: &[String]) -> Result<Vec<u8>> {
        Ok(self.core.export_docs(&self.name, ids)?)
    }
    /// Takes in what [`export_documents`](Self::export_documents) returned and returns the ids. What is there already is
    /// merged with it.
    pub fn import_documents(&self, archive: &[u8]) -> Result<Vec<String>> {
        Ok(self.core.import_docs(&self.name, archive)?)
    }

    // ---- earlier, and at the same time

    /// The database as it was, only for reading. Dates are what the devices said when they wrote. If it is `confirmed`,
    /// only what a server had received by then counts.
    pub fn as_of(&self, date: impl Into<Timestamp>, confirmed: bool) -> Database {
        Self::new(self.core.clone(), format!("past{}:{}/{}", if confirmed { ".trusted" } else { "" }, date.into().0, self.name))
    }
    /// Fields that nobody has decided about yet. Setting such a field decides. Texts and counters merge and have none.
    pub fn conflicts(&self, id: &str) -> Result<Vec<Conflict>> {
        self.ask(json!({ "do": "conflicts", "id": id }))
    }

    // ---- queries

    /// `db.query::<Film>(field("likes").gt(10))`, or with a [`Query`] for more.
    pub fn query<T: DeserializeOwned>(&self, query: impl Into<Query>) -> Result<Vec<Doc<T>>> {
        Ok(serde_json::from_str::<Rows<T>>(&self.core.query(&self.name, &query.into().json())?)?.rows)
    }
    /// The result now and after every change, for a loop on a thread of its own.
    pub fn observe<T: DeserializeOwned>(&self, query: impl Into<Query>) -> Result<Live<Vec<Doc<T>>>> {
        let (query, db) = (query.into(), self.clone());
        let watch = self.core.watch_query(&self.name, &query.json(), || ())?;
        Ok(Live::new(watch, move || db.query(&query)))
    }
    /// Calls `f` after every change that the query may show, on the thread that writes. It must not use the database, only
    /// arrange that something else does, such as with `tokio::sync::Notify`.
    pub fn on_query_change(&self, query: impl Into<Query>, f: impl Fn() + Send + Sync + 'static) -> Result<Subscription> {
        Ok(Subscription(self.core.watch_query(&self.name, &query.into().json(), f)?))
    }
    /// The same for all changes of the database, here or by a sync.
    pub fn on_change(&self, f: impl Fn() + Send + Sync + 'static) -> Result<Subscription> {
        Ok(Subscription(self.core.watch(&self.name, f)?))
    }
    /// Messages to whoever uses this database right now, such as "is typing" or who looks at what. The server passes them on
    /// encrypted, and nobody keeps them: what has to last belongs in a document.
    ///
    /// ```no_run
    /// # fn f(team: &mindoodb::Tenant) -> mindoodb::Result<()> {
    /// let live = team.database("chat").live();
    /// let _listening = live.on_message(|m| println!("{} {} {}", m.from, m.kind, m.data))?;
    /// live.send("typing", mindoodb::json!({ "room": "lobby" }))?;
    /// # Ok(()) }
    /// ```
    pub fn live(&self) -> LiveChannel {
        LiveChannel::new(self.core.clone(), self.name.clone())
    }
    /// The documents that changed since the last time, each once and as it is now, to keep something else up to date, such
    /// as a search index or a server of your own. Keep `next` for the next time; it is only good for the database on this
    /// device. Without `since` all documents come.
    pub fn changed_documents<T: DeserializeOwned>(&self, since: Option<&str>, limit: usize) -> Result<ChangedDocuments<T>> {
        Ok(serde_json::from_str(&self.core.changes_since(&self.name, since, limit.max(1))?)?)
    }
    /// Totals by groups.
    pub fn aggregate(&self, query: &Value) -> Result<Value> {
        Ok(serde_json::from_str(&self.core.aggregate(&self.name, &query.to_string())?)?)
    }
    /// A page of documents below categories. The design is as in `queryView` of the TypeScript variant. The rows stay on
    /// this device, so the next time only reads what changed. Views that nobody asks for any more go by themselves.
    pub fn view(&self, design: &Value, page: &ViewPage) -> Result<ViewRows> {
        Ok(serde_json::from_str(&self.core.view(&self.name, &design.to_string(), &serde_json::to_string(page)?)?)?)
    }
    /// The page now and after every change.
    pub fn observe_view(&self, design: &Value, page: ViewPage) -> Result<Live<ViewRows>> {
        let (design, db) = (design.clone(), self.clone());
        let watch = self.core.watch_view(&self.name, &design.to_string(), || ())?;
        Ok(Live::new(watch, move || db.view(&design, &page)))
    }
    /// As [`on_query_change`](Self::on_query_change).
    pub fn on_view_change(&self, design: &Value, f: impl Fn() + Send + Sync + 'static) -> Result<Subscription> {
        Ok(Subscription(self.core.watch_view(&self.name, &design.to_string(), f)?))
    }
    /// To go through a view step by step.
    pub fn navigate(&self, design: &Value, what: &Navigate) -> Result<ViewNavigator> {
        Ok(ViewNavigator(self.core.walk(&self.name, &design.to_string(), &serde_json::to_string(what)?)?))
    }
    /// The documents of several categories as one list, sorted as in the view. Each category is the way to it:
    /// `&[vec!["Spain".into()], vec!["France".into(), "Paris".into()]]`. With `ids` only these documents.
    pub fn merge(&self, design: &Value, categories: &[Vec<Value>], ids: Option<&[String]>) -> Result<MergedList> {
        let options = json!({ "merge": categories, "ids": ids });
        Ok(MergedList(self.core.walk(&self.name, &design.to_string(), &options.to_string())?))
    }
    /// Fields inside of others that queries can ask for on this device, such as `address.city`; the others are always
    /// there. `indexes` make queries fast in databases with very many documents, each for an order or for places:
    /// `&[&["state", "date"], &["lat", "lng"]]`. To be said at each start.
    pub fn enable_queries(&self, fields: &[&str], indexes: &[&[&str]]) -> Result<()> {
        Ok(self.core.set_fields(&self.name, &json!({ "include": fields, "indexes": indexes }).to_string())?)
    }
    /// Which fields can be searched on this device; none stands for all. To be said at each start.
    pub fn enable_search(&self, fields: &[&str]) -> Result<()> {
        self.enable_search_with(fields, &[], false)
    }
    /// `vectors` are fields for [`Near`](crate::Near). Without others only these are searched. `files`: also the words in
    /// files, which the program reads with [`read_files`](Self::read_files).
    pub fn enable_search_with(&self, fields: &[&str], vectors: &[&str], files: bool) -> Result<()> {
        let config = json!({ "include": fields, "vectors": vectors, "attachments": files, "enabled": files });
        Ok(self.core.set_search(&self.name, &config.to_string())?)
    }
    /// The best documents first.
    pub fn search(&self, words: &str, limit: usize) -> Result<Vec<Hit>> {
        Ok(serde_json::from_str(&self.core.search(&self.name, words, limit.max(1))?)?)
    }
    /// Asks for the words in files it has not read yet, such as PDFs, so that [`search`](Self::search) finds them. For
    /// databases with `files` in [`enable_search_with`](Self::enable_search_with), before searching or after a sync.
    /// `text` returns None if there is nothing to read. If it fails, the file comes again the next time; returns how
    /// many those are.
    pub fn read_files<E>(&self, mut text: impl FnMut(&UnreadFile) -> Result<Option<String>, E>) -> Result<usize> {
        let (mut after, mut left) = (String::new(), 0);
        loop {
            let files: Vec<UnreadFile> = self.ask(json!({ "do": "unreadFiles", "after": after, "limit": 50 }))?;
            let Some(last) = files.last() else { return Ok(left) };
            after = last.id.clone();
            for file in &files {
                let taken = text(file).ok().and_then(|t| self.core.take_file_text(&self.name, &file.id, t.as_deref()).ok());
                left += usize::from(taken.is_none());
            }
        }
    }

    // ---- history

    /// Changes of a document, the oldest first. `from` is 0, or [`History::next`] of the page before.
    pub fn history(&self, id: &str, from: usize, limit: usize) -> Result<History> {
        Ok(serde_json::from_str(&self.core.history(&self.name, id, from, limit)?)?)
    }
    /// The document as it was after a change, by its id.
    pub fn document_after<T: DeserializeOwned>(&self, id: &str, change: &str) -> Result<Option<T>> {
        Ok(self.core.doc_after(&self.name, id, change)?.map(|d| serde_json::from_str(&d)).transpose()?)
    }
    /// The document reads as it did after a change. What came in between stays in its history.
    pub fn restore(&self, id: &str, change: &str) -> Result<()> {
        Ok(self.core.restore_doc(&self.name, id, change)?)
    }

    // ---- files

    pub fn files(&self, id: &str) -> Result<Vec<Attachment>> {
        Ok(serde_json::from_str(&self.core.files(&self.name, id)?)?)
    }
    /// Of any size, from the disk, under the name it has there. Returns the id of the file.
    pub fn add_file_from(&self, id: &str, path: impl AsRef<Path>, mime_type: &str) -> Result<String> {
        let path = path.as_ref();
        let name = path.file_name().ok_or_else(|| Error::new("this path names no file"))?.to_string_lossy();
        self.add_file_stream(id, &name, mime_type, std::fs::File::open(path)?)
    }
    /// From memory.
    pub fn add_file(&self, id: &str, name: &str, mime_type: &str, bytes: &[u8]) -> Result<String> {
        self.add_file_stream(id, name, mime_type, bytes)
    }
    /// From anything that can be read, such as an answer from the network. If it breaks off, nothing of it stays.
    pub fn add_file_stream(&self, id: &str, name: &str, mime_type: &str, content: impl Read) -> Result<String> {
        Ok(self.core.attach(&self.name, id, name, mime_type, content)?)
    }
    /// More at the end of a file. There is no other way to change one: add the new version and remove the old.
    pub fn append_to_file(&self, id: &str, file: &str, content: impl Read) -> Result<()> {
        Ok(self.core.append(&self.name, id, file, content)?)
    }
    /// For a new file that comes piece by piece from something that cannot be read as [`Read`].
    pub fn write_file(&self, id: &str, name: &str, mime_type: &str) -> Result<FileWriter> {
        Ok(FileWriter(self.core.write_file(&self.name, id, name, mime_type)?))
    }
    pub fn read_file(&self, id: &str, file: &str) -> Result<Vec<u8>> {
        Ok(self.core.file(&self.name, id, file)?)
    }
    pub fn read_file_range(&self, id: &str, file: &str, bytes: Range<u64>) -> Result<Vec<u8>> {
        Ok(self.core.file_range(&self.name, id, file, bytes.start, bytes.end)?)
    }
    /// For reading here and there, or piece by piece.
    pub fn open_file(&self, id: &str, file: &str) -> Result<ReadableFile> {
        Ok(ReadableFile { core: self.core.open_file(&self.name, id, file)?, at: 0 })
    }
    pub fn save_file(&self, id: &str, file: &str, to: impl AsRef<Path>) -> Result<()> {
        Ok(self.core.save_file(&self.name, id, file, to.as_ref())?)
    }
    pub fn remove_file(&self, id: &str, file: &str) -> Result<()> {
        Ok(self.core.remove_file(&self.name, id, file)?)
    }
}
