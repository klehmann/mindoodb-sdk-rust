//! Finding documents by the words in them (reference: `DocumentFullTextIndex.ts`,
//! `docs/fulltext-search.md`). A database is only searched if its setup says so. The
//! index follows the summary, which says what changed, and is brought up to date by
//! whoever searches.
mod config;
mod extract;
mod html;
mod index;
mod scores;
#[cfg(test)]
mod tests;
mod vectors;
mod words;

pub use config::{ExtractionConfig, TextConfig, MAX_FIELD_BYTES};
pub use extract::{plain_text, text_fields};
pub use html::{html_to_text, looks_like_html};
pub use index::{TextHit, UnreadFile};
pub use vectors::{Near, MAX_VECTOR};
pub use words::phrases;

use index::Index;
pub(crate) use scores::Scores;

use crate::db::Db;
use crate::doc::Document;
use crate::draft::SETUP_DOC;
use crate::files::Attachment;
use crate::lock::{Mutex, MutexGuard};
use crate::parallel;
use crate::query::QueryError;
use crate::store::SharedStore;
use crate::summary;
use crate::summary::sql::Condition;
use crate::summary::{is_storage, Coverage, Position, Progress, Select, Summary, UpdateOptions};
use crate::value::{clip, utf16_len};
use anyhow::Result;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

/// In the directory of the database.
pub(crate) const FILE: &str = "fulltext.cache";
/// Where the configurations are in the setup document.
const SETUP_FIELD: &str = "fulltextSetup";
const EXTRACTION_FIELD: &str = "extractionSetup";
/// The name of the field with the text of files.
pub const ATTACHMENTS: &str = "_attachments";
/// Larger files are not read for their text.
const MAX_FILE: u64 = 16 * 1024 * 1024;
pub(crate) const NOT_ENABLED: &str = "fulltext-not-enabled";

/// Words to look for.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct TextSearch {
    pub query: String,
    /// Only in these, as the configuration names them, or `ATTACHMENTS`.
    pub fields: Option<Vec<String>>,
    /// Also longer words that begin so.
    pub prefix: bool,
    /// Also similar words: so many letters may be different, or below 1 such a part of
    /// them.
    pub fuzzy: f64,
    /// One of the words is enough.
    pub any: bool,
}
impl TextSearch {
    pub fn of(query: &str) -> Self {
        Self { query: query.into(), fields: None, prefix: true, fuzzy: 0.0, any: false }
    }
    pub fn fields(self, fields: &[&str]) -> Self {
        Self { fields: Some(fields.iter().map(|f| f.to_string()).collect()), ..self }
    }
    pub fn whole_words(self) -> Self {
        Self { prefix: false, ..self }
    }
    pub fn fuzzy(self, fuzzy: f64) -> Self {
        Self { fuzzy, ..self }
    }
    pub fn any(self) -> Self {
        Self { any: true, ..self }
    }
}
impl From<&str> for TextSearch {
    fn from(query: &str) -> Self {
        Self::of(query)
    }
}
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct TextResult {
    pub hits: Vec<TextHit>,
    pub coverage: Coverage,
}
impl TextResult {
    pub fn doc_ids(&self) -> Vec<&str> {
        self.hits.iter().map(|h| h.doc_id.as_str()).collect()
    }
}

/// Reads the text of files. Whatever goes wrong there is as if there were none.
pub trait TextExtractor: Send + Sync {
    fn supports(&self, mime_type: &str, file_name: &str) -> bool;
    fn extract(&self, bytes: &[u8], mime_type: &str, file_name: &str) -> Result<Option<String>>;
}

#[derive(Default)]
struct Read {
    /// The texts and the vectors, by field.
    fields: BTreeMap<String, String>,
    vectors: Vec<(String, Vec<f32>)>,
    /// Those with a text that only the app knows, or will know.
    files: Vec<Attachment>,
}
impl Read {
    fn put(&self, index: &mut Index, doc_id: &str) -> Result<()> {
        index.put(doc_id, &self.fields)?;
        index.put_vectors(doc_id, &self.vectors)?;
        index.put_files(doc_id, &self.files)
    }
}
#[derive(Default)]
struct Rules {
    config: TextConfig,
    /// Given in code: the setup document does not matter.
    fixed: bool,
    /// The revision of the setup document it is from. None: it was not read yet.
    seen: Option<String>,
}
pub(crate) struct Shared {
    store: SharedStore,
    updating: Mutex<()>,
    index: Mutex<Index>,
    rules: Mutex<Rules>,
    extractors: Mutex<Vec<Arc<dyn TextExtractor>>>,
}
impl Shared {
    pub(crate) fn is_of(&self, store: &SharedStore) -> bool {
        Arc::ptr_eq(&self.store, store)
    }
}
/// By the same keys as summaries.
pub(crate) type Indexes = Mutex<HashMap<(String, Option<crate::time::Until>), Arc<Shared>>>;

/// The full-text index of a database. All of the same database see the same.
#[derive(Clone)]
pub struct FullText<'a> {
    db: Db<'a>,
    shared: Arc<Shared>,
}
impl<'a> Db<'a> {
    /// With the configuration of the setup document, unless `fulltext_with` gave another.
    /// Nothing is read before someone searches.
    pub fn fulltext(&self) -> Result<FullText<'a>> {
        let key = self.summary_key();
        let mut all = self.tenant.texts.lock().unwrap();
        if let Some(shared) = all.get(&key).filter(|s| s.is_of(&self.store)) {
            return Ok(FullText { db: self.clone(), shared: shared.clone() });
        }
        let shared = Arc::new(Shared {
            store: self.store.clone(),
            updating: Mutex::default(),
            index: Mutex::new(Index::new(self.loose_dir().as_deref())?),
            rules: Mutex::default(),
            extractors: Mutex::default(),
        });
        if self.until.is_some() {
            all.retain(|(id, until), _| *id != key.0 || until.is_none());
        }
        all.insert(key, shared.clone());
        let f = FullText { db: self.clone(), shared };
        f.open_file();
        Ok(f)
    }
    /// With this configuration from now on, whatever the setup document says.
    pub fn fulltext_with(&self, config: TextConfig) -> Result<FullText<'a>> {
        let f = self.fulltext()?;
        f.set_config(config);
        Ok(f)
    }
    pub fn search(&self, s: impl Into<TextSearch>) -> Result<TextResult> {
        self.fulltext()?.search(&s.into(), None)
    }
    /// The configuration everyone uses for this database. None if there is none.
    pub fn text_setup(&self) -> Result<Option<TextConfig>> {
        Ok(self.setup(SETUP_FIELD)?.as_ref().and_then(TextConfig::from_json))
    }
    pub fn set_text_setup(&self, config: Option<&TextConfig>) -> Result<()> {
        self.set_setup(SETUP_FIELD, config.map(serde_json::to_value).transpose()?)
    }
    pub fn extraction_setup(&self) -> Result<Option<ExtractionConfig>> {
        Ok(self.setup(EXTRACTION_FIELD)?.as_ref().and_then(ExtractionConfig::from_json))
    }
    pub fn set_extraction_setup(&self, config: Option<&ExtractionConfig>) -> Result<()> {
        self.set_setup(EXTRACTION_FIELD, config.map(serde_json::to_value).transpose()?)
    }
    /// Reads files whose text is not stored with them, if the configuration says so. The
    /// first one that supports a file is used. Files that were looked at before are not
    /// read again.
    pub fn add_text_extractor(&self, e: Arc<dyn TextExtractor>) -> Result<()> {
        self.fulltext()?.shared.extractors.lock().unwrap().push(e);
        Ok(())
    }
    pub(crate) fn forget_text(&self, doc_id: &str) -> Result<()> {
        let key = self.summary_key();
        let shared = {
            let mut all = self.tenant.texts.lock().unwrap();
            all.retain(|(id, until), _| *id != key.0 || until.is_none());
            all.get(&key).cloned()
        };
        if let Some(shared) = &shared {
            let mut index = shared.index.lock().unwrap();
            index.write(|i| if i.remove(doc_id)? { i.clean() } else { Ok(()) })?;
        }
        if let Some(path) = self.text_file().filter(|p| crate::disk::exists(p)) {
            match shared {
                Some(shared) => FullText { db: self.clone(), shared }.save()?,
                None => crate::sqlite::delete(&path)?,
            }
        }
        Ok(())
    }
    /// None for drafts, the past and what must not stay here.
    fn text_file(&self) -> Option<std::path::PathBuf> {
        summary::file(self, FILE).filter(|_| self.until.is_none())
    }
}

impl<'a> FullText<'a> {
    #[track_caller]
    fn index(&self) -> MutexGuard<'_, Index> {
        self.shared.index.lock().unwrap()
    }
    /// From now on, whatever the setup document says. The index follows with the next
    /// search.
    pub fn set_config(&self, config: TextConfig) {
        *self.shared.rules.lock().unwrap() = Rules { config, fixed: true, seen: None };
    }
    /// As the setup document says now.
    pub fn config(&self) -> Result<TextConfig> {
        let seen = {
            let r = self.shared.rules.lock().unwrap();
            if r.fixed {
                return Ok(r.config.clone());
            }
            r.seen.clone()
        };
        let metas = self.db.store().doc_metas(SETUP_DOC)?;
        let now: String = metas.iter().map(|m| format!("{} ", m.id)).collect();
        // One whose key comes later is as if there were none.
        let again = seen.as_ref() != Some(&now);
        let read = if again { self.db.text_setup().ok().map(Option::unwrap_or_default) } else { None };
        let mut r = self.shared.rules.lock().unwrap();
        if let Some(config) = read.filter(|_| !r.fixed) {
            (r.config, r.seen) = (config, Some(now));
        }
        Ok(r.config.clone())
    }
    /// Documents with text.
    pub fn len(&self) -> Result<usize> {
        self.index().len()
    }
    pub fn is_empty(&self) -> Result<bool> {
        Ok(self.len()? == 0)
    }
    /// The fields that had text so far.
    pub fn field_names(&self) -> Vec<String> {
        self.index().fields()
    }
    pub fn coverage(&self) -> Coverage {
        if self.index().state.complete {
            Coverage::Full
        } else {
            Coverage::Rebuilding
        }
    }
    /// Takes a document out before the feed says so.
    pub fn remove(&self, doc_id: &str) -> Result<()> {
        self.index().write(|i| i.remove(doc_id)).map(|_| ())
    }
    /// Throws everything away. The next search reads every document.
    pub fn reset(&self) -> Result<()> {
        let mut index = self.index();
        let fingerprint = index.state.fingerprint.clone();
        index.write(|i| i.reset(fingerprint))
    }

    /// The best ones first.
    pub fn search(&self, s: &TextSearch, limit: Option<usize>) -> Result<TextResult> {
        let complete = self.update_with(&UpdateOptions::default())?;
        self.found(s, limit, complete, "Full-text search is not enabled for this database")
    }
    /// For a query or a view, after an update of its own.
    pub(crate) fn matches(&self, s: &TextSearch, o: &UpdateOptions, who: &str) -> Result<TextResult> {
        let complete = self.update_with(o)?;
        self.found(s, None, complete, &format!("{who} has a text clause, but full-text indexing is not enabled for this database"))
    }
    /// The same without an order, for many documents.
    pub(crate) fn scores(&self, s: &TextSearch, o: &UpdateOptions) -> Result<(Arc<Scores>, Coverage)> {
        let complete = self.update_with(o)?;
        self.needs_enabled("Query has a text clause, but full-text indexing is not enabled for this database")?;
        let scores = self.index().scores(s)?;
        Ok((scores, if complete { self.coverage() } else { Coverage::Rebuilding }))
    }
    /// The documents with the nearest vectors, only of `among` if given. After an update.
    pub(crate) fn near(&self, near: &Near, among: Option<&Scores>) -> Result<Arc<Scores>> {
        self.index().nearest(near, among)
    }
    /// Fails if nobody looks at this field.
    pub(crate) fn needs_vectors(&self, field: &str) -> Result<()> {
        if self.is_enabled()? && self.config()?.vectors.iter().any(|f| f == field) {
            return Ok(());
        }
        let message =
            format!("Query looks for near vectors, but \"{field}\" is not one of the vectors in the text setup of this database.");
        Err(QueryError { message, code: Some(NOT_ENABLED) }.into())
    }
    fn needs_enabled(&self, no: &str) -> Result<()> {
        if !self.config()?.enabled || !self.is_enabled()? {
            let message = format!("{no}. Enable it with set_text_setup, or fulltext_with on this device.");
            return Err(QueryError { message, code: Some(NOT_ENABLED) }.into());
        }
        Ok(())
    }
    fn found(&self, s: &TextSearch, limit: Option<usize>, complete: bool, no: &str) -> Result<TextResult> {
        self.needs_enabled(no)?;
        let hits = self.index().search(s, limit)?;
        Ok(TextResult { hits, coverage: if complete { self.coverage() } else { Coverage::Rebuilding } })
    }
    /// Whether the configuration wants an index, and the database is not too large for one
    /// in memory. On disk every one has room.
    pub fn is_enabled(&self) -> Result<bool> {
        let c = self.config()?;
        let too_large = || Ok::<_, anyhow::Error>(self.db.store().changed_docs(0, self.db.until)?.len() > c.max_memory_documents);
        let in_memory = self.db.loose_dir().is_none();
        Ok(c.wants_any() && (!in_memory || c.max_memory_documents == 0 || !too_large()?))
    }
    pub fn update(&self) -> Result<()> {
        self.update_with(&UpdateOptions::default()).map(|_| ())
    }
    /// Returns whether it is complete. If `progress` stopped it, the next one goes on
    /// from there.
    pub fn update_with(&self, o: &UpdateOptions) -> Result<bool> {
        let _one = self.shared.updating.lock().unwrap();
        self.replace_damaged()?;
        let done = self.run(o);
        if done.is_err() && self.replace_damaged()? {
            return self.run(o);
        }
        done
    }
    /// Returns whether it was. The new one is empty and has to follow from the beginning.
    fn replace_damaged(&self) -> Result<bool> {
        if !self.index().is_damaged() {
            return Ok(false);
        }
        self.index().start_again()?;
        Ok(true)
    }
    fn run(&self, o: &UpdateOptions) -> Result<bool> {
        let mut done = 0;
        loop {
            let config = self.config()?;
            let print = config.fingerprint();
            let enabled = self.is_enabled()?;
            {
                let mut index = self.index();
                if index.state.fingerprint != print || (!enabled && index.state.position.is_some()) {
                    index.write(|i| i.reset(print.clone()))?;
                }
            }
            if !enabled {
                self.index().leave_file()?;
                return Ok(true);
            }
            if self.index().left {
                self.open_file();
                self.index().left = false;
                continue;
            }
            let summary = self.db.all_docs()?;
            if !summary.update_with(o)? {
                return Ok(false);
            }
            if !self.take_over(&summary, o)? {
                return Ok(false);
            }
            if !self.follow(&summary, &config, o, &mut done)? {
                return Ok(false);
            }
            // Someone may have changed it meanwhile.
            if self.config()?.fingerprint() == print {
                break;
            }
        }
        Ok(true)
    }
    /// A draft starts with the live index. What the live database changed since the summary was
    /// copied has a new place in the summary of the draft, so it is read again.
    fn take_over(&self, summary: &Summary<'a>, o: &UpdateOptions) -> Result<bool> {
        let copied_at = summary.copied_at().filter(|_| self.db.draft.is_some());
        let Some(at) = copied_at.filter(|_| self.index().state.position.is_none()) else { return Ok(true) };
        let live = self.db.tenant().open_db(self.db.id())?.fulltext()?;
        if !live.update_with(o)? {
            return Ok(false);
        }
        let mut from = live.index();
        let mut index = self.index();
        if from.state.complete && from.state.fingerprint == index.state.fingerprint {
            let state = index::State { position: Some(at), ..from.state.clone() };
            *index = from.copy(state, self.db.loose_dir().as_deref())?;
        }
        Ok(true)
    }
    /// Reads what changed in the summary since the last time.
    fn follow(&self, summary: &Summary<'a>, config: &TextConfig, o: &UpdateOptions, done: &mut usize) -> Result<bool> {
        let position = self.index().state.position.clone();
        let (now, removed) = summary.removed_since(position.as_ref())?;
        let mut at = match (&removed, &position) {
            (Some(_), Some(p)) => p.seq,
            _ => {
                let mut index = self.index();
                let print = index.state.fingerprint.clone();
                index.write(|i| i.reset(print))?;
                0
            }
        };
        {
            let mut index = self.index();
            index.write(|index| {
                for id in removed.into_iter().flatten() {
                    index.remove(&id)?;
                }
                index.state.position = Some(Position { seq: at, ..now.clone() });
                Ok(())
            })?;
        }
        let total = if o.progress.is_some() { *done + summary.count(&Condition::since(at))? } else { 0 };
        let batch = o.batch.max(1);
        loop {
            let select = Select { order: Some("seq".into()), limit: Some(batch), offset: 0 };
            let page = summary.read().all(&Condition::since(at), &select)?;
            let read = parallel::map(&page, |e| self.read(&e.doc_id, config)).into_iter().collect::<Result<Vec<_>>>()?;
            let is_last = page.len() < batch;
            {
                let mut index = self.index();
                index.write(|index| {
                    for (e, read) in page.iter().zip(read) {
                        read.put(index, &e.doc_id)?;
                        at = e.seq;
                    }
                    let seq = if is_last { at.max(now.seq) } else { at };
                    index.state.position = Some(Position { seq, ..now.clone() });
                    index.state.complete |= is_last;
                    Ok(())
                })?;
            }
            *done += page.len();
            let origin = self.db.origin();
            let p = Progress { processed: *done, total: total.max(*done), origin: &origin, what: "fulltext" };
            let go_on = o.progress.is_none_or(|f| f(p));
            if is_last || !go_on {
                return Ok(is_last);
            }
        }
    }
    fn read(&self, id: &str, config: &TextConfig) -> Result<Read> {
        let doc = match self.db.load_passing(id) {
            Ok(doc) => doc,
            Err(e) if is_storage(&e) => return Err(e),
            // Gone since then, or its key is.
            Err(_) => return Ok(Read::default()),
        };
        let vectors: Vec<_> = config.vectors.iter().filter_map(|f| Some((f.clone(), vectors::of_doc(&doc, f)?))).collect();
        if !config.enabled {
            return Ok(Read { vectors, ..Default::default() });
        }
        let mut fields = extract::of_doc(&doc, config)?;
        let mut files = vec![];
        fields.extend(self.text_of_files(&doc, config, &mut files)?.map(|t| (ATTACHMENTS.to_string(), t)));
        Ok(Read { fields, vectors, files })
    }
    /// What is stored with them, or what the extractors of this device or the app read. The others are
    /// `for_app`.
    fn text_of_files(&self, doc: &Document, config: &TextConfig, for_app: &mut Vec<Attachment>) -> Result<Option<String>> {
        let extractors = if config.attachments { self.shared.extractors.lock().unwrap().clone() } else { vec![] };
        let mut left = if config.max_field_bytes == 0 { usize::MAX } else { config.max_field_bytes };
        let mut parts = vec![];
        for a in doc.attachments().unwrap_or_default() {
            let text = match (&a.extracted_text, a.extraction_status) {
                (Some(text), _) => Some(text.clone()),
                // Another device tried already.
                (None, Some(_)) => None,
                (None, None) if a.size > MAX_FILE => None,
                (None, None) => match extractors.iter().find(|e| e.supports(&a.mime_type, &a.file_name)) {
                    Some(e) => (self.db.read_attachment(doc, &a.attachment_id).ok())
                        .and_then(|bytes| e.extract(&bytes, &a.mime_type, &a.file_name).ok()?),
                    None if config.attachments => {
                        let known = self.index().text_of_file(&a)?;
                        for_app.push(a);
                        known.flatten()
                    }
                    None => None,
                },
            };
            if let Some(text) = text.filter(|t| left > 0 && !t.trim().is_empty()) {
                let text = clip(&text, left);
                left -= utf16_len(text);
                parts.push(text.to_string());
            }
        }
        Ok((!parts.is_empty()).then(|| parts.join(" ")))
    }

    // ---- files that the app reads

    /// Files without a stored text that no extractor here can read, if the configuration wants files.
    /// The app may read them, one after the other, and say so with `take_file_text`. `after` is the
    /// last file of the page before, or empty.
    pub fn unread_files(&self, after: &str, limit: usize) -> Result<Vec<UnreadFile>> {
        if !self.config()?.attachments {
            return Ok(vec![]);
        }
        self.update()?;
        self.index().unread_files(after, limit)
    }
    /// What the app read in the file, or None if there is nothing to read. It stays in the index of
    /// this device, until the file changes. For everyone there is `Editor::set_extracted_text`.
    pub fn take_file_text(&self, attachment_id: &str, text: Option<&str>) -> Result<()> {
        let _one = self.shared.updating.lock().unwrap();
        let config = self.config()?;
        let max = if config.max_field_bytes == 0 { usize::MAX } else { config.max_field_bytes };
        let text = text.filter(|t| !t.trim().is_empty()).map(|t| clip(t, max));
        let Some(doc_id) = self.index().write(|i| i.take_text(attachment_id, text))? else { return Ok(()) };
        if text.is_some() {
            let read = self.read(&doc_id, &config)?;
            self.index().write(|i| read.put(i, &doc_id))?;
        }
        Ok(())
    }

    // ---- the file

    /// One that cannot be read is built again.
    fn open_file(&self) {
        let Some(path) = self.db.text_file() else { return };
        let key = self.db.tenant.cache_file_key(&format!("{}/fulltext", self.db.id));
        let index = Index::open(&path, &key);
        if let Ok(index) = index {
            *self.index() = index;
        }
    }
    /// The words are on disk as soon as they are known. This puts the last ones where a loss
    /// of power cannot reach them, and leaves nothing of the older ones.
    pub fn save(&self) -> Result<()> {
        self.index().settle()?;
        Ok(())
    }
}
impl crate::Tenant {
    pub(crate) fn wipe_texts(&self, db_id: &str) -> Result<()> {
        for ((id, _), shared) in self.texts.lock().unwrap().iter() {
            if id == db_id {
                shared.index.lock().unwrap().leave_file()?;
            }
        }
        self.dir.as_ref().map_or(Ok(()), |dir| crate::sqlite::delete(&dir.join(db_id).join(FILE)))
    }
    pub(crate) fn save_texts(&self) -> Result<()> {
        let open: Vec<_> = self.texts.lock().unwrap().iter().map(|(k, s)| (k.clone(), s.clone())).collect();
        for ((id, until), shared) in open {
            // Drafts and what must not stay here have a colon.
            if !id.contains(':') && until.is_none() {
                FullText { db: self.db(&id, shared.store.clone(), false), shared }.save()?;
            }
        }
        Ok(())
    }
}
