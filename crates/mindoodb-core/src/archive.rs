//! Document archives: chosen documents with their whole history, their files and who
//! wrote what, as a set of files (reference: `core/archive/documentArchive.ts`, which
//! describes the layout; the format is the same).
//!
//! For support: a document broke on somebody's devices, they export it, and a developer
//! imports it into a new database to look into it.
//!
//! The content is decrypted, so an archive is only as safe as what it travels in.
//! Zipping and encrypting it is up to the caller.
use crate::copy::Rewrite;
use crate::crypto::{b64, sha256_hex, unb64, verify_ed25519};
use crate::db::Db;
use crate::doc::is_state;
use crate::keys::DEFAULT_KEY;
use crate::trust::DIRECTORY_DB;
use crate::{clock, ids, plan, value, Entry, EntryMeta};
use anyhow::{ensure, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};

pub const FORMAT: &str = "mindoodb-document-archive";
/// The version this code writes and the highest it reads.
pub const VERSION: u64 = 1;
/// For a zipped archive.
pub const EXTENSION: &str = ".mdbdocs";
const MANIFEST: &str = "manifest.json";
const SIGNATURE: &str = "manifest.sig";
const AUTHORS: &str = "authors.json";

/// Content by relative path.
pub type Files = BTreeMap<String, Vec<u8>>;

#[derive(Clone, Copy, Default)]
pub struct ExportOptions<'a> {
    /// Texts for the reader: a server or "Local", the tenant's display name, what went wrong.
    pub location: Option<&'a str>,
    pub tenant_label: Option<&'a str>,
    pub note: Option<&'a str>,
    pub cancel: Option<&'a AtomicBool>,
}
#[derive(Clone, Copy, Default)]
pub struct ImportOptions<'a> {
    /// The key of the imported entries. Otherwise the original one within the same
    /// tenant, else `default`.
    pub key_id: Option<&'a str>,
    /// Only these documents.
    pub doc_ids: Option<&'a [&'a str]>,
    /// Also what did not count in the source, for example changes of a revoked device.
    /// It counts here, because whoever imports signs it.
    pub with_refused: bool,
    /// Writes without asking the access rules.
    pub skip_rules: bool,
    /// Stops before the next document.
    pub cancel: Option<&'a AtomicBool>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Manifest {
    pub format: String,
    pub version: u64,
    pub content: String,
    pub created_at: String,
    pub source: Source,
    pub exported_by: Exporter,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub documents: Vec<Summary>,
    /// SHA-256 of every other file.
    #[serde(default)]
    pub files: BTreeMap<String, String>,
}
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Source {
    pub tenant_id: String,
    pub db_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_label: Option<String>,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Exporter {
    pub signing_public_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    pub doc_id: String,
    pub entry_count: usize,
    pub chunk_count: usize,
    pub attachment_count: usize,
    pub head_entry_ids: Vec<String>,
    pub first_created_at: i64,
    pub last_created_at: i64,
    pub deleted: bool,
}
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Author {
    pub signing_public_key: String,
    /// None if the source did not know the key.
    pub username: Option<String>,
    /// Zero for the author of entries that others copied.
    pub entry_count: usize,
}

/// A checked archive.
#[derive(Clone, Debug)]
pub struct Archive {
    pub manifest: Manifest,
    pub authors: Vec<Author>,
    pub documents: Vec<ArchivedDoc>,
    /// Whether the manifest is as the key that it names signed it. That does not say
    /// whose key it is.
    pub signature: ManifestSignature,
}
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ManifestSignature {
    Verified,
    Invalid,
    Missing,
}
#[derive(Clone, Debug)]
pub struct ArchivedDoc {
    pub summary: Summary,
    /// What builds on another entry comes after it. `data` is not encrypted.
    pub entries: Vec<Entry>,
    pub chunks: Vec<Entry>,
}

#[derive(Debug, PartialEq)]
pub enum ArchiveError {
    /// Malformed, too new or changed after the export.
    Format(String),
    /// These documents exist in the target.
    Exists(Vec<String>),
}
impl fmt::Display for ArchiveError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::Format(s) => f.write_str(s),
            Self::Exists(ids) => write!(
                f,
                "These documents already exist in the target database: {}. Import the archive into a new database instead.",
                ids.join(", ")
            ),
        }
    }
}
impl std::error::Error for ArchiveError {}
fn bad<T>(why: String) -> Result<T> {
    Err(ArchiveError::Format(why).into())
}

#[derive(Debug, Default, PartialEq)]
pub struct ImportCheck {
    pub existing: Vec<String>,
    pub new: Vec<String>,
}
#[derive(Debug, Default, PartialEq)]
pub struct Imported {
    pub doc_ids: Vec<String>,
    pub entries: usize,
    pub chunks: usize,
    /// Entries left out because they did not count in the source.
    pub refused: usize,
    pub cancelled: bool,
}

fn pretty(v: &impl Serialize) -> Result<Vec<u8>> {
    let mut out = serde_json::to_vec_pretty(v)?;
    out.push(b'\n');
    Ok(out)
}
/// Ids become file names once somebody unpacks the archive.
fn segment(id: &str) -> Result<&str> {
    match id.is_empty() || id == "." || id == ".." || id.contains(['/', '\\', '\0']) {
        true => bad(format!("Unsafe id for an archive path: {id:?}")),
        false => Ok(id),
    }
}
fn attachment_of(m: &EntryMeta) -> &str {
    let named = m.extra.get("attachmentId").and_then(Value::as_str);
    named.or_else(|| Some(ids::parse_chunk_id(&m.id)?.attachment_id)).unwrap_or("unknown")
}
fn stopped(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|c| c.load(Ordering::Relaxed))
}

impl Db<'_> {
    /// The documents as an archive in memory.
    pub fn export_archive(&self, doc_ids: &[&str], o: &ExportOptions) -> Result<Files> {
        let mut files = Files::new();
        self.write_archive(doc_ids, o, &mut |path, data| {
            files.insert(path.into(), data);
            Ok(())
        })?;
        Ok(files)
    }

    /// Hands over one file after the other; the manifest and its signature come last.
    /// Everything there is goes in, also entries that do not count. Those are marked.
    pub fn write_archive(&self, doc_ids: &[&str], o: &ExportOptions, sink: &mut dyn FnMut(&str, Vec<u8>) -> Result<()>) -> Result<()> {
        ensure!(!doc_ids.is_empty(), "Choose at least one document to export.");
        let (keys, mut hashes) = (self.tenant.ring(), BTreeMap::new());
        let mut write = |path: String, data: Vec<u8>| {
            let hash = sha256_hex(&data);
            sink(&path, data)?;
            hashes.insert(path, hash);
            Ok::<_, anyhow::Error>(())
        };
        let (mut documents, mut authors, mut seen) = (vec![], BTreeMap::<String, usize>::new(), HashSet::new());
        for doc_id in doc_ids.iter().filter(|id| seen.insert(**id)) {
            let root = format!("documents/{}", segment(doc_id)?);
            let metas = plan::causal(self.metas(&self.store(), doc_id)?);
            ensure!(!metas.is_empty(), "Document {doc_id} does not exist in this database.");
            let good: HashSet<String> = self.valid_metas(doc_id)?.into_iter().map(|m| m.id).collect();
            let mut entries = vec![];
            for m in metas {
                ensure!(!stopped(o.cancel), "The archive operation was cancelled.");
                ensure!(
                    m.recipients.is_none() && !m.decryption_key_id.starts_with(crate::copy::SEALED),
                    "Document {doc_id} is sealed to individual users; sealed documents cannot be exported yet."
                );
                let Some(e) = self.store().get(std::slice::from_ref(&m.id))?.pop() else { continue };
                let mut record = json!(e.meta);
                if !good.contains(&m.id) {
                    record["refused"] = json!(true);
                }
                write(format!("{root}/entries/{}.json", segment(&m.id)?), pretty(&record)?)?;
                write(format!("{root}/changes/{}.bin", m.id), keys.decrypt(&m.decryption_key_id, &e.data)?)?;
                *authors.entry(m.created_by_public_key.clone()).or_default() += 1;
                if let Some(original) = m.provenance.as_ref().and_then(|p| p["source"]["createdByPublicKey"].as_str()) {
                    authors.entry(original.into()).or_default();
                }
                entries.push(e.meta);
            }
            let store = self.files_store()?;
            let mut metas = store.lock().unwrap().doc_metas(doc_id)?;
            metas.retain(|m| m.entry_type == "attachment_chunk");
            let directory = self.tenant.directory()?;
            let mut chunks = vec![];
            for m in plan::causal(metas) {
                ensure!(!stopped(o.cancel), "The archive operation was cancelled.");
                let Some(e) = store.lock().unwrap().get(std::slice::from_ref(&m.id))?.pop() else { continue };
                let mut record = json!(e.meta);
                if directory.judge(&m, &self.id)?.is_some() {
                    record["refused"] = json!(true);
                }
                let folder = format!("{root}/attachments/{}", segment(attachment_of(&m))?);
                write(format!("{folder}/entries/{}.json", segment(&m.id)?), pretty(&record)?)?;
                write(format!("{folder}/chunks/{}.bin", m.id), keys.decrypt_file(&m.decryption_key_id, &e.data)?)?;
                chunks.push(e.meta);
            }
            let summary = summary(doc_id, &entries, &chunks);
            write(format!("{root}/document.json"), pretty(&summary)?)?;
            let history = json!({
                "docId": doc_id,
                "entries": entries.iter().map(|m| json!({
                    "id": m.id, "entryType": m.entry_type, "createdAt": m.created_at,
                    "createdByPublicKey": m.created_by_public_key, "dependencyIds": m.dependency_ids,
                })).collect::<Vec<_>>(),
                "chunks": chunks.iter().map(|m| json!({
                    "id": m.id, "attachmentId": attachment_of(m), "dependencyIds": m.dependency_ids,
                })).collect::<Vec<_>>(),
            });
            write(format!("{root}/history.json"), pretty(&history)?)?;
            documents.push(summary);
        }
        // Without the key of the directory there are only hashes of names.
        let name = |key: &str| self.tenant.user_of_device(key).map(|n| n.filter(|n| n.contains('=')));
        let mut authors = authors
            .into_iter()
            .map(|(key, entry_count)| Ok(Author { username: name(&key)?, signing_public_key: key, entry_count }))
            .collect::<Result<Vec<_>>>()?;
        authors.sort_by_key(|a| std::cmp::Reverse(a.entry_count));
        write(AUTHORS.into(), pretty(&authors)?)?;

        let (who, text) = (&self.tenant.who, |t: Option<&str>| t.filter(|t| !t.is_empty()).map(String::from));
        let manifest = pretty(&Manifest {
            format: FORMAT.into(),
            version: VERSION,
            content: "plain".into(),
            created_at: value::iso(clock::now()),
            source: Source {
                tenant_id: self.tenant.id().into(),
                db_id: self.id.clone(),
                location: text(o.location),
                tenant_label: text(o.tenant_label),
            },
            exported_by: Exporter { signing_public_key: who.signing_public_pem.clone(), username: text(Some(&who.username)) },
            note: text(o.note),
            documents,
            files: hashes,
        })?;
        let signature = b64(&who.sign(&manifest)).into_bytes();
        sink(MANIFEST, manifest)?;
        sink(SIGNATURE, signature)
    }

    /// Which documents of the archive exist here.
    pub fn check_archive(&self, archive: &Archive) -> Result<ImportCheck> {
        self.check(&archive.documents.iter().collect::<Vec<_>>())
    }
    fn check(&self, documents: &[&ArchivedDoc]) -> Result<ImportCheck> {
        let (mut out, files) = (ImportCheck::default(), self.files_store()?);
        for d in documents {
            let id = &d.summary.doc_id;
            let there = self.store().has_doc(id)? || !files.lock().unwrap().doc_metas(id)?.is_empty();
            if there { &mut out.existing } else { &mut out.new }.push(id.clone());
        }
        Ok(out)
    }

    /// Writes the documents into this database, which must not have them yet. Entries
    /// keep their ids and what they build on. They get a key of this tenant, the
    /// signature of the current user and the time of the import, and name the original
    /// with its author (`EntryMeta::origin`). That record vouches for the original
    /// entry, not for the content being the same.
    pub fn import_archive(&self, archive: &Archive, o: &ImportOptions) -> Result<Imported> {
        ensure!(self.id != DIRECTORY_DB, "an archive cannot be imported into the tenant directory");
        let who = &self.tenant.who;
        self.check_writable(who)?;
        let documents: Vec<&ArchivedDoc> =
            archive.documents.iter().filter(|d| o.doc_ids.is_none_or(|ids| ids.contains(&d.summary.doc_id.as_str()))).collect();
        let existing = self.check(&documents)?.existing;
        if !existing.is_empty() {
            return Err(ArchiveError::Exists(existing).into());
        }
        let source = &archive.manifest.source;
        let key_id = |m: &EntryMeta| match o.key_id {
            Some(id) => id.to_string(),
            None if source.tenant_id == self.tenant.id() => m.decryption_key_id.clone(),
            None => DEFAULT_KEY.into(),
        };

        // Everything that can be wrong is checked before anything is written.
        let (keys, files, mut out) = (self.tenant.ring(), self.files_store()?, Imported::default());
        let mut plans = vec![];
        for d in &documents {
            let all = |entries: &[Entry]| -> Vec<EntryMeta> { entries.iter().map(|e| e.meta.clone()).collect() };
            let (mut entries, mut chunks) = (all(&d.entries), all(&d.chunks));
            if !o.with_refused {
                let count = entries.len() + chunks.len();
                entries.retain(|m| !refused(m));
                chunks.retain(|m| !refused(m));
                entries = plan::causal(plan::grounded(entries));
                out.refused += count - entries.len() - chunks.len();
                ensure!(!entries.is_empty(), "Nothing of document {} counted in the source.", d.summary.doc_id);
            }
            for m in entries.iter().chain(&chunks) {
                ensure!(keys.has(&key_id(m)), "The key \"{}\" for {} is not here. Name another one.", key_id(m), m.id);
            }
            if !o.skip_rules {
                let me = who.signing_public_pem.as_str();
                let writes = entries.iter().map(|m| (m.entry_type.clone(), me.to_string()));
                self.ask_rules(writes, Some((me, crate::trust::HEAD)))?;
            }
            let ids = |metas: &[EntryMeta]| metas.iter().map(|m| m.id.clone()).collect::<Vec<_>>();
            let (entry_ids, chunk_ids) = (ids(&entries), ids(&chunks));
            let taken = self.store().present(&entry_ids)?.len() + files.lock().unwrap().present(&chunk_ids)?.len();
            ensure!(taken == 0, "Entries of document {} exist in the target database under another document", d.summary.doc_id);
            plans.push((*d, entry_ids, chunk_ids));
        }

        for (d, entry_ids, chunk_ids) in plans {
            if stopped(o.cancel) {
                out.cancelled = true;
                break;
            }
            let start = clock::now() - (entry_ids.len() + chunk_ids.len()) as i64 + 1;
            let build = |e: &Entry, i: usize, file: bool| {
                let key_id = key_id(&e.meta);
                let data = if file { keys.encrypt_file(&key_id, &e.data)? } else { keys.encrypt(&key_id, &e.data)? };
                Rewrite {
                    who,
                    doc_id: &d.summary.doc_id,
                    new_id: &|id| id.to_string(),
                    key_id: &key_id,
                    data: Some((data, e.data.len())),
                    created_at: start + i as i64,
                    provenance: Some(e.meta.as_origin(&source.tenant_id, &source.db_id)?),
                }
                .apply(Entry { meta: e.meta.clone(), data: vec![] })
            };
            let write = || {
                // Files first: a document must not name what is not there.
                let by_id: HashMap<&str, &Entry> = d.chunks.iter().chain(&d.entries).map(|e| (e.meta.id.as_str(), e)).collect();
                for (i, id) in chunk_ids.iter().enumerate() {
                    files.lock().unwrap().put(&[build(by_id[id.as_str()], i, true)?])?;
                }
                let entries = entry_ids.iter().enumerate().map(|(i, id)| build(by_id[id.as_str()], chunk_ids.len() + i, false));
                self.store().put(&entries.collect::<Result<Vec<_>>>()?)
            };
            if let Err(e) = write() {
                // Files alone would count as an existing document next time.
                files.lock().unwrap().delete(&chunk_ids)?;
                return Err(e);
            }
            out.entries += entry_ids.len();
            out.chunks += chunk_ids.len();
            out.doc_ids.push(d.summary.doc_id.clone());
        }
        Ok(out)
    }
}
fn refused(m: &EntryMeta) -> bool {
    m.extra.get("refused") == Some(&json!(true))
}

fn summary(doc_id: &str, entries: &[EntryMeta], chunks: &[EntryMeta]) -> Summary {
    let named: HashSet<&String> = entries.iter().flat_map(|m| &m.dependency_ids).collect();
    let mut head_entry_ids: Vec<String> = entries.iter().map(|m| &m.id).filter(|id| !named.contains(id)).cloned().collect();
    head_entry_ids.sort();
    let times = || entries.iter().map(|m| m.created_at);
    Summary {
        doc_id: doc_id.into(),
        entry_count: entries.len(),
        chunk_count: chunks.len(),
        attachment_count: chunks.iter().map(attachment_of).collect::<BTreeSet<_>>().len(),
        head_entry_ids,
        first_created_at: times().min().unwrap_or(0),
        last_created_at: times().max().unwrap_or(0),
        deleted: plan::is_deleted(entries.iter()),
    }
}

impl Archive {
    /// Checks format and version, the hash of every file, and that no other file is there.
    pub fn read(mut files: Files) -> Result<Archive> {
        // The version decides how to read the rest.
        let raw: Value = parse(&files, MANIFEST)?;
        if raw["format"] != FORMAT {
            return bad("This file is not a MindooDB document archive.".into());
        }
        if raw["version"].as_u64().is_none_or(|v| v > VERSION) {
            return bad(format!("Archive version {} is newer than this software understands.", raw["version"]));
        }
        if raw["content"] != "plain" {
            return bad(format!("Archive content {} is not supported.", raw["content"]));
        }
        let manifest: Manifest = parse(&files, MANIFEST)?;
        for (path, hash) in &manifest.files {
            match files.get(path) {
                None => return bad(format!("The archive is missing {path}.")),
                Some(data) if sha256_hex(data) != *hash => return bad(format!("{path} was changed after the export.")),
                Some(_) => {}
            }
        }
        if let Some(path) = files.keys().find(|p| ![MANIFEST, SIGNATURE].contains(&p.as_str()) && !manifest.files.contains_key(*p)) {
            return bad(format!("{path} is not listed in the manifest."));
        }
        let signature = match files.get(SIGNATURE) {
            None => ManifestSignature::Missing,
            Some(sig) => {
                let ok = || {
                    let sig = unb64(std::str::from_utf8(sig)?.trim())?;
                    verify_ed25519(&manifest.exported_by.signing_public_key, &files[MANIFEST], &sig)
                };
                if ok().unwrap_or(false) {
                    ManifestSignature::Verified
                } else {
                    ManifestSignature::Invalid
                }
            }
        };
        let authors = if files.contains_key(AUTHORS) { parse(&files, AUTHORS)? } else { vec![] };

        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Line {
            id: String,
            attachment_id: Option<String>,
        }
        #[derive(Deserialize)]
        struct History {
            entries: Vec<Line>,
            chunks: Vec<Line>,
        }
        let (mut documents, mut seen) = (vec![], HashSet::new());
        for summary in &manifest.documents {
            let root = format!("documents/{}", segment(&summary.doc_id)?);
            let history: History = parse(&files, &format!("{root}/history.json"))?;
            // Whoever wrote the archive chooses the ids, so nothing may come twice.
            let mut entry = |folder: &str, data: &str, id: &str, file: bool| {
                let meta: EntryMeta = parse(&files, &format!("{folder}/entries/{}.json", segment(id)?))?;
                let kind = if file { meta.entry_type == "attachment_chunk" } else { is_state(&meta) };
                match files.remove(&format!("{folder}/{data}/{id}.bin")) {
                    Some(data) if meta.id == id && meta.doc_id == summary.doc_id && kind && seen.insert(id.to_string()) => {
                        Ok(Entry { meta, data })
                    }
                    _ => bad(format!("Entry {id} of {} is incomplete.", summary.doc_id)),
                }
            };
            let entries = history.entries.iter().map(|l| entry(&root, "changes", &l.id, false)).collect::<Result<Vec<_>>>()?;
            let mut chunks = vec![];
            for l in &history.chunks {
                let folder = format!("{root}/attachments/{}", segment(l.attachment_id.as_deref().unwrap_or("unknown"))?);
                chunks.push(entry(&folder, "chunks", &l.id, true)?);
            }
            if entries.is_empty() || documents.iter().any(|d: &ArchivedDoc| d.summary.doc_id == summary.doc_id) {
                return bad(format!("Document {} is empty or listed twice.", summary.doc_id));
            }
            documents.push(ArchivedDoc { summary: summary.clone(), entries, chunks });
        }
        Ok(Archive { manifest, authors, documents, signature })
    }
}
fn parse<T: DeserializeOwned>(files: &Files, path: &str) -> Result<T> {
    let Some(data) = files.get(path) else { return bad(format!("The archive is missing {path}.")) };
    serde_json::from_slice(data).or_else(|e| bad(format!("{path} cannot be read: {e}")))
}
