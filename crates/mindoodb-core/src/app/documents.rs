//! What an app does with documents beyond reading and writing them: who may read one, copies,
//! conflicts, archives, and the words in files that only the app can read. As JSON, so that each
//! platform needs one call; `database.rs` has the same for a client with the interface of the
//! TypeScript variant.
use super::database::named;
use super::{full_name, others, App};
use crate::conflicts::Search;
use crate::copy::{CopyOptions, Target};
use crate::db::NewDoc;
use crate::sealed::{Listed, Reader, ReaderOptions};
use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use serde_json::{json, Map, Value};

#[derive(Deserialize)]
#[serde(tag = "do", rename_all = "camelCase", rename_all_fields = "camelCase")]
enum Ask {
    /// Only for `readers` and the person at this device.
    Create {
        fields: Map<String, Value>,
        readers: Option<Vec<String>>,
        /// Or for all who have this one, see `App::keys`.
        key: Option<String>,
    },
    /// Null if everybody with the key of the database can read it.
    Readers {
        id: String,
    },
    AddReaders {
        id: String,
        readers: Vec<String>,
    },
    RemoveReaders {
        id: String,
        readers: Vec<String>,
    },
    Copy(Copy),
    Conflicts {
        id: String,
    },
    UnreadFiles {
        after: String,
        limit: usize,
    },
    TakeFileText {
        file: String,
        text: Option<String>,
    },
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Copy {
    id: String,
    to: String,
    /// Another one that is open here.
    tenant: Option<String>,
    #[serde(default)]
    same_id: bool,
    #[serde(default)]
    history: bool,
    readers: Option<Vec<String>>,
}

fn people(names: &[String]) -> Result<Vec<Reader>> {
    names.iter().map(|n| Ok(Reader::User(full_name(n)?))).collect()
}
fn shown(l: &Listed) -> Value {
    json!({ "id": l.id, "label": l.label, "isDevice": l.is_device })
}
/// Somebody who is not found is an error, and not left out.
const ALL: ReaderOptions = ReaderOptions { without_me: false, strict: true, without_history: false, signer: None };

impl App {
    /// `{ "do": "readers", "id" }` and others, see `Ask`. `db` can also be one of a draft or of the past.
    pub fn documents(&self, db: &str, request: &str) -> Result<String> {
        let ask: Ask = serde_json::from_str(request).context("the request is not valid")?;
        let name = db;
        let db = self.db(db)?;
        let out = match ask {
            Ask::Create { fields, readers, key } => {
                ensure!(readers.is_none() || key.is_none(), "a document has readers or a key, not both");
                let readers = readers.as_deref().map(people).transpose()?;
                json!(db.create_doc(NewDoc { values: fields, readers, key_id: key.as_deref(), strict: true, ..Default::default() })?.id)
            }
            Ask::Readers { id } => {
                let doc = db.get(&id)?;
                if doc.is_sealed() {
                    doc.readers()?.iter().map(shown).collect()
                } else {
                    Value::Null
                }
            }
            Ask::AddReaders { id, readers } => {
                db.add_readers(&mut db.get(&id)?, &people(&readers)?, &ALL)?;
                Value::Null
            }
            Ask::RemoveReaders { id, readers } => {
                db.remove_readers(&mut db.get(&id)?, &people(&readers)?, &ALL)?;
                Value::Null
            }
            Ask::Copy(c) => {
                let elsewhere = c.tenant.filter(|t| t != self.tenant.id()).map(|t| others::find(&t)).transpose()?;
                let to = match &elsewhere {
                    Some(t) => super::draft::database(t, &c.to)?,
                    None => self.db(&c.to)?,
                };
                let readers = c.readers.as_deref().map(people).transpose()?;
                let target = if c.same_id { Target::Same } else { Target::New };
                let o = CopyOptions { history: c.history, target, readers: readers.as_deref(), reader_options: ALL, ..Default::default() };
                json!(db.copy_doc(&c.id, &to, &o)?.doc_id)
            }
            Ask::Conflicts { id } => {
                let found = db.conflicts(&id, &Search { open: true, ..Default::default() })?.found;
                let one = |c: &crate::conflicts::Conflict| {
                    let values: Vec<_> = c.sides.iter().map(|s| &s.value).collect();
                    json!({ "field": named(&c.path), "path": c.path, "at": c.entry.created_at, "values": values })
                };
                found.iter().filter(|c| c.open).map(one).collect()
            }
            Ask::UnreadFiles { after, limit } => return self.unread_files(name, &after, limit),
            Ask::TakeFileText { file, text } => {
                self.take_file_text(name, &file, text.as_deref())?;
                Value::Null
            }
        };
        Ok(out.to_string())
    }

    /// Documents with their history and files, to be kept somewhere else. Not encrypted: whoever has
    /// the archive can read them.
    pub fn export_docs(&self, db: &str, docs: &[String]) -> Result<Vec<u8>> {
        ensure!(!docs.is_empty(), "no documents to export");
        self.export_archive(db, docs, "{}")
    }
    /// Returns the ids of the documents. What is there already is merged with them.
    pub fn import_docs(&self, db: &str, archive: &[u8]) -> Result<Vec<String>> {
        let done = self.import_archive(db, archive, "{}", false)?;
        Ok(serde_json::from_value(done["importedDocIds"].clone())?)
    }
}
