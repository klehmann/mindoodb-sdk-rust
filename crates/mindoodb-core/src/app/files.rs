//! Files of documents: whole, in parts, and as a stream in both directions.
use super::App;
use crate::files::AttachmentFile;
use crate::lock::Mutex;
use anyhow::Result;
use std::io::Read;

#[cfg(not(target_family = "wasm"))]
mod aside;
#[cfg(not(target_family = "wasm"))]
pub use aside::FileWriter;

/// A file that is open for reading anywhere in it.
pub struct FileReader(Mutex<AttachmentFile>);
impl FileReader {
    pub fn size(&self) -> u64 {
        self.0.lock().unwrap().info().size
    }
    /// At most `len` bytes from `start` on: fewer at the end of the file, none behind it.
    pub fn read(&self, start: u64, len: u64) -> Result<Vec<u8>> {
        self.0.lock().unwrap().read_at(start, len)
    }
}

impl App {
    pub fn add_file(&self, db: &str, id: &str, name: &str, mime_type: &str, bytes: &[u8]) -> Result<String> {
        self.attach(db, id, name, mime_type, bytes)
    }
    /// Of any size: it is read piece by piece.
    pub fn attach(&self, db: &str, id: &str, name: &str, mime_type: &str, data: impl Read) -> Result<String> {
        let db = self.db(db)?;
        let mut doc = db.get(id)?;
        let mut file = None;
        db.edit(&mut doc, |d| {
            file = Some(d.add_attachment(name, mime_type, data)?);
            Ok(())
        })?;
        Ok(file.map(|f| f.attachment_id).unwrap_or_default())
    }
    pub fn file(&self, db: &str, id: &str, attachment: &str) -> Result<Vec<u8>> {
        let db = self.db(db)?;
        db.read_attachment(&db.get(id)?, attachment)
    }
    /// More at the end of a file that is there.
    pub fn append(&self, db: &str, id: &str, file: &str, data: impl Read) -> Result<()> {
        let db = self.db(db)?;
        db.edit(&mut db.get(id)?, |d| d.append_to_attachment(file, data))
    }
    /// For reading here and there, or piece by piece.
    pub fn open_file(&self, db: &str, id: &str, file: &str) -> Result<FileReader> {
        let db = self.db(db)?;
        Ok(FileReader(Mutex::new(db.open_attachment(&db.get(id)?, file)?)))
    }

    /// The files of a document, as JSON.
    pub fn files(&self, db: &str, id: &str) -> Result<String> {
        Ok(serde_json::to_string(&self.db(db)?.get(id)?.attachments()?)?)
    }
    /// Bytes `start..end`, as a player asks for them.
    pub fn file_range(&self, db: &str, id: &str, file: &str, start: u64, end: u64) -> Result<Vec<u8>> {
        let db = self.db(db)?;
        db.read_attachment_range(&db.get(id)?, file, start, end)
    }
    pub fn remove_file(&self, db: &str, id: &str, file: &str) -> Result<()> {
        let db = self.db(db)?;
        db.edit(&mut db.get(id)?, |d| d.remove_attachment(file))
    }
}
