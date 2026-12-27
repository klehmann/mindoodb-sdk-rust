use super::CacheStore;
use anyhow::Result;
use std::io::ErrorKind::NotFound;
use std::path::{Path, PathBuf};

/// A directory for each type, a file for each value.
pub struct DirCache(PathBuf);
impl DirCache {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self(dir.into())
    }
    fn path(&self, kind: &str, id: &str) -> PathBuf {
        self.0.join(file_name(kind)).join(file_name(id))
    }
}
/// Hex, so that no id leaves the directory and none differs from another only in case.
fn file_name(id: &str) -> String {
    let plain = !id.is_empty() && id.len() <= 100 && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    // Long ones are cut into directories: a file name has at most 255 bytes.
    match plain {
        true => id.into(),
        false => {
            let hex = id.bytes().map(|b| format!("{b:02x}")).collect::<String>();
            let parts: Vec<&str> = (0..hex.len()).step_by(200).map(|i| &hex[i..hex.len().min(i + 200)]).collect();
            let last = parts.len().saturating_sub(1);
            parts.iter().enumerate().map(|(i, p)| format!("{}{p}", if i == last { "=" } else { "+" })).collect::<Vec<_>>().join("/")
        }
    }
}
fn id_of(hex: &str) -> Option<String> {
    let byte = |i: usize| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok();
    String::from_utf8((0..hex.len()).step_by(2).map(byte).collect::<Option<_>>()?).ok()
}
fn list(dir: &Path, hex: &str, all: &mut Vec<String>) -> Result<()> {
    let files = match std::fs::read_dir(dir) {
        Err(e) if e.kind() == NotFound => return Ok(()),
        files => files?,
    };
    for f in files {
        let f = f?;
        let Ok(name) = f.file_name().into_string() else { continue };
        if let Some(part) = name.strip_prefix('+') {
            list(&f.path(), &format!("{hex}{part}"), all)?;
        } else if let Some(part) = name.strip_prefix('=') {
            all.extend(id_of(&format!("{hex}{part}")));
        } else if !name.contains('.') {
            all.push(name);
        }
    }
    Ok(())
}
fn if_there<T>(r: std::io::Result<T>) -> Result<Option<T>> {
    match r {
        Err(e) if e.kind() == NotFound => Ok(None),
        r => Ok(Some(r?)),
    }
}
impl CacheStore for DirCache {
    fn get(&self, kind: &str, id: &str) -> Result<Option<Vec<u8>>> {
        if_there(std::fs::read(self.path(kind, id)))
    }
    fn put(&self, kind: &str, id: &str, value: &[u8]) -> Result<()> {
        let path = self.path(kind, id);
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        crate::disk::replace(&path, value)
    }
    fn delete(&self, kind: &str, id: &str) -> Result<()> {
        if_there(std::fs::remove_file(self.path(kind, id))).map(|_| ())
    }
    fn list(&self, kind: &str, prefix: &str) -> Result<Vec<String>> {
        let mut all = vec![];
        list(&self.0.join(file_name(kind)), "", &mut all)?;
        all.retain(|id| id.starts_with(prefix));
        Ok(all)
    }
    /// Deletes the directory.
    fn clear(&self) -> Result<()> {
        if_there(std::fs::remove_dir_all(&self.0)).map(|_| ())
    }
}
