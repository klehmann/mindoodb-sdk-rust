//! Where a device keeps what it could compute again (reference: `core/cache`). Values are
//! named by their type and an id. Losing one costs time, nothing else: whoever reads one
//! that is missing or broken builds it again.
#[cfg(not(target_family = "wasm"))]
mod dir;
mod docs;
mod flush;
mod sqlite;

#[cfg(not(target_family = "wasm"))]
pub use dir::DirCache;
pub(crate) use docs::DocCaches;
pub use docs::{DocCacheConfig, DocCacheStats, Warming, WarmingPhase};
pub use flush::{Cached, Flusher};
pub use sqlite::SqliteCache;

use crate::crypto::{aes_open, aes_seal, derive_key, random, PBKDF2_ITERATIONS};
use crate::lock::Mutex;
use anyhow::{ensure, Result};
use std::collections::BTreeMap;

pub trait CacheStore: Send + Sync {
    fn get(&self, kind: &str, id: &str) -> Result<Option<Vec<u8>>>;
    /// In the order of the ids.
    fn get_many(&self, kind: &str, ids: &[String]) -> Result<Vec<Option<Vec<u8>>>> {
        ids.iter().map(|id| self.get(kind, id)).collect()
    }
    fn put(&self, kind: &str, id: &str, value: &[u8]) -> Result<()>;
    fn delete(&self, kind: &str, id: &str) -> Result<()>;
    /// The ids that start with `prefix`, in no order.
    fn list(&self, kind: &str, prefix: &str) -> Result<Vec<String>>;
    /// What is kept takes up so many bytes, sorted by id. Encrypted ones are a little larger.
    fn sizes(&self, kind: &str, prefix: &str) -> Result<Vec<(String, u64)>> {
        let mut ids = self.list(kind, prefix)?;
        ids.sort();
        let size = |id: String| Ok(self.get(kind, &id)?.map(|v| (id, v.len() as u64)));
        ids.into_iter().filter_map(|id| size(id).transpose()).collect()
    }
    fn clear(&self) -> Result<()>;
}

/// Until the program ends.
#[derive(Default)]
pub struct MemoryCache(Mutex<BTreeMap<(String, String), Vec<u8>>>);
impl CacheStore for MemoryCache {
    fn get(&self, kind: &str, id: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.0.lock().unwrap().get(&(kind.into(), id.into())).cloned())
    }
    fn put(&self, kind: &str, id: &str, value: &[u8]) -> Result<()> {
        self.0.lock().unwrap().insert((kind.into(), id.into()), value.into());
        Ok(())
    }
    fn delete(&self, kind: &str, id: &str) -> Result<()> {
        self.0.lock().unwrap().remove(&(kind.into(), id.into()));
        Ok(())
    }
    fn list(&self, kind: &str, prefix: &str) -> Result<Vec<String>> {
        let all = self.0.lock().unwrap();
        let from = all.range((kind.to_string(), prefix.to_string())..);
        Ok(from.take_while(|((k, id), _)| k == kind && id.starts_with(prefix)).map(|((_, id), _)| id.clone()).collect())
    }
    fn clear(&self) -> Result<()> {
        self.0.lock().unwrap().clear();
        Ok(())
    }
}

/// Encrypts the values, not their names, before another one keeps them. One that cannot be
/// opened is as good as missing.
pub struct EncryptedCache<C> {
    pub inner: C,
    key: [u8; 32],
}
impl<C: CacheStore> EncryptedCache<C> {
    pub fn with_key(inner: C, key: [u8; 32]) -> Self {
        Self { inner, key }
    }
    pub fn with_password(inner: C, password: &str, context: Option<&str>) -> Result<Self> {
        Ok(Self::with_key(inner, Self::derive_key(password, context)?))
    }
    /// The same password gives another key for each `context`, for example the public
    /// signing key of the user.
    pub fn derive_key(password: &str, context: Option<&str>) -> Result<[u8; 32]> {
        ensure!(!password.is_empty(), "an empty password would give everybody the same key");
        let salt = match context {
            Some(c) => format!("mindoodb-cache-encryption:v2:{c}"),
            None => "mindoodb-cache-encryption:v1".into(),
        };
        Ok(derive_key(password, salt.as_bytes(), PBKDF2_ITERATIONS))
    }
    fn open(&self, data: Vec<u8>) -> Option<Vec<u8>> {
        let (iv, sealed) = data.split_at_checked(12)?;
        aes_open(&self.key, iv, sealed).ok()
    }
}
impl<C: CacheStore> CacheStore for EncryptedCache<C> {
    fn get(&self, kind: &str, id: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.inner.get(kind, id)?.and_then(|d| self.open(d)))
    }
    fn get_many(&self, kind: &str, ids: &[String]) -> Result<Vec<Option<Vec<u8>>>> {
        if ids.is_empty() {
            return Ok(vec![]);
        }
        Ok(self.inner.get_many(kind, ids)?.into_iter().map(|d| self.open(d?)).collect())
    }
    fn put(&self, kind: &str, id: &str, value: &[u8]) -> Result<()> {
        let iv = random();
        self.inner.put(kind, id, &[&iv[..], &aes_seal(&self.key, &iv, value)?].concat())
    }
    fn delete(&self, kind: &str, id: &str) -> Result<()> {
        self.inner.delete(kind, id)
    }
    fn list(&self, kind: &str, prefix: &str) -> Result<Vec<String>> {
        self.inner.list(kind, prefix)
    }
    fn sizes(&self, kind: &str, prefix: &str) -> Result<Vec<(String, u64)>> {
        self.inner.sizes(kind, prefix)
    }
    fn clear(&self) -> Result<()> {
        self.inner.clear()
    }
}
impl<C: CacheStore + ?Sized> CacheStore for std::sync::Arc<C> {
    fn get(&self, kind: &str, id: &str) -> Result<Option<Vec<u8>>> {
        (**self).get(kind, id)
    }
    fn get_many(&self, kind: &str, ids: &[String]) -> Result<Vec<Option<Vec<u8>>>> {
        (**self).get_many(kind, ids)
    }
    fn put(&self, kind: &str, id: &str, value: &[u8]) -> Result<()> {
        (**self).put(kind, id, value)
    }
    fn delete(&self, kind: &str, id: &str) -> Result<()> {
        (**self).delete(kind, id)
    }
    fn list(&self, kind: &str, prefix: &str) -> Result<Vec<String>> {
        (**self).list(kind, prefix)
    }
    fn sizes(&self, kind: &str, prefix: &str) -> Result<Vec<(String, u64)>> {
        (**self).sizes(kind, prefix)
    }
    fn clear(&self) -> Result<()> {
        (**self).clear()
    }
}
