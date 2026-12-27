use super::{Backend, Cursor, Page, ScanFilter};
use crate::entry::{Entry, EntryMeta};
use anyhow::Result;
use std::collections::{BTreeMap, HashMap};
use std::ops::Bound;

/// Entries in memory without SQLite. Also an example of a [`Backend`]: it has only what every
/// one needs.
pub struct MemoryBackend {
    epoch: String,
    last: i64,
    notes: BTreeMap<String, String>,
    /// By place.
    entries: BTreeMap<i64, EntryMeta>,
    places: HashMap<String, i64>,
    /// By hash, and how many entries use it.
    contents: HashMap<String, (Vec<u8>, usize)>,
}
impl Default for MemoryBackend {
    fn default() -> Self {
        Self {
            epoch: crate::ids::uuid_v4(),
            last: 0,
            notes: BTreeMap::new(),
            entries: BTreeMap::new(),
            places: HashMap::new(),
            contents: HashMap::new(),
        }
    }
}
impl MemoryBackend {
    fn append(&mut self, mut m: EntryMeta) {
        self.last += 1;
        m.receipt_order = Some(self.last);
        self.places.insert(m.id.clone(), self.last);
        self.entries.insert(self.last, m);
    }
    fn remove(&mut self, id: &str) -> Option<EntryMeta> {
        self.places.remove(id).and_then(|place| self.entries.remove(&place))
    }
}

impl Backend for MemoryBackend {
    fn epoch(&self) -> Result<String> {
        Ok(self.epoch.clone())
    }
    fn last_order(&self) -> i64 {
        self.last
    }
    fn meta(&self, key: &str) -> Result<Option<String>> {
        Ok(self.notes.get(key).cloned())
    }
    fn set_meta(&mut self, key: &str, value: &str) -> Result<()> {
        self.notes.insert(key.into(), value.into());
        Ok(())
    }
    fn delete_meta(&mut self, key: &str) -> Result<()> {
        self.notes.remove(key);
        Ok(())
    }
    fn metas_starting(&self, prefix: &str) -> Result<Vec<(String, String)>> {
        let from = self.notes.range(prefix.to_string()..);
        Ok(from.take_while(|(k, _)| k.starts_with(prefix)).map(|(k, v)| (k.clone(), v.clone())).collect())
    }
    fn put(&mut self, entries: &[&Entry]) -> Result<usize> {
        let before = self.entries.len();
        for e in entries {
            if !self.places.contains_key(&e.meta.id) {
                self.contents.entry(e.meta.content_hash.clone()).or_insert_with(|| (e.data.clone(), 0)).1 += 1;
                self.append(e.meta.clone());
            }
        }
        Ok(self.entries.len() - before)
    }
    fn replace(&mut self, metas: Vec<EntryMeta>) -> Result<()> {
        for m in metas {
            if self.remove(&m.id).is_some() {
                self.append(m);
            }
        }
        Ok(())
    }
    fn delete(&mut self, ids: &[String]) -> Result<usize> {
        let mut n = 0;
        for id in ids {
            let Some(m) = self.remove(id) else { continue };
            n += 1;
            if let Some((_, uses)) = self.contents.get_mut(&m.content_hash) {
                *uses -= 1;
                if *uses == 0 {
                    self.contents.remove(&m.content_hash);
                }
            }
        }
        Ok(n)
    }
    fn clear(&mut self) -> Result<()> {
        *self = Self::default();
        Ok(())
    }
    fn get(&self, id: &str) -> Result<Option<Entry>> {
        let meta = self.get_meta(id)?;
        Ok(meta.and_then(|meta| self.contents.get(&meta.content_hash).map(|(data, _)| Entry { data: data.clone(), meta })))
    }
    fn get_meta(&self, id: &str) -> Result<Option<EntryMeta>> {
        Ok(self.places.get(id).and_then(|place| self.entries.get(place)).cloned())
    }
    fn scan(&self, cursor: Option<&Cursor>, limit: usize, f: &ScanFilter) -> Result<Page> {
        let from = match cursor {
            // An entry has a place of its own, but the cursor may be in front of it.
            Some(c) if self.entries.get(&c.receipt_order).is_some_and(|m| m.id > c.id) => Bound::Included(c.receipt_order),
            Some(c) => Bound::Excluded(c.receipt_order),
            None => Bound::Unbounded,
        };
        let fits = |m: &&EntryMeta| {
            f.doc_id.as_ref().is_none_or(|d| *d == m.doc_id)
                && (f.entry_types.is_empty() || f.entry_types.contains(&m.entry_type))
                && f.created_from.is_none_or(|t| m.created_at >= t)
                && f.created_until.is_none_or(|t| m.created_at < t)
        };
        let mut found = self.entries.range((from, Bound::Unbounded)).map(|(_, m)| m).filter(fits);
        let entries: Vec<EntryMeta> = found.by_ref().take(limit).cloned().collect();
        let next = match entries.last() {
            Some(m) => Some(Cursor { receipt_order: m.receipt_order.unwrap_or(0), id: m.id.clone() }),
            None => cursor.cloned(),
        };
        Ok(Page { more: found.next().is_some(), entries, next })
    }
}
