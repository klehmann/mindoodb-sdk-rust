//! Which documents have a text, and how well it matches: 24 bytes for each, however long the ids are.
//! SQL over other tables asks with `is_hit(doc_id, number)`.
use anyhow::Result;
use rusqlite::functions::FunctionFlags;
use rusqlite::Connection;
use std::collections::BTreeMap;
use std::hash::{BuildHasher, RandomState};
use std::sync::{Arc, LazyLock, RwLock, Weak};

/// Up to so many are looked up one by one, with more of them all rows are asked.
const FEW: usize = 20_000;

/// Two numbers of 64 bits from a secret start: nobody can make two ids with the same ones.
static HASHERS: LazyLock<[RandomState; 2]> = LazyLock::new(Default::default);
type Open = (i64, BTreeMap<i64, Weak<Scores>>);
static OPEN: RwLock<Open> = RwLock::new((0, BTreeMap::new()));

pub(crate) struct Scores {
    number: i64,
    /// Ordered.
    all: Vec<(u64, u64, f64)>,
    /// None if there are many.
    ids: Option<Vec<String>>,
}
fn hash(id: &str) -> (u64, u64) {
    let [a, b] = &*HASHERS;
    (a.hash_one(id), b.hash_one(id))
}
impl Scores {
    /// `each` calls its argument for each document.
    pub fn collect(each: impl FnOnce(&mut dyn FnMut(&str, f64)) -> Result<()>) -> Result<Arc<Self>> {
        let (mut all, mut ids) = (vec![], Some(vec![]));
        each(&mut |id, score| {
            let (a, b) = hash(id);
            all.push((a, b, score));
            if all.len() > FEW {
                ids = None;
            }
            ids.iter_mut().for_each(|l| l.push(id.to_string()));
        })?;
        all.sort_unstable_by_key(|(a, b, _)| (*a, *b));
        let mut open = OPEN.write().unwrap();
        open.0 += 1;
        let scores = Arc::new(Self { number: open.0, all, ids });
        open.1.insert(scores.number, Arc::downgrade(&scores));
        Ok(scores)
    }
    pub fn get(&self, id: &str) -> Option<f64> {
        let key = hash(id);
        self.all.binary_search_by_key(&key, |(a, b, _)| (*a, *b)).ok().map(|i| self.all[i].2)
    }
    pub fn ids(&self) -> Option<&[String]> {
        self.ids.as_deref()
    }
    pub fn number(&self) -> i64 {
        self.number
    }
    /// For a database whose rows are to be asked for.
    pub fn register(db: &Connection) -> Result<()> {
        db.create_scalar_function("is_hit", 2, FunctionFlags::SQLITE_UTF8, |c| {
            let scores = OPEN.read().unwrap().1.get(&c.get(1)?).and_then(Weak::upgrade);
            Ok(scores.is_some_and(|s| c.get_raw(0).as_str().is_ok_and(|id| s.get(id).is_some())))
        })?;
        Ok(())
    }
}
impl Drop for Scores {
    fn drop(&mut self) {
        OPEN.write().unwrap().1.remove(&self.number);
    }
}
