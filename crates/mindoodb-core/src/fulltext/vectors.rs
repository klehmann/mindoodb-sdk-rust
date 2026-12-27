//! Documents whose vectors are near to another one. A vector is a field with numbers that a
//! model made of a text or a picture; which model that is, is up to the app. One bit of each
//! number is kept in pages that are read for every search. The best ones by these are compared
//! again with 8 bits for each number.
use super::index::Index;
use super::Scores;
use crate::doc::Document;
use crate::value::{self, As};
use anyhow::{ensure, Result};
use automerge::{ObjId, ObjType, ReadDoc, ScalarValue, ValueRef, ROOT};
use rusqlite::{params, OptionalExtension, MAIN_DB};
use std::collections::HashMap;
use std::sync::Arc;

pub const MAX_VECTOR: usize = 8192;
/// Vectors in a page.
const PAGE: usize = 256;
/// A page begins with a bit for each place that is used.
const USED: usize = PAGE / 8;
/// So many are compared again at least, and one of a hundred of all.
const AGAIN: usize = 1000;

/// The documents with the nearest vectors, of those that everything else in a query allows.
#[derive(Clone, Debug, PartialEq)]
pub struct Near {
    pub field: String,
    pub vector: Vec<f32>,
    pub limit: usize,
}
impl Near {
    pub const LIMIT: usize = 100;
    pub fn to(field: &str, vector: &[f32]) -> Self {
        Self { field: field.into(), vector: vector.into(), limit: Self::LIMIT }
    }
    pub fn limit(self, limit: usize) -> Self {
        Self { limit, ..self }
    }
}

/// With the length 1. None if it has no direction.
fn unit(mut v: Vec<f32>) -> Option<Vec<f32>> {
    let length = v.iter().map(|x| f64::from(*x).powi(2)).sum::<f64>().sqrt();
    if !(1..=MAX_VECTOR).contains(&v.len()) || !length.is_finite() || length < 1e-20 {
        return None;
    }
    v.iter_mut().for_each(|x| *x = (f64::from(*x) / length) as f32);
    Some(v)
}
/// The vector in this field: bytes with numbers of 32 bits, the lowest byte first, or a list.
/// Whatever else is there is none.
pub(super) fn of_doc(doc: &Document, path: &str) -> Option<Vec<f32>> {
    let mut at: ObjId = ROOT;
    let mut parts = path.split('.').peekable();
    while let Some(p) = parts.next() {
        let (value, id) = doc.am.get(&at, p).ok()??;
        let is_last = parts.peek().is_none();
        match value {
            automerge::Value::Object(ObjType::Map) if !is_last => at = id,
            automerge::Value::Object(ObjType::List) if is_last && doc.am.length(&id) <= MAX_VECTOR => {
                let number = |v: ValueRef| {
                    let ValueRef::Scalar(s) = v else { return None };
                    value::read_scalar(&s.into(), As::Plain).as_f64().map(|n| n as f32)
                };
                return unit(doc.am.list_range(&id, ..).map(|i| number(i.value)).collect::<Option<_>>()?);
            }
            automerge::Value::Scalar(s) if is_last => {
                let ScalarValue::Bytes(b) = s.as_ref() else { return None };
                let (all, rest) = b.as_chunks::<4>();
                return if rest.is_empty() { unit(all.iter().map(|b| f32::from_le_bytes(*b)).collect()) } else { None };
            }
            _ => return None,
        }
    }
    None
}

/// Whether each number is above 0, in whole groups of 64.
fn bits(v: &[f32]) -> Vec<u8> {
    let mut out = vec![0; v.len().div_ceil(64) * 8];
    v.iter().enumerate().filter(|(_, x)| **x > 0.0).for_each(|(i, _)| out[i / 8] |= 1 << (i % 8));
    out
}
fn differences(a: &[u8], b: &[u8]) -> u32 {
    let one = |x: &[u8; 8], y: &[u8; 8]| (u64::from_le_bytes(*x) ^ u64::from_le_bytes(*y)).count_ones();
    a.as_chunks().0.iter().zip(b.as_chunks().0).map(|(x, y)| one(x, y)).sum()
}
/// The largest number, then each one as a part of it.
fn small(v: &[f32]) -> Vec<u8> {
    let most = v.iter().fold(0f32, |m, x| m.max(x.abs()));
    let part = |x: &f32| (x / most * 127.0).round() as i8 as u8;
    most.to_le_bytes().into_iter().chain(v.iter().map(part)).collect()
}
/// The cosine of the angle between them.
fn likeness(v: &[f32], small: &[u8]) -> f64 {
    let Some((most, parts)) = small.split_first_chunk::<4>() else { return 0.0 };
    let ((a, a_rest), (b, b_rest)) = (v.as_chunks::<16>(), parts.as_chunks::<16>());
    let mut sums = [0f32; 16];
    for (a, b) in a.iter().zip(b) {
        for i in 0..16 {
            sums[i] += a[i] * f32::from(b[i] as i8);
        }
    }
    let rest: f32 = a_rest.iter().zip(b_rest).map(|(a, b)| a * f32::from(*b as i8)).sum();
    f64::from((sums.iter().sum::<f32>() + rest) * f32::from_le_bytes(*most) / 127.0)
}

/// Keeps the nearest ones only.
struct Nearest {
    most: usize,
    all: Vec<(u32, i64)>,
}
impl Nearest {
    fn push(&mut self, distance: u32, id: i64) {
        self.all.push((distance, id));
        if self.all.len() >= self.most * 4 {
            self.cut();
        }
    }
    fn cut(&mut self) {
        if self.all.len() > self.most {
            self.all.select_nth_unstable(self.most);
            self.all.truncate(self.most);
        }
    }
}

impl Index {
    pub fn clear_vectors(&self) -> Result<()> {
        Ok(self.db.execute_batch("DELETE FROM vector; DELETE FROM page; DELETE FROM bits;")?)
    }
    fn write_bits(&self, page: i64, at: usize, bytes: &[u8]) -> Result<()> {
        Ok(self.db.blob_open(MAIN_DB, "bits", "v", page, false)?.write_all_at(bytes, at)?)
    }
    /// Whether this place of a page is used from now on.
    fn mark(&self, page: i64, place: usize, used: bool) -> Result<()> {
        let mut byte = [0];
        self.db.blob_open(MAIN_DB, "bits", "v", page, true)?.read_at_exact(&mut byte, place / 8)?;
        let bit = 1 << (place % 8);
        self.write_bits(page, place / 8, &[if used { byte[0] | bit } else { byte[0] & !bit }])
    }
    pub(super) fn remove_vectors(&self, doc: i64) -> Result<()> {
        let mut q = self.db.prepare_cached("DELETE FROM vector WHERE doc=? RETURNING id, length(v)-4")?;
        let gone = q.query_map([doc], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<Vec<(i64, i64)>, _>>()?;
        for (id, size) in gone {
            let (page, place) = (id / PAGE as i64, id as usize % PAGE);
            let left = "UPDATE page SET free=free+1 WHERE id=? RETURNING free";
            let free: i64 = self.db.prepare_cached(left)?.query_row([page], |r| r.get(0))?;
            if free == PAGE as i64 {
                self.db.prepare_cached("DELETE FROM page WHERE id=?")?.execute([page])?;
                self.db.prepare_cached("DELETE FROM bits WHERE id=?")?.execute([page])?;
            } else {
                let width = (size as usize).div_ceil(64) * 8;
                self.write_bits(page, USED + place * width, &vec![0; width])?;
                self.mark(page, place, false)?;
            }
        }
        Ok(())
    }
    /// After `put`, which removed those that were there.
    pub fn put_vectors(&mut self, doc_id: &str, all: &[(String, Vec<f32>)]) -> Result<()> {
        if all.is_empty() {
            return Ok(());
        }
        self.db.prepare_cached("INSERT OR IGNORE INTO doc(doc_id) VALUES (?)")?.execute([doc_id])?;
        let doc: i64 = self.db.prepare_cached("SELECT id FROM doc WHERE doc_id=?")?.query_row([doc_id], |r| r.get(0))?;
        for (field, v) in all {
            let kind = (field.clone(), v.len());
            let kind = self.state.vectors.iter().position(|k| *k == kind).unwrap_or_else(|| {
                self.state.vectors.push(kind);
                self.state.vectors.len() - 1
            }) as i64;
            let bits = bits(v);
            let room = "SELECT id FROM page WHERE kind=? AND free>0 LIMIT 1";
            let page = match self.db.prepare_cached(room)?.query_row([kind], |r| r.get(0)).optional()? {
                Some(page) => page,
                None => {
                    self.db.prepare_cached("INSERT INTO page(kind, free) VALUES (?,?)")?.execute([kind, PAGE as i64])?;
                    let page = self.db.last_insert_rowid();
                    self.db
                        .prepare_cached("INSERT INTO bits VALUES (?, zeroblob(?))")?
                        .execute([page, (USED + PAGE * bits.len()) as i64])?;
                    page
                }
            };
            let mut used = [0; USED];
            self.db.blob_open(MAIN_DB, "bits", "v", page, true)?.read_at_exact(&mut used, 0)?;
            let place = (0..PAGE).find(|p| used[p / 8] & (1 << (p % 8)) == 0);
            ensure!(place.is_some(), "a page without room");
            let place = place.unwrap_or_default();
            self.write_bits(page, USED + place * bits.len(), &bits)?;
            self.mark(page, place, true)?;
            self.db.prepare_cached("UPDATE page SET free=free-1 WHERE id=?")?.execute([page])?;
            let id = page * PAGE as i64 + place as i64;
            self.db.prepare_cached("INSERT INTO vector VALUES (?,?,?,?)")?.execute(params![id, doc, kind, small(v)])?;
        }
        Ok(())
    }

    /// The nearest ones with their likeness, 1 for the same direction. Only of `among`, if given.
    pub fn nearest(&self, near: &Near, among: Option<&Scores>) -> Result<Arc<Scores>> {
        let kind = (near.field.clone(), near.vector.len());
        let kind = self.state.vectors.iter().position(|k| *k == kind).map(|k| k as i64);
        let found = match (kind, unit(near.vector.clone())) {
            (Some(kind), Some(v)) => self.noting(self.best(kind, &v, near.limit, among))?,
            _ => vec![],
        };
        Scores::collect(|add| {
            found.iter().for_each(|(id, likeness)| add(id, *likeness));
            Ok(())
        })
    }
    fn best(&self, kind: i64, v: &[f32], limit: usize, among: Option<&Scores>) -> Result<Vec<(String, f64)>> {
        let all: i64 = self.db.query_row("SELECT coalesce(sum(? - free), 0) FROM page WHERE kind=?", [PAGE as i64, kind], |r| r.get(0))?;
        let most = AGAIN.max(limit.saturating_mul(10)).saturating_add(all as usize / 100);
        let allowed = among.map(|a| self.places(kind, a)).transpose()?;
        let mut ids = match allowed {
            Some(ids) if ids.len() <= most => ids,
            allowed => self.roughly(kind, v, most, allowed.as_deref())?,
        };
        // In the order they are on disk.
        ids.sort_unstable();
        let mut one = self.db.prepare_cached("SELECT v, doc FROM vector WHERE id=?")?;
        let mut best = vec![];
        for id in ids {
            best.push(one.query_row([id], |r| Ok((likeness(v, r.get_ref(0)?.as_blob()?), r.get::<_, i64>(1)?)))?);
        }
        best.sort_unstable_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
        best.truncate(limit);
        let mut name = self.db.prepare_cached("SELECT doc_id FROM doc WHERE id=?")?;
        best.into_iter().map(|(likeness, doc)| Ok((name.query_row([doc], |r| r.get(0))?, likeness))).collect()
    }
    /// Where the vectors of these documents are.
    fn places(&self, kind: i64, among: &Scores) -> Result<Vec<i64>> {
        let mut out = vec![];
        if let Some(ids) = among.ids() {
            let mut q = self.db.prepare_cached("SELECT v.id FROM doc d JOIN vector v ON v.doc=d.id WHERE d.doc_id=? AND v.kind=?")?;
            for id in ids {
                out.extend(q.query_row(params![id, kind], |r| r.get::<_, i64>(0)).optional()?);
            }
            return Ok(out);
        }
        let mut q =
            self.db.prepare_cached("SELECT v.id, d.doc_id FROM vector v INDEXED BY vector_doc JOIN doc d ON d.id=v.doc WHERE v.kind=?")?;
        let mut rows = q.query([kind])?;
        while let Some(r) = rows.next()? {
            if among.get(r.get_ref(1)?.as_str()?).is_some() {
                out.push(r.get(0)?);
            }
        }
        Ok(out)
    }
    /// By their bits alone.
    fn roughly(&self, kind: i64, v: &[f32], most: usize, allowed: Option<&[i64]>) -> Result<Vec<i64>> {
        let wanted = bits(v);
        let allowed = allowed.map(|ids| {
            let mut pages: HashMap<i64, [u8; USED]> = HashMap::new();
            for id in ids {
                let place = *id as usize % PAGE;
                pages.entry(id / PAGE as i64).or_default()[place / 8] |= 1 << (place % 8);
            }
            pages
        });
        let mut nearest = Nearest { most, all: vec![] };
        let mut q = self.db.prepare_cached("SELECT b.id, b.v FROM page p JOIN bits b ON b.id=p.id WHERE p.kind=?")?;
        let mut rows = q.query([kind])?;
        while let Some(r) = rows.next()? {
            let page: i64 = r.get(0)?;
            let (used, all) = r.get_ref(1)?.as_blob()?.split_at(USED);
            let used = match &allowed {
                None => used,
                Some(pages) => match pages.get(&page) {
                    Some(some) => some,
                    None => continue,
                },
            };
            for (place, one) in all.chunks_exact(wanted.len()).enumerate() {
                if used[place / 8] & (1 << (place % 8)) != 0 {
                    nearest.push(differences(&wanted, one), page * PAGE as i64 + place as i64);
                }
            }
        }
        nearest.cut();
        Ok(nearest.all.into_iter().map(|(_, id)| id).collect())
    }
}
