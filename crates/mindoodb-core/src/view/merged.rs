//! The documents of several categories as one sorted list (reference:
//! `sql/SqlViewMergedNavigator.ts`). A document in more than one comes once.
use super::entry::Entry;
use super::nav::{Check, Navigator};
use anyhow::Result;
use serde_json::Value;
use std::collections::VecDeque;
use std::sync::Arc;

/// So many documents of a category are read at once.
const AHEAD: usize = 64;

pub struct Merged {
    nav: Navigator,
    paths: Vec<Vec<Value>>,
    check: Option<Check>,
    current: Option<Arc<Entry>>,
    /// Goes on from the current one, in this direction, as long as the view is the same.
    going: Option<(bool, u64, Merge)>,
}
/// A category being read.
struct Stream {
    category: Arc<Entry>,
    ahead: VecDeque<Arc<Entry>>,
    /// The key of the last one, and its place if it is known.
    from: Option<(String, Option<usize>)>,
    is_done: bool,
}
struct Merge {
    streams: Vec<Stream>,
    forward: bool,
    last: Option<String>,
}
impl Merge {
    fn next(&mut self, nav: &Navigator) -> Result<Option<Arc<Entry>>> {
        loop {
            let mut best: Option<(usize, &str)> = None;
            for s in self.streams.iter_mut().filter(|s| s.ahead.is_empty() && !s.is_done) {
                let from = s.from.as_ref().map(|(key, at)| (key.as_str(), *at));
                s.ahead = nav.documents_of(&s.category, from, self.forward, AHEAD)?.into();
                s.is_done = s.ahead.len() < AHEAD;
                if let Some(e) = s.ahead.back() {
                    s.from = Some((e.sort.clone(), Some(e.index())));
                }
            }
            for (i, s) in self.streams.iter().enumerate() {
                let Some(head) = s.ahead.front() else { continue };
                if best.is_none_or(|(_, b)| if self.forward { head.sort.as_str() < b } else { head.sort.as_str() > b }) {
                    best = Some((i, &head.sort));
                }
            }
            let Some((i, _)) = best else { return Ok(None) };
            let e = self.streams[i].ahead.pop_front().expect("the best one");
            if self.last.as_ref() != Some(&e.sort) {
                self.last = Some(e.sort.clone());
                return Ok(Some(e));
            }
        }
    }
}
/// Part of a merged list.
#[derive(Clone, Debug, PartialEq)]
pub struct Page {
    pub entries: Vec<Arc<Entry>>,
    /// Continue here. None at the end of the list.
    pub next: Option<String>,
}

impl Merged {
    /// Each path leads to a category. Those that are not in the view add nothing, but may
    /// come later.
    pub(crate) fn new(nav: Navigator, paths: Vec<Vec<Value>>) -> Self {
        Self { nav, paths: paths.into_iter().filter(|p| !p.is_empty()).collect(), check: None, current: None, going: None }
    }
    /// Only documents it says yes to.
    pub fn with_check(self, check: impl Fn(&Entry) -> bool + Send + Sync + 'static) -> Self {
        Self { check: Some(Arc::new(check)), ..self }
    }
    /// The categories, each once.
    pub fn roots(&mut self) -> Result<Vec<Arc<Entry>>> {
        let mut out: Vec<Arc<Entry>> = vec![];
        for path in &self.paths {
            if let Some(e) = self.nav.find_category_at(path)?.filter(|e| !out.iter().any(|o| o.key == e.key)) {
                out.push(e);
            }
        }
        Ok(out)
    }
    /// Quick, but documents in several categories count several times.
    pub fn count_at_most(&mut self) -> Result<usize> {
        Ok(self.roots()?.iter().map(|r| r.counts.descendant_documents as usize).sum())
    }
    pub fn count(&mut self) -> Result<usize> {
        self.iter(true, None)?.try_fold(0, |n, e| e.map(|_| n + 1))
    }
    fn open(&mut self, forward: bool, from: Option<&str>) -> Result<Merge> {
        let mut leaves: Vec<Arc<Entry>> = vec![];
        for root in self.roots()? {
            let mut below = vec![];
            self.nav.with_documents(&root, &mut below)?;
            below.retain(|e| !leaves.iter().any(|l| l.key == e.key));
            leaves.append(&mut below);
        }
        let from = from.map(|key| (key.to_string(), None));
        let stream = |category| Stream { category, ahead: VecDeque::new(), from: from.clone(), is_done: false };
        Ok(Merge { streams: leaves.into_iter().map(stream).collect(), forward, last: None })
    }
    fn next_of(&self, m: &mut Merge) -> Result<Option<Arc<Entry>>> {
        loop {
            let e = m.next(&self.nav)?;
            if e.as_ref().is_none_or(|e| self.check.as_ref().is_none_or(|c| c(e))) {
                return Ok(e);
            }
        }
    }
    /// All of them, or those behind a cursor.
    pub fn iter(&mut self, forward: bool, from: Option<&str>) -> Result<impl Iterator<Item = Result<Arc<Entry>>> + use<'_>> {
        let mut m = self.open(forward, from)?;
        Ok(std::iter::from_fn(move || self.next_of(&mut m).transpose()))
    }
    /// Pages of a list that may change meanwhile: `from` is the `next` of the page before.
    pub fn page(&mut self, forward: bool, from: Option<&str>, limit: usize) -> Result<Page> {
        let entries: Vec<Arc<Entry>> = match limit {
            0 => return Ok(Page { entries: vec![], next: from.map(Into::into) }),
            _ => self.iter(forward, from)?.take(limit + 1).collect::<Result<_>>()?,
        };
        let next = (entries.len() > limit).then(|| entries[limit - 1].sort.clone());
        Ok(Page { entries: entries.into_iter().take(limit).collect(), next })
    }

    pub fn current(&self) -> Option<&Arc<Entry>> {
        self.current.as_ref()
    }
    fn go(&mut self, forward: bool, from: Option<&str>) -> Result<bool> {
        let seen = self.nav.generation();
        let mut m = self.open(forward, from)?;
        let e = self.next_of(&mut m)?;
        let found = e.is_some();
        if found {
            self.current = e;
            self.going = Some((forward, seen, m));
        }
        Ok(found)
    }
    fn step(&mut self, forward: bool) -> Result<bool> {
        let Some(at) = self.current.clone() else { return self.go(forward, None) };
        if let Some((f, seen, mut m)) = self.going.take() {
            if f == forward && seen == self.nav.generation() {
                let e = self.next_of(&mut m)?;
                let found = e.is_some();
                self.current = e.or(Some(at));
                self.going = Some((f, seen, m));
                return Ok(found);
            }
        }
        self.go(forward, Some(&at.sort))
    }
    pub fn first(&mut self) -> Result<bool> {
        self.go(true, None)
    }
    pub fn last(&mut self) -> Result<bool> {
        self.go(false, None)
    }
    /// After the last one it stays there and returns false.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Result<bool> {
        self.step(true)
    }
    pub fn prev(&mut self) -> Result<bool> {
        self.step(false)
    }
    /// To the document of a cursor, or the next one if it is gone.
    pub fn go_to_cursor(&mut self, cursor: &str) -> Result<bool> {
        let mut m = self.open(true, Some(cursor))?;
        for s in &m.streams {
            if let Some(e) = self.nav.document_at(&s.category, cursor)?.filter(|e| self.check.as_ref().is_none_or(|c| c(e))) {
                (self.current, self.going) = (Some(e), None);
                return Ok(true);
            }
        }
        let e = self.next_of(&mut m)?;
        let found = e.is_some();
        if found {
            (self.current, self.going) = (e, None);
        }
        Ok(found)
    }
    /// The document at a position of the view, if it is in one of the categories.
    pub fn at(&mut self, place: &str) -> Result<Option<Arc<Entry>>> {
        let Some(e) = self.nav.at(place)?.filter(|e| e.is_document()) else { return Ok(None) };
        Ok(self.roots()?.iter().any(|r| e.key.starts_with(&r.key)).then_some(e))
    }
    pub fn go_to(&mut self, place: &str) -> Result<bool> {
        let e = self.at(place)?;
        let found = e.is_some();
        if found {
            (self.current, self.going) = (e, None);
        }
        Ok(found)
    }
}
