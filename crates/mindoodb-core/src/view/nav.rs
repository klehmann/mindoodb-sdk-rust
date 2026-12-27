//! Moves through a view as someone sees it, with categories open or closed (reference:
//! `sql/SqlViewNavigator.ts`). It stays where it is when the view changes.
use super::column::TotalMode;
use super::entry::{split, Entry, EntryId, VIEW};
use super::index::{Cat, Doc, Index, Slice};
use crate::expr::{number, to_number, to_text, Counts};
use crate::sort_key;
use crate::value::parse_iso;
use anyhow::{bail, Result};
use serde_json::{Map, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ops::Range;
use std::sync::Arc;

pub type Check = Arc<dyn Fn(&Entry) -> bool + Send + Sync>;
/// So many entries at once are read ahead at most.
const AHEAD: usize = 500;
/// Read ahead for so many categories.
const WINDOWS: usize = 32;

/// The root or an entry, with how many are below it.
#[derive(Clone)]
struct Node {
    key: String,
    /// None is the root.
    entry: Option<Arc<Entry>>,
    categories: usize,
    documents: usize,
}
impl Node {
    fn of(e: &Arc<Entry>) -> Self {
        let (categories, documents) = (e.counts.child_categories as usize, e.counts.child_documents as usize);
        Self { key: if e.is_category { e.key.clone() } else { "\0".into() }, entry: Some(e.clone()), categories, documents }
    }
    fn children(&self) -> usize {
        self.categories + self.documents
    }
}
#[derive(Clone)]
struct Level {
    parent: Arc<Node>,
    current: Option<Arc<Entry>>,
}
/// Entries next to each other that were read together.
struct Window {
    /// What they come after. None is the edge.
    after: Option<(bool, String)>,
    entries: Vec<Arc<Entry>>,
    at: HashMap<(bool, String), usize>,
    is_last: bool,
}
fn sibling(e: &Entry) -> (bool, String) {
    (e.is_category, if e.is_category { e.key.clone() } else { e.sort.clone() })
}

/// Where a navigator starts.
#[derive(Clone, Default)]
enum Top {
    #[default]
    Root,
    /// Along these values, as far as there are categories.
    Along(Vec<Value>),
    Entry(Arc<Entry>),
}
/// All entries, or all but these.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Marks {
    pub all: bool,
    /// The exceptions.
    pub others: HashSet<EntryId>,
}
impl Marks {
    pub fn has(&self, id: &EntryId) -> bool {
        self.all != self.others.contains(id)
    }
    fn set(&mut self, id: EntryId, on: bool) {
        if self.all == on {
            self.others.remove(&id);
        } else {
            self.others.insert(id);
        }
    }
    fn set_all(&mut self, all: bool) {
        *self = Self { all, others: HashSet::new() };
    }
}
#[derive(Clone, Copy, Debug, Default)]
pub struct Read {
    pub count: usize,
    pub backwards: bool,
    pub selected_only: bool,
    /// Begins with the entry the navigator is at.
    pub with_current: bool,
}
impl Read {
    pub fn next(count: usize) -> Self {
        Self { count, ..Self::default() }
    }
}

/// Without a current entry until `first`, `last` or `next` is called.
pub struct Navigator {
    index: Arc<Index>,
    categories: bool,
    documents: bool,
    check: Option<Check>,
    start: Top,
    top: Option<Arc<Node>>,
    stack: Vec<Level>,
    seen: Option<u64>,
    /// Documents that were selected with the categories around them.
    around: Vec<EntryId>,
    selected: Marks,
    expanded: Marks,
    /// Categories up to this level are open.
    expand_level: usize,
    windows: HashMap<(bool, String), Window>,
    /// Known to be needed.
    page: usize,
}

impl Navigator {
    pub(crate) fn new(index: Arc<Index>) -> Self {
        Self {
            index,
            categories: true,
            documents: true,
            check: None,
            start: Top::Root,
            top: None,
            stack: vec![],
            seen: None,
            around: vec![],
            selected: Marks::default(),
            expanded: Marks::default(),
            expand_level: 0,
            windows: HashMap::new(),
            page: 0,
        }
    }
    pub fn categories_only(self) -> Self {
        Self { categories: true, documents: false, ..self }
    }
    pub fn documents_only(self) -> Self {
        Self { categories: false, documents: true, ..self }
    }
    /// Entries it says no to are not there, and nothing below them is.
    pub fn with_check(self, check: impl Fn(&Entry) -> bool + Send + Sync + 'static) -> Self {
        Self { check: Some(Arc::new(check)), ..self }
    }
    /// Shows what is below `A\B`, or as much of that path as there is.
    pub fn from_category(self, path: &str) -> Self {
        Self { start: Top::Along(path.split('\\').map(Value::from).collect()), ..self }
    }
    pub fn from_entry(self, e: &Entry) -> Self {
        Self { start: Top::Entry(Arc::new(e.clone())), ..self }
    }

    // ---- entries

    fn category(&self, c: Cat, parent: &Node, index: usize) -> Arc<Entry> {
        let mut values = Map::new();
        if !c.value.is_null() {
            values.insert(c.column.clone(), c.value.clone());
        }
        for (name, mode) in &self.index.layout.totals {
            if let Some(sum) = c.totals.get(name) {
                let total = if *mode == TotalMode::Sum { *sum } else { sum / c.all_docs.max(1) as f64 };
                values.insert(name.clone(), number(total));
            }
        }
        let mut e = self.placed(parent, index);
        e.path.push(c.value.clone());
        e.counts = Counts {
            child_categories: c.cats as u64,
            child_documents: c.docs as u64,
            descendant_categories: c.all_cats as u64,
            descendant_documents: c.all_docs as u64,
            ..e.counts
        };
        Arc::new(Entry { origin: VIEW.into(), id: c.id, is_category: true, value: c.value, values, totals: c.totals, key: c.key, ..e })
    }
    fn document(&self, d: Doc, parent: &Node, index: usize) -> Arc<Entry> {
        let e = self.placed(parent, index);
        Arc::new(Entry { origin: d.origin, id: d.id, values: d.values, key_id: d.key_id, key: d.cat, sort: d.sort, ..e })
    }
    fn placed(&self, parent: &Node, index: usize) -> Entry {
        let around = parent.entry.as_deref();
        let mut position = around.map(|e| e.position.clone()).unwrap_or_default();
        position.push(index);
        Entry {
            origin: String::new(),
            id: String::new(),
            is_category: false,
            level: around.map_or(0, |e| e.level + 1),
            position,
            path: around.map(|e| e.path.clone()).unwrap_or_default(),
            value: Value::Null,
            values: Map::new(),
            totals: Default::default(),
            counts: Counts { siblings: parent.children() as u64, ..Counts::default() },
            key_id: None,
            key: String::new(),
            sort: String::new(),
            gone: false,
        }
    }

    // ---- the entries below another

    /// Whether categories or documents come first.
    fn kinds(&self) -> [bool; 2] {
        [self.index.layout.categories_first, !self.index.layout.categories_first]
    }
    fn offset(&self, parent: &Node, categories: bool) -> usize {
        match (self.kinds()[0] == categories, categories) {
            (true, _) => 0,
            (_, true) => parent.documents,
            (_, false) => parent.categories,
        }
    }
    /// `from` is a key and its place.
    fn fetch_kind(
        &self,
        parent: &Node,
        categories: bool,
        from: Option<(&str, usize)>,
        forward: bool,
        limit: i64,
    ) -> Result<Vec<Arc<Entry>>> {
        let count = if categories { parent.categories } else { parent.documents };
        if count == 0 {
            return Ok(vec![]);
        }
        let first = match (from, forward) {
            (Some((_, at)), true) => at + 1,
            (Some((_, at)), false) => at.saturating_sub(1),
            (None, true) => self.offset(parent, categories) + 1,
            (None, false) => self.offset(parent, categories) + count,
        };
        let place = |i: usize| if forward { first + i } else { first.saturating_sub(i) };
        let slice = Slice { from: from.map(|(key, _)| key), forward, limit };
        Ok(match categories {
            true => self.index.cats(&parent.key, slice)?.into_iter().enumerate().map(|(i, c)| self.category(c, parent, place(i))).collect(),
            false => {
                self.index.docs(&parent.key, slice)?.into_iter().enumerate().map(|(i, d)| self.document(d, parent, place(i))).collect()
            }
        })
    }
    fn fetch(&self, parent: &Node, from: Option<&Entry>, forward: bool, limit: usize) -> Result<Vec<Arc<Entry>>> {
        let mut kinds = self.kinds();
        if !forward {
            kinds.reverse();
        }
        let mut out: Vec<Arc<Entry>> = vec![];
        for kind in kinds {
            if from.is_some_and(|e| e.is_category != kind && kinds[0] == kind) {
                continue;
            }
            let start = from.filter(|e| e.is_category == kind).map(|e| {
                // In the place of one that is gone is the next one now.
                let at = if e.gone && forward { e.index() - 1 } else { e.index() };
                (if kind { e.key.as_str() } else { e.sort.as_str() }, at)
            });
            out.extend(self.fetch_kind(parent, kind, start, forward, (limit - out.len()) as i64)?);
            if out.len() >= limit {
                break;
            }
        }
        Ok(out)
    }
    fn all_children(&self, parent: &Node) -> Result<Vec<Arc<Entry>>> {
        let [a, b] = self.kinds();
        let mut out = self.fetch_kind(parent, a, None, true, -1)?;
        out.extend(self.fetch_kind(parent, b, None, true, -1)?);
        Ok(out)
    }
    fn child_at(&self, parent: &Node, index: usize) -> Result<Option<Arc<Entry>>> {
        if index < 1 || index > parent.children() {
            return Ok(None);
        }
        let [a, b] = self.kinds();
        let kind = if index > self.offset(parent, b) { b } else { a };
        let offset = index - self.offset(parent, kind) - 1;
        Ok(match kind {
            true => self.index.cat_at(&parent.key, offset)?.map(|c| self.category(c, parent, index)),
            false => self.index.doc_at(&parent.key, offset)?.map(|d| self.document(d, parent, index)),
        })
    }
    /// The entry next to another, or the first or last one. Reads ahead.
    fn step(&mut self, parent: &Node, from: Option<&Entry>, forward: bool) -> Result<Option<Arc<Entry>>> {
        let key = (forward, parent.key.clone());
        let mut size = self.page.max(2);
        if let Some(w) = self.windows.get(&key) {
            let next = match from {
                Some(e) => w.at.get(&sibling(e)).map(|i| i + 1),
                None => w.after.is_none().then_some(0),
            };
            if let Some(next) = next {
                if next < w.entries.len() || w.is_last {
                    return Ok(w.entries.get(next).cloned());
                }
                // Someone goes on and on.
                size = size.max(w.entries.len() * 4).min(AHEAD);
            }
        }
        let entries = self.fetch(parent, from, forward, size)?;
        let first = entries.first().cloned();
        if self.windows.len() >= WINDOWS {
            self.windows.clear();
        }
        let at = entries.iter().enumerate().map(|(i, e)| (sibling(e), i)).collect();
        self.windows.insert(key, Window { after: from.map(sibling), is_last: entries.len() < size, entries, at });
        Ok(first)
    }
    fn step_while(
        &mut self,
        parent: &Node,
        from: Option<&Arc<Entry>>,
        forward: bool,
        skip: impl Fn(&Self, &Entry) -> bool,
    ) -> Result<Option<Arc<Entry>>> {
        let mut e = self.step(parent, from.map(|e| &**e), forward)?;
        while let Some(at) = e.take_if(|e| skip(self, e)) {
            e = self.step(parent, Some(&at), forward)?;
        }
        Ok(e)
    }

    // ---- where it is

    fn top(&mut self) -> Result<Arc<Node>> {
        self.sync()?;
        if let Some(top) = &self.top {
            return Ok(top.clone());
        }
        let root = self.root()?;
        let top = match self.start.clone() {
            Top::Root => root,
            Top::Along(path) => {
                let mut at = root;
                for part in path {
                    let part = to_text(Some(&part)).into_owned();
                    let named = |e: &Arc<Entry>| e.is_category && !e.value.is_null() && to_text(Some(&e.value)) == part;
                    let Some(next) = self.fetch_kind(&at, true, None, true, -1)?.into_iter().find(named) else { break };
                    at = Node::of(&next);
                }
                at
            }
            Top::Entry(e) if e.is_category => {
                let now = self.index.cat(&e.key)?;
                let mut fresh = (*e).clone();
                match now {
                    Some(c) => {
                        let c = self.category(c, &root, 1);
                        let counts = Counts { siblings: e.counts.siblings, ..c.counts };
                        (fresh.values, fresh.totals, fresh.counts) = (c.values.clone(), c.totals.clone(), counts);
                    }
                    None => fresh.counts = Counts::default(),
                }
                Node::of(&Arc::new(fresh))
            }
            Top::Entry(e) => Node::of(&e),
        };
        Ok(self.top.insert(Arc::new(top)).clone())
    }
    fn root(&self) -> Result<Node> {
        let root = self.index.cat("")?;
        let (categories, documents) = root.map_or((0, 0), |r| (r.cats, r.docs));
        Ok(Node { key: String::new(), entry: None, categories, documents })
    }
    /// After the view has changed, reads again what is on the way to the current entry.
    fn sync(&mut self) -> Result<()> {
        let now = self.index.generation();
        if self.seen == Some(now) {
            return Ok(());
        }
        self.seen = Some(now);
        self.windows.clear();
        if self.top.take().is_none() {
            return Ok(());
        }
        let old = std::mem::take(&mut self.stack);
        if old.is_empty() {
            return Ok(());
        }
        let mut parent = self.top()?;
        let count = old.len();
        for (i, level) in old.into_iter().enumerate() {
            let current = level.current.map(|e| self.reread(&parent, &e)).transpose()?;
            self.stack.push(Level { parent: parent.clone(), current: current.clone() });
            match current.filter(|e| !e.gone && i + 1 < count) {
                Some(e) => parent = Arc::new(Node::of(&e)),
                None => break,
            }
        }
        Ok(())
    }
    fn reread(&self, parent: &Node, e: &Entry) -> Result<Arc<Entry>> {
        let (now, before) = if e.is_category {
            let now = self.index.cat(&e.key)?.filter(|c| c.parent.as_deref() == Some(parent.key.as_str()));
            let at = self.offset(parent, true) + self.index.cats_before(&parent.key, &e.key)? + 1;
            (now.map(|c| self.category(c, parent, at)), at)
        } else {
            let now = if parent.key == e.key { self.index.doc(&e.key, &e.sort)? } else { None };
            let at = self.offset(parent, false) + self.index.docs_before(&parent.key, &e.sort)? + 1;
            (now.map(|d| self.document(d, parent, at)), at)
        };
        Ok(now.unwrap_or_else(|| {
            let mut e = Entry { gone: true, totals: Default::default(), counts: Counts::default(), ..e.clone() };
            e.counts.siblings = parent.children() as u64;
            if let Some(last) = e.position.last_mut() {
                *last = before;
            }
            Arc::new(e)
        }))
    }
    fn ready(&mut self) -> Result<()> {
        self.sync()?;
        if self.stack.is_empty() {
            let parent = self.top()?;
            self.stack = vec![Level { parent, current: None }];
        }
        for id in std::mem::take(&mut self.around) {
            for (mut key, _) in self.index.places(&id.origin, &id.id)? {
                while let Some(c) = self.index.cat(&key)?.filter(|_| !key.is_empty()) {
                    self.selected.set(EntryId::new(VIEW, &c.id), true);
                    key = c.parent.unwrap_or_default();
                }
            }
        }
        Ok(())
    }
    fn is_allowed(&self, e: &Entry) -> bool {
        self.check.as_ref().is_none_or(|c| c(e))
    }
    fn raw(&self) -> Option<Arc<Entry>> {
        self.stack.last()?.current.clone()
    }
    fn shown(&self) -> Option<Arc<Entry>> {
        let wanted = |e: &Arc<Entry>| !e.gone && if e.is_category { self.categories } else { self.documents };
        self.raw().filter(|e| wanted(e) && self.is_allowed(e))
    }
    fn last_level(&mut self) -> &mut Level {
        self.stack.last_mut().expect("made ready")
    }

    // ---- moving

    pub fn current(&mut self) -> Result<Option<Arc<Entry>>> {
        self.ready()?;
        Ok(self.shown())
    }
    /// Moves to the next entry on this level that may be seen.
    fn enter_sibling(&mut self, forward: bool) -> Result<bool> {
        let Level { parent, current } = self.last_level().clone();
        if !forward && current.is_none() {
            return Ok(false);
        }
        let next = self.step_while(&parent, current.as_ref(), forward, |s, e| !s.is_allowed(e))?;
        let found = next.is_some();
        if found {
            self.last_level().current = next;
        }
        Ok(found)
    }
    fn enter_child(&mut self, e: &Arc<Entry>, first: bool) -> Result<bool> {
        if e.children() == 0 {
            return Ok(false);
        }
        let parent = Arc::new(Node::of(e));
        let child = self.step_while(&parent, None, first, |s, e| !s.is_allowed(e))?;
        let found = child.is_some();
        if found {
            self.stack.push(Level { parent, current: child });
        }
        Ok(found)
    }
    /// To the last entry that is open below the current one.
    fn enter_deepest(&mut self) -> Result<()> {
        while let Some(e) = self.raw().filter(|e| self.is_expanded(e)) {
            if !self.enter_child(&e, false)? {
                break;
            }
        }
        Ok(())
    }
    pub fn first(&mut self) -> Result<bool> {
        self.ready()?;
        self.stack.truncate(1);
        self.last_level().current = None;
        self.next()
    }
    pub fn last(&mut self) -> Result<bool> {
        self.ready()?;
        self.stack.truncate(1);
        let parent = self.last_level().parent.clone();
        let e = self.step_while(&parent, None, false, |s, e| !s.is_allowed(e))?;
        let found = e.is_some();
        self.last_level().current = e;
        if found {
            self.enter_deepest()?;
        }
        Ok(self.shown().is_some() || (found && self.prev()?))
    }
    /// To the next entry that is open. After the last one it returns false.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Result<bool> {
        self.ready()?;
        loop {
            let open = self.raw().filter(|e| self.is_expanded(e));
            let mut moved = match open {
                Some(e) => self.enter_child(&e, true)?,
                None => false,
            };
            moved = moved || self.enter_sibling(true)?;
            while !moved && self.stack.len() > 1 {
                self.stack.pop();
                moved = self.enter_sibling(true)?;
            }
            if !moved || self.shown().is_some() {
                return Ok(moved);
            }
        }
    }
    /// Before the first one it stays there and returns false.
    pub fn prev(&mut self) -> Result<bool> {
        self.ready()?;
        if self.raw().is_none() {
            return Ok(false);
        }
        let before = self.stack.clone();
        loop {
            if self.enter_sibling(false)? {
                self.enter_deepest()?;
            } else if self.stack.len() > 1 {
                self.stack.pop();
            } else {
                self.stack = before;
                return Ok(false);
            }
            if self.shown().is_some() {
                return Ok(true);
            }
        }
    }
    pub fn next_sibling(&mut self) -> Result<bool> {
        self.ready()?;
        self.enter_sibling(true)
    }
    pub fn prev_sibling(&mut self) -> Result<bool> {
        self.ready()?;
        self.enter_sibling(false)
    }
    pub fn parent(&mut self) -> Result<bool> {
        self.ready()?;
        let below = self.stack.len() > 1;
        if below {
            self.stack.pop();
        }
        Ok(below)
    }
    /// Also when the category is closed.
    pub fn first_child(&mut self) -> Result<bool> {
        self.ready()?;
        self.shown().map_or(Ok(false), |e| self.enter_child(&e, true))
    }
    pub fn last_child(&mut self) -> Result<bool> {
        self.ready()?;
        self.shown().map_or(Ok(false), |e| self.enter_child(&e, false))
    }
    fn is_current_selected(&self) -> bool {
        self.shown().is_some_and(|e| self.is_selected(&e.entry_id()))
    }
    pub fn next_selected(&mut self) -> Result<bool> {
        while self.next()? {
            if self.is_current_selected() {
                return Ok(true);
            }
        }
        Ok(false)
    }
    pub fn prev_selected(&mut self) -> Result<bool> {
        while self.prev()? {
            if self.is_current_selected() {
                return Ok(true);
            }
        }
        Ok(false)
    }
    /// To a position like `2.1.4`, also below closed categories.
    pub fn go_to(&mut self, place: &str) -> Result<bool> {
        self.ready()?;
        let parent = self.top()?;
        self.stack = vec![Level { parent, current: None }];
        let Some(position) = split(place) else { return Ok(false) };
        for at in position {
            if let Some(e) = self.raw() {
                self.stack.push(Level { parent: Arc::new(Node::of(&e)), current: None });
            }
            let parent = self.last_level().parent.clone();
            let Some(e) = self.child_at(&parent, at)?.filter(|e| self.is_allowed(e)) else { return Ok(false) };
            self.last_level().current = Some(e);
        }
        Ok(true)
    }
    /// The entry at a position. The navigator does not move.
    pub fn at(&mut self, place: &str) -> Result<Option<Arc<Entry>>> {
        self.ready()?;
        let before = self.stack.clone();
        let found = self.go_to(place)?.then(|| self.shown()).flatten();
        self.stack = before;
        Ok(found)
    }

    // ---- many at once

    pub fn read(&mut self, r: Read) -> Result<Vec<Arc<Entry>>> {
        self.ready()?;
        let mut out = vec![];
        self.page = (r.count + 1).min(AHEAD);
        let result = self.read_into(r, &mut out);
        self.page = 0;
        result.map(|()| out)
    }
    fn read_into(&mut self, r: Read, out: &mut Vec<Arc<Entry>>) -> Result<()> {
        if r.with_current && r.count > 0 && (!r.selected_only || self.is_current_selected()) {
            out.extend(self.shown());
        }
        while out.len() < r.count {
            let moved = match (r.backwards, r.selected_only) {
                (false, false) => self.next()?,
                (false, true) => self.next_selected()?,
                (true, false) => self.prev()?,
                (true, true) => self.prev_selected()?,
            };
            if !moved {
                break;
            }
            out.extend(self.shown());
        }
        Ok(())
    }
    /// All that are open, from the first one on.
    pub fn forward(&mut self) -> Entries<'_> {
        Entries { nav: self, forward: true, selected_only: false, started: false }
    }
    /// From the last one back.
    pub fn backward(&mut self) -> Entries<'_> {
        Entries { nav: self, forward: false, selected_only: false, started: false }
    }

    // ---- looking around

    /// What is directly below an entry, or at the top. Closed ones have children, too.
    pub fn children(&mut self, of: Option<&Entry>) -> Result<Vec<Arc<Entry>>> {
        let parent = self.node(of)?;
        let mut all = self.all_children(&parent)?;
        all.retain(|e| self.is_allowed(e));
        Ok(all)
    }
    fn node(&mut self, of: Option<&Entry>) -> Result<Arc<Node>> {
        let Some(e) = of else { return self.top() };
        self.sync()?;
        Ok(Arc::new(Node::of(&Arc::new(e.clone()))))
    }
    /// Documents by the first sorted column, categories by their values.
    pub fn children_between(&mut self, of: Option<&Entry>, categories: bool, from: &Value, to: &Value) -> Result<Vec<Arc<Entry>>> {
        self.children_within(of, categories, Some(from), Some(to))
    }
    pub(crate) fn children_within(
        &mut self,
        of: Option<&Entry>,
        categories: bool,
        from: Option<&Value>,
        to: Option<&Value>,
    ) -> Result<Vec<Arc<Entry>>> {
        let parent = self.node(of)?;
        let ranges = self.between_in(&parent, from, to)?;
        let place = usize::from(self.kinds()[0] != categories);
        let Some(first) = self.child_at(&parent, ranges[place].start)?.filter(|_| !ranges[place].is_empty()) else { return Ok(vec![]) };
        let key = sibling(&first).1;
        let more = ranges[place].len() - 1;
        let mut all = vec![first];
        if more > 0 {
            all.extend(self.fetch_kind(&parent, categories, Some((&key, ranges[place].start)), true, more as i64)?);
        }
        all.retain(|e| self.is_allowed(e));
        Ok(all)
    }
    /// With this text at the beginning.
    pub fn children_starting(&mut self, of: Option<&Entry>, categories: bool, text: &str) -> Result<Vec<Arc<Entry>>> {
        self.children_between(of, categories, &text.into(), &format!("{text}\u{ffff}").into())
    }
    /// Where the entries directly below the top are whose value, or first sorted column, is from
    /// `from` to `to`: numbers as at the end of a position, for categories and documents in the
    /// order they are shown.
    pub(crate) fn between(&mut self, from: Option<&Value>, to: Option<&Value>) -> Result<Vec<Range<usize>>> {
        let top = self.top()?;
        self.between_in(&top, from, to)
    }
    fn between_in(&self, top: &Node, from: Option<&Value>, to: Option<&Value>) -> Result<Vec<Range<usize>>> {
        let mut out = vec![];
        for categories in self.kinds() {
            let count = if categories { top.categories } else { top.documents };
            let first = self.offset(top, categories) + 1;
            let layout = &self.index.layout;
            let column = match categories {
                true => self.index.cat_at(&top.key, 0)?.and_then(|c| layout.categories.iter().find(|(name, _)| *name == c.column)),
                false => layout.sorted.first(),
            };
            let all = from.is_none() && to.is_none();
            let Some((_, down)) = column.filter(|_| !all) else {
                out.push(first..first + if all { count } else { 0 });
                continue;
            };
            let key = |v: &Value| match categories {
                true => format!("{}{}", top.key, sort_key::category(std::slice::from_ref(v), &[*down], layout.collation)),
                false => sort_key::column(Some(v), *down, layout.collation),
            };
            let before = |key: &str| match categories {
                true => self.index.cats_before(&top.key, key),
                false => self.index.docs_before(&top.key, key),
            };
            let (low, high) = if *down { (to, from) } else { (from, to) };
            let start = low.map_or(Ok(0), |v| before(&key(v)))?;
            let end = high.map_or(Ok(count), |v| before(&sort_key::after(&key(v))))?;
            out.push(first + start..first + end.max(start));
        }
        Ok(out)
    }
    /// These documents, wherever they are in the view, with the categories around them, in the
    /// order of the view. It reads nothing else.
    pub(crate) fn only(&self, docs: &[EntryId]) -> Result<Vec<Arc<Entry>>> {
        let mut places = BTreeSet::new();
        for id in docs {
            places.extend(self.index.places(&id.origin, &id.id)?);
        }
        let mut around: HashMap<String, Arc<Entry>> = HashMap::new();
        let root = self.root()?;
        let mut out = vec![];
        let mut last = (String::new(), String::new(), 0);
        for (cat, sort) in places {
            let mut missing = vec![];
            let mut key = cat.clone();
            while !key.is_empty() && !around.contains_key(&key) {
                let Some(c) = self.index.cat(&key)? else { bail!("the view has no category for a document") };
                key = c.parent.clone().unwrap_or_default();
                missing.push(c);
            }
            for c in missing.into_iter().rev() {
                let parent = c.parent.as_ref().and_then(|p| around.get(p)).map_or_else(|| root.clone(), Node::of);
                let at = self.offset(&parent, true) + self.index.cats_before(&parent.key, &c.key)? + 1;
                let e = self.category(c, &parent, at);
                around.insert(e.key.clone(), e.clone());
                out.push(e);
            }
            let parent = around.get(&cat).map_or_else(|| root.clone(), Node::of);
            // Counts on from the one before in this category.
            let (from, before) = if last.0 == cat { (last.1.as_str(), last.2) } else { ("", 0) };
            let before = before + self.index.docs_from(&cat, from, &sort)?;
            if let Some(d) = self.index.doc(&cat, &sort)? {
                out.push(self.document(d, &parent, self.offset(&parent, false) + before + 1));
            }
            last = (cat, sort, before);
        }
        out.sort_by(|a, b| a.position.cmp(&b.position));
        Ok(out)
    }
    pub fn find_category(&mut self, path: &str) -> Result<Option<Arc<Entry>>> {
        self.find_category_at(&path.split('\\').map(Value::from).collect::<Vec<_>>())
    }
    /// By the values on the way to it. A text also stands for a number, a date or a
    /// boolean that looks like it.
    pub fn find_category_at(&mut self, path: &[Value]) -> Result<Option<Arc<Entry>>> {
        let mut parent = self.top()?;
        let mut found = None;
        for part in path {
            let mut like = vec![part.clone()];
            if !part.is_null() {
                like.push(to_text(Some(part)).into_owned().into());
            }
            if let Some(s) = part.as_str() {
                let n = to_number(Some(part)).map(number).filter(|n| !s.trim().is_empty() && to_text(Some(n)) == s);
                let date = parse_iso(s).filter(|ms| crate::value::iso(*ms) == s).map(crate::value::timestamp);
                let yes_no = (s == "true" || s == "false").then(|| Value::from(s == "true"));
                like.extend([n, date, yes_no].into_iter().flatten());
            }
            let c = self.index.layout.collation;
            let keys = like.iter().flat_map(|v| {
                [false, true].map(|down| format!("{}{}", parent.key, sort_key::category(std::slice::from_ref(v), &[down], c)))
            });
            let mut keys: Vec<String> = keys.collect();
            keys.sort();
            keys.dedup();
            let mut next = None;
            for key in keys {
                let c = self.index.cat(&key)?.filter(|c| c.parent.as_ref() == Some(&parent.key));
                if let Some(c) = c {
                    let at = self.offset(&parent, true) + self.index.cats_before(&parent.key, &key)? + 1;
                    next = Some(self.category(c, &parent, at)).filter(|e| self.is_allowed(e));
                }
                if next.is_some() {
                    break;
                }
            }
            let Some(e) = next else { return Ok(None) };
            parent = Arc::new(Node::of(&e));
            found = Some(e);
        }
        Ok(found)
    }
    /// These documents in the order of the view, each once. Others are left out.
    pub fn sorted(&self, docs: &[EntryId]) -> Result<Vec<EntryId>> {
        let mut found = vec![];
        for id in docs {
            found.extend(self.index.places(&id.origin, &id.id)?.into_iter().map(|p| (p, id)));
        }
        let first = self.index.layout.categories_first;
        found.sort_by(|((a, a_sort), _), ((b, b_sort), _)| {
            let nested = a != b && (a.starts_with(b.as_str()) || b.starts_with(a.as_str()));
            let order = a.cmp(b);
            (if nested && first { order.reverse() } else { order }).then_with(|| a_sort.cmp(b_sort))
        });
        let mut seen = HashSet::new();
        Ok(found.into_iter().filter(|(_, id)| seen.insert(*id)).map(|(_, id)| id.clone()).collect())
    }

    // ---- selected and open entries

    pub fn select(&mut self, id: &EntryId) {
        self.selected.set(id.clone(), true);
    }
    /// Also the categories the document is in.
    pub fn select_with_categories(&mut self, id: &EntryId) {
        self.select(id);
        self.around.push(id.clone());
    }
    pub fn deselect(&mut self, id: &EntryId) {
        self.selected.set(id.clone(), false);
    }
    pub fn select_all(&mut self) {
        self.selected.set_all(true);
    }
    pub fn deselect_all(&mut self) {
        self.selected.set_all(false);
    }
    pub fn is_selected(&self, id: &EntryId) -> bool {
        self.selected.has(id)
    }
    pub fn selection(&mut self) -> Result<&Marks> {
        self.ready()?;
        Ok(&self.selected)
    }
    pub fn set_selection(&mut self, m: Marks) {
        self.selected = m;
    }
    pub fn expand(&mut self, id: &EntryId) {
        self.expanded.set(id.clone(), true);
    }
    pub fn collapse(&mut self, id: &EntryId) {
        self.expanded.set(id.clone(), false);
    }
    pub fn expand_all(&mut self) {
        self.expanded.set_all(true);
    }
    pub fn collapse_all(&mut self) {
        self.expanded.set_all(false);
    }
    /// Everything from the first level to this one is open, whatever else is closed.
    /// The first level is 0, and 0 opens nothing.
    pub fn expand_to_level(&mut self, level: usize) {
        self.expand_level = level;
    }
    pub fn expand_level(&self) -> usize {
        self.expand_level
    }
    pub fn is_expanded(&self, e: &Entry) -> bool {
        (self.expand_level > 0 && e.level <= self.expand_level) || self.expanded.has(&e.entry_id())
    }
    pub fn expansion(&self) -> &Marks {
        &self.expanded
    }
    pub fn set_expansion(&mut self, m: Marks) {
        self.expanded = m;
    }

    // ---- for those that keep one while the view is built again

    /// Whether it reads the rows of this view.
    pub(crate) fn is_of(&self, view: &super::View) -> bool {
        self.index.is_same(&view.index)
    }
    /// What is selected and open is so here, too.
    pub(crate) fn take_marks(&mut self, from: &mut Self) {
        self.around.append(&mut from.around);
        self.selected = std::mem::take(&mut from.selected);
        self.expanded = std::mem::take(&mut from.expanded);
        self.expand_level = from.expand_level;
    }
    /// Does `f`, and is where it was before if that says no.
    pub(crate) fn or_stay(&mut self, f: impl FnOnce(&mut Self) -> Result<bool>) -> Result<bool> {
        self.ready()?;
        let before = self.stack.clone();
        let moved = f(self)?;
        if !moved {
            self.stack = before;
        }
        Ok(moved)
    }
    fn depth(&self) -> usize {
        self.top.as_ref().and_then(|t| t.entry.as_ref()).map_or(0, |e| e.position.len())
    }
    /// Where it was the last time, for `go_to`.
    pub(crate) fn place_below_top(&self) -> Option<String> {
        self.raw().map(|e| super::entry::join(&e.position[self.depth()..]))
    }
    /// For `go_to` a position of the whole view. None if it is somewhere else.
    pub(crate) fn below_top(&mut self, place: &str) -> Result<Option<String>> {
        let top = self.top()?;
        let base = top.entry.as_ref().map(|e| e.position.as_slice()).unwrap_or_default();
        let Some(at) = split(place) else { return Ok(None) };
        Ok(at.strip_prefix(base).filter(|at| !at.is_empty()).map(super::entry::join))
    }
    /// The documents of an origin, by id.
    pub(crate) fn doc_ids(&self, origin: &str) -> Result<Vec<String>> {
        Ok(self.index.doc_keys(origin)?.into_iter().map(|(id, _)| id).collect())
    }

    // ---- for merged lists

    pub(crate) fn generation(&self) -> u64 {
        self.index.generation()
    }

    /// The categories from this one on down that have documents of their own.
    pub(crate) fn with_documents(&self, e: &Arc<Entry>, out: &mut Vec<Arc<Entry>>) -> Result<()> {
        let parent = Node::of(e);
        for categories in self.kinds() {
            if categories {
                for child in self.fetch_kind(&parent, true, None, true, -1)? {
                    self.with_documents(&child, out)?;
                }
            } else if parent.documents > 0 {
                out.push(e.clone());
            }
        }
        Ok(())
    }
    pub(crate) fn documents_of(
        &self,
        e: &Arc<Entry>,
        from: Option<(&str, Option<usize>)>,
        forward: bool,
        limit: usize,
    ) -> Result<Vec<Arc<Entry>>> {
        let parent = Node::of(e);
        let from = match from {
            None => None,
            Some((key, Some(at))) => Some((key, at)),
            Some((key, None)) => {
                let before = self.offset(&parent, false) + self.index.docs_before(&e.key, key)?;
                // The one with this key may be there or not.
                let is_there = forward && self.index.doc(&e.key, key)?.is_some();
                Some((key, before + usize::from(is_there || !forward)))
            }
        };
        self.fetch_kind(&parent, false, from, forward, limit as i64)
    }
    pub(crate) fn document_at(&self, e: &Arc<Entry>, sort: &str) -> Result<Option<Arc<Entry>>> {
        let Some(d) = self.index.doc(&e.key, sort)? else { return Ok(None) };
        let parent = Node::of(e);
        let at = self.offset(&parent, false) + self.index.docs_before(&e.key, sort)? + 1;
        Ok(Some(self.document(d, &parent, at)))
    }
    /// Every place of a document in the view.
    pub(crate) fn places(&mut self, id: &EntryId) -> Result<Vec<Arc<Entry>>> {
        let mut out = vec![];
        for (cat, sort) in self.index.places(&id.origin, &id.id)? {
            let mut around = vec![];
            let mut key = cat;
            while let Some(c) = self.index.cat(&key)?.filter(|_| !key.is_empty()) {
                key = c.parent.clone().unwrap_or_default();
                around.push(c);
            }
            let mut parent = self.root()?;
            for c in around.into_iter().rev() {
                let at = self.offset(&parent, true) + self.index.cats_before(&parent.key, &c.key)? + 1;
                parent = Node::of(&self.category(c, &parent, at));
            }
            if let Some(d) = self.index.doc(&parent.key, &sort)? {
                let at = self.offset(&parent, false) + self.index.docs_before(&parent.key, &sort)? + 1;
                out.push(self.document(d, &parent, at));
            }
        }
        out.sort_by(|a, b| a.position.cmp(&b.position));
        Ok(out)
    }
    /// What all entries together are.
    pub(crate) fn root_entry(&self) -> Result<Arc<Entry>> {
        let none = Node { key: String::new(), entry: None, categories: 0, documents: 0 };
        let Some(root) = self.index.cat("")? else { bail!("the view has no root") };
        let mut e = (*self.category(root, &none, 0)).clone();
        e.position.clear();
        e.path.clear();
        Ok(Arc::new(e))
    }
}

pub struct Entries<'n> {
    nav: &'n mut Navigator,
    forward: bool,
    selected_only: bool,
    started: bool,
}
impl Entries<'_> {
    pub fn selected_only(self) -> Self {
        Self { selected_only: true, ..self }
    }
    fn step(&mut self) -> Result<Option<Arc<Entry>>> {
        loop {
            let moved = match (std::mem::replace(&mut self.started, true), self.forward) {
                (false, true) => self.nav.first()?,
                (false, false) => self.nav.last()?,
                (true, true) => self.nav.next()?,
                (true, false) => self.nav.prev()?,
            };
            if !moved {
                return Ok(None);
            }
            if !self.selected_only || self.nav.is_current_selected() {
                return Ok(self.nav.shown());
            }
        }
    }
}
impl Iterator for Entries<'_> {
    type Item = Result<Arc<Entry>>;
    fn next(&mut self) -> Option<Self::Item> {
        self.step().transpose()
    }
}
