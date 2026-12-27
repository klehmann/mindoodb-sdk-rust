//! Changing a document: a draft with paths, and patches with the JSON shape of the
//! TypeScript variant (reference: `ChangeDocDraft.ts` and the `apply…` methods of
//! `BaseMindooDB.ts`). Everything here is part of one Automerge change; the caller
//! discards it when a step fails.
use crate::files::Files;
use crate::value::{self, check, put, read, safe_integer, stored, utf16_len, As, Stored};
use anyhow::{anyhow, bail, ensure, Result};
use automerge::marks::{ExpandMark, Mark, MarkSet, UpdateSpansConfig};
use automerge::transaction::Transactable;
use automerge::{hydrate, AutoCommit, ChangeHash, CursorPosition, MoveCursor, ObjId, ObjType, Prop, ReadDoc, ScalarValue, Span, ROOT};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

/// From this length on, a string assigned to text only stores what differs.
const SPLICE_FROM: usize = 1024;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Seg {
    Index(usize),
    Key(String),
}
impl From<&str> for Seg {
    fn from(s: &str) -> Self {
        Seg::Key(s.into())
    }
}
impl From<String> for Seg {
    fn from(s: String) -> Self {
        Seg::Key(s)
    }
}
impl From<usize> for Seg {
    fn from(i: usize) -> Self {
        Seg::Index(i)
    }
}
impl fmt::Display for Seg {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Seg::Index(i) => write!(f, "{i}"),
            Seg::Key(k) => f.write_str(k),
        }
    }
}

/// Where a value is: `"title"` or `path!["rows", 0, "name"]`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Path(pub Vec<Seg>);

#[macro_export]
macro_rules! path {
    ($($s:expr),* $(,)?) => { $crate::edit::Path(vec![$($crate::edit::Seg::from($s)),*]) };
}
impl From<&str> for Path {
    fn from(s: &str) -> Self {
        Path(vec![s.into()])
    }
}
impl From<&Path> for Path {
    fn from(p: &Path) -> Self {
        p.clone()
    }
}
impl fmt::Display for Path {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&self.0.iter().map(Seg::to_string).collect::<Vec<_>>().join("."))
    }
}
impl Path {
    fn split(&self) -> Result<(&[Seg], &Seg)> {
        self.0.split_last().map(|(leaf, parents)| (parents, leaf)).ok_or_else(|| anyhow!("path must contain at least one segment"))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum FieldType {
    Text,
    RichText,
    Atomic,
    Counter,
    Timestamp,
    Number,
    Boolean,
    Null,
    Bytes,
    List,
    Map,
}

/// A list or object of the document, wherever it moves within this draft.
#[derive(Clone, Debug)]
pub struct Node(ObjId);

/// A document while it is changed. Reads see the edits made so far.
pub struct Draft<'a> {
    pub(crate) am: &'a mut AutoCommit,
    pub(crate) root: ObjId,
    /// Where files go; see `files.rs`.
    pub(crate) files: Option<&'a Files<'a>>,
}

/// Which kind of patch complains.
type What = &'static str;

impl<'a> Draft<'a> {
    pub(crate) fn new(am: &'a mut AutoCommit, files: Option<&'a Files<'a>>) -> Self {
        Self { am, root: ROOT, files }
    }

    // ---- reading

    pub fn data(&self) -> Result<Value> {
        read(self.am, &self.root, self.am.object_type(&self.root)?, As::Plain)
    }
    pub fn get(&self, path: impl Into<Path>) -> Result<Option<Value>> {
        self.read(&path.into(), As::Plain)
    }
    /// Counters, dates, bytes and atomic strings with their tag, for writing the
    /// value elsewhere. Rich text loses its formatting.
    pub fn typed(&self, path: impl Into<Path>) -> Result<Option<Value>> {
        self.read(&path.into(), As::Typed)
    }
    fn read(&self, path: &Path, how: As) -> Result<Option<Value>> {
        lookup(self.am, &self.root, path)?.map(|f| f.read(self.am, how)).transpose()
    }
    pub fn field_type(&self, path: impl Into<Path>) -> Result<Option<FieldType>> {
        field_type(self.am, &self.root, &path.into())
    }
    fn found(&self, path: &Path) -> Result<Option<Found>> {
        lookup(self.am, &self.root, path)
    }

    pub fn node(&self, path: impl Into<Path>) -> Result<Node> {
        let path = path.into();
        match self.found(&path)? {
            Some(Found::Object(id, ObjType::Map | ObjType::List)) => Ok(Node(id)),
            _ => bail!("no object or list at '{path}'"),
        }
    }
    /// The same draft with paths starting at `node`.
    pub fn at(&mut self, node: &Node) -> Result<Draft<'_>> {
        ensure!(self.am.parents(&node.0)?.all(|p| p.visible), "this object or list element is no longer part of the document");
        Ok(Draft { am: self.am, root: node.0.clone(), files: self.files })
    }

    // ---- fields

    /// The object or list a path ends in, and the key there.
    fn parent(&self, path: &Path) -> Result<(ObjId, Prop)> {
        let (parents, leaf) = path.split()?;
        let (id, kind) = container(self.am, &self.root, parents)?.ok_or_else(|| anyhow!("no object or list at '{path}'"))?;
        let prop = prop(kind, leaf).ok_or_else(|| anyhow!("lists cannot hold the named property '{leaf}'"))?;
        Ok((id, prop))
    }
    /// Like `parent`; creates what is missing on the way.
    fn ensure_parent(&mut self, path: &Path, what: What) -> Result<(ObjId, Prop)> {
        let (parents, leaf) = path.split()?;
        let (mut at, mut kind) = (self.root.clone(), self.am.object_type(&self.root)?);
        for (i, seg) in parents.iter().enumerate() {
            let through = || anyhow!("Cannot apply {what} through non-object path segment '{seg}'");
            let key = prop(kind, seg).ok_or_else(through)?;
            (at, kind) = match find(self.am, &at, &key)? {
                None | Some(Found::Scalar(ScalarValue::Null)) => {
                    let new = if matches!(path.0[i + 1], Seg::Index(_)) { ObjType::List } else { ObjType::Map };
                    (self.place(&at, key, new)?, new)
                }
                Some(Found::Object(id, k)) if k != ObjType::Text => (id, k),
                _ => return Err(through()),
            };
        }
        let key = prop(kind, leaf).ok_or_else(|| anyhow!("lists cannot hold the named property '{leaf}'"))?;
        Ok((at, key))
    }
    /// An empty object, list or text at `key`.
    fn place(&mut self, at: &ObjId, key: Prop, kind: ObjType) -> Result<ObjId> {
        self.check_index(at, &key)?;
        Ok(match key {
            Prop::Seq(i) if i == self.am.length(at) => self.am.insert_object(at, i, kind)?,
            key => self.am.put_object(at, key, kind)?,
        })
    }
    fn check_index(&self, at: &ObjId, key: &Prop) -> Result<()> {
        if let Prop::Seq(i) = key {
            let len = self.am.length(at);
            ensure!(*i <= len, "cannot assign list index {i} past the end (length {len})");
        }
        Ok(())
    }

    /// Replaces the value. Long text stays the same text and only gets what differs,
    /// so that edits of others in the rest of it survive.
    pub fn set(&mut self, path: impl Into<Path>, value: impl Into<Value>) -> Result<()> {
        let (value, (at, key)) = (value.into(), self.parent(&path.into())?);
        check(&value)?;
        self.assign(&at, key, &value)
    }
    fn assign(&mut self, at: &ObjId, key: Prop, value: &Value) -> Result<()> {
        self.check_index(at, &key)?;
        let new = match value {
            Value::String(s) => Some(s.as_str()),
            _ => match stored(value)? {
                Stored::Text(s) => Some(s),
                _ => None,
            },
        };
        if let (Some(new), Some(Found::Object(id, ObjType::Text))) = (new, find(self.am, at, &key)?) {
            if self.am.length(&id).max(utf16_len(new)) >= SPLICE_FROM && !is_rich(self.am, &id)? {
                return self.splice_changed(&id, new);
            }
        }
        let insert = matches!(key, Prop::Seq(i) if i == self.am.length(at));
        put(self.am, at, key, value, insert)
    }
    fn splice_changed(&mut self, text: &ObjId, new: &str) -> Result<()> {
        if let Some(s) = diff_text(&self.am.text(text)?, new) {
            self.am.splice_text(text, s.index, s.delete_count as isize, &s.insert)?;
        }
        Ok(())
    }

    /// Takes a field of an object away. For list elements there is `splice`.
    pub fn remove(&mut self, path: impl Into<Path>) -> Result<()> {
        let path = path.into();
        let (at, key) = self.parent(&path)?;
        ensure!(matches!(key, Prop::Map(_)), "use splice() to remove list elements");
        self.delete(&at, key)
    }
    fn delete(&mut self, at: &ObjId, key: Prop) -> Result<()> {
        if self.am.get(at, key.clone())?.is_some() {
            self.am.delete(at, key)?;
        }
        Ok(())
    }

    /// Adds to a counter; a missing one starts at `delta`.
    pub fn increment(&mut self, path: impl Into<Path>, delta: i64) -> Result<()> {
        let path = path.into();
        let (at, key) = self.ensure_parent(&path, "JSON patch")?;
        match find(self.am, &at, &key)? {
            None | Some(Found::Scalar(ScalarValue::Null)) => self.assign(&at, key, &value::counter(delta)),
            Some(Found::Scalar(ScalarValue::Counter(_))) => Ok(self.am.increment(&at, key, delta)?),
            _ => bail!("Cannot increment non-counter value at '{path}'; create it with MindooValue.counter() first"),
        }
    }

    /// Makes the text at `path` read `new` by changing only what differs, so that it
    /// merges with edits of others. Creates a missing field.
    pub fn update_text(&mut self, path: impl Into<Path>, new: &str) -> Result<()> {
        let path = path.into();
        let (at, key) = self.parent(&path)?;
        let id = match find(self.am, &at, &key)? {
            Some(Found::Object(id, ObjType::Text)) => id,
            None if matches!(key, Prop::Seq(_)) => bail!("list text must target an existing element"),
            None => self.place(&at, key, ObjType::Text)?,
            Some(_) => bail!("the value at '{path}' is not text"),
        };
        ensure!(!is_rich(self.am, &id)?, "the value at '{path}' is rich text, change it with rich-text steps");
        self.splice_changed(&id, new)
    }

    // ---- lists

    fn list(&self, path: &Path) -> Result<ObjId> {
        match self.found(path)? {
            Some(Found::Object(id, ObjType::List)) => Ok(id),
            _ => bail!("Cannot apply JSON list operation to non-array value at '{path}'"),
        }
    }
    pub fn len(&self, path: impl Into<Path>) -> Result<usize> {
        Ok(self.am.length(self.list(&path.into())?))
    }
    /// Returns what it took out. Positions beyond the end mean the end.
    pub fn splice(&mut self, path: impl Into<Path>, index: usize, delete: usize, insert: Vec<Value>) -> Result<Vec<Value>> {
        let list = self.list(&path.into())?;
        insert.iter().try_for_each(check)?;
        let len = self.am.length(&list);
        let index = index.min(len);
        let mut out = vec![];
        for _ in 0..delete.min(len - index) {
            out.extend(find(self.am, &list, &Prop::Seq(index))?.map(|f| f.read(self.am, As::Plain)).transpose()?);
            self.am.delete(&list, index)?;
        }
        for (i, v) in insert.iter().enumerate() {
            put(self.am, &list, Prop::Seq(index + i), v, true)?;
        }
        Ok(out)
    }
    /// The new length.
    pub fn push(&mut self, path: impl Into<Path>, value: impl Into<Value>) -> Result<usize> {
        let path = path.into();
        let len = self.len(&path)?;
        self.splice(&path, len, 0, vec![value.into()])?;
        Ok(len + 1)
    }
    pub fn insert(&mut self, path: impl Into<Path>, index: usize, value: impl Into<Value>) -> Result<()> {
        self.splice(path, index, 0, vec![value.into()]).map(|_| ())
    }
    pub fn pop(&mut self, path: impl Into<Path>) -> Result<Option<Value>> {
        let path = path.into();
        let len = self.len(&path)?;
        Ok(self.splice(&path, len.saturating_sub(1), 1, vec![])?.pop())
    }
    pub fn truncate(&mut self, path: impl Into<Path>, len: usize) -> Result<()> {
        self.splice(path, len, usize::MAX, vec![]).map(|_| ())
    }
    pub fn reverse(&mut self, path: impl Into<Path>) -> Result<()> {
        self.reorder(&path.into(), |v| v.reverse())
    }
    /// `by` compares the values as `get` returns them.
    pub fn sort_by(&mut self, path: impl Into<Path>, by: impl Fn(&Value, &Value) -> Ordering) -> Result<()> {
        self.reorder(&path.into(), |v| v.sort_by(|a, b| by(&a.1, &b.1)))
    }
    /// Lists have no moving: an element that lands elsewhere is written there anew.
    fn reorder(&mut self, path: &Path, f: impl FnOnce(&mut Vec<(usize, Value)>)) -> Result<()> {
        let list = self.list(path)?;
        let all = |how| match read(self.am, &list, ObjType::List, how) {
            Ok(Value::Array(v)) => Ok(v),
            Ok(_) => Ok(vec![]),
            Err(e) => Err(e),
        };
        let typed = all(As::Typed)?;
        let mut order: Vec<_> = all(As::Plain)?.into_iter().enumerate().collect();
        f(&mut order);
        for (to, (from, _)) in order.into_iter().enumerate() {
            if to != from {
                put(self.am, &list, Prop::Seq(to), &typed[from], false)?;
            }
        }
        Ok(())
    }

    // ---- patches

    pub fn apply(&mut self, u: &DocumentUpdate) -> Result<()> {
        u.check()?;
        for (k, v) in &u.set {
            self.assign(&self.root.clone(), Prop::from(k.as_str()), v)?;
        }
        for k in &u.unset {
            self.delete(&self.root.clone(), Prop::from(k.as_str()))?;
        }
        if let Some(p) = &u.json {
            self.json(p)?;
        }
        for p in &u.text {
            let text = self.ensure_text(&p.path, "text patch")?;
            for e in &p.edits {
                self.am.splice_text(&text, e.index, e.delete_count as isize, e.insert.as_deref().unwrap_or_default())?;
            }
        }
        for p in &u.rich_text {
            let text = self.ensure_text(&p.path, "rich-text patch")?;
            for spans in p.snapshots() {
                let spans = spans.iter().map(Span::try_from).collect::<Result<Vec<_>>>()?;
                self.am.update_spans(&text, p.update_spans_config.clone().unwrap_or_default().into(), spans)?;
            }
        }
        for p in &u.rich_text_steps {
            let text = self.ensure_text(&p.path, "rich-text patch")?;
            for s in &p.steps {
                self.am.splice_text(&text, s.index, s.delete_count as isize, s.insert.as_deref().unwrap_or_default())?;
                for m in &s.marks {
                    self.mark(&text, m.index, m.length, &m.marks)?;
                }
            }
        }
        Ok(())
    }

    /// The text at `path`, created if missing.
    fn ensure_text(&mut self, path: &Path, what: What) -> Result<ObjId> {
        let through = if what == "JSON textSplice" { "JSON patch" } else { what };
        let (at, key) = self.ensure_parent(path, through)?;
        match find(self.am, &at, &key)? {
            Some(Found::Object(id, ObjType::Text)) => Ok(id),
            None | Some(Found::Scalar(ScalarValue::Null)) => self.place(&at, key, ObjType::Text),
            _ => bail!("Cannot apply {what} to non-string value at '{path}'"),
        }
    }
    fn mark(&mut self, text: &ObjId, index: usize, length: usize, marks: &Map<String, Value>) -> Result<()> {
        for (name, v) in marks {
            self.am.mark(text, Mark::new(name.clone(), mark_value(name, v)?, index, index + length), ExpandMark::None)?;
        }
        Ok(())
    }
    fn text(&self, path: &Path) -> Result<ObjId> {
        text_at(self.am, path, "Cannot mark: no text")
    }

    fn json(&mut self, p: &JsonPatch) -> Result<()> {
        for s in &p.set {
            let (at, key) = self.ensure_parent(&s.path, "JSON patch")?;
            self.assign(&at, key, &s.value)?;
        }
        for u in &p.unset {
            let (parents, leaf) = u.path.split()?;
            if let Some((id, kind)) = container(self.am, &self.root, parents)? {
                if let Some(key) = prop(kind, leaf) {
                    self.delete(&id, key)?;
                }
            }
        }
        for d in &p.list_delete {
            self.splice(&d.path, d.index, d.delete_count, vec![])?;
        }
        for i in &p.list_insert {
            let (at, key) = self.ensure_parent(&i.path, "JSON patch")?;
            if matches!(find(self.am, &at, &key)?, None | Some(Found::Scalar(ScalarValue::Null))) {
                self.place(&at, key, ObjType::List)?;
            }
            self.splice(&i.path, i.index, 0, i.values.clone())?;
        }
        for s in &p.text_splice {
            let text = self.ensure_text(&s.path, "JSON textSplice")?;
            let len = self.am.length(&text);
            let index = s.index.min(len);
            self.am.splice_text(&text, index, s.delete_count.min(len - index) as isize, s.insert.as_deref().unwrap_or_default())?;
        }
        for m in &p.text_mark {
            let text = self.text(&m.path)?;
            self.mark(&text, m.index, m.length, &m.marks)?;
        }
        for m in &p.text_unmark {
            let text = self.text(&m.path)?;
            for name in &m.names {
                self.am.unmark(&text, name, m.index, m.index + m.length, ExpandMark::None)?;
            }
        }
        for c in &p.counter_increment {
            self.increment(&c.path, c.delta()?)?;
        }
        Ok(())
    }
}

// ---- finding values

enum Found {
    Object(ObjId, ObjType),
    Scalar(ScalarValue),
}
impl Found {
    fn read(&self, am: &AutoCommit, how: As) -> Result<Value> {
        match self {
            Found::Object(id, kind) => read(am, id, *kind, how),
            Found::Scalar(s) => Ok(value::read_scalar(s, how)),
        }
    }
}

/// None for a name in a list.
fn prop(kind: ObjType, seg: &Seg) -> Option<Prop> {
    match (kind, seg) {
        (ObjType::List, Seg::Index(i)) => Some(Prop::Seq(*i)),
        (ObjType::List, Seg::Key(k)) => k.parse().ok().map(Prop::Seq),
        _ => Some(Prop::Map(seg.to_string())),
    }
}
fn find(am: &AutoCommit, at: &ObjId, key: &Prop) -> Result<Option<Found>> {
    Ok(am.get(at, key.clone())?.map(|(v, id)| match v {
        automerge::Value::Object(kind) => Found::Object(id, kind),
        automerge::Value::Scalar(s) => Found::Scalar(s.into_owned()),
    }))
}
/// The object or list at the end of `path`.
fn container(am: &AutoCommit, root: &ObjId, path: &[Seg]) -> Result<Option<(ObjId, ObjType)>> {
    let (mut at, mut kind) = (root.clone(), am.object_type(root)?);
    for seg in path {
        let Some(key) = prop(kind, seg) else { return Ok(None) };
        match find(am, &at, &key)? {
            Some(Found::Object(id, k)) if k != ObjType::Text => (at, kind) = (id, k),
            _ => return Ok(None),
        }
    }
    Ok(Some((at, kind)))
}
fn lookup(am: &AutoCommit, root: &ObjId, path: &Path) -> Result<Option<Found>> {
    let Some((leaf, parents)) = path.0.split_last() else {
        return Ok(Some(Found::Object(root.clone(), am.object_type(root)?)));
    };
    let Some((at, kind)) = container(am, root, parents)? else { return Ok(None) };
    prop(kind, leaf).map_or(Ok(None), |key| find(am, &at, &key))
}
fn text_at(am: &AutoCommit, path: &Path, what: &str) -> Result<ObjId> {
    match lookup(am, &ROOT, path)? {
        Some(Found::Object(id, ObjType::Text)) => Ok(id),
        _ => bail!("{what} at '{path}'"),
    }
}
/// Whether text carries marks or block markers.
fn is_rich(am: &AutoCommit, text: &ObjId) -> Result<bool> {
    Ok(am.spans(text)?.any(|s| match s {
        Span::Block(_) => true,
        Span::Text { marks, .. } => marks.is_some_and(|m| !m.non_deleted_marks().is_empty()),
    }))
}

pub(crate) fn get(am: &AutoCommit, path: &Path) -> Result<Option<Value>> {
    lookup(am, &ROOT, path)?.map(|f| f.read(am, As::Plain)).transpose()
}
pub(crate) fn field_type(am: &AutoCommit, root: &ObjId, path: &Path) -> Result<Option<FieldType>> {
    let Some(found) = lookup(am, root, path)? else { return Ok(None) };
    Ok(Some(match found {
        Found::Object(_, ObjType::Map | ObjType::Table) => FieldType::Map,
        Found::Object(_, ObjType::List) => FieldType::List,
        Found::Object(id, ObjType::Text) => {
            if is_rich(am, &id)? {
                FieldType::RichText
            } else {
                FieldType::Text
            }
        }
        Found::Scalar(s) => match s {
            ScalarValue::Str(_) => FieldType::Atomic,
            ScalarValue::Counter(_) => FieldType::Counter,
            ScalarValue::Timestamp(_) => FieldType::Timestamp,
            ScalarValue::Int(_) | ScalarValue::Uint(_) | ScalarValue::F64(_) => FieldType::Number,
            ScalarValue::Boolean(_) => FieldType::Boolean,
            ScalarValue::Bytes(_) => FieldType::Bytes,
            _ => FieldType::Null,
        },
    }))
}

// ---- taking values from another document

/// Whether both show the same. Text counts with its formatting.
fn same(a: &AutoCommit, x: &Found, b: &AutoCommit, y: &Found) -> Result<bool> {
    let list = |am: &AutoCommit, id: &ObjId| (0..am.length(id)).map(|i| find(am, id, &Prop::Seq(i))).collect::<Result<Vec<_>>>();
    Ok(match (x, y) {
        (Found::Scalar(x), Found::Scalar(y)) => value::read_scalar(x, As::Typed) == value::read_scalar(y, As::Typed),
        (Found::Object(x, k), Found::Object(y, l)) if k == l => match k {
            ObjType::Text => a.spans(x)?.eq(b.spans(y)?),
            ObjType::List => {
                let (x, y) = (list(a, x)?, list(b, y)?);
                x.len() == y.len() && x.iter().flatten().zip(y.iter().flatten()).map(|(x, y)| same(a, x, b, y)).try_fold(true, both)?
            }
            _ => changes(a, x, b, y)? == Default::default(),
        },
        _ => false,
    })
}
fn both(a: bool, b: Result<bool>) -> Result<bool> {
    Ok(a && b?)
}
/// The keys `to` has to set and to remove, so that it reads like `from`.
fn changes(from: &AutoCommit, a: &ObjId, to: &AutoCommit, b: &ObjId) -> Result<(Vec<String>, Vec<String>)> {
    let mut set = vec![];
    for key in from.keys(a) {
        let prop = Prop::from(key.as_str());
        let same = match (find(from, a, &prop)?, find(to, b, &prop)?) {
            (Some(x), Some(y)) => same(from, &x, to, &y)?,
            _ => false,
        };
        if !same {
            set.push(key);
        }
    }
    let gone = to.keys(b).filter(|k| !from.keys(a).any(|f| f == *k)).collect();
    Ok((set, gone))
}
/// The fields in which two documents differ, without those that MindooDB manages.
pub(crate) fn differences(from: &AutoCommit, to: &AutoCommit) -> Result<(Vec<String>, Vec<String>)> {
    let (mut set, mut gone) = changes(from, &ROOT, to, &ROOT)?;
    [&mut set, &mut gone].into_iter().for_each(|v| v.retain(|k| !k.starts_with('_')));
    Ok((set, gone))
}

impl Draft<'_> {
    /// Makes `at[key]` equal to a value of another document. Objects are merged and
    /// text is changed where it differs, so both merge with edits of others.
    fn copy(&mut self, from: &AutoCommit, value: &Found, at: &ObjId, key: Prop, insert: bool) -> Result<()> {
        let (src, kind) = match value {
            Found::Scalar(s) => {
                // The counter as it stands, without its history.
                let s = if let ScalarValue::Counter(c) = s { ScalarValue::counter(c.into()) } else { s.clone() };
                match key {
                    Prop::Seq(i) if insert => self.am.insert(at, i, s)?,
                    key => self.am.put(at, key, s)?,
                }
                return Ok(());
            }
            Found::Object(id, kind) => (id, *kind),
        };
        let old = if insert || kind == ObjType::List { None } else { find(self.am, at, &key)? };
        let id = match (old, key) {
            (Some(Found::Object(id, k)), _) if k == kind => id,
            (_, Prop::Seq(i)) if insert => self.am.insert_object(at, i, kind)?,
            (_, key) => self.am.put_object(at, key, kind)?,
        };
        match kind {
            ObjType::Text => {
                let spans: Vec<Span> = from.spans(src)?.collect();
                self.am.update_spans(&id, UpdateSpansConfig::default(), spans)?;
            }
            ObjType::List => {
                for i in 0..from.length(src) {
                    if let Some(v) = find(from, src, &Prop::Seq(i))? {
                        self.copy(from, &v, &id, Prop::Seq(i), true)?;
                    }
                }
            }
            _ => {
                let (set, gone) = changes(from, src, self.am, &id)?;
                self.take(from, src, &id, &set, &gone)?;
            }
        }
        Ok(())
    }
    fn take(&mut self, from: &AutoCommit, src: &ObjId, at: &ObjId, set: &[String], gone: &[String]) -> Result<()> {
        for key in set {
            if let Some(v) = find(from, src, &Prop::from(key.as_str()))? {
                self.copy(from, &v, at, Prop::from(key.as_str()), false)?;
            }
        }
        gone.iter().try_for_each(|k| self.delete(at, Prop::from(k.as_str())))
    }
    pub(crate) fn take_fields(&mut self, from: &AutoCommit, set: &[String], gone: &[String]) -> Result<()> {
        self.take(from, &ROOT, &ROOT, set, gone)
    }
    /// The value at `from_path` of another document as the one at `path`.
    pub(crate) fn copy_from(&mut self, from: &AutoCommit, from_path: &Path, path: &Path) -> Result<()> {
        let value = lookup(from, &ROOT, from_path)?.ok_or_else(|| anyhow!("no value at '{from_path}'"))?;
        let (at, key) = self.parent(path)?;
        self.check_index(&at, &key)?;
        let insert = matches!(key, Prop::Seq(i) if i == self.am.length(&at));
        self.copy(from, &value, &at, key, insert)
    }
}

// ---- texts

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TextEdit {
    pub index: usize,
    pub delete_count: usize,
    pub insert: Option<String>,
}
#[derive(Debug, PartialEq)]
pub struct TextSplice {
    pub index: usize,
    pub delete_count: usize,
    pub insert: String,
}

/// The one splice that turns `before` into `after`, in UTF-16 units; None if equal.
/// Works on whole characters, so it never cuts a surrogate pair.
pub fn diff_text(before: &str, after: &str) -> Option<TextSplice> {
    if before == after {
        return None;
    }
    let start: usize = before.chars().zip(after.chars()).take_while(|(a, b)| a == b).map(|(c, _)| c.len_utf8()).sum();
    let (b, a) = (&before[start..], &after[start..]);
    let end: usize = b.chars().rev().zip(a.chars().rev()).take_while(|(a, b)| a == b).map(|(c, _)| c.len_utf8()).sum();
    Some(TextSplice { index: utf16_len(&before[..start]), delete_count: utf16_len(&b[..b.len() - end]), insert: a[..a.len() - end].into() })
}

/// Where a cursor should stick: at the character with this index, or at an end.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum At {
    Start,
    End,
    Index(usize),
}
/// Where a cursor goes when its character is deleted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Move {
    Before,
    #[default]
    After,
}

const NO_TEXT: &str = "Text cursors require an Automerge text field";

pub(crate) fn cursors(am: &AutoCommit, path: &Path, at: &[At], to: Move, heads: Option<&[ChangeHash]>) -> Result<Vec<String>> {
    let text = text_at(am, path, NO_TEXT)?;
    let len = heads.map_or_else(|| am.length(&text), |h| am.length_at(&text, h));
    at.iter()
        .map(|p| {
            let position = match *p {
                At::Start => CursorPosition::Start,
                At::End => CursorPosition::End,
                At::Index(i) if i >= len => CursorPosition::End,
                At::Index(i) => CursorPosition::Index(i),
            };
            let to = if to == Move::Before { MoveCursor::Before } else { MoveCursor::After };
            Ok(am.get_cursor_moving(&text, position, heads.map(Into::into), to)?.to_string())
        })
        .collect()
}
pub(crate) fn resolve_cursors(am: &AutoCommit, path: &Path, cursors: &[String], heads: Option<&[ChangeHash]>) -> Result<Vec<usize>> {
    let text = text_at(am, path, NO_TEXT)?;
    cursors.iter().map(|c| Ok(am.get_cursor_position(&text, &c.as_str().try_into()?, heads.map(Into::into))?)).collect()
}

// ---- rich text

/// A run of text with its formatting, or a marker that starts a paragraph,
/// heading, list item and so on.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum RichSpan {
    Text {
        value: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        marks: Option<Map<String, Value>>,
    },
    Block {
        value: Map<String, Value>,
    },
}

/// A string that is not text, inside blocks and marks.
fn immutable(m: &Map<String, Value>) -> Option<&str> {
    (m.get("type")?.as_str()? == "immutableString").then(|| m.get("value")?.as_str()).flatten()
}
fn mark_value(name: &str, v: &Value) -> Result<ScalarValue> {
    match v {
        Value::String(s) => Ok(ScalarValue::Str(s.into())),
        _ => match stored(v)? {
            Stored::Scalar(s) => Ok(s),
            Stored::Map(m) if immutable(m).is_some() => Ok(ScalarValue::Str(immutable(m).unwrap_or_default().into())),
            _ => bail!("Invalid value of mark '{name}': only text, numbers and yes/no are possible"),
        },
    }
}
fn block_value(v: &Value) -> Result<hydrate::Value> {
    Ok(match v {
        Value::String(s) => hydrate::Value::text(automerge::TextEncoding::Utf16CodeUnit, s),
        Value::Array(l) => l.iter().map(block_value).collect::<Result<Vec<_>>>()?.into(),
        Value::Object(m) => match immutable(m) {
            Some(s) => ScalarValue::Str(s.into()).into(),
            None => hydrate::Value::Map(block_map(m)?),
        },
        _ => match stored(v)? {
            Stored::Scalar(s) => s.into(),
            _ => bail!("not a block value: {v}"),
        },
    })
}
fn block_map(m: &Map<String, Value>) -> Result<hydrate::Map> {
    Ok(m.iter().map(|(k, v)| Ok((k.clone(), block_value(v)?))).collect::<Result<HashMap<_, _>>>()?.into())
}
impl TryFrom<&RichSpan> for Span {
    type Error = anyhow::Error;
    fn try_from(s: &RichSpan) -> Result<Self> {
        Ok(match s {
            RichSpan::Block { value } => Span::Block(block_map(value)?),
            RichSpan::Text { value, marks } => {
                let marks = marks.iter().flatten().map(|(k, v)| Ok((k.clone(), mark_value(k, v)?))).collect::<Result<Vec<_>>>()?;
                let marks = (!marks.is_empty()).then(|| Arc::new(marks.into_iter().collect::<MarkSet>()));
                Span::Text { text: value.clone(), marks }
            }
        })
    }
}

fn plain_block(v: &hydrate::Value) -> Value {
    match v {
        hydrate::Value::Scalar(ScalarValue::Str(s)) => json!({ "type": "immutableString", "value": s.as_str() }),
        hydrate::Value::Scalar(s) => value::read_scalar(s, As::Plain),
        hydrate::Value::Map(m) => Value::Object(plain_map(m)),
        hydrate::Value::List(l) => l.iter().map(|v| plain_block(&v.value)).collect(),
        hydrate::Value::Text(t) => String::from(t).into(),
    }
}
fn plain_map(m: &hydrate::Map) -> Map<String, Value> {
    m.iter().map(|(k, v)| (k.clone(), plain_block(&v.value))).collect()
}
pub(crate) fn spans(am: &AutoCommit, path: &Path) -> Result<Vec<RichSpan>> {
    let text = text_at(am, path, "no text")?;
    let marks = |m: &MarkSet| m.iter().map(|(k, v)| (k.to_string(), value::read_scalar(v, As::Plain))).collect::<Map<_, _>>();
    Ok(am
        .spans(&text)?
        .map(|s| match s {
            Span::Block(m) => RichSpan::Block { value: plain_map(&m) },
            Span::Text { text, marks: m } => RichSpan::Text { value: text, marks: m.map(|m| marks(&m)).filter(|m| !m.is_empty()) },
        })
        .collect())
}

// ---- patches

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct JsonPatch {
    pub base_heads: Option<Vec<String>>,
    pub set: Vec<SetAt>,
    pub unset: Vec<UnsetAt>,
    pub list_delete: Vec<ListDelete>,
    pub list_insert: Vec<ListInsert>,
    pub text_splice: Vec<TextSpliceAt>,
    pub text_mark: Vec<MarkAt>,
    pub text_unmark: Vec<UnmarkAt>,
    pub counter_increment: Vec<IncrementAt>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SetAt {
    pub path: Path,
    #[serde(default)]
    pub value: Value,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UnsetAt {
    pub path: Path,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListDelete {
    pub path: Path,
    pub index: usize,
    pub delete_count: usize,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ListInsert {
    pub path: Path,
    pub index: usize,
    pub values: Vec<Value>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TextSpliceAt {
    pub path: Path,
    pub index: usize,
    pub delete_count: usize,
    pub insert: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MarkAt {
    pub path: Path,
    pub index: usize,
    pub length: usize,
    pub marks: Map<String, Value>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UnmarkAt {
    pub path: Path,
    pub index: usize,
    pub length: usize,
    pub names: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IncrementAt {
    pub path: Path,
    pub delta: Value,
}
impl IncrementAt {
    fn delta(&self) -> Result<i64> {
        safe_integer(&self.delta).ok_or_else(|| anyhow!("JSON counterIncrement delta must be a safe integer"))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TextPatch {
    pub path: Path,
    #[serde(default)]
    pub base_heads: Option<Vec<String>>,
    pub edits: Vec<TextEdit>,
}

/// What a rich text should read, as one state or as a sequence of states.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RichTextPatch {
    pub path: Path,
    pub base_heads: Option<Vec<String>>,
    pub spans: Option<Vec<RichSpan>>,
    pub spans_sequence: Option<Vec<Vec<RichSpan>>>,
    pub update_spans_config: Option<SpansConfig>,
}
impl RichTextPatch {
    fn snapshots(&self) -> impl Iterator<Item = &Vec<RichSpan>> {
        self.spans.iter().chain(self.spans_sequence.iter().flatten())
    }
}
/// On which side formatting grows when text is typed next to it.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SpansConfig {
    pub default_expand: Option<Expand>,
    pub per_mark_expands: HashMap<String, Expand>,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Expand {
    Before,
    After,
    Both,
    None,
}
impl From<Expand> for ExpandMark {
    fn from(e: Expand) -> Self {
        match e {
            Expand::Before => ExpandMark::Before,
            Expand::After => ExpandMark::After,
            Expand::Both => ExpandMark::Both,
            Expand::None => ExpandMark::None,
        }
    }
}
impl From<SpansConfig> for UpdateSpansConfig {
    fn from(c: SpansConfig) -> Self {
        let mut out = UpdateSpansConfig::default();
        if let Some(e) = c.default_expand {
            out = out.with_default_expand(e.into());
        }
        c.per_mark_expands.into_iter().fold(out, |out, (name, e)| out.with_mark_expand(name, e.into()))
    }
}

/// Edits with known positions, for example from an editor's transactions.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RichTextSteps {
    pub path: Path,
    #[serde(default)]
    pub base_heads: Option<Vec<String>>,
    pub steps: Vec<Step>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename = "splice", rename_all = "camelCase")]
pub struct Step {
    pub index: usize,
    pub delete_count: usize,
    #[serde(default)]
    pub insert: Option<String>,
    #[serde(default)]
    pub marks: Vec<MarkRange>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MarkRange {
    pub index: usize,
    pub length: usize,
    pub marks: Map<String, Value>,
}

/// Several kinds of edits as one change, applied in the order of the fields.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DocumentUpdate {
    pub set: Map<String, Value>,
    pub unset: Vec<String>,
    pub json: Option<JsonPatch>,
    pub text: Vec<TextPatch>,
    pub rich_text: Vec<RichTextPatch>,
    pub rich_text_steps: Vec<RichTextSteps>,
}
impl From<JsonPatch> for DocumentUpdate {
    fn from(p: JsonPatch) -> Self {
        Self { json: Some(p), ..Default::default() }
    }
}
impl From<TextPatch> for DocumentUpdate {
    fn from(p: TextPatch) -> Self {
        Self { text: vec![p], ..Default::default() }
    }
}
impl From<RichTextPatch> for DocumentUpdate {
    fn from(p: RichTextPatch) -> Self {
        Self { rich_text: vec![p], ..Default::default() }
    }
}
impl From<RichTextSteps> for DocumentUpdate {
    fn from(p: RichTextSteps) -> Self {
        Self { rich_text_steps: vec![p], ..Default::default() }
    }
}

fn check_path(p: &Path, what: What) -> Result<()> {
    ensure!(!p.0.is_empty(), "{what} path must contain at least one segment");
    Ok(())
}
impl DocumentUpdate {
    pub(crate) fn check(&self) -> Result<()> {
        self.set.values().try_for_each(check)?;
        if let Some(p) = &self.json {
            p.check()?;
        }
        for p in &self.text {
            check_path(&p.path, "Text patch")?;
            ensure!(!p.edits.is_empty(), "Text patch must include at least one edit");
        }
        for p in &self.rich_text {
            check_path(&p.path, "Rich-text patch")?;
            ensure!(p.spans.is_some() != p.spans_sequence.is_some(), "Rich-text patch must include exactly one of spans or spansSequence");
            ensure!(p.snapshots().next().is_some(), "Rich-text patch spansSequence must be a non-empty array");
        }
        for p in &self.rich_text_steps {
            check_path(&p.path, "Rich-text steps patch")?;
            ensure!(!p.steps.is_empty(), "Rich-text steps patch steps must be a non-empty array");
            let empty = p.steps.iter().flat_map(|s| &s.marks).any(|m| m.length == 0);
            ensure!(!empty, "Rich-text mark range length must be a positive integer");
        }
        Ok(())
    }

    /// The state the edits were made against, if they name one.
    pub(crate) fn base(&self) -> Result<Option<Vec<ChangeHash>>> {
        let mut all = (self.json.iter().map(|p| &p.base_heads))
            .chain(self.text.iter().map(|p| &p.base_heads))
            .chain(self.rich_text.iter().map(|p| &p.base_heads))
            .chain(self.rich_text_steps.iter().map(|p| &p.base_heads))
            .flatten()
            .filter(|h| !h.is_empty())
            .map(|h| {
                let mut h = h.clone();
                h.sort();
                h
            });
        let Some(first) = all.next() else { return Ok(None) };
        ensure!(all.all(|h| h == first), "the parts of one update must share their baseHeads");
        heads(&first).map(Some)
    }
}
pub(crate) fn heads(hex: &[String]) -> Result<Vec<ChangeHash>> {
    hex.iter().map(|h| h.parse().map_err(|_| anyhow!("invalid heads: {h}"))).collect()
}

impl JsonPatch {
    fn check(&self) -> Result<()> {
        let paths: Vec<(&Path, What)> = (self.set.iter().map(|o| (&o.path, "JSON set")))
            .chain(self.unset.iter().map(|o| (&o.path, "JSON unset")))
            .chain(self.list_delete.iter().map(|o| (&o.path, "JSON listDelete")))
            .chain(self.list_insert.iter().map(|o| (&o.path, "JSON listInsert")))
            .chain(self.text_splice.iter().map(|o| (&o.path, "JSON textSplice")))
            .chain(self.text_mark.iter().map(|o| (&o.path, "JSON textMark")))
            .chain(self.text_unmark.iter().map(|o| (&o.path, "JSON textUnmark")))
            .chain(self.counter_increment.iter().map(|o| (&o.path, "JSON counterIncrement")))
            .collect();
        ensure!(!paths.is_empty(), "JSON patch must include at least one operation");
        paths.into_iter().try_for_each(|(p, what)| check_path(p, what))?;
        self.set.iter().map(|o| &o.value).chain(self.list_insert.iter().flat_map(|o| &o.values)).try_for_each(check)?;
        ensure!(self.text_mark.iter().all(|m| m.length > 0), "JSON textMark length must be a positive integer");
        ensure!(self.text_unmark.iter().all(|m| m.length > 0), "JSON textUnmark length must be a positive integer");
        ensure!(self.text_unmark.iter().flat_map(|m| &m.names).all(|n| !n.is_empty()), "JSON textUnmark names must be non-empty strings");
        self.counter_increment.iter().try_for_each(|c| c.delta().map(|_| ()))
    }
}

/// Fields as the callers of the short forms write them.
pub(crate) fn set_all(d: &mut Draft, fields: &[(&str, Value)]) -> Result<()> {
    fields.iter().try_for_each(|(k, v)| d.set(*k, v.clone()))
}
