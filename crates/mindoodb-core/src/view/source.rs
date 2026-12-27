//! Fills a view from a database (reference: `SummaryVirtualViewDataProvider.ts`,
//! `MindooDBVirtualViewDataProvider.ts`, `createViewDataProvider.ts`). The summary says
//! what changed. It also has the values, unless something needs the documents themselves.
use super::column::{Column, Content};
use super::index::{Added, Change, Index, Stats};
use crate::db::Db;
use crate::doc::Document;
use crate::expr::{Expr, Op};
use crate::filing::{Changed, Filing, Target};
use crate::fulltext::TextSearch;
use crate::ids;
use crate::query::{asks_witness, seen, Filter, Seen};
use crate::summary::extract::field_value;
use crate::summary::sql::{self, Condition};
use crate::summary::{is_storage, prefixes, Coverage, Position, Progress, Select, Summary, SummaryConfig, SummaryEntry, UpdateOptions};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

/// How well the text of a document matches.
const SCORES: [&str; 2] = ["_textScore", "_textScoreRaw"];

pub type DocFilter = Arc<dyn Fn(&Document) -> bool + Send + Sync>;
/// Which documents of a database are in a view.
#[derive(Clone)]
pub enum Which {
    Filter(Filter),
    /// The view has to read every document for it.
    Code(DocFilter),
}
/// A database a view shows documents of.
#[derive(Clone)]
pub struct ViewSource<'a> {
    pub db: Db<'a>,
    /// Entries come with it, and it must be another one for each source of a view. None:
    /// tenant and database.
    pub origin: Option<String>,
    pub which: Option<Which>,
    /// Only documents with these words. Expressions can use how well they match: the
    /// field `_textScore` is 1 for the best one, `_textScoreRaw` can be any number.
    pub text: Option<TextSearch>,
    /// Only documents whose ids have one of these.
    pub id_prefixes: Vec<String>,
    /// Reads the documents even if the summary has all that is needed.
    pub full_documents: bool,
    /// Entries have all fields of the document that do not start with `_`.
    pub all_fields: bool,
}
impl<'a> From<&Db<'a>> for ViewSource<'a> {
    fn from(db: &Db<'a>) -> Self {
        Self { db: db.clone(), origin: None, which: None, text: None, id_prefixes: vec![], full_documents: false, all_fields: false }
    }
}
impl ViewSource<'_> {
    pub fn named(self, origin: &str) -> Self {
        Self { origin: Some(origin.into()), ..self }
    }
    pub fn filter(self, filter: impl Into<Filter>) -> Self {
        Self { which: Some(Which::Filter(filter.into())), ..self }
    }
    pub fn code(self, f: impl Fn(&Document) -> bool + Send + Sync + 'static) -> Self {
        Self { which: Some(Which::Code(Arc::new(f))), ..self }
    }
    pub fn text(self, text: impl Into<TextSearch>) -> Self {
        Self { text: Some(text.into()), ..self }
    }
    pub fn id_prefixes(self, prefixes: &[&str]) -> Self {
        Self { id_prefixes: prefixes.iter().map(|p| p.to_string()).collect(), ..self }
    }
    pub fn full_documents(self) -> Self {
        Self { full_documents: true, ..self }
    }
    pub fn all_fields(self) -> Self {
        Self { all_fields: true, ..self }
    }
}
/// Where the values of a source come from.
#[derive(Clone, Debug, PartialEq)]
pub struct DataSource {
    pub documents: bool,
    /// Why the summary is not enough.
    pub reasons: Vec<String>,
}

/// How far a source is. Kept with the rows.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(super) struct State {
    /// None: from the beginning.
    pub position: Option<Position>,
    prefixes: Vec<String>,
    documents: bool,
    /// Rows may stand for documents that are not there any more.
    prune: bool,
    /// Documents that are in other folders now.
    again: BTreeSet<String>,
    /// Those with the words, as they were scored the last time.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    scores: BTreeMap<String, f64>,
}
impl State {
    pub fn refile(&mut self, changed: &Changed, origin: &str) {
        match changed {
            Changed::All => (self.position, self.again) = (None, BTreeSet::new()),
            Changed::These(_) if self.position.is_none() => {}
            Changed::These(l) => {
                self.again.extend(l.iter().filter(|t| origin == format!("{}/{}", t.tenant, t.db)).map(|t| t.doc.clone()));
            }
        }
    }
}

pub(super) struct Source<'a> {
    pub db: Db<'a>,
    pub origin: String,
    pub filter: Option<Expr>,
    pub text: Option<TextSearch>,
    code: Option<DocFilter>,
    prefixes: Vec<String>,
    full_documents: bool,
    all_fields: bool,
    /// Only if the one of the database does not know all documents.
    own: Option<Summary<'a>>,
}
/// What all sources of a view share.
pub(super) struct Common<'v, 'a> {
    pub index: &'v Index,
    pub columns: &'v [Column],
    pub filing: &'v [(String, Filing<'a>)],
}
/// Decided anew for each update: the configuration of the summary may have changed.
struct Look<'l> {
    documents: bool,
    secrets: Vec<(String, Option<Expr>)>,
    /// Only documents in this folder.
    members: Option<BTreeSet<Target>>,
    /// Only these, with their scores.
    hits: Option<HashMap<String, f64>>,
    best: f64,
    config: &'l SummaryConfig,
}

impl Look<'_> {
    /// Compared with the best one, and rounded: otherwise every new document would change
    /// all others.
    fn score(&self, raw: f64) -> f64 {
        if self.best > 0.0 {
            (raw / self.best * 100.0).round().min(100.0) / 100.0
        } else {
            0.0
        }
    }
    fn scored<'s>(&self, mut seen: Seen<'s>, id: &str) -> Seen<'s> {
        if let (Some(raw), Value::Object(doc)) = (self.hits.as_ref().and_then(|h| h.get(id)), &mut seen.doc) {
            doc.extend(SCORES.into_iter().map(String::from).zip([self.score(*raw).into(), (*raw).into()]));
        }
        seen
    }
}

/// A folder a document must be in to match.
fn folder_of(filter: &Expr) -> Option<(&str, &str)> {
    let Expr::Operation { op, args, .. } = filter else { return None };
    let text = |e: &'_ Expr| matches!(e, Expr::Literal { value: Some(Value::String(s)) } if !s.is_empty());
    match (op, &args[..]) {
        (Op::And, all) => all.iter().find_map(|e| match e {
            Expr::Operation { op: Op::InFolder, .. } => folder_of(e),
            _ => None,
        }),
        (
            Op::InFolder,
            [store @ Expr::Literal { value: Some(Value::String(s)) }, folder @ Expr::Literal { value: Some(Value::String(f)) }, ..],
        ) if text(store) && text(folder) => Some((s, f)),
        _ => None,
    }
}
fn quoted(prefixes: &[String]) -> String {
    prefixes.iter().map(|p| format!("\"{p}\"")).collect::<Vec<_>>().join(", ")
}

impl<'a> Source<'a> {
    pub fn new(s: ViewSource<'a>) -> Result<Self> {
        let (filter, code) = match s.which {
            Some(Which::Filter(f)) => (Some(f.parsed("View filter")?), None),
            Some(Which::Code(f)) => (None, Some(f)),
            None => (None, None),
        };
        Ok(Self {
            origin: s.origin.unwrap_or_else(|| s.db.origin()),
            db: s.db,
            filter,
            text: s.text,
            code,
            prefixes: prefixes(&s.id_prefixes),
            full_documents: s.full_documents,
            all_fields: s.all_fields,
            own: None,
        })
    }
    pub fn design(&self) -> Value {
        serde_json::json!([self.filter, self.text, self.code.is_some(), self.full_documents, self.all_fields])
    }
    pub fn data_source(&self, columns: &[Column], c: &SummaryConfig) -> DataSource {
        let reasons = if self.full_documents { vec![] } else { self.reasons(columns, c) };
        DataSource { documents: self.full_documents || !reasons.is_empty(), reasons }
    }
    /// The score of a text that is not searched.
    pub fn missing_score(&self, columns: &[Column]) -> Option<String> {
        let columns = columns.iter().filter_map(|c| match &c.content {
            Content::Expr(e) => Some(e),
            _ => None,
        });
        let mut used = columns.chain(&self.filter).flat_map(|e| e.needs().fields);
        used.find(|f| self.text.is_none() && SCORES.contains(&f.as_str()))
    }
    /// Why the summary is not enough.
    fn reasons(&self, columns: &[Column], c: &SummaryConfig) -> Vec<String> {
        let mut out = vec![];
        if self.all_fields {
            out.push("includeAllDocumentFields copies whole documents into view entries".into());
        }
        if self.code.is_some() {
            out.push("the filter is a function that needs the materialized document".into());
        }
        let mut fields: Vec<String> = vec![];
        let mut look = |e: &Expr, what: String| {
            let needs = e.needs();
            if !needs.decrypted.is_empty() {
                out.push(format!("{what} uses decrypt expressions; encrypted fields are not stored in the summary buffer"));
            }
            if !needs.counts.is_empty() {
                let names: Vec<&str> = needs.counts.iter().map(|o| o.helper()).collect();
                out.push(format!("{what} uses view-tree operations ({})", names.join(", ")));
            }
            if asks_witness(e) {
                out.push(format!("{what} asks whether documents are witnessed, which the summary does not store"));
            }
            fields.extend(needs.fields);
        };
        let mut own = vec![];
        let mut code = vec![];
        for column in columns {
            match &column.content {
                Content::Field => own.push(column.name.clone()),
                Content::Expr(e) => look(e, format!("column '{}'", column.name)),
                Content::Code(_) => code.push(format!("column '{}' uses a function that needs the materialized document", column.name)),
            }
        }
        if let Some(f) = &self.filter {
            look(f, "the filter".into());
        }
        out.extend(code);
        fields.extend(own);
        let mut seen = BTreeSet::new();
        fields.retain(|f| seen.insert(f.clone()) && !c.covers(f) && !SCORES.contains(&f.as_str()));
        out.extend(fields.iter().map(|f| format!("field \"{f}\" is not covered by the summary configuration")));
        if !c.has_all(&self.prefixes) {
            let scope = quoted(&c.id_prefixes);
            out.push(match self.prefixes.is_empty() {
                true => format!("the summary only covers id prefixes {scope}; pass a matching idPrefix"),
                false => format!("id prefix {} is outside the summary scope ({scope})", quoted(&self.prefixes)),
            });
        }
        out
    }
    /// The summary that knows all documents of this source.
    fn summary(&mut self) -> Result<Summary<'a>> {
        let shared = self.db.summary()?;
        if shared.config()?.has_all(&self.prefixes) {
            self.own = None;
            return Ok(shared);
        }
        if let Some(own) = &self.own {
            return Ok(own.clone());
        }
        // Only to follow the changes.
        let c = SummaryConfig::ids_only(self.prefixes.clone());
        Ok(self.own.insert(Summary::new(&self.db, Some(c))?).clone())
    }

    /// `save` turns the state into that of the whole view. Returns whether it is complete.
    pub fn update(
        &mut self,
        view: &Common<'_, 'a>,
        state: &mut State,
        o: &UpdateOptions,
        stats: &mut Stats,
        save: &dyn Fn(&State) -> String,
    ) -> Result<bool> {
        let summary = self.summary()?;
        if !summary.update_with(o)? {
            return Ok(false);
        }
        let config = self.db.summary()?.config()?;
        let documents = self.data_source(view.columns, &config).documents;
        if state.documents != documents || state.prefixes != self.prefixes {
            let prune = state.prune || state.position.is_some();
            *state = State { documents, prefixes: self.prefixes.clone(), prune, ..State::default() };
        }
        let secrets = self.filter.iter().chain(view.columns.iter().filter_map(|c| match &c.content {
            Content::Expr(e) => Some(e),
            _ => None,
        }));
        let folder = self.filter.as_ref().and_then(folder_of);
        let members = folder.and_then(|(store, folder)| {
            let filing = view.filing.iter().find(|(name, _)| name == store)?;
            Some(filing.1.index().members_of(folder))
        });
        let (mut hits, mut best) = (None, 0.0);
        if let Some(text) = &self.text {
            let r = self.db.fulltext()?.matches(text, o, "View")?;
            if r.coverage == Coverage::Rebuilding {
                return Ok(false);
            }
            best = r.hits.first().map_or(0.0, |h| h.score);
            hits = Some(r.hits.into_iter().map(|h| (h.doc_id, h.score)).collect::<HashMap<_, _>>());
        }
        let look = Look { hits, best, documents, secrets: secrets.flat_map(|e| e.needs().decrypted).collect(), members, config: &config };

        let (now, removed) = {
            let t = summary.read();
            let removed = state.position.as_ref().map(|p| t.removed_since(p)).transpose()?.flatten();
            (t.state.position.clone(), removed)
        };
        let is_new = removed.is_none();
        if is_new {
            state.prune |= view.index.has_docs(&self.origin)?;
            state.position = Some(Position { seq: 0, ..now.clone() });
            state.again.clear();
            state.scores.clear();
        }
        if let Some(hits) = &look.hits {
            let scores: BTreeMap<String, f64> = hits.iter().map(|(id, s)| (id.clone(), look.score(*s))).collect();
            // What is new or gone, and what matches better or worse than before.
            let old = std::mem::replace(&mut state.scores, scores);
            state.again.extend(old.keys().filter(|id| !state.scores.contains_key(*id)).cloned());
            state.again.extend(state.scores.iter().filter(|(id, s)| old.get(*id) != Some(*s)).map(|(id, _)| id.clone()));
        }
        let mut change = Change { removed: removed.unwrap_or_default(), ..Change::of(&self.origin) };
        change.removed.retain(|id| self.has_id(id));
        let mut again = std::mem::take(&mut state.again);
        if look.hits.is_some() && is_new {
            // They are in `again` already, and no other document can be in the view.
            again.extend(view.index.doc_keys(&self.origin)?.into_iter().map(|(id, _)| id));
            state.position = Some(now.clone());
        }
        // Of all documents only those in the folder matter, and those in the view.
        if let Some(members) = look.members.as_ref().filter(|_| is_new && !documents && look.hits.is_none()) {
            let here = self.db.origin();
            again = members.iter().filter(|t| format!("{}/{}", t.tenant, t.db) == here).map(|t| t.doc.clone()).collect();
            again.extend(view.index.doc_keys(&self.origin)?.into_iter().map(|(id, _)| id));
            state.position = Some(now.clone());
        }
        for id in again {
            match summary.get(&id)? {
                Some(e) => self.look(view, &look, &e, &mut change)?,
                None => change.removed.push(id),
            }
        }
        let mut conditions = vec![Condition::id_prefixes(&self.prefixes)];
        if is_new && !state.prune && !documents {
            // Nothing is in the view that would have to leave it.
            conditions.extend(self.filter.as_ref().map(|f| sql::compile(f, look.config)));
        }
        let batch = o.batch.max(1);
        let after = |seq| Condition::all(conditions.iter().cloned().chain([Condition::since(seq)]).collect());
        let from = state.position.as_ref().map_or(0, |p| p.seq);
        let total = if o.progress.is_some() { summary.count(&after(from))? } else { 0 };
        let mut done = 0;
        loop {
            let from = state.position.as_ref().map_or(0, |p| p.seq);
            let page = summary.read().all(&after(from), &Select { order: Some("seq".into()), limit: Some(batch), offset: 0 })?;
            for e in &page {
                self.look(view, &look, e, &mut change)?;
            }
            done += page.len();
            let is_last = page.len() < batch;
            if is_last && std::mem::take(&mut state.prune) {
                let mut last = String::new();
                loop {
                    let ids = view.index.doc_ids_after(&self.origin, &last)?;
                    let Some(id) = ids.last() else { break };
                    last.clone_from(id);
                    for id in ids {
                        if !self.has_id(&id) || summary.get(&id)?.is_none() {
                            change.removed.push(id);
                        }
                    }
                }
            }
            let at = page.last().map_or(from, |e| e.seq);
            state.position = Some(Position { seq: if is_last { at.max(now.seq) } else { at }, ..now.clone() });
            *stats += view.index.apply(&std::mem::replace(&mut change, Change::of(&self.origin)), Some(&save(state)))?;
            let go_on =
                o.progress.is_none_or(|f| f(Progress { processed: done, total: total.max(done), origin: &self.origin, what: "view" }));
            if is_last || !go_on {
                return Ok(is_last);
            }
        }
    }
    fn has_id(&self, id: &str) -> bool {
        self.prefixes.is_empty() || self.prefixes.iter().any(|p| ids::has_prefix(id, p))
    }
    fn look(&self, view: &Common, look: &Look, e: &SummaryEntry, change: &mut Change) -> Result<()> {
        let found = match self.is_member(look, &e.doc_id) {
            true => self.values(view, look, e)?,
            false => None,
        };
        match found {
            Some(values) => change.added.push(Added { doc_id: e.doc_id.clone(), values, key_id: Some(e.key_id.clone()) }),
            None => change.removed.push(e.doc_id.clone()),
        }
        Ok(())
    }
    fn is_member(&self, look: &Look, id: &str) -> bool {
        let t = Target::new(self.db.tenant().id(), self.db.id(), id);
        self.has_id(id) && look.hits.as_ref().is_none_or(|h| h.contains_key(id)) && look.members.as_ref().is_none_or(|m| m.contains(&t))
    }
    /// None if the document is not in the view.
    fn values(&self, view: &Common, look: &Look, e: &SummaryEntry) -> Result<Option<Map<String, Value>>> {
        if !look.documents {
            return self.evaluate(view, &look.scored(seen(e), &e.doc_id), None);
        }
        let doc = match self.db.load_passing(&e.doc_id) {
            Ok(doc) => doc,
            Err(e) if is_storage(&e) => return Err(e),
            // Gone since then, or its key is.
            Err(_) => return Ok(None),
        };
        if self.code.as_ref().is_some_and(|f| !f(&doc)) {
            return Ok(None);
        }
        let seen = look.scored(self.db.seen(&doc, &look.secrets, &self.origin)?, &e.doc_id);
        self.evaluate(view, &seen, Some(&doc))
    }
    fn evaluate(&self, view: &Common, seen: &Seen, doc: Option<&Document>) -> Result<Option<Map<String, Value>>> {
        let c = seen.context(&self.origin);
        let target = Target::new(self.db.tenant().id(), self.db.id(), c.doc_id.unwrap_or_default());
        let folders = |name: &str| {
            let filing = view.filing.iter().find(|(n, _)| n == name);
            filing.map(|(_, f)| f.index().folders_of(&target)).unwrap_or_default()
        };
        let c = crate::expr::Context { folders: (!view.filing.is_empty()).then_some(&folders), ..c };
        if self.filter.as_ref().is_some_and(|f| !f.test(&c)) {
            return Ok(None);
        }
        let fields = seen.doc.as_object().expect("a document");
        let mut values = Map::new();
        if self.all_fields {
            values.extend(fields.iter().filter(|(k, _)| !k.starts_with('_')).map(|(k, v)| (k.clone(), v.clone())));
        }
        let mut values = Value::Object(values);
        for column in view.columns {
            let v = match (&column.content, doc) {
                (Content::Field, _) => field_value(fields, &column.name).cloned(),
                (Content::Expr(e), _) => e.eval(&crate::expr::Context { values: &values, ..c }).map(|v| v.into_owned()),
                (Content::Code(f), Some(doc)) => Some(f(doc, values.as_object().expect("the values"), &self.origin)),
                (Content::Code(_), None) => None,
            };
            if let (Some(v), Value::Object(values)) = (v, &mut values) {
                values.insert(column.name.clone(), v);
            }
        }
        let Value::Object(values) = values else { unreachable!() };
        Ok(Some(values))
    }
}
