//! Which words are in which documents: a SQLite database with an FTS5 table, encrypted on
//! disk or in memory (reference: `FulltextTable.ts`, `TableSearchEngine.ts`). It is a
//! cache: whatever is wrong with it, it can be built again.
use super::words::{distance, phrases};
use super::Scores;
use super::TextSearch;
use crate::files::Attachment;
use crate::sqlite::{self, Kept};
use crate::summary::Position;
use anyhow::Result;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

const VOCABULARY: &str = "CREATE VIRTUAL TABLE IF NOT EXISTS temp.vocabulary USING fts5vocab(main, word, row)";
/// Between the number of a field and a word of it.
const OF: char = '\u{E000}';
/// Between two fields, so that no phrase goes across.
const END: &str = "\u{E001}";
/// So many similar words are looked for in place of one.
const SIMILAR: usize = 100;

/// A document with the words, and how well it matches: more is better. Only comparable
/// within one search.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TextHit {
    pub doc_id: String,
    pub score: f64,
}

/// A file that only the app can read, see `FullText::unread_files`.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UnreadFile {
    pub doc_id: String,
    pub attachment_id: String,
    pub file_name: String,
    pub mime_type: String,
    pub size: u64,
}

/// Always written together with the words.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(super) struct State {
    /// How far the summary was followed. None: not at all.
    pub position: Option<Position>,
    /// The configuration of the words.
    pub fingerprint: String,
    /// All documents were read once since it was empty.
    pub complete: bool,
    /// By their numbers.
    pub fields: Vec<String>,
    /// Fields with vectors and how long these are, by their numbers.
    pub vectors: Vec<(String, usize)>,
}
impl sqlite::State for State {
    const VERSION: u32 = 5;
    /// The words come in lower case already, and only spaces are between them.
    const SCHEMA: &'static str = r#"
CREATE TABLE doc (id INTEGER PRIMARY KEY, doc_id TEXT NOT NULL UNIQUE);
CREATE VIRTUAL TABLE word USING fts5(tokens, content='', contentless_delete=1, tokenize="ascii tokenchars '._:,;'");
CREATE TABLE vector (id INTEGER PRIMARY KEY, doc INTEGER NOT NULL, kind INTEGER NOT NULL, v BLOB NOT NULL);
CREATE INDEX vector_doc ON vector(doc, kind);
CREATE TABLE page (id INTEGER PRIMARY KEY, kind INTEGER NOT NULL, free INTEGER NOT NULL);
CREATE INDEX page_kind ON page(kind, free);
CREATE TABLE bits (id INTEGER PRIMARY KEY, v BLOB NOT NULL);
CREATE TABLE file (id TEXT PRIMARY KEY, doc_id TEXT NOT NULL, version TEXT NOT NULL, name TEXT NOT NULL, mime TEXT NOT NULL,
  size INTEGER NOT NULL, is_read INTEGER NOT NULL DEFAULT 0, text TEXT);
CREATE INDEX file_doc ON file(doc_id);
CREATE INDEX file_waiting ON file(is_read, id);
"#;
}
pub(super) type Index = Kept<State>;
impl Kept<State> {
    /// Empty, for this configuration. Inside of `write`.
    pub fn reset(&mut self, fingerprint: String) -> Result<()> {
        self.db.execute_batch("DELETE FROM doc; DELETE FROM file; INSERT INTO word(word) VALUES('delete-all');")?;
        self.clear_vectors()?;
        self.state = State { fingerprint, ..State::default() };
        Ok(())
    }
    /// Whether this is anywhere in it, also where no search finds it.
    #[cfg(test)]
    pub fn contains(&mut self, text: &str) -> bool {
        self.db.serialize(rusqlite::MAIN_DB).unwrap().windows(text.len()).any(|w| w == text.as_bytes())
    }
    pub fn len(&self) -> Result<usize> {
        Ok(self.db.query_row("SELECT count(*) FROM doc", [], |r| r.get::<_, i64>(0))? as usize)
    }
    pub fn fields(&self) -> Vec<String> {
        let mut all = self.state.fields.clone();
        all.sort();
        all
    }

    /// With the texts of its files. Returns whether it was there.
    pub fn remove(&mut self, doc_id: &str) -> Result<bool> {
        let files = self.db.prepare_cached("DELETE FROM file WHERE doc_id=?")?.execute([doc_id])?;
        Ok(self.remove_words(doc_id)? || files > 0)
    }
    fn remove_words(&mut self, doc_id: &str) -> Result<bool> {
        let id: Option<i64> =
            self.db.prepare_cached("DELETE FROM doc WHERE doc_id=? RETURNING id")?.query_row([doc_id], |r| r.get(0)).optional()?;
        let Some(id) = id else { return Ok(false) };
        self.db.prepare_cached("DELETE FROM word WHERE rowid=?")?.execute([id])?;
        self.remove_vectors(id)?;
        Ok(true)
    }
    /// So that nothing of what was removed is left, not even unseen.
    pub fn clean(&mut self) -> Result<()> {
        Ok(self.db.execute_batch("INSERT INTO word(word) VALUES('optimize')")?)
    }
    /// In place of what was there. A document without text is not in the index.
    pub fn put(&mut self, doc_id: &str, fields: &BTreeMap<String, String>) -> Result<()> {
        self.remove_words(doc_id)?;
        let mut tokens = String::new();
        for (field, text) in fields {
            let words: Vec<String> = phrases(text).into_iter().flatten().collect();
            if words.is_empty() {
                continue;
            }
            let number = self.state.fields.iter().position(|f| f == field).unwrap_or_else(|| {
                self.state.fields.push(field.clone());
                self.state.fields.len() - 1
            });
            for w in &words {
                tokens.extend([w, " "]);
            }
            tokens.extend([END, " "]);
            for w in &words {
                tokens.push_str(&format!("{number}{OF}{w} "));
            }
            tokens.extend([END, " "]);
        }
        if !tokens.is_empty() {
            self.db.prepare_cached("INSERT INTO doc(doc_id) VALUES (?)")?.execute([doc_id])?;
            self.db
                .prepare_cached("INSERT INTO word(rowid, tokens) VALUES (?,?)")?
                .execute(params![self.db.last_insert_rowid(), tokens])?;
        }
        Ok(())
    }

    /// What the app read in this file. None if it has not looked at it as it is now.
    pub fn text_of_file(&self, a: &Attachment) -> Result<Option<Option<String>>> {
        let sql = "SELECT text FROM file WHERE id=? AND version=? AND is_read";
        Ok(self.db.prepare_cached(sql)?.query_row([&a.attachment_id, &a.last_chunk_id], |r| r.get(0)).optional()?)
    }
    /// The files of a document that only the app can read. What it read in these before stays.
    pub fn put_files(&mut self, doc_id: &str, files: &[Attachment]) -> Result<()> {
        let mut old: Vec<String> =
            self.db.prepare_cached("SELECT id FROM file WHERE doc_id=?")?.query_map([doc_id], |r| r.get(0))?.collect::<Result<_, _>>()?;
        old.retain(|id| !files.iter().any(|a| a.attachment_id == *id));
        for id in old {
            self.db.prepare_cached("DELETE FROM file WHERE id=?")?.execute([id])?;
        }
        for a in files {
            let sql = "INSERT INTO file(id, doc_id, version, name, mime, size) VALUES (?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
                       doc_id=excluded.doc_id, version=excluded.version, name=excluded.name, mime=excluded.mime, size=excluded.size,
                       is_read=0, text=NULL WHERE version<>excluded.version";
            let values = params![a.attachment_id, doc_id, a.last_chunk_id, a.file_name, a.mime_type, a.size as i64];
            self.db.prepare_cached(sql)?.execute(values)?;
        }
        Ok(())
    }
    /// Those after `after` that the app has not looked at.
    pub fn unread_files(&self, after: &str, limit: usize) -> Result<Vec<UnreadFile>> {
        let sql = "SELECT doc_id, id, name, mime, size FROM file WHERE is_read=0 AND id>? ORDER BY id LIMIT ?";
        let one = |r: &rusqlite::Row| {
            Ok(UnreadFile {
                doc_id: r.get(0)?,
                attachment_id: r.get(1)?,
                file_name: r.get(2)?,
                mime_type: r.get(3)?,
                size: r.get::<_, i64>(4)? as u64,
            })
        };
        let limit = i64::try_from(limit).unwrap_or(-1);
        Ok(self.db.prepare_cached(sql)?.query_map(params![after, limit], one)?.collect::<Result<_, _>>()?)
    }
    /// Returns the document it belongs to, or None if nobody waits for it any more.
    pub fn take_text(&mut self, id: &str, text: Option<&str>) -> Result<Option<String>> {
        let sql = "UPDATE file SET is_read=1, text=? WHERE id=? RETURNING doc_id";
        Ok(self.db.prepare_cached(sql)?.query_row(params![text, id], |r| r.get(0)).optional()?)
    }

    /// Words like this one that are somewhere, the most similar first.
    fn similar(&self, word: &str, max: usize) -> Result<Vec<String>> {
        let own: Vec<char> = word.chars().collect();
        self.db.execute_batch(VOCABULARY)?;
        let mut q = self.db.prepare_cached("SELECT term FROM vocabulary")?;
        let mut rows = q.query([])?;
        let mut found = vec![];
        while let Some(r) = rows.next()? {
            let term = r.get_ref(0)?.as_str()?;
            if term != END && !term.contains(OF) {
                let distance = distance(&own, &term.chars().collect::<Vec<_>>(), max).filter(|d| *d > 0);
                found.extend(distance.map(|d| (d, term.to_string())));
            }
        }
        found.sort();
        found.truncate(SIMILAR);
        Ok(found.into_iter().map(|(_, term)| term).collect())
    }
    /// As FTS5 wants it. None if nothing can match.
    fn expression(&self, s: &TextSearch) -> Result<Option<String>> {
        let numbers: Option<Vec<usize>> =
            s.fields.as_ref().map(|l| l.iter().filter_map(|f| self.state.fields.iter().position(|o| o == f)).collect());
        let all = phrases(&s.query);
        if all.is_empty() || numbers.as_ref().is_some_and(Vec::is_empty) {
            return Ok(None);
        }
        let quoted = |words: &[String], prefix: bool, out: &mut Vec<String>| {
            let star = if prefix { "*" } else { "" };
            match &numbers {
                None => out.push(format!("\"{}\"{star}", words.join(" "))),
                Some(numbers) => out.extend(numbers.iter().map(|n| {
                    let words: Vec<String> = words.iter().map(|w| format!("{n}{OF}{w}")).collect();
                    format!("\"{}\"{star}", words.join(" "))
                })),
            }
        };
        let mut parts = vec![];
        for phrase in &all {
            let mut either = vec![];
            quoted(phrase, s.prefix, &mut either);
            if let [word] = &phrase[..] {
                let length = word.chars().count();
                let max = if s.fuzzy < 1.0 { ((length as f64 * s.fuzzy).round() as usize).min(6) } else { s.fuzzy as usize };
                if max > 0 {
                    self.similar(word, max)?.iter().for_each(|w| quoted(std::slice::from_ref(w), false, &mut either));
                }
            }
            parts.push(format!("({})", either.join(" OR ")));
        }
        Ok(Some(parts.join(if s.any { " OR " } else { " AND " })))
    }
    /// Of all documents, in no order.
    pub fn scores(&self, s: &TextSearch) -> Result<Arc<Scores>> {
        let expression = self.noting(self.expression(s))?;
        Scores::collect(|add| {
            let Some(expression) = expression else { return Ok(()) };
            let sql = "SELECT d.doc_id, -bm25(word) FROM word JOIN doc d ON d.id=word.rowid WHERE word MATCH ?";
            let mut q = self.db.prepare_cached(sql)?;
            let mut rows = q.query([expression])?;
            while let Some(r) = self.noting(rows.next().map_err(Into::into))? {
                add(r.get_ref(0)?.as_str()?, r.get(1)?);
            }
            Ok(())
        })
    }
    /// The best ones first.
    pub fn search(&self, s: &TextSearch, limit: Option<usize>) -> Result<Vec<TextHit>> {
        self.noting(self.hits(s, limit))
    }
    fn hits(&self, s: &TextSearch, limit: Option<usize>) -> Result<Vec<TextHit>> {
        let Some(expression) = self.expression(s)? else { return Ok(vec![]) };
        let sql = "SELECT d.doc_id, -bm25(word) AS score FROM word JOIN doc d ON d.id=word.rowid
                   WHERE word MATCH ? ORDER BY score DESC, d.doc_id LIMIT ?";
        let mut q = self.db.prepare_cached(sql)?;
        let limit = limit.map_or(-1, |l| i64::try_from(l).unwrap_or(-1));
        let hits = q.query_map(params![expression, limit], |r| Ok(TextHit { doc_id: r.get(0)?, score: r.get(1)? }))?;
        Ok(hits.collect::<Result<_, _>>()?)
    }
}
