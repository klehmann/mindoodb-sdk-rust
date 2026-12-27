//! A query whose result is told again when it changes (reference: `queryLive.ts`).
use super::{include, Query, QueryResult};
use crate::db::Db;
use crate::watch::Watch;
use anyhow::Result;
use std::time::Duration;

pub struct Live<'a> {
    db: Db<'a>,
    query: Query<'a>,
    watch: Watch,
    last: Option<QueryResult>,
}
impl<'a> Db<'a> {
    /// `next` returns the result, and then every other one.
    pub fn query_live(&self, query: Query<'a>) -> Live<'a> {
        self.query_live_with(query, Watch::new())
    }
    /// With a watch that can also wake someone. See `Watch::with_waker`.
    pub fn query_live_with(&self, query: Query<'a>, watch: Watch) -> Live<'a> {
        watch.add(self);
        let mut others: Vec<&Db> = query.related.values().filter_map(|r| r.db.as_ref()).collect();
        include::databases(&query.include, &mut others);
        others.into_iter().for_each(|db| watch.add(db));
        Live { db: self.clone(), query, watch, last: None }
    }
}
/// Every new document changes a little how well all others match.
fn is_same(a: &QueryResult, b: &QueryResult) -> bool {
    let rounded = |r: &QueryResult| {
        let mut r = r.clone();
        if r.rows.iter().any(|r| r.text_score.is_some()) {
            r.next_cursor = r.next_cursor.map(|_| String::new());
            r.rows.iter_mut().for_each(|r| r.text_score = r.text_score.map(|s| (s * 100.0).round()));
        }
        r
    };
    a == b || rounded(a) == rounded(b)
}
impl Live<'_> {
    /// Waits for another result, but not longer than this. After an error the next call
    /// tries again as soon as something changes.
    pub fn next(&mut self, timeout: Duration) -> Result<Option<&QueryResult>> {
        let until = crate::now_ms().saturating_add(i64::try_from(timeout.as_millis()).unwrap_or(i64::MAX));
        while self.last.is_none() || {
            let left = until.saturating_sub(crate::now_ms()).max(0);
            self.watch.wait(Duration::from_millis(left as u64))
        } {
            // What is written from here on is for the next time.
            self.watch.take();
            let new = self.ask()?;
            if !self.last.as_ref().is_some_and(|last| is_same(last, &new)) {
                return Ok(Some(self.last.insert(new)));
            }
        }
        Ok(None)
    }
    fn ask(&self) -> Result<QueryResult> {
        if self.query.as_of.is_some() {
            return super::fail("query_live does not support asOf; use query() for a point in time.");
        }
        self.db.query(&self.query)
    }
    /// The result as it is now, changed or not.
    pub fn refresh(&mut self) -> Result<&QueryResult> {
        self.watch.take();
        let new = self.ask()?;
        Ok(self.last.insert(new))
    }
    /// The one that was told last.
    pub fn last(&self) -> Option<&QueryResult> {
        self.last.as_ref()
    }
}
