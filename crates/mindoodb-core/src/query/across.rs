//! One query over several databases, also of several tenants (reference:
//! `queryAcross.ts`).
use super::cursor::{self, Cursor};
use super::{fail, Filter, Hit, Order, Query, QueryResult, Row};
use crate::db::Db;
use crate::fulltext::TextSearch;
use crate::summary::{Coverage, UpdateOptions};
use anyhow::Result;

/// A database, and what is different for it.
#[derive(Clone, Debug)]
pub struct Source<'a> {
    pub db: Db<'a>,
    /// Comes with its rows. None: tenant and database.
    pub origin: Option<String>,
    /// In place of the one of the query.
    pub filter: Option<Filter>,
    pub text: Option<TextSearch>,
    pub id_prefixes: Option<Vec<String>>,
}
impl<'a> From<&Db<'a>> for Source<'a> {
    fn from(db: &Db<'a>) -> Self {
        Self { db: db.clone(), origin: None, filter: None, text: None, id_prefixes: None }
    }
}

/// Rows that are equal come in the order of their ids and then their origins.
pub fn query_across<'a>(sources: &[Source<'a>], query: &Query<'a>, o: &UpdateOptions) -> Result<QueryResult> {
    let query = &*query.ordered();
    if sources.is_empty() {
        return fail("A query across databases needs at least one source.");
    }
    if !query.include.is_empty() {
        return fail("Queries across databases do not support include.");
    }
    if !query.related.is_empty() {
        return fail("Queries across databases do not support related entries.");
    }
    let mut named: Vec<(String, &Source)> = sources.iter().map(|s| (s.origin.clone().unwrap_or_else(|| s.db.origin()), s)).collect();
    named.sort_by(|a, b| a.0.cmp(&b.0));
    if let Some(w) = named.windows(2).find(|w| w[0].0 == w[1].0) {
        return fail(format!("Duplicate source origin \"{}\".", w[0].0));
    }
    let after = query.after.as_ref().map(|a| cursor::decode(a, &query.sort_by)).transpose()?;
    let after = match &after {
        Some(c) => match c.d.split_once('\0') {
            Some((id, origin)) => Some((Cursor { d: id.into(), ..c.clone() }, origin)),
            None => return fail("Query cursor is not valid: it does not come from a query across databases."),
        },
        None => None,
    };
    let reach = query.limit.map(|l| l.saturating_add(query.offset));
    // The nearest are found first and paged then, so each source tells all of its own.
    let nearest = query.near.as_ref();
    let (mut total, mut coverage, mut more, mut all) = (0, Coverage::Full, false, vec![]);
    for (origin, s) in &named {
        let own = Query {
            filter: s.filter.clone().or_else(|| query.filter.clone()),
            text: s.text.clone().or_else(|| query.text.clone()),
            id_prefixes: s.id_prefixes.clone().unwrap_or_else(|| query.id_prefixes.clone()),
            limit: reach.filter(|_| nearest.is_none()),
            offset: 0,
            after: None,
            ..query.clone()
        };
        // Of the same document only later sources are behind the row.
        let after = after.as_ref().filter(|_| nearest.is_none()).map(|(c, of)| (c.clone(), origin.as_str() > *of));
        let found = s.db.summary()?.answer(&own, after, o)?;
        total += found.total;
        coverage = coverage.and(found.coverage);
        more |= found.more;
        all.extend(found.rows.into_iter().map(|(hit, row)| (hit, Row { origin: Some(origin.clone()), ..row })));
    }
    if let Some(near) = nearest {
        let place = |(_, row): &(Hit, Row)| row.nearness.unwrap_or(f64::MIN);
        all.sort_by(|a, b| place(b).total_cmp(&place(a)).then_with(|| (&a.1.doc_id, &a.1.origin).cmp(&(&b.1.doc_id, &b.1.origin))));
        all.truncate(near.limit);
        total = all.len();
        if let Some((c, of)) = &after {
            let last = Order::of(&named[0].1.db, query).place(&c.s, &c.d);
            all.retain(|(hit, row)| hit.place.cmp(&last).then_with(|| row.origin.as_deref().cmp(&Some(*of))).is_gt());
        }
    }
    all.sort_by(|(a, x), (b, y)| a.place.cmp(&b.place).then_with(|| x.origin.cmp(&y.origin)));
    let end = reach.unwrap_or(usize::MAX).min(all.len());
    more |= end < all.len();
    all.truncate(end);
    all.drain(..query.offset.min(end));
    let last = all.last().filter(|_| more);
    let next_cursor = last
        .map(|(h, r)| {
            cursor::encode(&query.sort_by, h.values.clone(), &format!("{}\0{}", r.doc_id, r.origin.as_deref().unwrap_or_default()))
        })
        .transpose()?;
    Ok(QueryResult { rows: all.into_iter().map(|(_, r)| r).collect(), total, coverage, next_cursor })
}
