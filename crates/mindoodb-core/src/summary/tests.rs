//! A condition never leaves out a row the expression accepts, and an exact one lets
//! none through that it does not.
use super::extract::evaluation_doc;
use super::sql::{compile, Condition};
use super::table::{Found, Select, Table};
use super::{prefixes, SummaryConfig};
use crate::collate::Collation;
use crate::expr::{Context, Expr, Op};
use serde_json::{json, Map, Value};

struct Random(u32);
impl Random {
    fn next(&mut self) -> f64 {
        self.0 = self.0.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        f64::from(self.0) / 4_294_967_296.0
    }
    fn pick<T: Clone>(&mut self, list: &[T]) -> T {
        list[(self.next() * list.len() as f64) as usize].clone()
    }
}
fn field(r: &mut Random) -> Expr {
    match r.next() {
        n if n < 0.15 => Expr::Operation { op: Op::DocId, args: vec![], part: None },
        n if n < 0.25 => Expr::Field { path: "_lastModified".into() },
        _ => Expr::Field { path: r.pick(&["f", "g", "nested", "toString"]).into() },
    }
}
fn expression(r: &mut Random, depth: u32, literals: &[Value]) -> Expr {
    let make = |op, args| Expr::Operation { op, args, part: None };
    if depth > 0 && r.next() < 0.3 {
        let op = r.pick(&[Op::And, Op::Or, Op::Not]);
        let args = (0..if op == Op::Not { 1 } else { 2 }).map(|_| expression(r, depth - 1, literals)).collect();
        return make(op, args);
    }
    let op = r.pick(&[Op::Eq, Op::Neq, Op::Gt, Op::Gte, Op::Lt, Op::Lte, Op::Exists, Op::NotExists, Op::Contains]);
    if matches!(op, Op::Exists | Op::NotExists) {
        return make(op, vec![field(r)]);
    }
    let literal = Expr::Literal { value: Some(r.pick(literals)) };
    let args = if r.next() < 0.8 { vec![field(r), literal] } else { vec![literal, field(r)] };
    make(op, args)
}

// ts: SummaryTableQuery › never drops a row the evaluator accepts
#[test]
fn conditions_agree_with_the_evaluation() {
    let list = |v: Value| v.as_array().unwrap().clone();
    let values = list(json!([
        0, 1, -1, 2.5, 100, 1e21, -0.001, "", " ", "a", "A", "b", "abc", "100", "12.5", " 7 ", "Ä", "z", "日本", "😀", "\u{e000}", true,
        false, null, [1, 2], ["a"], { "x": 1 }
    ]));
    let literals = list(json!([0, 1, 2.5, 100, -1, "", "a", "b", "100", "abc", "Ä", "z", "😀", "\u{e000}", true, false, null]));
    let r = &mut Random(4711);
    let c = SummaryConfig::from_json(&json!({ "include": ["nested.x"], "indexes": ["f"] })).unwrap().resolved();
    let mut table = Table::new(None).unwrap();
    table.index(&c, Collation::Root).unwrap();
    let mut rows = vec![];
    for i in 0..160 {
        let mut fields = Map::new();
        for f in ["f", "g"] {
            if r.next() < 0.85 {
                fields.insert(f.into(), r.pick(&values));
            }
        }
        if i % 5 == 0 {
            fields.insert("nested.x".into(), "n".into());
        }
        let id = format!("{}_{i}", ["a", "b", "a_b", "😀", "Z"][i % 5]);
        let last_modified = (r.next() * 200.0) as i64;
        let doc = Value::Object(evaluation_doc(fields.clone(), Some(last_modified)));
        table.set(&id, i as i64 + 1, Found::Row { fields, last_modified, created_at: 0, key_id: "default".into() }).unwrap();
        rows.push((id, doc));
    }
    let select = |c: &Condition| {
        let mut ids: Vec<String> = table.all(c, &Select::default()).unwrap().into_iter().map(|e| e.doc_id).collect();
        ids.sort();
        ids
    };
    let mut exact = 0;
    for _ in 0..1500 {
        let e = expression(r, 2, &literals);
        let condition = compile(&e, &c);
        let selected = select(&condition);
        let accepts = |(id, doc): &&(String, Value)| e.test(&Context { origin: "o", doc_id: Some(id), ..Context::of(doc) });
        let mut accepted: Vec<String> = rows.iter().filter(accepts).map(|(id, _)| id.clone()).collect();
        accepted.sort();
        if condition.exact {
            exact += 1;
            assert_eq!(selected, accepted, "{e:?} as {}", condition.sql);
        } else {
            let lost: Vec<_> = accepted.iter().filter(|id| !selected.contains(id)).collect();
            assert!(lost.is_empty(), "{e:?} as {} without {lost:?}", condition.sql);
        }
    }
    assert!(exact > 200, "{exact}");
    let mut want: Vec<String> = rows.iter().map(|(id, _)| id.clone()).filter(|id| id.starts_with("a_") || id.starts_with("😀_")).collect();
    want.sort();
    assert_eq!(select(&Condition::id_prefixes(&["a".into(), "😀".into()])), want);
}

// ts: ViewIdPrefix › normalizes single prefixes and lists
// ts: ViewIdPrefix › matches any prefix on the `_` boundary
// ts: ViewIdPrefix › decides whether a filter lies inside a summary scope
// ts: ViewIdPrefix › keeps the config fingerprint of unscoped summaries unchanged
#[test]
fn prefixes_of_ids() {
    let scope = |l: &[&str]| SummaryConfig::from_json(&json!({ "idPrefixes": l })).unwrap();
    let p = |l: &[&str]| prefixes(&l.iter().map(|s| s.to_string()).collect::<Vec<_>>());
    assert_eq!(p(&[]), [] as [&str; 0]);
    assert_eq!(p(&["a", ""]), [] as [&str; 0]);
    assert_eq!(p(&["m_r1_"]), ["m_r1"]);
    assert_eq!(p(&["a", "a_", "b"]), ["a", "b"]);
    assert!(crate::ids::has_prefix("m_r1_202610_1", "m_r1_202610"));
    assert!(!crate::ids::has_prefix("m_r1_202610_1", "m_r1_2026") && !crate::ids::has_prefix("m_r10_1", "m_r1"));
    let all = |c: &[&str], l: &[&str]| scope(c).resolved().has_all(&p(l));
    assert!(all(&[], &[]) && !all(&["m"], &[]) && all(&["m"], &["m_r1", "m"]) && !all(&["m"], &["chunk"]));
    let print = |c: &[&str]| scope(c).resolved().fingerprint();
    assert_eq!(print(&[]), SummaryConfig::default().resolved().fingerprint());
    assert_ne!(print(&[]), print(&["m"]));
}
