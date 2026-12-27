//! Expressions: what queries filter by and what the columns of views show (reference:
//! `src/core/expressions`). They are stored as JSON, written by people as formulas
//! ([`parse`], [`format`]), or built in code with the functions of [`v`]:
//!
//! ```
//! use mindoodb_core::expr::{v, Context};
//! let open = v::and([v::eq(v::field("status"), "open"), v::gt(v::field("hours"), 2)]);
//! let doc = serde_json::json!({ "status": "open", "hours": 3 });
//! assert!(open.test(&Context::of(&doc)));
//! ```
mod eval;
mod formula;
pub mod helpers;
pub mod v;

pub(crate) use eval::number;
pub use eval::{compare, field, strict_eq, to_bool, to_number, to_text, Context, Counts, Folders, Parent, Val};
pub use formula::{format, parse, SyntaxError};

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

macro_rules! ops {
    ($($op:ident $helper:literal),* $(,)?) => {
        /// What an operation does with its arguments.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(rename_all = "camelCase")]
        pub enum Op { $($op),* }
        impl Op {
            /// With their names in formulas.
            pub const ALL: &'static [(Op, &'static str)] = &[$((Op::$op, $helper)),*];
        }
    };
}
ops! {
    DocId "docId", ParentDocId "parentDocId", CreatedAt "createdAt", LastModifiedAt "lastModifiedAt",
    DecryptionKeyId "decryptionKeyId", IsWitnessed "isWitnessed", IsAwaitingWitness "isAwaitingWitness",
    AttachmentNames "attachmentNames", AttachmentLengths "attachmentLengths", AttachmentCount "attachmentCount",
    ChildCount "childCount", ChildCategoryCount "childCategoryCount", ChildDocumentCount "childDocumentCount",
    DescendantCount "descendantCount", DescendantCategoryCount "descendantCategoryCount",
    DescendantDocumentCount "descendantDocumentCount", SiblingCount "siblingCount",
    Add "add", Sub "sub", Mul "mul", Div "div", Mod "mod",
    Eq "eq", Neq "neq", Gt "gt", Gte "gte", Lt "lt", Lte "lte", And "and", Or "or", Not "not",
    Concat "concat", Lower "lower", Upper "upper", Trim "trim", Left "left", Right "right",
    Number "toNumber", String "toString", Boolean "toBoolean",
    Contains "contains", StartsWith "startsWith", EndsWith "endsWith",
    Coalesce "coalesce", Exists "exists", NotExists "notExists", PathJoin "pathJoin", DatePart "datePart",
    Folders "folders", InFolder "inFolder", Union "union", Split "split",
}
impl Op {
    pub fn helper(self) -> &'static str {
        Self::ALL.iter().find(|(op, _)| *op == self).expect("all are listed").1
    }
    fn is_boolean(self) -> bool {
        use Op::*;
        matches!(
            self,
            Eq | Neq
                | Gt
                | Gte
                | Lt
                | Lte
                | And
                | Or
                | Not
                | Contains
                | StartsWith
                | EndsWith
                | Exists
                | NotExists
                | Boolean
                | IsWitnessed
                | IsAwaitingWitness
                | InFolder
        )
    }
    /// Only known within the tree of a view.
    fn is_count(self) -> bool {
        use Op::*;
        matches!(
            self,
            ChildCount
                | ChildCategoryCount
                | ChildDocumentCount
                | DescendantCount
                | DescendantCategoryCount
                | DescendantDocumentCount
                | SiblingCount
        )
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DatePart {
    Year,
    Month,
    Day,
    Quarter,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Expr {
    /// None is JavaScript's `undefined`: a value that is not there.
    Literal {
        #[serde(default, deserialize_with = "there", skip_serializing_if = "Option::is_none")]
        value: Option<Value>,
    },
    /// Of the document, `address.city`.
    Field {
        path: String,
    },
    /// Of an earlier column.
    Value {
        path: String,
    },
    /// Where the document comes from.
    Origin,
    /// A field of the parent document when related documents are looked up.
    Parent {
        path: String,
    },
    Variable {
        name: String,
    },
    Operation {
        op: Op,
        args: Vec<Expr>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        part: Option<DatePart>,
    },
    #[serde(rename_all = "camelCase")]
    If {
        condition: Box<Expr>,
        when_true: Box<Expr>,
        when_false: Box<Expr>,
    },
    /// Later bindings may use earlier ones.
    Let {
        #[serde(with = "bindings")]
        bindings: Vec<(String, Expr)>,
        result: Box<Expr>,
    },
    /// An encrypted field. Whoever evaluates must have decrypted it before.
    Decrypt {
        field: String,
        /// Otherwise the one the field names, or the tenant's.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key: Option<Box<Expr>>,
        /// The text is JSON.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        json: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
    },
    /// A field that may be JSON in a text.
    Json {
        field: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
    },
}

/// `null` is a value.
fn there<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(d).map(Some)
}
/// An object in JSON, but the order counts.
mod bindings {
    use super::Expr;
    use serde::de::{MapAccess, Visitor};
    use serde::{Deserializer, Serializer};
    pub fn serialize<S: Serializer>(b: &[(String, Expr)], s: S) -> Result<S::Ok, S::Error> {
        s.collect_map(b.iter().map(|(name, e)| (name, e)))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<(String, Expr)>, D::Error> {
        struct Pairs;
        impl<'de> Visitor<'de> for Pairs {
            type Value = Vec<(String, Expr)>;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("an object with expressions")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Self::Value, A::Error> {
                let mut all = vec![];
                while let Some(pair) = m.next_entry()? {
                    all.push(pair);
                }
                Ok(all)
            }
        }
        d.deserialize_map(Pairs)
    }
}

/// What must be there before an expression can be evaluated.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Needs {
    /// Fields to decrypt, with the expression for the key.
    pub decrypted: Vec<(String, Option<Expr>)>,
    /// What only a view knows.
    pub counts: Vec<Op>,
    pub parent: bool,
    /// Names of filing stores. `*`: it takes evaluation to find out.
    pub filing: Vec<String>,
    /// Fields of the document.
    pub fields: Vec<String>,
    pub parent_fields: Vec<String>,
}

impl Expr {
    /// Calls `f` for this expression and everything in it.
    pub fn walk<'a>(&'a self, f: &mut impl FnMut(&'a Expr)) {
        f(self);
        match self {
            Expr::Operation { args, .. } => args.iter().for_each(|a| a.walk(f)),
            Expr::If { condition, when_true, when_false } => [condition, when_true, when_false].into_iter().for_each(|e| e.walk(f)),
            Expr::Let { bindings, result } => {
                bindings.iter().for_each(|(_, e)| e.walk(f));
                result.walk(f);
            }
            Expr::Decrypt { key: Some(k), .. } => k.walk(f),
            _ => {}
        }
    }
    pub fn needs(&self) -> Needs {
        fn add<T: PartialEq>(to: &mut Vec<T>, v: T) {
            if !to.contains(&v) {
                to.push(v);
            }
        }
        let mut n = Needs::default();
        self.walk(&mut |e| match e {
            Expr::Field { path } => add(&mut n.fields, path.clone()),
            Expr::Json { field, .. } => add(&mut n.fields, field.clone()),
            Expr::Decrypt { field, key, .. } => n.decrypted.push((field.clone(), key.as_deref().cloned())),
            Expr::Parent { path } => {
                n.parent = true;
                add(&mut n.parent_fields, path.clone());
            }
            Expr::Operation { op: Op::ParentDocId, .. } => n.parent = true,
            Expr::Operation { op: Op::AttachmentNames | Op::AttachmentLengths | Op::AttachmentCount, .. } => {
                add(&mut n.fields, "_attachments".into())
            }
            Expr::Operation { op, .. } if op.is_count() => add(&mut n.counts, *op),
            Expr::Operation { op: Op::Folders | Op::InFolder, args, .. } => {
                let name = match args.first() {
                    Some(Expr::Literal { value }) => to_text(value.as_ref()).into_owned(),
                    _ => "*".into(),
                };
                add(&mut n.filing, name);
            }
            _ => {}
        });
        n
    }
    /// A guess, to warn whoever writes a filter that is none.
    pub fn is_likely_boolean(&self) -> bool {
        match self {
            Expr::Literal { value } => matches!(value, Some(Value::Bool(_))),
            Expr::If { when_true, when_false, .. } => when_true.is_likely_boolean() && when_false.is_likely_boolean(),
            Expr::Operation { op, .. } => op.is_boolean(),
            _ => false,
        }
    }
}
