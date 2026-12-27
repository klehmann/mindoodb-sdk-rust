//! Builds expressions. Plain values become literals.
use super::{DatePart, Expr, Op};
use serde_json::Value;

macro_rules! literal {
    ($($t:ty),*) => { $(impl From<$t> for Expr {
        fn from(v: $t) -> Self {
            Expr::Literal { value: Some(v.into()) }
        }
    })* };
}
literal!(&str, String, bool, i32, i64, f64, Value);

fn op(op: Op, args: Vec<Expr>) -> Expr {
    Expr::Operation { op, args, part: None }
}
macro_rules! no_args {
    ($($(#[$doc:meta])* $name:ident $op:ident),* $(,)?) => { $($(#[$doc])* pub fn $name() -> Expr { op(Op::$op, vec![]) })* };
}
no_args! {
    /// Of the document. Its fields do not include it.
    doc_id DocId,
    /// When related documents are looked up.
    parent_doc_id ParentDocId,
    created_at CreatedAt, last_modified_at LastModifiedAt, decryption_key_id DecryptionKeyId,
    is_witnessed IsWitnessed, is_awaiting_witness IsAwaitingWitness,
    attachment_names AttachmentNames, attachment_lengths AttachmentLengths, attachment_count AttachmentCount,
    child_count ChildCount, child_category_count ChildCategoryCount, child_document_count ChildDocumentCount,
    descendant_count DescendantCount, descendant_category_count DescendantCategoryCount,
    descendant_document_count DescendantDocumentCount, sibling_count SiblingCount,
}
macro_rules! one_arg {
    ($($name:ident $op:ident),* $(,)?) => { $(pub fn $name(value: impl Into<Expr>) -> Expr { op(Op::$op, vec![value.into()]) })* };
}
one_arg! {
    not Not, lower Lower, upper Upper, trim Trim, to_number Number, to_text String, to_bool Boolean, exists Exists, not_exists NotExists,
    folders Folders, in_any_folder InFolder,
}
macro_rules! two_args {
    ($($(#[$doc:meta])* $name:ident $op:ident),* $(,)?) => {
        $($(#[$doc])* pub fn $name(a: impl Into<Expr>, b: impl Into<Expr>) -> Expr { op(Op::$op, vec![a.into(), b.into()]) })*
    };
}
two_args! {
    add Add, sub Sub, mul Mul, div Div, rem Mod, eq Eq, neq Neq, gt Gt, gte Gte, lt Lt, lte Lte,
    /// The first characters, or everything before a text.
    left Left,
    /// The last characters, or everything after a text.
    right Right,
    /// Upper and lower case are the same.
    contains Contains, starts_with StartsWith, ends_with EndsWith, split Split,
    /// The name of the filing store, and the folder.
    in_folder InFolder,
}
macro_rules! many_args {
    ($($(#[$doc:meta])* $name:ident $op:ident),* $(,)?) => {
        $($(#[$doc])* pub fn $name<T: Into<Expr>>(args: impl IntoIterator<Item = T>) -> Expr {
            op(Op::$op, args.into_iter().map(Into::into).collect())
        })*
    };
}
many_args! {
    and And, or Or,
    /// Without empty values.
    concat Concat,
    /// The first value that is not empty.
    coalesce Coalesce,
    path_join PathJoin,
    /// One list without empty values and duplicates.
    union Union,
}

pub fn undefined() -> Expr {
    Expr::Literal { value: None }
}
pub fn lit(value: impl Into<Expr>) -> Expr {
    value.into()
}
pub fn field(path: &str) -> Expr {
    Expr::Field { path: path.into() }
}
/// Of an earlier column.
pub fn value(path: &str) -> Expr {
    Expr::Value { path: path.into() }
}
pub fn origin() -> Expr {
    Expr::Origin
}
pub fn parent(path: &str) -> Expr {
    Expr::Parent { path: path.into() }
}
pub fn var(name: &str) -> Expr {
    Expr::Variable { name: name.into() }
}
pub fn date_part(value: impl Into<Expr>, part: DatePart) -> Expr {
    Expr::Operation { op: Op::DatePart, args: vec![value.into()], part: Some(part) }
}
pub fn if_else(condition: impl Into<Expr>, when_true: impl Into<Expr>, when_false: impl Into<Expr>) -> Expr {
    let [condition, when_true, when_false] = [condition.into(), when_true.into(), when_false.into()].map(Box::new);
    Expr::If { condition, when_true, when_false }
}
/// The value of the first condition that is met.
pub fn choose<C: Into<Expr>, T: Into<Expr>>(
    cases: impl IntoIterator<Item = (C, T), IntoIter: DoubleEndedIterator>,
    otherwise: impl Into<Expr>,
) -> Expr {
    cases.into_iter().rev().fold(otherwise.into(), |rest, (c, v)| if_else(c, v, rest))
}
/// Names for values that `result` uses with [`var`].
pub fn bind<T: Into<Expr>>(bindings: impl IntoIterator<Item = (&'static str, T)>, result: impl Into<Expr>) -> Expr {
    let bindings = bindings.into_iter().map(|(name, e)| (name.into(), e.into())).collect();
    Expr::Let { bindings, result: Box::new(result.into()) }
}
pub fn decrypt(field: &str, key: Option<Expr>) -> Expr {
    Expr::Decrypt { field: field.into(), key: key.map(Box::new), json: false, path: None }
}
pub fn decrypt_json(field: &str, path: Option<&str>, key: Option<Expr>) -> Expr {
    Expr::Decrypt { field: field.into(), key: key.map(Box::new), json: true, path: path.map(Into::into) }
}
pub fn json(field: &str, path: Option<&str>) -> Expr {
    Expr::Json { field: field.into(), path: path.map(Into::into) }
}
