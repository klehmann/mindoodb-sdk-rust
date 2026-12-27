//! The columns of a view (reference: `VirtualViewColumn.ts`). As JSON they look the same.
use crate::doc::Document;
use crate::expr::Expr;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::sync::Arc;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Order {
    #[default]
    None,
    Ascending,
    Descending,
}
/// What a category shows for the documents below it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TotalMode {
    #[default]
    None,
    Sum,
    Average,
}
/// Gets the document, the values of the columns before it, and the origin.
pub type ValueFn = Arc<dyn Fn(&Document, &Map<String, Value>, &str) -> Value + Send + Sync>;

/// Where the values of a column come from.
#[derive(Clone, Default)]
pub enum Content {
    /// The field with the name of the column.
    #[default]
    Field,
    Expr(Expr),
    /// The view has to read the documents for it.
    Code(ValueFn),
}
impl std::fmt::Debug for Content {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Self::Field => f.write_str("Field"),
            Self::Expr(e) => e.fmt(f),
            Self::Code(_) => f.write_str("Code"),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(from = "Design", into = "Design")]
pub struct Column {
    pub name: String,
    pub title: String,
    /// Documents with the same value are below one category. Lists put a document in
    /// several, `A\B` in one inside another.
    pub is_category: bool,
    pub is_hidden: bool,
    pub order: Order,
    pub total: TotalMode,
    pub content: Content,
}
impl Column {
    /// Shown as it is.
    pub fn display(name: &str) -> Self {
        Self {
            name: name.into(),
            title: name.into(),
            is_category: false,
            is_hidden: false,
            order: Order::None,
            total: TotalMode::None,
            content: Content::Field,
        }
    }
    /// Ascending, unless `ordered` says otherwise.
    pub fn category(name: &str) -> Self {
        Self { is_category: true, order: Order::Ascending, ..Self::display(name) }
    }
    pub fn sorted(name: &str, order: Order) -> Self {
        Self { order, ..Self::display(name) }
    }
    pub fn total(name: &str, total: TotalMode) -> Self {
        Self { total, ..Self::display(name) }
    }
    pub fn ordered(self, order: Order) -> Self {
        Self { order, ..self }
    }
    pub fn titled(self, title: &str) -> Self {
        Self { title: title.into(), ..self }
    }
    pub fn hidden(self) -> Self {
        Self { is_hidden: true, ..self }
    }
    pub fn by(self, e: Expr) -> Self {
        Self { content: Content::Expr(e), ..self }
    }
    pub fn code(self, f: impl Fn(&Document, &Map<String, Value>, &str) -> Value + Send + Sync + 'static) -> Self {
        Self { content: Content::Code(Arc::new(f)), ..self }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Design {
    name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    title: Option<String>,
    #[serde(default)]
    is_category: bool,
    #[serde(default)]
    is_hidden: bool,
    #[serde(default)]
    sorting: Order,
    #[serde(default)]
    total_mode: TotalMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expression: Option<Expr>,
}
impl From<Design> for Column {
    fn from(d: Design) -> Self {
        Self {
            title: d.title.unwrap_or_else(|| d.name.clone()),
            name: d.name,
            is_category: d.is_category,
            is_hidden: d.is_hidden,
            order: d.sorting,
            total: d.total_mode,
            content: d.expression.map_or(Content::Field, Content::Expr),
        }
    }
}
/// Code is lost.
impl From<Column> for Design {
    fn from(c: Column) -> Self {
        Self {
            name: c.name,
            title: Some(c.title),
            is_category: c.is_category,
            is_hidden: c.is_hidden,
            sorting: c.order,
            total_mode: c.total,
            expression: match c.content {
                Content::Expr(e) => Some(e),
                _ => None,
            },
        }
    }
}
