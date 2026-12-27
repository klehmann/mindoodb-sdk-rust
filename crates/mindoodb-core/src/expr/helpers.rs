//! What editors for formulas tell about each function.
use serde::Deserialize;
use std::sync::OnceLock;

#[derive(Debug, Deserialize)]
pub struct Argument {
    pub name: String,
    pub kind: String,
    pub description: String,
    #[serde(default)]
    pub optional: bool,
    #[serde(default)]
    pub variadic: bool,
}
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Helper {
    pub name: String,
    pub category: String,
    pub summary: String,
    pub description: String,
    pub signature: String,
    pub return_type: String,
    pub arguments: Vec<Argument>,
    #[serde(default)]
    pub examples: Vec<String>,
}

pub fn all() -> &'static [Helper] {
    static ALL: OnceLock<Vec<Helper>> = OnceLock::new();
    ALL.get_or_init(|| serde_json::from_str(include_str!("helpers.json")).expect("a part of the program"))
}
pub fn get(name: &str) -> Option<&'static Helper> {
    all().iter().find(|h| h.name == name)
}
