//! Versions of the SQLite tables (reference: `sqliteSchema.ts`). Several parts can
//! share a file; each has a row with the newest step applied and the oldest code
//! that can still use it. Only a breaking step raises the latter.
use anyhow::Result;
use rusqlite::{Connection, OptionalExtension};

pub struct Step {
    pub breaking: bool,
    pub run: fn(&Connection) -> Result<()>,
}

/// The file needs newer code.
#[derive(Debug)]
pub struct SchemaTooNew {
    pub component: String,
    pub file_version: i64,
    pub min_reader: i64,
    pub code_version: i64,
}
impl std::fmt::Display for SchemaTooNew {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(
            f,
            "The {} tables were written by a newer version (schema {}, needs at least {}); this version knows schema {}. Update the app to open them.",
            self.component, self.file_version, self.min_reader, self.code_version
        )
    }
}
impl std::error::Error for SchemaTooNew {}

/// `drop` removes a cache that is too new, so that it is built again. Without it
/// (a store) the file is left alone and the call fails.
pub fn migrate(db: &Connection, prefix: &str, component: &str, steps: &[Step], drop: Option<fn(&Connection) -> Result<()>>) -> Result<()> {
    anyhow::ensure!(prefix.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'), "invalid SQLite table prefix: {prefix}");
    let table = format!("{prefix}mindoodb_schema");
    let code = steps.len() as i64;
    db.execute_batch(&format!(
        "CREATE TABLE IF NOT EXISTS {table} (component TEXT PRIMARY KEY NOT NULL, version INTEGER NOT NULL, min_reader INTEGER NOT NULL)"
    ))?;
    let row = db
        .query_row(&format!("SELECT version, min_reader FROM {table} WHERE component=?"), [component], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    let (mut version, mut min_reader): (i64, i64) = row.unwrap_or((0, 0));
    if min_reader > code {
        let Some(drop) = drop else {
            return Err(SchemaTooNew { component: component.into(), file_version: version, min_reader, code_version: code }.into());
        };
        drop(db)?;
        db.execute(&format!("DELETE FROM {table} WHERE component=?"), [component])?;
        (version, min_reader) = (0, 0);
    }
    if version >= code {
        return Ok(());
    }
    for step in &steps[version as usize..] {
        (step.run)(db)?;
    }
    let needed = steps.iter().rposition(|s| s.breaking).map_or(1, |i| i as i64 + 1);
    db.execute(
        &format!(
            "INSERT INTO {table} VALUES (?,?,?) ON CONFLICT(component) DO UPDATE
             SET version=excluded.version, min_reader=max(min_reader, excluded.min_reader)"
        ),
        (component, code, min_reader.max(needed)),
    )?;
    Ok(())
}

/// `ALTER TABLE ADD COLUMN` unless the column exists.
pub fn add_column(db: &Connection, table: &str, column: &str, definition: &str) -> Result<()> {
    if !db.prepare("SELECT 1 FROM pragma_table_info(?) WHERE name=?")?.exists([table, column])? {
        db.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {definition}"))?;
    }
    Ok(())
}
