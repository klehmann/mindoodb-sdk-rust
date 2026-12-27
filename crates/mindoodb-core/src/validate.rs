//! Rules for tenant and database ids. They become directory names on servers.
use anyhow::{ensure, Result};

fn name(what: &str, value: &str, first: fn(char) -> bool, rest: fn(char) -> bool, rule: &str) -> Result<()> {
    ensure!(!value.is_empty(), "{what} is required and must be a non-empty string");
    ensure!(value.encode_utf16().count() <= 64, "{what} must be at most 64 characters");
    ensure!(
        value.starts_with(first) && value.chars().all(rest),
        "{what} {value:?} must start with a letter or digit and contain only {rule}"
    );
    Ok(())
}

pub fn tenant_id(id: &str) -> Result<()> {
    let first = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
    name(
        "tenantId",
        id,
        first,
        |c| c.is_ascii_lowercase() || c.is_ascii_digit() || "-_".contains(c),
        "lowercase letters, digits, hyphens, and underscores",
    )?;
    ensure!(!["admin", "system", "health", "statics", "device"].contains(&id), "tenantId {id:?} is reserved and cannot be used");
    Ok(())
}

/// For opening: accepts what older versions could create.
pub fn database_id(id: &str) -> Result<()> {
    let rule = "letters, digits, dots, hyphens, and underscores";
    name("dbId", id, |c| c.is_ascii_alphanumeric(), |c| c.is_ascii_alphanumeric() || "._-".contains(c), rule)
}

/// For creating: also a safe directory name on Windows and macOS.
pub fn new_database_id(id: &str) -> Result<()> {
    database_id(id)?;
    ensure!(!id.contains(|c: char| c.is_ascii_uppercase()), "dbId {id:?} must be lowercase: it becomes a directory name");
    let base = id.split('.').next().unwrap_or_default();
    let port = base.strip_prefix("com").or(base.strip_prefix("lpt"));
    let device = ["con", "prn", "aux", "nul"].contains(&base) || port.is_some_and(|n| matches!(n.as_bytes(), [b'1'..=b'9']));
    ensure!(!device, "dbId {id:?} is reserved: Windows cannot create a directory named {base:?}");
    ensure!(!id.ends_with('.'), "dbId {id:?} must not end with a dot: Windows strips it from directory names");
    Ok(())
}
