use crate::Result;
use mindoodb_core::app::App;
use std::sync::Arc;

pub use mindoodb_core::app::NamedKey;

/// Keys for some people of the tenant. What is written with one, only they can read, not even the administrator. For a
/// whole database, or for single documents with [`Database::create_with_key`](crate::Database::create_with_key). Only
/// administrators can make them.
///
/// ```no_run
/// # fn f(team: &mindoodb::Tenant) -> mindoodb::Result<()> {
/// team.keys().create("board", Some("The board"), None, &["Ben Miller/Acme"])?;
/// team.database("decisions").create_with_key("board", &mindoodb::json!({ "title": "New office" }))?;
/// team.sync(&["decisions"])?;
/// # Ok(()) }
/// ```
#[derive(Clone)]
pub struct Keys(pub(crate) Arc<App>);
impl Keys {
    /// Also those that this device does not have.
    pub fn all(&self) -> Result<Vec<NamedKey>> {
        Ok(self.0.keys()?)
    }
    /// Makes a key for these people and the one at this device. The others get it with the next sync on both sides.
    pub fn create(&self, id: &str, title: Option<&str>, comment: Option<&str>, people: &[&str]) -> Result<()> {
        Ok(self.0.create_key(id, title, comment, people)?)
    }
    /// They can read all that was written with it, also before.
    pub fn share(&self, id: &str, people: &[&str]) -> Result<()> {
        Ok(self.0.share_key(id, people)?)
    }
    /// Their devices delete the key, and the others get a new one: what is written from then on stays closed even to
    /// somebody who kept a copy of the old one.
    pub fn unshare(&self, id: &str, people: &[&str]) -> Result<()> {
        Ok(self.0.unshare_key(id, people)?)
    }
    /// Nobody gets it any more. Whoever has it keeps it, and with it the documents.
    pub fn delete(&self, id: &str) -> Result<()> {
        Ok(self.0.delete_key(id)?)
    }
    /// The key of new documents in a database. None: everybody in the tenant can read them.
    pub fn of_database(&self, database: &str) -> Result<Option<String>> {
        Ok(self.0.database_key(database)?)
    }
    /// From the next sync on, all devices create documents in this database with the key, unless they name another one or
    /// readers. Those that are there stay as they are. It needs limits, see [`Administration::set_access`](crate::Administration::set_access).
    pub fn set_for_database(&self, database: &str, id: Option<&str>) -> Result<()> {
        Ok(self.0.set_database_key(database, id)?)
    }
}
