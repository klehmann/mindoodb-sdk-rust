use crate::Result;
use mindoodb_core::app::App;
use std::sync::Arc;

pub use mindoodb_core::app::{Access, AccessRule, Group as MemberGroup, Member, MemberDevice, Operation};

/// Who is in the tenant, in which groups, and what they may do. Members can read all of it, only administrators can
/// change it, and others get it with the next [`Tenant::sync`](crate::Tenant::sync) on both sides.
///
/// ```no_run
/// # fn f(team: &mindoodb::Tenant) -> mindoodb::Result<()> {
/// use mindoodb::{Access, AccessRule, Operation};
/// let administration = team.administration();
/// administration.add_to_group("Editors", &["Ben Miller/Acme"])?;
/// administration.set_access(&Access { change: false, delete: false, ..Access::ALL })?;
/// administration.set_rule(&AccessRule { groups: vec!["Editors".into()], ..AccessRule::allow(Operation::Change, "notes") })?;
/// team.sync(&[])?;
/// # Ok(()) }
/// ```
#[derive(Clone)]
pub struct Administration(pub(crate) Arc<App>);
impl Administration {
    /// Everybody who was let in, also those who were removed.
    pub fn members(&self) -> Result<Vec<Member>> {
        Ok(self.0.members()?)
    }
    /// Takes one device away from somebody, by its id, or all. It gets nothing any more, and nothing new from it counts.
    /// It keeps what it has, unless `wipe`: then it deletes the tenant when it connects next. Also for a device that is
    /// out already.
    pub fn remove_member(&self, name: &str, device: Option<&str>, wipe: bool) -> Result<()> {
        Ok(self.0.remove_member(name, device, wipe)?)
    }
    /// As long as the device has not connected. It stays removed.
    pub fn cancel_wipe(&self, name: &str, device: Option<&str>) -> Result<()> {
        Ok(self.0.cancel_wipe(name, device)?)
    }
    pub fn groups(&self) -> Result<Vec<MemberGroup>> {
        Ok(self.0.groups()?)
    }
    /// Makes the group if there is none. Members are people, other groups, or `*/Acme` for all of Acme.
    pub fn add_to_group(&self, group: &str, members: &[&str]) -> Result<()> {
        Ok(self.0.add_to_group(group, members)?)
    }
    pub fn remove_from_group(&self, group: &str, members: &[&str]) -> Result<()> {
        Ok(self.0.remove_from_group(group, members)?)
    }
    /// Rules that name it stay.
    pub fn delete_group(&self, group: &str) -> Result<()> {
        Ok(self.0.delete_group(group)?)
    }
    /// None: there are no limits, everybody may do everything, and no rule counts. A new tenant begins like that.
    pub fn access(&self) -> Result<Option<Access>> {
        Ok(self.0.access(None)?)
    }
    /// What counts for a database: that of all where it has nothing of its own.
    pub fn access_of(&self, database: &str) -> Result<Option<Access>> {
        Ok(self.0.access(Some(database))?)
    }
    /// What people may do where no rule says otherwise. Switches limits on: only then rules count, and what is said for
    /// a database.
    pub fn set_access(&self, access: &Access) -> Result<()> {
        Ok(self.0.set_access(None, Some(access))?)
    }
    /// For one database, instead of what counts for all.
    pub fn set_access_of(&self, database: &str, access: &Access) -> Result<()> {
        Ok(self.0.set_access(Some(database), Some(access))?)
    }
    /// Switches all limits off, also rules.
    pub fn clear_access(&self) -> Result<()> {
        Ok(self.0.set_access(None, None)?)
    }
    /// The database is like the others again.
    pub fn clear_access_of(&self, database: &str) -> Result<()> {
        Ok(self.0.set_access(Some(database), None)?)
    }
    pub fn rules(&self) -> Result<Vec<AccessRule>> {
        Ok(self.0.rules()?)
    }
    /// Adds a rule, or replaces the one with this id. Returns the id.
    pub fn set_rule(&self, rule: &AccessRule) -> Result<String> {
        Ok(self.0.set_rule(rule)?)
    }
    pub fn delete_rule(&self, id: &str) -> Result<()> {
        Ok(self.0.delete_rule(id)?)
    }
}
