use crate::{Result, Timestamp};
use mindoodb_core::app::App;
use std::sync::Arc;

pub use mindoodb_core::app::{
    Access, AccessRule, Admin, AdminRequest, AdminStatus, Group as MemberGroup, GroupMail, Member, MemberDevice,
    Operation as AccessOperation, Purge, TeamMailbox, TrustedServer,
};

/// Who is in the tenant, in which groups, and what they may do. Members can read all of it, only administrators can
/// change it, and others get it with the next [`Tenant::sync`](crate::Tenant::sync) on both sides.
///
/// ```no_run
/// # fn f(team: &mindoodb::Tenant) -> mindoodb::Result<()> {
/// use mindoodb::{Access, AccessRule, AccessOperation};
/// let administration = team.administration();
/// administration.add_to_group("Editors", &["Ben Miller/Acme"])?;
/// administration.set_access(&Access { change: false, delete: false, ..Access::ALL }, None)?;
/// administration.set_rule(&AccessRule { groups: vec!["Editors".into()], ..AccessRule::allow(AccessOperation::Change, "notes") })?;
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
    /// For a database with what counts for all, where it has nothing of its own.
    pub fn access(&self, database: Option<&str>) -> Result<Option<Access>> {
        Ok(self.0.access(database)?)
    }
    /// What people may do where no rule says otherwise. Without a database it is for all of them, and switches limits on:
    /// only then those of a database and rules count.
    pub fn set_access(&self, access: &Access, database: Option<&str>) -> Result<()> {
        Ok(self.0.set_access(database, Some(access))?)
    }
    /// Switches all limits off, also rules. With a database: it is like the others again.
    pub fn clear_access(&self, database: Option<&str>) -> Result<()> {
        Ok(self.0.set_access(database, None)?)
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

    // ---- further administrators

    /// Makes this device a key of its own to administer the tenant with. Send the answer to whoever founded the tenant,
    /// who gives it to [`add_admin`](Self::add_admin). It counts after a sync there and then here. Asking again gives the
    /// same key. `device` is what people call this device, `password` that of the tenant here.
    pub fn request_to_be_admin(&self, device: &str, password: &str) -> Result<String> {
        Ok(self.0.request_to_be_admin(device, password)?)
    }
    /// Who asks. Compare the code with the one on their screen before [`add_admin`](Self::add_admin).
    pub fn read_admin_request(&self, request: &str) -> Result<AdminRequest> {
        Ok(self.0.read_admin_request(request)?)
    }
    /// They may do all that the founder can, but not make others administrators or decide which servers are trusted.
    /// `from`: not before that time.
    pub fn add_admin(&self, request: &str, from: Option<Timestamp>) -> Result<()> {
        Ok(self.0.add_admin(request, from.map(|t| t.0))?)
    }
    /// Those whom the founder added, also after their time is over.
    pub fn admins(&self) -> Result<Vec<Admin>> {
        Ok(self.0.admins()?)
    }
    /// From `date` on, or at once, what they do as administrator does not count any more. What they did stays.
    pub fn end_admin(&self, admin: &Admin, date: Option<Timestamp>) -> Result<()> {
        Ok(self.0.end_admin(&admin.id, date.map(|t| t.0))?)
    }
    /// Takes the end back, also one that has passed: then they are administrator again from now on.
    pub fn resume_admin(&self, admin: &Admin) -> Result<()> {
        Ok(self.0.resume_admin(&admin.id)?)
    }

    // ---- databases and servers

    /// Erases documents with their history and files, here at once, and on servers and all other devices when they sync.
    /// Nothing brings them back. Returns the id of the order.
    pub fn purge(&self, database: &str, documents: &[&str], reason: Option<&str>) -> Result<String> {
        Ok(self.0.purge(database, documents, reason)?)
    }
    /// What administrators had erased, the latest first.
    pub fn purges(&self) -> Result<Vec<Purge>> {
        Ok(self.0.purges()?)
    }
    /// For devices and servers that have not done it yet. What is erased stays erased there, but a device that still has a
    /// document brings it back.
    pub fn cancel_purge(&self, purge: &Purge) -> Result<()> {
        Ok(self.0.cancel_purge(&purge.id)?)
    }
    /// None: everybody in the tenant can start a database.
    pub fn allowed_databases(&self) -> Result<Option<Vec<String>>> {
        Ok(self.0.allowed_databases()?)
    }
    /// From now on, everybody, also administrators, can only open and sync these databases. What is there already in
    /// others stays where it is. None: all.
    pub fn set_allowed_databases(&self, databases: Option<&[&str]>) -> Result<()> {
        Ok(self.0.set_allowed_databases(databases)?)
    }
    /// Those whose word counts for when something was written, see [`Database::as_of`](crate::Database::as_of) with
    /// `confirmed`. [`Tenant::publish`](crate::Tenant::publish) adds the server of the tenant.
    pub fn trusted_servers(&self) -> Result<Vec<TrustedServer>> {
        Ok(self.0.trusted_servers()?)
    }
    /// Asks the server at this address for its key. Only for whoever founded the tenant.
    pub fn trust_server(&self, url: &str) -> Result<()> {
        Ok(self.0.trust_server(url)?)
    }
    /// Its word does not count any more for what comes from now on.
    pub fn distrust_server(&self, server: &TrustedServer) -> Result<()> {
        Ok(self.0.distrust_server(&server.id)?)
    }

    // ---- mail of groups

    /// Where mail for all members of a group goes.
    pub fn group_mails(&self) -> Result<Vec<GroupMail>> {
        Ok(self.0.group_mails()?)
    }
    /// None takes the address away.
    pub fn set_group_mail(&self, group: &str, address: Option<&str>) -> Result<()> {
        Ok(self.0.set_group_mail(group, address)?)
    }
    pub fn team_mailboxes(&self) -> Result<Vec<TeamMailbox>> {
        Ok(self.0.team_mailboxes()?)
    }
    /// Gives a group the databases `tmail_<id>` for mail and `tcal_<id>` for appointments, which only the group can read.
    /// Others can put something in. Returns the id. One that is there stays.
    pub fn create_team_mailbox(&self, group: &str) -> Result<String> {
        Ok(self.0.create_team_mailbox(group)?)
    }
    /// Nobody can read its databases any more.
    pub fn remove_team_mailbox(&self, group: &str) -> Result<()> {
        Ok(self.0.remove_team_mailbox(group)?)
    }
}
