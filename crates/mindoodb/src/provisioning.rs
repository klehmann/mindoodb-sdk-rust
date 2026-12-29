use crate::{Result, Value};
use mindoodb_core::app::App;
use std::sync::Arc;

pub use mindoodb_core::app::{Audience, PublishedApp, Service, SyncSetup, SyncedDatabase};

/// What administrators decide for the programs of the people: which apps they get, which databases they have on their
/// devices, and which services programs may use. MindooDB Haven follows it, and so can yours. No server enforces it.
///
/// ```no_run
/// # fn f(team: &mindoodb::Tenant) -> mindoodb::Result<()> {
/// use mindoodb::{Audience, SyncSetup};
/// let sales = Audience { groups: vec!["Sales".into()], ..Audience::default() };
/// let setup = SyncSetup { audience: sales, databases: vec!["customers".into()], ..SyncSetup::new("sales") };
/// team.provisioning().publish_sync_setup(&setup)?;
///
/// // On the devices of the others.
/// let mine = team.provisioning().my_databases()?;
/// team.sync(&mine.iter().map(|d| d.database.as_str()).collect::<Vec<_>>())?;
/// # Ok(()) }
/// ```
#[derive(Clone)]
pub struct Provisioning(pub(crate) Arc<App>);
impl Provisioning {
    /// All that administrators hand out.
    pub fn apps(&self) -> Result<Vec<PublishedApp>> {
        Ok(self.0.apps()?)
    }
    /// Those for the person at this device.
    pub fn my_apps(&self) -> Result<Vec<PublishedApp>> {
        Ok(self.0.my_apps()?)
    }
    /// Takes the place of one with this id.
    pub fn publish_app(&self, app: &PublishedApp) -> Result<()> {
        Ok(self.0.publish_app(app)?)
    }
    pub fn withdraw_app(&self, id: &str) -> Result<()> {
        Ok(self.0.withdraw_app(id)?)
    }
    pub fn sync_setups(&self) -> Result<Vec<SyncSetup>> {
        Ok(self.0.sync_setups()?)
    }
    /// What the person at this device shall have, for [`Tenant::sync`](crate::Tenant::sync).
    pub fn my_databases(&self) -> Result<Vec<SyncedDatabase>> {
        Ok(self.0.my_databases()?)
    }
    /// Takes the place of one with this id.
    pub fn publish_sync_setup(&self, setup: &SyncSetup) -> Result<()> {
        Ok(self.0.publish_sync_setup(setup)?)
    }
    pub fn withdraw_sync_setup(&self, id: &str) -> Result<()> {
        Ok(self.0.withdraw_sync_setup(id)?)
    }
    /// The settings of a service, see [`Service`]. None if administrators have not set any.
    pub fn service(&self, service: Service) -> Result<Option<Value>> {
        Ok(self.0.service(service)?)
    }
    /// None takes them away.
    pub fn set_service(&self, service: Service, settings: Option<&Value>) -> Result<()> {
        Ok(self.0.set_service(service, settings)?)
    }
}
