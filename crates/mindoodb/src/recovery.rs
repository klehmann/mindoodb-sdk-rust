use crate::Result;
use mindoodb_core::app::App;
use std::sync::Arc;

pub use mindoodb_core::app::{Help, RecoveryContacts, RecoveryProtection};

/// Ways back for a person who has lost all devices. Without one, nobody can bring them back, not even an administrator:
/// what they had is encrypted with keys that only their devices have. See [`Tenant::recover`](crate::Tenant::recover).
///
/// ```no_run
/// # fn f(anna: &mindoodb::Tenant, ben: &mindoodb::Tenant, cleo: &mindoodb::Tenant) -> mindoodb::Result<()> {
/// use mindoodb::Tenant;
/// anna.recovery().set_contacts(&["Ben Miller/Acme", "Cleo Jones/Acme", "Dora Lee/Acme"])?;
///
/// // Anna has lost her phone and calls two of them.
/// let help = [ben.recovery().help("Anna Smith/Acme")?, cleo.recovery().help("Anna Smith/Acme")?];
/// let anna = Tenant::recover("new-phone", "a new password", "New phone", &help, None)?;
/// # Ok(()) }
/// ```
#[derive(Clone)]
pub struct Recovery(pub(crate) Arc<App>);
impl Recovery {
    /// Any two of these people can bring the person back from now on, and could also act as them if they agreed to.
    /// Replaces an earlier choice. It needs the server.
    pub fn set_contacts(&self, names: &[&str]) -> Result<()> {
        Ok(self.0.set_recovery_contacts(names)?)
    }
    pub fn contacts(&self) -> Result<Option<RecoveryContacts>> {
        Ok(self.0.recovery_contacts()?)
    }
    pub fn remove_contacts(&self) -> Result<()> {
        Ok(self.0.remove_recovery_contacts()?)
    }
    /// Who has named the person at this device.
    pub fn people_to_help(&self) -> Result<Vec<String>> {
        Ok(self.0.people_to_help()?)
    }
    /// For somebody who has lost their devices: a text to send and a password to say in another way. Only after talking to
    /// them, since others may pretend to have lost a device.
    pub fn help(&self, name: &str) -> Result<Help> {
        Ok(self.0.help_to_recover(name)?)
    }
    /// A text to print, best as a QR code, that brings the person back together with this password of at least 8
    /// characters. It can be used more than once. Earlier ones are worthless then. It needs the server.
    pub fn create_sheet(&self, password: &str) -> Result<String> {
        Ok(self.0.create_recovery_sheet(password)?)
    }
    /// No sheet works any more.
    pub fn remove_sheets(&self) -> Result<()> {
        Ok(self.0.remove_recovery_sheets()?)
    }
    /// Whether the person could come back after losing this device.
    pub fn protection(&self) -> Result<RecoveryProtection> {
        Ok(self.0.recovery_protection()?)
    }
}
