use crate::{MemberDevice, Result};
use mindoodb_core::app::App;
use std::sync::Arc;
use std::time::Duration;

pub use mindoodb_core::admin_parts::Request as AdminKeyRequest;
pub use mindoodb_core::app::{AdminAccess, AdminKey as AdminKeyState, AdminKeySheet};

/// The key that makes a person administrator. At first it is whole on the device that founded the tenant, and is lost with
/// it. Once it is shared, each device of the person has a part, and any two open it together, or one with the sheet.
///
/// ```no_run
/// # fn f(phone: &mindoodb::Tenant, tablet: &mindoodb::Tenant) -> mindoodb::Result<()> {
/// let sheet = phone.admin_key().share()?;                  // after a second device was added: print `sheet.code`
///
/// tablet.admin_key().ask("Let Ben in")?;                   // later, to be administrator for five minutes; or `ask_and_wait`
/// phone.sync(&[])?;
/// for request in phone.admin_key().requests()? {           // show it, and only if the person agrees:
///     phone.admin_key().answer(&request, true)?;
/// }
/// tablet.sync(&[])?;
/// assert_eq!(tablet.admin_key().state()?.access, mindoodb::AdminAccess::Open);
/// # Ok(()) }
/// ```
#[derive(Clone)]
pub struct AdminKey(pub(crate) Arc<App>);
impl AdminKey {
    pub fn state(&self) -> Result<AdminKeyState> {
        Ok(self.0.admin_key()?)
    }
    /// Gives each device of the person a part, and returns a sheet to print: with it, one device alone can open the key,
    /// also a new one after all others were lost. Nobody can show it again. It needs the server, a second device, and the
    /// whole or an open key. Do it again after a device was lost, once that one is removed, and destroy the earlier sheet:
    /// the key stays the same, so a lost device and that sheet still open it. A device that is added while the key is open gets a part too.
    ///
    /// All of the person's devices get a part. It fails if a device that has been removed had added some of them, since a
    /// thief may have done it: look at `added_by` of your own `devices` in `members`, remove those you do not know, and
    /// take [`share_with`](Self::share_with).
    pub fn share(&self) -> Result<AdminKeySheet> {
        Ok(self.0.share_admin_key(None)?)
    }
    /// [`share`](Self::share) with these devices and this one.
    pub fn share_with(&self, devices: &[MemberDevice]) -> Result<AdminKeySheet> {
        let ids: Vec<String> = devices.iter().map(|d| d.id.clone()).collect();
        Ok(self.0.share_admin_key(Some(&ids))?)
    }
    /// Asks the other devices of the person to open the key here. They show the reason. After a [`sync`](crate::Tenant::sync)
    /// there and one here, [`state`](Self::state) has the answer. Nobody answers after ten minutes.
    pub fn ask(&self, reason: &str) -> Result<()> {
        Ok(self.0.ask_for_admin_key(reason)?)
    }
    /// The same, and waits for the answer, for at most so long: ten minutes are enough, then nobody can answer any more. No
    /// [`sync`](crate::Tenant::sync) is needed here. [`access`](AdminKeyState::access) is `Open` if the person agreed, `Refused` if not,
    /// and `Asked` if nobody has answered. The other device has to learn of it, see [`requests`](Self::requests).
    pub fn ask_and_wait(&self, reason: &str, time: Duration) -> Result<AdminKeyState> {
        Ok(self.0.ask_for_admin_key_and_wait(reason, time)?)
    }
    /// Opens the key with the code of the sheet.
    pub fn open(&self, code: &str) -> Result<()> {
        Ok(self.0.open_admin_key(code)?)
    }
    /// Before the five minutes are over.
    pub fn lock(&self) {
        self.0.lock_admin_key();
    }
    /// What the other devices of the person ask this one, after a [`sync`](crate::Tenant::sync).
    pub fn requests(&self) -> Result<Vec<AdminKeyRequest>> {
        Ok(self.0.admin_key_requests()?)
    }
    /// Let the person decide: whoever has the other device in hand is administrator then.
    pub fn answer(&self, request: &AdminKeyRequest, allow: bool) -> Result<()> {
        Ok(self.0.answer_admin_key_request(&request.id, allow)?)
    }
}
