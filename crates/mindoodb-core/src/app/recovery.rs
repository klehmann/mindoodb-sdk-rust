//! Ways back for somebody who has lost all devices: two of the people they trust, or a sheet of paper. See
//! `crate::recovery`. The administrator's key is another matter, see `admin_key`.
use super::{read, App, Waiting, REQUEST};
use crate::recovery::{Options, Sheet, Status};
use crate::rescue::{lock_text, package_password, unlock_text, HelperPackage, Problem, Recovery, RecoveryError};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;

const SHEET: &str = "mdbsheet1.";
const SHEET_CONTEXT: &[u8] = b"mindoodb-rescue-sheet-v1";

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryContacts {
    pub names: Vec<String>,
    pub since: i64,
    /// False if an administrator has withdrawn it: then name them again.
    pub is_active: bool,
}
/// What would be left after this device was lost.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryProtection {
    /// Of the person, with this one.
    pub devices: usize,
    /// Two of them can still help.
    pub has_contacts: bool,
    pub has_sheet: bool,
    /// By any of them. Otherwise nobody can bring the person back.
    pub is_protected: bool,
}
/// What somebody hands to a person who has lost their devices, or a sheet with its password.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Help {
    /// To send or to show as a QR code.
    pub text: String,
    /// To say in another way, such as on the phone.
    pub password: String,
}
#[derive(Serialize, Deserialize)]
struct Paper {
    server: Option<String>,
    sheet: Sheet,
}

impl App {
    fn sync_recovery(&self) -> Result<()> {
        ensure!(self.sync(&[])?.refused == 0, "the server did not take it");
        Ok(())
    }
    /// From now on any two of these people together can bring the person at this device back, and could also act
    /// as them. Replaces an earlier choice.
    pub fn set_recovery_contacts(&self, names: &[&str]) -> Result<()> {
        ensure!(self.server().is_some(), "no server is set");
        self.sync_recovery()?;
        let names = names.iter().map(|n| self.known(n)).collect::<Result<Vec<_>>>()?;
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        self.may_add_devices()?;
        self.tenant.setup_recovery_contacts(&names, &Options { without_admin: true, ..Default::default() })?;
        self.sync_recovery()
    }
    /// Whoever founded a tenant long ago may lack a right, see `forgotten_right`.
    fn may_add_devices(&self) -> Result<()> {
        if let Some((admin, key)) = self.forgotten_right()? {
            self.tenant.set_device_self_grant(&admin, &self.tenant.my_name()?, Some(&key))?;
        }
        Ok(())
    }
    pub fn recovery_contacts(&self) -> Result<Option<RecoveryContacts>> {
        let Some(s) = self.tenant.recovery_contacts()? else { return Ok(None) };
        let is_active = self.tenant.recovery_contacts_status()? == Some(Status::Active);
        let names = s.content.contacts.into_iter().map(|c| c.username).collect();
        Ok(Some(RecoveryContacts { names, since: s.content.owner.created_at, is_active }))
    }
    pub fn remove_recovery_contacts(&self) -> Result<()> {
        self.tenant.remove_recovery_contacts(&[])?;
        self.sync_recovery()
    }
    /// Who has named the person at this device.
    pub fn people_to_help(&self) -> Result<Vec<String>> {
        let mut out: Vec<String> = self.tenant.recovery_contact_requests()?.into_iter().map(|r| r.username).collect();
        out.sort();
        out.dedup();
        Ok(out)
    }
    /// Only after talking to them in person or on the phone: others may pretend to have lost a device.
    pub fn help_to_recover(&self, name: &str) -> Result<Help> {
        let package = self.tenant.recovery_helper_package(&self.known(name)?, self.server().as_deref())?;
        let password = package_password();
        Ok(Help { text: package.lock(&password)?, password })
    }
    /// A sheet that brings the person back together with this password, as often as needed. Earlier ones are
    /// worthless then.
    pub fn create_recovery_sheet(&self, password: &str) -> Result<String> {
        ensure!(password.trim().chars().count() >= 8, "the password of the sheet needs at least 8 characters");
        let server = Some(self.server().context("no server is set")?);
        self.sync_recovery()?;
        self.may_add_devices()?;
        let (sheet, _) = self.tenant.create_paper_rescue(&Options { without_admin: true, ..Default::default() })?;
        self.sync_recovery()?;
        lock_text(SHEET, SHEET_CONTEXT, &Paper { server, sheet }, password.trim())
    }
    /// All of them.
    pub fn remove_recovery_sheets(&self) -> Result<()> {
        self.tenant.remove_paper_rescues()?;
        self.sync_recovery()
    }
    pub fn recovery_protection(&self) -> Result<RecoveryProtection> {
        let p = self.tenant.recovery_protection()?;
        let has_contacts =
            p.recovery_contacts.is_some_and(|c| c.status == Status::Active && c.reachable_contacts >= crate::recovery::THRESHOLD);
        let has_sheet = p.paper_rescue == Some(Status::Active);
        Ok(RecoveryProtection { devices: p.own_devices, has_contacts, has_sheet, is_protected: p.protected })
    }

    /// Makes this device one of somebody who has lost theirs, with what two people gave them or with a sheet. The
    /// password is a new one for this device. None if the server wants to be left alone, or if an administrator
    /// has to add the device first, who needs `waiting_request`: then the same again later.
    pub fn recover(dir: &Path, password: &str, device: &str, help: &[Help], server: Option<&str>) -> Result<Option<Self>> {
        let r = open_help(help)?;
        let server = server.or(r.server_url.as_deref()).context("the address of the server is missing")?.trim_end_matches('/').to_string();
        let at = dir.join(REQUEST);
        if !crate::disk::exists(&at) {
            Self::request_to_join(dir, &r.username, password, device)?;
        }
        let mut w: Waiting = read(&at)?.context("the request is gone")?;
        // Otherwise the device was let in before, and only the rest is missing.
        if w.tenant.is_none() {
            w.user.unlock(password).context("the password is wrong")?;
            let user = w.user.to_public();
            let done = if r.by_admin {
                r.approve(&user.user_encryption_public_key, Some(&server))
            } else {
                r.certify(&user.user_signing_public_key, &user.user_encryption_public_key, Some(device), Some(&server))
            };
            match done {
                Err(e) if e.downcast_ref::<RecoveryError>().is_some_and(|e| e.problem == Problem::DeviceNotOnGrant) => return Ok(None),
                Err(e) if e.is::<crate::transfer::RateLimited>() => {
                    super::slowed(dir, &e);
                    return Ok(None);
                }
                done => done?,
            };
            (w.server, w.tenant) = (Some(server), Some(r.tenant_id));
            crate::disk::replace(&at, &serde_json::to_vec(&w)?)?;
        }
        Self::enter(dir, password, None)
    }
    /// The same for programs in other languages: `help` is JSON.
    pub fn recover_with(dir: &Path, password: &str, device: &str, help: &str, server: Option<&str>) -> Result<Option<Self>> {
        let help: Vec<Help> = serde_json::from_str(help).context("the help is not valid")?;
        Self::recover(dir, password, device, &help, server)
    }
    /// Two contacts have opened the rescue device, and what they had may have been read on the way. So there is
    /// a new one for the same people as soon as the person is back.
    pub(super) fn renew_recovery_contacts(&self) -> Result<()> {
        let me = self.tenant.my_fingerprint();
        let all = self.tenant.own_device_certificates()?;
        let Some(mine) = all.iter().find(|c| crate::crypto::fingerprint(&c.encryption_public_key) == me) else { return Ok(()) };
        let Some(s) = self.tenant.recovery_contacts()? else { return Ok(()) };
        if crate::trust::norm(&s.content.owner.rescue_device.signing_public_key) != crate::trust::norm(&mine.issued_by) {
            return Ok(());
        }
        let names: Vec<&str> = s.content.contacts.iter().map(|c| c.username.as_str()).collect();
        self.set_recovery_contacts(&names)
    }
}

fn open_help(help: &[Help]) -> Result<Recovery> {
    if let [one] = help {
        if one.text.contains(SHEET) {
            let paper: Paper = unlock_text(SHEET, SHEET_CONTEXT, &one.text, one.password.trim())?;
            return paper.sheet.open(paper.server.as_deref());
        }
    }
    let packages = help.iter().map(|h| HelperPackage::unlock(&h.text, &h.password)).collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(Recovery::combine(&packages)?)
}
