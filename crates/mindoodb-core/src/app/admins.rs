//! Other people who may administer the tenant, each device with a key of its own. Only the key of whoever founded the
//! tenant can appoint them. See `crate::admins`; for the founder's key itself see `admin_key`.
use super::admin::device_id;
use super::admin_key::AdminState;
use super::{App, ACCOUNT};
use crate::admins::{AdminApproval, AdminRequest as Request, Status};
use crate::join_inbox::verification_code;
use crate::login::same_key;
use crate::trust::HEAD;
use crate::user::PrivateUserId;
use crate::{clock, Identity};
use anyhow::{ensure, Context, Result};
use serde::Serialize;
use std::sync::Arc;

/// Somebody who was made an administrator, at one device. The key of the founder is not among them.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Admin {
    pub id: String,
    pub name: String,
    /// What the device is called.
    pub label: String,
    pub status: AdminStatus,
    /// From when on, in milliseconds since 1970.
    pub from: i64,
    pub until: Option<i64>,
    pub is_this: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AdminStatus {
    /// The time has not come.
    Scheduled,
    Active,
    /// Active, and the end is set.
    Ending,
    Ended,
}
/// Who asks to become an administrator, see `App::request_to_be_admin`.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminRequest {
    pub name: String,
    pub label: String,
    /// For comparing with the one at the other device.
    pub code: String,
}

impl App {
    pub(super) fn is_founder(&self, who: &Identity) -> bool {
        same_key(&who.signing_public_pem, self.tenant.root_admin())
    }
    pub(super) fn need_founder(&self) -> Result<Arc<Identity>> {
        let who = self.need_admin()?;
        ensure!(self.is_founder(&who), "only whoever founded the tenant can do this");
        Ok(who)
    }
    /// Makes this device a key to administer the tenant with. The answer is for whoever founded it, see `add_admin`. It
    /// counts after a `sync` there and then here. Asking again gives the same key. `label` is what people call the device.
    pub fn request_to_be_admin(&self, label: &str, password: &str) -> Result<String> {
        ensure!(!self.is_guest, "the app keeps the keys of this tenant");
        ensure!(!self.is_admin(), "this person is an administrator already");
        let mut account = self.account.lock().unwrap();
        self.check_password_is_ours(&account)?;
        let is_right = account.user.unlock(password).is_ok();
        ensure!(is_right, crate::error::WrongPassword("the password is wrong"));
        if account.admin.is_none() {
            let made = PrivateUserId::create(&account.user.username, password)?;
            let who = made.unlock(password)?;
            let next = super::Account { admin: Some(made), ..account.clone() };
            crate::disk::replace_durably(&self.dir.join(ACCOUNT), &serde_json::to_vec(&next)?)?;
            *account = next;
            *self.admin.lock().unwrap() = AdminState::Whole(Arc::new(who));
        }
        let admin = account.admin.as_ref().context("there is no key")?;
        Request::new(admin, Some(self.tenant.id()), None, Some(label)).to_uri()
    }
    fn admin_request(&self, text: &str) -> Result<Request> {
        let r = Request::from_uri(text)?;
        ensure!(r.tenant_id.as_deref() == Some(self.tenant.id()), "this request is for another tenant");
        Ok(r)
    }
    /// What `request_to_be_admin` gave at another device, before `add_admin`.
    pub fn read_admin_request(&self, text: &str) -> Result<AdminRequest> {
        let r = self.admin_request(text)?;
        let same = crate::join::JoinRequest {
            v: 1,
            username: r.name.clone(),
            signing_public_key: r.signing_public_key,
            encryption_public_key: r.encryption_public_key,
            label: r.label.clone(),
            user_public_key: None,
            device_self_grant_public_key: None,
            requested_doc_key_ids: None,
        };
        Ok(AdminRequest { code: verification_code(&same), name: r.name.unwrap_or_default(), label: r.label.unwrap_or_default() })
    }
    /// They may do all that the founder can, but not make others administrators or decide which servers are trusted.
    /// `from`: not before that time.
    pub fn add_admin(&self, request: &str, from: Option<i64>) -> Result<()> {
        let root = self.need_founder()?;
        self.tenant.approve_admin(&root, &self.admin_request(request)?, &AdminApproval { from, ..Default::default() }).map(|_| ())
    }
    /// Also those whose time is over.
    pub fn admins(&self) -> Result<Vec<Admin>> {
        let mine = self.admin_user().map(|u| u.user_signing_key_pair.public_key);
        let one = |k: crate::admins::AdminKey| Admin {
            id: device_id(&k.signing_public_key),
            name: k.name.unwrap_or_default(),
            label: k.label.unwrap_or_default(),
            status: match k.status {
                Status::Scheduled => AdminStatus::Scheduled,
                Status::Active => AdminStatus::Active,
                Status::Ending => AdminStatus::Ending,
                Status::Ended => AdminStatus::Ended,
            },
            from: k.window.from,
            until: k.window.until,
            is_this: mine.as_ref().is_some_and(|m| same_key(m, &k.signing_public_key)),
        };
        Ok(self.tenant.admin_keys_at(HEAD)?.into_iter().map(one).collect())
    }
    fn key_of_admin(&self, id: &str) -> Result<String> {
        let mut all = self.tenant.admin_keys_at(HEAD)?.into_iter().map(|k| k.signing_public_key);
        all.find(|k| device_id(k) == id).context("there is no such administrator")
    }
    /// From `at` on, or at once, what they do as administrator does not count any more. What they did stays.
    pub fn end_admin(&self, id: &str, at: Option<i64>) -> Result<()> {
        self.tenant.end_admin_key(&*self.need_founder()?, &self.key_of_admin(id)?, at.unwrap_or_else(clock::now))
    }
    /// Takes the end back, also one that has passed: then they are administrator again from now on.
    pub fn resume_admin(&self, id: &str) -> Result<()> {
        self.tenant.resume_admin_key(&*self.need_founder()?, &self.key_of_admin(id)?)
    }
}
