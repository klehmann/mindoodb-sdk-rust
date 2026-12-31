//! Who has the administrator's key. At first it is whole on the device that founded the tenant. Once it is shared,
//! each device of the person has a part and no device the key: whoever steals one is no administrator. Two parts
//! open it for a while, from two devices or from the sheet of paper. See `crate::admin_parts`.
use super::{read, Account, App, ACCOUNT};
use crate::admin_parts::{self, Answer, Asked, Request, Shared};
use crate::crypto::fingerprint;
use crate::error::NoServer;
use crate::lock::Mutex;
use crate::people::Device;
use crate::trust::norm;
use crate::user::PrivateUserId;
use crate::{clock, Identity};
use anyhow::{bail, ensure, Context, Result};
use serde::Serialize;
use std::sync::Arc;

/// So long it stays open.
const OPEN_MS: i64 = 5 * 60_000;

/// Not every server tells what is new, and another device may bring the answer.
#[cfg(not(target_family = "wasm"))]
const ANSWER_CHECK: std::time::Duration = std::time::Duration::from_secs(10);

pub(super) enum AdminState {
    /// Nobody, or a device with a part.
    Closed,
    Whole(Arc<Identity>),
    Open {
        who: Arc<Identity>,
        until: i64,
        secret: String,
    },
    Asked(Arc<Asked>),
    Refused,
}
impl AdminState {
    pub fn of(account: &Account, password: &str) -> Result<Mutex<Self>> {
        let who = account.admin.as_ref().map(|a| a.unlock(password)).transpose()?;
        Ok(Mutex::new(who.map_or(Self::Closed, |w| Self::Whole(Arc::new(w)))))
    }
    /// So that the key does not stay in memory.
    pub fn close_if_over(&mut self) {
        if matches!(self, Self::Open { until, .. } if clock::now() >= *until) {
            *self = Self::Closed;
        }
    }
    pub fn open(&self) -> Option<Arc<Identity>> {
        match self {
            Self::Whole(who) => Some(who.clone()),
            Self::Open { who, until, .. } if clock::now() < *until => Some(who.clone()),
            _ => None,
        }
    }
}

/// What this device can do as administrator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum AdminAccess {
    /// The person is no administrator.
    None,
    /// Everything: only this device has the key.
    Whole,
    /// Another device of the person, or the sheet, has to open the key.
    Locked,
    /// Another device was asked and has not answered yet.
    Asked,
    /// The person said no there.
    Refused,
    /// Everything, for a few minutes.
    Open,
}
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminKey {
    pub access: AdminAccess,
    /// If it is open.
    pub until: Option<i64>,
    /// The labels of the devices with a part.
    pub devices: Vec<String>,
    /// It is the key of whoever founded the tenant, which can make others administrators, and not one of this device alone.
    pub is_founder: bool,
}
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminKeySheet {
    /// To print, best as a QR code: nobody can show it again.
    pub code: String,
    /// The labels of the devices with a part.
    pub devices: Vec<String>,
}

impl App {
    fn shared_admin(&self) -> Result<Option<Shared>> {
        let root = norm(self.tenant.root_admin());
        Ok(self.tenant.shared_admins()?.into_iter().find(|s| norm(&s.admin.user_signing_key_pair.public_key) == root))
    }
    /// Whether the person at this device is administrator, also while the key is locked.
    pub fn is_admin(&self) -> bool {
        // Whoever has it open need not look for it.
        self.admin().is_some() || !self.is_guest && self.shared_admin().is_ok_and(|s| s.is_some())
    }
    pub(super) fn need_admin(&self) -> Result<Arc<Identity>> {
        match self.admin() {
            Some(who) => Ok(who),
            None if self.is_admin() => bail!("the administrator's key is locked: ask another device of yours for it, or use the sheet"),
            None => bail!("only an administrator can do this"),
        }
    }
    pub(super) fn has_whole_admin_key(&self) -> bool {
        matches!(&*self.admin.lock().unwrap(), AdminState::Whole(who) if self.is_founder(who))
    }
    pub fn admin_key(&self) -> Result<AdminKey> {
        self.take_admin_answer()?;
        let shared = self.shared_admin()?;
        let own = self.admin();
        let (access, until) = match &*self.admin.lock().unwrap() {
            AdminState::Whole(_) if own.is_some() => (AdminAccess::Whole, None),
            AdminState::Open { until, .. } if clock::now() < *until => (AdminAccess::Open, Some(*until)),
            _ if shared.is_none() => (AdminAccess::None, None),
            AdminState::Asked(_) => (AdminAccess::Asked, None),
            AdminState::Refused => (AdminAccess::Refused, None),
            _ => (AdminAccess::Locked, None),
        };
        let is_founder = shared.is_some() || own.is_some_and(|who| self.is_founder(&who));
        Ok(AdminKey { access, until, is_founder, devices: shared.map(|s| self.part_labels(&s)).transpose()?.unwrap_or_default() })
    }
    fn part_labels(&self, shared: &Shared) -> Result<Vec<String>> {
        let mut out: Vec<String> = self.tenant.admin_part_holders(shared)?.into_iter().map(|h| h.label).collect();
        out.sort();
        Ok(out)
    }
    /// Splits the key among all devices of the person that have been let in, and makes a sheet with which one of
    /// them, or a new one, can open it too. From then on no device has it alone. Doing it again gives new
    /// parts and a new sheet, which is right after a device was lost: remove that one first. The key stays the same.
    ///
    /// `devices`: the `id`s from `members` of those that shall have a part. None: all. It fails if some were added
    /// by a device that has been removed since, since a thief may have added them: the person has to say which.
    pub fn share_admin_key(&self, devices: Option<&[String]>) -> Result<AdminKeySheet> {
        let chosen = devices;
        ensure!(!self.is_guest, "the app keeps the keys of this tenant");
        let who = self.need_founder()?;
        ensure!(self.server().is_some(), NoServer::SET);
        self.sync(&[])?;
        let rescue: Vec<String> = self.tenant.rescue_signing_keys()?.into_iter().map(|(_, k)| norm(&k)).collect();
        let mut devices = self.tenant.devices_with_user_key()?;
        devices.retain(|d| !rescue.contains(&norm(&d.signing_public_key)));
        let me = self.tenant.my_fingerprint();
        ensure!(devices.iter().any(|d| fingerprint(&d.encryption_public_key) == me), "this device has not been approved yet");
        match chosen {
            Some(ids) => {
                let is_there = |id: &String| devices.iter().any(|d| super::admin::device_id(&d.signing_public_key) == *id);
                ensure!(ids.iter().all(is_there), "one of the devices is none of yours, or has no key yet");
                devices.retain(|d| {
                    fingerprint(&d.encryption_public_key) == me || ids.contains(&super::admin::device_id(&d.signing_public_key))
                });
            }
            None => self.need_no_choice(&devices)?,
        }
        ensure!(devices.len() > 1, "a second device is needed: add it with `add_own_device` first");
        let secret = admin_parts::new_secret();
        let admin = PrivateUserId::of(&who, &secret)?;
        let shared = self.tenant.share_admin(&admin, &secret, &devices)?;
        let sheet = AdminKeySheet { code: admin_parts::sheet(&admin.username, &secret)?, devices: self.part_labels(&shared)? };
        ensure!(self.sync(&[])?.refused == 0, "the server did not take the parts of the key");
        // Not sooner: now the others can have their parts.
        self.forget_whole_admin_key()?;
        self.open_admin(who, secret);
        Ok(sheet)
    }
    /// Whether no device that was removed has added one of these, or one that added one of them.
    fn need_no_choice(&self, devices: &[Device]) -> Result<()> {
        let added_by = self.added_by()?;
        let me = self.members()?.into_iter().find(|m| m.is_me).context("this person is not in the tenant")?;
        let this = super::admin::device_id(&self.tenant.who.signing_public_pem);
        let is_removed = |id: &String| me.devices.iter().find(|d| d.id == *id).is_none_or(|d| d.is_removed);
        let doubtful = |d: &&Device| {
            let mut at = super::admin::device_id(&d.signing_public_key);
            // Each step leads to another device, unless somebody made a circle.
            for _ in 0..=added_by.len() {
                // The person has this one in hand. A sheet may have added it that is gone by now.
                if at == this {
                    return false;
                }
                let Some(by) = added_by.get(&at).filter(|by| **by != at) else { return false };
                if is_removed(by) {
                    return true;
                }
                at.clone_from(by);
            }
            true
        };
        let names: Vec<&str> = devices.iter().filter(doubtful).map(|d| d.label.as_deref().unwrap_or("a device without a name")).collect();
        ensure!(
            names.is_empty(),
            "added by a device that has been removed: {}. Say which devices shall have a part, and remove those you do not know",
            names.join(", ")
        );
        Ok(())
    }
    fn forget_whole_admin_key(&self) -> Result<()> {
        let mut account = self.account.lock().unwrap();
        self.check_password_is_ours(&account)?;
        let at = self.dir.join(ACCOUNT);
        let there: Account = read(&at)?.context("the account is gone")?;
        let next = Account { admin: None, ..there };
        crate::disk::replace_durably(&at, &serde_json::to_vec(&next)?)?;
        *account = next;
        Ok(())
    }
    fn open_admin(&self, who: Arc<Identity>, secret: String) {
        *self.admin.lock().unwrap() = AdminState::Open { who, until: clock::now() + OPEN_MS, secret };
    }
    /// A new device that this one has just added gets a part, if the key is open.
    pub(super) fn share_with_new_device(&self, r: &crate::join::JoinRequest) -> Result<()> {
        let secret = match &*self.admin.lock().unwrap() {
            AdminState::Open { until, secret, .. } if clock::now() < *until => secret.clone(),
            _ => return Ok(()),
        };
        let Some(shared) = self.shared_admin()? else { return Ok(()) };
        let is_it = |d: &Device| norm(&d.signing_public_key) == norm(&r.signing_public_key);
        let device = self.tenant.devices_with_user_key()?.into_iter().find(is_it).context("the new device has no key yet")?;
        self.tenant.give_admin_part(&shared, &secret, &device)
    }
    fn sync_if_possible(&self) -> Result<()> {
        if self.server().is_some() {
            ensure!(self.sync(&[])?.refused == 0, "the server did not take it");
        }
        Ok(())
    }
    /// Asks the other devices of the person to open the key here. `reason` is what they show. After each `sync`
    /// `admin_key` tells whether one has answered.
    pub fn ask_for_admin_key(&self, reason: &str) -> Result<()> {
        if self.admin().is_some() {
            return Ok(());
        }
        let shared = self.shared_admin()?.context("only an administrator can do this")?;
        ensure!(self.tenant.my_admin_part(&shared)?.is_some(), "this device has no part of the administrator's key: use the sheet");
        let asked = Arc::new(self.tenant.ask_for_admin_part(&shared, reason)?);
        let before = std::mem::replace(&mut *self.admin.lock().unwrap(), AdminState::Asked(asked));
        if let AdminState::Asked(old) = before {
            self.tenant.forget_admin_request(&old)?;
        }
        self.sync_if_possible()
    }
    /// The same for somebody who waits with `fetch_admin_answer`: the request may reach the others later, or directly.
    pub fn ask_for_admin_key_soon(&self, reason: &str) -> Result<()> {
        self.ask_for_admin_key(reason).or_else(|e| if self.is_asking() { Ok(()) } else { Err(e) })
    }
    fn is_asking(&self) -> bool {
        matches!(&*self.admin.lock().unwrap(), AdminState::Asked(_))
    }
    /// `admin_key` after a look at the server, as long as nobody has answered. Without a connection it stays as it was.
    pub fn fetch_admin_answer(&self) -> Result<AdminKey> {
        self.take_admin_answer()?;
        if self.is_asking() {
            // What is not there yet may come with the next look.
            _ = self.sync_if_possible();
        }
        self.admin_key()
    }
    /// Asks and waits, for at most so long. Then `access` is still `Asked`, and an answer can come later.
    #[cfg(not(target_family = "wasm"))]
    pub fn ask_for_admin_key_and_wait(&self, reason: &str, time: std::time::Duration) -> Result<AdminKey> {
        use std::{sync::mpsc, time::Instant};
        // Longer than any request is good for, and what an `Instant` can take.
        let end = Instant::now() + time.min(std::time::Duration::from_secs(24 * 3600));
        self.ask_for_admin_key_soon(reason)?;
        let (tell, news) = mpsc::channel();
        // Without a server the answer comes directly from the other device.
        let _following = self.follow_server(move || _ = tell.send(())).ok();
        loop {
            let key = self.fetch_admin_answer()?;
            let left = end.saturating_duration_since(Instant::now());
            if key.access != AdminAccess::Asked || left.is_zero() {
                return Ok(key);
            }
            if news.recv_timeout(left.min(ANSWER_CHECK)) == Err(mpsc::RecvTimeoutError::Disconnected) {
                std::thread::sleep(left.min(ANSWER_CHECK));
            }
            while news.try_recv().is_ok() {}
        }
    }
    pub(super) fn take_admin_answer(&self) -> Result<()> {
        let asked = match &*self.admin.lock().unwrap() {
            AdminState::Asked(asked) => asked.clone(),
            _ => return Ok(()),
        };
        let next = match self.tenant.admin_answer(&asked) {
            Ok(None) => return Ok(()),
            Ok(Some(Answer::Part(part))) => match self.with_part(part) {
                Ok(open) => open,
                // Not from a device that means well.
                Err(_) => AdminState::Closed,
            },
            Ok(Some(Answer::Refused)) => AdminState::Refused,
            Err(_) => AdminState::Closed,
        };
        {
            let mut now = self.admin.lock().unwrap();
            if !matches!(&*now, AdminState::Asked(a) if Arc::ptr_eq(a, &asked)) {
                return Ok(());
            }
            *now = next;
        }
        self.tenant.forget_admin_request(&asked)
    }
    fn with_part(&self, part: admin_parts::Part) -> Result<AdminState> {
        let shared = self.shared_admin()?.context("the key was shared anew")?;
        let mine = self.tenant.my_admin_part(&shared)?.context("this device has no part of the administrator's key")?;
        let secret = admin_parts::combine(&[mine, part])?;
        let who = Arc::new(shared.admin.unlock(&secret).ok().context("the parts do not open the key")?);
        Ok(AdminState::Open { who, until: clock::now() + OPEN_MS, secret })
    }
    /// The same with the code of the sheet, also on a device without a part.
    pub fn open_admin_key(&self, code: &str) -> Result<()> {
        let (_, secret) = admin_parts::read_sheet(code)?;
        let shared = self.shared_admin()?.context("only an administrator can do this")?;
        let who = shared.admin.unlock(&secret).ok().context("this sheet is not valid any more")?;
        self.open_admin(Arc::new(who), secret);
        Ok(())
    }
    /// Before the time is over. Does nothing if the key is not shared.
    pub fn lock_admin_key(&self) {
        let mut now = self.admin.lock().unwrap();
        if matches!(*now, AdminState::Open { .. }) {
            *now = AdminState::Closed;
        }
    }
    /// What other devices of the person ask this one, after `sync`.
    pub fn admin_key_requests(&self) -> Result<Vec<Request>> {
        self.tenant.admin_part_requests()
    }
    /// Only after the person has agreed at this device: whoever has the other one is administrator then.
    pub fn answer_admin_key_request(&self, id: &str, allow: bool) -> Result<()> {
        self.tenant.answer_admin_request(id, allow)?;
        self.sync_if_possible()
    }
}
