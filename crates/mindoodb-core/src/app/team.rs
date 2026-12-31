//! Others in the tenant: putting it on a server, inviting people and letting them in, and
//! hearing of their changes.
use super::App;
use crate::error::NoServer;
use crate::invitations::{LinkKind, NewInvitation, NewRow};
use crate::join::Approval;
use crate::join_inbox::{verification_code, Admit, Decision, Match, Received};
#[cfg(not(target_family = "wasm"))]
use crate::live::{Listen, News, Subscription};
use crate::server_admin::ServerAdmin;
use crate::sync::HttpClient;
use crate::trust::DIRECTORY_DB;
use crate::user::PrivateUserId;
use crate::{names, Identity};
use anyhow::{bail, ensure, Context, Result};
use std::sync::Arc;

/// Somebody who asks to join.
#[derive(Clone, Debug, PartialEq)]
pub struct JoinRequest {
    pub id: String,
    pub name: String,
    pub device: String,
    /// To compare with what their device shows. Not needed if `is_proven`.
    pub code: String,
    /// It came through the link of this very person.
    pub is_proven: bool,
    /// From somebody with the name of the person at this device: see `App::add_own_device`.
    pub is_own_name: bool,
    /// Why it cannot be accepted. Empty if it can.
    pub problems: Vec<String>,
}

impl App {
    fn as_admin(&self) -> Result<(Arc<Identity>, String)> {
        Ok((self.need_admin()?, self.server().ok_or(NoServer::SET)?))
    }
    /// Puts the tenant on a server, which `sync` uses from now on. `user` is the identity file of
    /// somebody who may create tenants there, with its password. None if anybody may.
    pub fn publish(&self, url: &str, user: Option<(&str, &str)>) -> Result<()> {
        let admin = &*self.need_founder()?;
        let user = user
            .map(|(file, password)| serde_json::from_str::<PrivateUserId>(file).context("this is not an identity file")?.unlock(password));
        let user = user.transpose()?;
        let public = self.admin_user().context("only an administrator can do this")?.to_public();
        self.tenant.publish_to_server(&ServerAdmin::new(url, user.as_ref().unwrap_or(admin)), &public, Some(admin))?;
        self.set_server(Some(url))?;
        self.sync(&[]).map(|_| ())
    }
    /// A link with which people can ask to join, for some days. `label` is a note for administrators.
    /// With the name of a `person` it is only for them, and there is no code to compare: whoever has the
    /// link is taken for them.
    pub fn invite(&self, label: Option<&str>, days: u32, person: Option<&str>) -> Result<String> {
        let (admin, server) = self.as_admin()?;
        let admin = &*admin;
        let until = crate::now_ms() + i64::from(days.max(1)) * 86_400_000;
        let person = person.map(super::full_name).transpose()?;
        let rows: Vec<_> = person.iter().map(|p| NewRow { username: Some(p), ..Default::default() }).collect();
        let kind = if person.is_some() { LinkKind::Personal } else { LinkKind::Open };
        let new = NewInvitation { label, rows: &rows, expires_at: Some(until), ..NewInvitation::new(kind, &server) };
        let invitation = self.tenant.create_invitation(admin, &new)?;
        self.sync(&[])?;
        let row = invitation.rows.as_ref().and_then(|r| r.first());
        ensure!(row.is_some() || person.is_none(), "the invitation has no person");
        Ok(invitation.link(self.tenant.id(), row, self.tenant.label()?.as_deref())?.fragment())
    }
    fn received(&self) -> Result<Vec<Received>> {
        let (admin, server) = self.as_admin()?;
        let admin = &*admin;
        self.tenant.sync_join_requests(&server, admin)?;
        self.tenant.join_requests(admin, false)
    }
    /// What another device showed, see `App::request_to_join`. Its `id` is the text itself.
    pub fn read_request(&self, text: &str) -> Result<JoinRequest> {
        let r = crate::join::JoinRequest::from_uri(text)?;
        let name = r.username.clone().unwrap_or_default();
        Ok(JoinRequest {
            is_own_name: names::equal(&name, &self.tenant.my_name()?),
            code: verification_code(&r),
            device: r.label.unwrap_or_default(),
            problems: if name.is_empty() { vec!["the request has no name".into()] } else { vec![] },
            is_proven: false,
            id: text.trim().into(),
            name,
        })
    }
    /// Who waits to be let in.
    pub fn join_requests(&self) -> Result<Vec<JoinRequest>> {
        let me = self.tenant.my_name()?;
        let one = |r: Received| JoinRequest {
            is_own_name: r.username.as_deref().is_some_and(|n| names::equal(n, &me)),
            name: r.username.unwrap_or_default(),
            device: r.request.and_then(|r| r.label).unwrap_or_default(),
            code: r.code.unwrap_or_default(),
            is_proven: r.matches == Match::Proven,
            problems: r.problems.iter().map(|p| p.to_string()).collect(),
            id: r.doc_id,
        };
        Ok(self.received()?.into_iter().map(one).collect())
    }
    /// Lets somebody in, or refuses. Also a request from `read_request`: then the device enters with
    /// the address of the server.
    pub fn decide_join_request(&self, id: &str, accept: bool) -> Result<()> {
        if crate::uri::is_uri(id) {
            let (admin, server) = self.as_admin()?;
            let admin = &*admin;
            if !accept {
                return Ok(());
            }
            let request = crate::join::JoinRequest::from_uri(id)?;
            // Another administrator may have changed something.
            self.sync(&[])?;
            let how = Approval { server_url: Some(&server), allow_self_grant: true, ..Default::default() };
            self.tenant.approve_join(admin, &request, &how)?;
            return self.sync(&[]).map(|_| ());
        }
        let request = self.received()?.into_iter().find(|r| r.doc_id == id).context("this request is not waiting any more")?;
        let (admin, server) = self.as_admin()?;
        let admin = &*admin;
        if accept {
            let admit = Admit { server_url: Some(&server), allow_self_grant: true, ..Default::default() };
            let done = self.tenant.admit_join_requests(admin, &[request], &admit)?;
            if let Some(e) = done.into_iter().find_map(|a| a.error) {
                bail!("not let in: {e}");
            }
        } else {
            self.tenant.decide_join_request(admin, id, Decision::Rejected)?;
        }
        self.sync(&[])?;
        self.tenant.sync_join_requests(&server, admin)
    }
    /// Calls `f` when there is something new on the server, and when the connection is back, from
    /// a thread of its own. Then it is time for `sync`. Ends with the subscription.
    #[cfg(not(target_family = "wasm"))]
    pub fn follow_server(&self, mut f: impl FnMut() + Send + 'static) -> Result<Subscription> {
        let server = self.server().ok_or(NoServer::SET)?;
        let client = HttpClient::connect(&server, self.tenant.id(), DIRECTORY_DB, &self.tenant.who);
        Ok(client.subscribe(&Listen::default(), move |n| {
            if matches!(n, News::Connected | News::Change(_)) {
                f();
            }
        }))
    }
    /// Where the server tells what is new, and the token to ask with, which is good for a while. For a
    /// program that listens in its own way. `refused` is a token the server did not take. None if it
    /// cannot tell.
    pub fn news_address(&self, refused: Option<&str>) -> Result<Option<(String, String)>> {
        let server = self.server().ok_or(NoServer::SET)?;
        HttpClient::connect(&server, self.tenant.id(), DIRECTORY_DB, &self.tenant.who).news_address(refused)
    }
}
