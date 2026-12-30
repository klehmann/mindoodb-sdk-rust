//! What administrators decide for the programs of the people: apps, databases to sync, mail addresses and mailboxes of
//! groups, and the services that programs may use. Haven follows it, and so can other programs. No server enforces it.
use super::App;
use crate::audience;
use crate::guests::guest_id;
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Who something is for. `*/Sales/Acme` is no person here: use a group.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct Audience {
    pub people: Vec<String>,
    pub groups: Vec<String>,
    pub except_people: Vec<String>,
    pub except_groups: Vec<String>,
}
/// An app that people get.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PublishedApp {
    pub id: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub comment: Option<String>,
    /// How the program registers it. In Haven, what it exports for an app.
    #[serde(default)]
    pub data: Value,
    #[serde(default)]
    pub audience: Audience,
}
/// Databases that people have on their devices.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SyncSetup {
    pub id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub comment: Option<String>,
    pub databases: Vec<String>,
    /// People cannot change it. Otherwise it is what they start with.
    #[serde(default)]
    pub is_required: bool,
    #[serde(default)]
    pub audience: Audience,
}
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncedDatabase {
    pub database: String,
    pub is_required: bool,
}
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupMail {
    pub group: String,
    pub address: String,
}
/// Its databases are `tmail_<id>` for mail and `tcal_<id>` for appointments, which only the group can read. Others can
/// put something in.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamMailbox {
    pub group: String,
    pub id: String,
}
/// What programs work with outside of the tenant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Service {
    /// Language models: `allowedEndpoints`, `defaultEndpoint`, `denyUse`, `voice`.
    Llm,
    /// Calls: `gatewayUrl`, `mediaUrls`.
    Media,
    /// Websites for events and bookings: `gatewayUrl`, `eventsUrl`, `bookingUrl`.
    Events,
}

impl PublishedApp {
    /// For nobody yet.
    pub fn new(id: &str) -> Self {
        Self {
            id: id.into(),
            version: String::new(),
            title: String::new(),
            comment: None,
            data: Value::Null,
            audience: Audience::default(),
        }
    }
}
impl SyncSetup {
    /// For nobody yet, and without databases.
    pub fn new(id: &str) -> Self {
        Self { id: id.into(), title: String::new(), comment: None, databases: vec![], is_required: false, audience: Audience::default() }
    }
}

impl App {
    fn for_whom(&self, a: &Audience) -> Result<audience::Audience> {
        let known = |all: &[String]| all.iter().map(|n| self.known(n)).collect::<Result<Vec<_>>>();
        let a = audience::Audience {
            users: known(&a.people)?,
            groups: a.groups.clone(),
            not_users: known(&a.except_people)?,
            not_groups: a.except_groups.clone(),
        };
        ensure!(!a.users.is_empty() || !a.groups.is_empty(), "say who it is for");
        Ok(a)
    }
    fn me(&self) -> Result<(String, String)> {
        Ok((self.tenant.my_name()?, self.tenant.who.signing_public_pem.clone()))
    }

    /// All that administrators hand out.
    pub fn apps(&self) -> Result<Vec<PublishedApp>> {
        Ok(self.tenant.apps()?.into_iter().map(shown_app).collect())
    }
    /// Those for the person at this device.
    pub fn my_apps(&self) -> Result<Vec<PublishedApp>> {
        Ok(self.tenant.apps_for(&self.me()?.0)?.have.into_iter().map(shown_app).collect())
    }
    /// Takes the place of one with this id.
    pub fn publish_app(&self, app: &PublishedApp) -> Result<()> {
        let a = app.clone();
        let (audience, prepared_by) = (self.for_whom(&a.audience)?, self.me()?.1);
        let new = audience::App { id: a.id, version: a.version, title: a.title, comment: a.comment, data: a.data, prepared_by, audience };
        self.tenant.publish_app(&*self.need_admin()?, &new)
    }
    pub fn withdraw_app(&self, id: &str) -> Result<()> {
        self.tenant.withdraw_app(&*self.need_admin()?, id)
    }

    pub fn sync_setups(&self) -> Result<Vec<SyncSetup>> {
        let one = |s: audience::SyncSetup| SyncSetup {
            id: s.id,
            title: s.title,
            comment: s.comment,
            databases: s.databases,
            is_required: s.permanent,
            audience: s.audience.into(),
        };
        Ok(self.tenant.sync_setups()?.into_iter().map(one).collect())
    }
    /// What the person at this device shall have. A program gives them to `sync`.
    pub fn my_databases(&self) -> Result<Vec<SyncedDatabase>> {
        let all = self.tenant.sync_setup_for(&self.me()?.0)?;
        Ok(all.into_iter().map(|(database, is_required)| SyncedDatabase { database, is_required }).collect())
    }
    /// Takes the place of one with this id.
    pub fn publish_sync_setup(&self, setup: &SyncSetup) -> Result<()> {
        let s = setup.clone();
        let (audience, prepared_by) = (self.for_whom(&s.audience)?, self.me()?.1);
        let new = audience::SyncSetup {
            id: s.id,
            permanent: s.is_required,
            title: s.title,
            comment: s.comment,
            databases: s.databases,
            prepared_by,
            audience,
        };
        self.tenant.publish_sync_setup(&*self.need_admin()?, &new)
    }
    pub fn withdraw_sync_setup(&self, id: &str) -> Result<()> {
        self.tenant.withdraw_sync_setup(&*self.need_admin()?, id)
    }

    /// Where mail for all members of a group goes.
    pub fn group_mails(&self) -> Result<Vec<GroupMail>> {
        Ok(self.tenant.group_mails()?.into_iter().map(|(group, address)| GroupMail { group, address }).collect())
    }
    /// None takes the address away.
    pub fn set_group_mail(&self, group: &str, address: Option<&str>) -> Result<()> {
        self.tenant.set_group_mail(&*self.need_admin()?, group, address)
    }
    pub fn team_mailboxes(&self) -> Result<Vec<TeamMailbox>> {
        Ok(self.tenant.team_mailboxes()?.into_iter().map(|(group, id)| TeamMailbox { group, id }).collect())
    }
    /// Returns its id. One that is there stays.
    pub fn create_team_mailbox(&self, group: &str) -> Result<String> {
        let admin = self.need_admin()?;
        let name = crate::access::group_name(group);
        if let Some((_, id)) = self.tenant.team_mailboxes()?.into_iter().find(|(g, _)| *g == name) {
            return Ok(id);
        }
        let id = guest_id::<20>();
        self.tenant.set_team_mailbox(&admin, group, Some(&id))?;
        Ok(id)
    }
    /// Nobody can read its databases any more.
    pub fn remove_team_mailbox(&self, group: &str) -> Result<()> {
        self.tenant.set_team_mailbox(&*self.need_admin()?, group, None)
    }

    /// The settings of a service as JSON. None if administrators have not set any.
    pub fn service(&self, service: Service) -> Result<Option<Value>> {
        match service {
            Service::Llm => self.tenant.llm_policy(),
            Service::Media => self.tenant.media_policy(),
            Service::Events => self.tenant.events_policy(),
        }
    }
    pub fn set_service(&self, service: Service, settings: Option<&Value>) -> Result<()> {
        let name = match service {
            Service::Llm => "llm",
            Service::Media => "media",
            Service::Events => "events",
        };
        self.set_tenant_policy(vec![(name, settings.cloned().unwrap_or_default())])
    }
}
fn shown_app(a: audience::App) -> PublishedApp {
    PublishedApp { id: a.id, version: a.version, title: a.title, comment: a.comment, data: a.data, audience: a.audience.into() }
}
impl From<audience::Audience> for Audience {
    fn from(a: audience::Audience) -> Self {
        Self { people: a.users, groups: a.groups, except_people: a.not_users, except_groups: a.not_groups }
    }
}
