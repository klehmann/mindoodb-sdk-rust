//! What a native app needs, in one place: a tenant whose keys and data are in one directory
//! of this device, with documents and queries as JSON. Everything waits until it is done, so
//! an app calls it from a thread of its own.
mod admin;
mod admin_key;
mod admins;
mod clients;
mod database;
mod direct;
mod directory;
mod documents;
mod draft;
mod edit;
mod files;
mod guests;
mod host;
mod live;
mod local;
mod named_keys;
mod others;
mod person;
mod recovery;
mod show;
mod team;
mod upkeep;
mod walk;
pub use crate::guest::GuestRefused;
pub use admin::{Access, AccessRule, Group, Member, MemberDevice, Operation};
pub use admins::{Admin, AdminRequest, AdminStatus};
pub use clients::{Audience, GroupMail, PublishedApp, Service, SyncSetup, SyncedDatabase, TeamMailbox};
pub use direct::Device;
pub use files::FileReader;
#[cfg(not(target_family = "wasm"))]
pub use files::FileWriter;
pub use guests::{GuestAccess, GuestContent, GuestFile, GuestLink, GuestLinkInfo, GuestLinkKind, GuestLinkUse, NewGuestLink, NewLink};
pub use host::{Part, With};
pub use local::{LocalDatabase, OnlyHere, Wiped};
pub use named_keys::NamedKey;
pub use team::JoinRequest;
pub use upkeep::{Purge, TrustedServer};
pub use walk::Walk;

use crate::crypto::Identity;
use crate::db::NewDoc;
use crate::error::{NoServer, WrongPassword};
use crate::invitations::InvitationLink;
use crate::join::{discover, JoinResponse, NewTenant};
use crate::join_inbox::{verification_code, Admit, Admitted};
use crate::keys::{KeyBag, WrappingKey};
use crate::lock::Mutex;
use crate::person::State;
use crate::query::Query;
use crate::rights::{JOIN_REQUESTS_DB, USER_DIRECTORY_DB};
use crate::rpc::{connects_later, line_to, Line, Locator, Question};
use crate::store::{Location, Storage};
use crate::sync::HttpClient;
use crate::tenant::Kind;
use crate::transfer::{AccessDenied, Known, Options, Outcome, Peer, Phase, Progress, RateLimited, Rejected};
use crate::trust::{DIRECTORY_DB, HEAD};
use crate::user::PrivateUserId;
use crate::watch::Watch;
use crate::{ids, names, Tenant};
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{Map, Value};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use admin_key::AdminState;
pub use admin_key::{AdminAccess, AdminKey, AdminKeySheet};
pub use live::LiveMessage;
pub use recovery::{Help, RecoveryContacts, RecoveryProtection};

const ACCOUNT: &str = "account.json";
const KEYS: &str = "keys.bag";
/// The keys for a new password, until the account has it too.
const NEXT_KEYS: &str = "keys.next";
/// Until when servers want to be left alone by those that wait here to be let in.
static SLOWED: Mutex<BTreeMap<PathBuf, i64>> = Mutex::new(BTreeMap::new());
/// The server at which the device in `dir` asks wants to be left alone for a while.
fn slowed(dir: &Path, e: &anyhow::Error) {
    let wait = e.downcast_ref::<RateLimited>().and_then(|r| r.wait).map_or(60, |w| w.as_secs().max(1));
    let until = crate::now_ms().saturating_add(i64::try_from(wait).unwrap_or(i64::MAX).saturating_mul(1000));
    SLOWED.lock().unwrap().insert(dir.into(), until);
}
const REQUEST: &str = "request.json";
const STORAGE: &str = "storage.json";

/// The private keys in it are encrypted with the password.
#[derive(Clone, Serialize, Deserialize)]
struct Account {
    tenant: String,
    admin_key: String,
    user: PrivateUserId,
    /// Only on the device that founded the tenant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    admin: Option<PrivateUserId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    server: Option<String>,
}
/// Until an administrator lets this device in.
#[derive(Serialize, Deserialize)]
struct Waiting {
    user: PrivateUserId,
    /// Not known if the request goes another way than through a link.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tenant: Option<String>,
    code: String,
    /// See `App::request_to_join`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    request: Option<String>,
}
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Synced {
    pub received: usize,
    pub sent: usize,
    /// The server did not take them.
    pub refused: usize,
    /// By `cancel_sync`. The next one goes on from there.
    pub cancelled: bool,
}
/// How far a `sync` is.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SyncProgress {
    /// Of all databases, from 0 to 1. It never goes back.
    pub fraction: f64,
    pub db: String,
    /// The database's files, not its documents.
    pub files: bool,
    /// To the server.
    pub sending: bool,
    /// Transferred so far by this `sync`.
    pub entries: usize,
    pub bytes: usize,
}
/// A `sync` that can stop and go on, see `App::sync_part`.
pub struct SyncRun {
    to: Other,
    /// The directories first: who may do what.
    dbs: Vec<String>,
    /// Those that somebody named.
    asked: Vec<String>,
    done: Synced,
    bytes: usize,
    /// Of all databases, `STEPS` each, and how much of this one.
    step: usize,
    part: f64,
    /// It ends there.
    until: usize,
    closed: Option<anyhow::Error>,
    /// Of this step, if it stopped in between.
    known: Option<Known>,
    /// Only for one that `start_sync_of` made.
    refusals: Option<Arc<Mutex<Vec<Rejected>>>>,
}
impl SyncRun {
    fn is_over(&self) -> bool {
        self.step >= self.until
    }
    /// What this program has to ask before the next part, if it does that itself.
    pub fn question(&self) -> Option<Question> {
        self.to.later()?.question()
    }
    pub fn answer(&self, a: std::result::Result<Vec<u8>, String>) {
        if let Some(line) = self.to.later() {
            line.later().inspect(|l| l.answer(a));
        }
    }
    /// What the other side did not take, also after the last part. Only for one that `start_sync_of` made.
    pub fn refusals(&self) -> Option<Arc<Mutex<Vec<Rejected>>>> {
        self.refusals.clone()
    }
    /// The next part is the last one, and does nothing any more.
    pub fn cancel(&mut self) {
        self.done.cancelled = true;
    }
}
/// With whom.
enum Other {
    /// As somebody else than the person here, if there is one.
    Server(String, Option<Box<Identity>>),
    Device(Arc<Line>),
}
impl Other {
    /// If somebody else has to bring the answers, see `rpc::Later`.
    fn later(&self) -> Option<Arc<Line>> {
        let line = match self {
            Self::Server(url, _) if connects_later() && Locator::is_one(url) => line_to(url).ok(),
            Self::Server(..) => None,
            Self::Device(line) => Some(line.clone()),
        };
        line.filter(|l| l.later().is_some())
    }
}
/// Documents and files, each in both directions.
const STEPS: usize = 4;
/// Another device of the person at this one.
#[derive(Clone, Debug, PartialEq)]
pub struct OwnDevice {
    pub id: String,
    pub label: String,
    /// What `App::device_code` says there.
    pub code: String,
}
pub struct App {
    tenant: Arc<Tenant>,
    dir: PathBuf,
    account: Mutex<Account>,
    admin: Mutex<AdminState>,
    /// The app keeps the keys, see `App::open_with`. Nothing of the account is in a file.
    is_guest: bool,
    /// `KeyBag::cursor` of what is in the file.
    saved: Mutex<u64>,
    syncing: Mutex<()>,
    stop: AtomicBool,
    /// Another device brought something for the directories during a `sync`.
    unsettled: AtomicBool,
    /// The directory whose orders to erase something were done.
    erased: AtomicU64,
    /// See `live_stream`.
    stream: OnceLock<String>,
    direct: Mutex<Option<Arc<direct::Direct>>>,
    known: Mutex<direct::Known>,
}

impl App {
    /// Whether there is a tenant in this directory.
    pub fn is_in(dir: &Path) -> bool {
        crate::disk::exists(&dir.join(ACCOUNT))
    }
    /// How the entries will be kept in this directory, before there is a tenant in it. The keys
    /// and what is derived from documents are encrypted in any case.
    pub fn set_storage(dir: &Path, storage: Storage) -> Result<()> {
        if Self::storage(dir)? == storage {
            return Ok(());
        }
        ensure!(!Self::is_in(dir), "the tenant in {} is kept in another way already", dir.display());
        crate::disk::replace(&dir.join(STORAGE), &serde_json::to_vec(&storage)?)
    }
    pub fn storage(dir: &Path) -> Result<Storage> {
        Ok(read(&dir.join(STORAGE))?.unwrap_or_default())
    }
    fn location(dir: &Path) -> Result<Location> {
        Ok(Location { dir: Some(dir.join("data")), storage: Self::storage(dir)? })
    }
    /// Founds a tenant. This device is its administrator, and nothing leaves it. The label is what
    /// people read, only members can; `name` is the person's, such as `Anna Smith/Acme`.
    pub fn create(dir: &Path, label: &str, name: &str, password: &str) -> Result<Self> {
        ensure!(!Self::is_in(dir), "there is a tenant in {} already", dir.display());
        ensure!(!label.trim().is_empty(), "a tenant needs a label that people can read");
        let name = full_name(name)?;
        let mut user = PrivateUserId::create(&name, password)?;
        // Before the tenant: with it goes the right to add devices.
        user.ensure_user_key(password)?;
        Self::found(dir, label, user, password)
    }
    fn found(dir: &Path, label: &str, user: PrivateUserId, password: &str) -> Result<Self> {
        let admin = PrivateUserId::create(&format!("cn=admin/o={}", names::parse(&user.username).o), password)?;
        let t = Tenant::create(NewTenant {
            id: &ids::object_id(),
            label: Some(label),
            admin: &admin,
            admin_password: password,
            user: &user,
            password,
            keys: user.new_key_bag(password)?,
            at: Self::location(dir)?,
            admin_adds_devices: false,
            accept_old_entries: false,
        })?;
        Self::keep(t, dir, password, Some(admin), None)
    }
    pub fn open(dir: &Path, password: &str) -> Result<Self> {
        let account: Account = read(&dir.join(ACCOUNT))?.with_context(|| format!("there is no tenant in {}", dir.display()))?;
        let user = &account.user;
        let wrapping = WrappingKey::derive(&user.user_encryption_key_pair.private_key, password)?;
        let keys = Self::load_keys(dir, &wrapping).map_err(|e| match user.unlock(password) {
            // The same as for the keys of the person, which this password does not open either.
            Err(why) if why.root_cause().is::<WrongPassword>() => WrongPassword::HERE.into(),
            _ => e,
        })?;
        let tenant = Tenant::open(&account.tenant, &account.admin_key, user, password, keys, Self::location(dir)?)?;
        let admin = AdminState::of(&account, password)?;
        let saved = Mutex::new(tenant.keys().cursor());
        Ok(Self {
            tenant: others::opened(tenant),
            dir: dir.into(),
            account: Mutex::new(account),
            admin,
            is_guest: false,
            saved,
            syncing: Mutex::default(),
            stop: AtomicBool::default(),
            unsettled: AtomicBool::default(),
            erased: AtomicU64::new(u64::MAX),
            stream: OnceLock::new(),
            direct: Mutex::default(),
            known: Mutex::default(),
        })
    }
    fn new_user(dir: &Path, name: &str, password: &str) -> Result<PrivateUserId> {
        ensure!(!Self::is_in(dir), "there is a tenant in {} already", dir.display());
        let mut user = PrivateUserId::create(&full_name(name)?, password)?;
        user.ensure_user_key(password)?;
        Ok(user)
    }
    /// Asks to be let into a tenant, by an invitation link or its part behind the `#`. The
    /// code is for comparing with the administrator. Then `enter` until it works.
    pub fn ask_to_join(dir: &Path, link: &str, name: &str, password: &str, device: &str) -> Result<String> {
        let link = InvitationLink::parse(link).ok_or_else(|| anyhow!("this is not an invitation link"))?;
        let user = Self::new_user(dir, name, password)?;
        let sent = link.send(&user.unlock(password)?, &user.join_request(Some(device)), None)?;
        let waiting = Waiting { user, server: Some(link.server_url), tenant: Some(link.tenant_id), code: sent.code.clone(), request: None };
        crate::disk::replace(&dir.join(REQUEST), &serde_json::to_vec(&waiting)?)?;
        Ok(sent.code)
    }
    /// The same without a link: returns a text without secrets, `mdb://join-request/…`, that somebody
    /// takes to a device which can let this one in, as a QR code or in a message. That is another
    /// device of the same person, see `add_own_device`, or an administrator's.
    pub fn request_to_join(dir: &Path, name: &str, password: &str, device: &str) -> Result<String> {
        ensure!(!device.trim().is_empty(), "the device needs a name");
        let user = Self::new_user(dir, name, password)?;
        let request = user.join_request(Some(device));
        let (code, text) = (verification_code(&request), request.to_uri()?);
        let waiting = Waiting { user, server: None, tenant: None, code, request: Some(text.clone()) };
        crate::disk::replace(&dir.join(REQUEST), &serde_json::to_vec(&waiting)?)?;
        Ok(text)
    }
    /// The code of a request that is still waiting.
    pub fn waiting(dir: &Path) -> Result<Option<String>> {
        Ok(read::<Waiting>(&dir.join(REQUEST))?.map(|w| w.code))
    }
    /// What `request_to_join` returned, as long as it is waiting.
    pub fn waiting_request(dir: &Path) -> Result<Option<String>> {
        Ok(read::<Waiting>(&dir.join(REQUEST))?.and_then(|w| w.request))
    }
    /// So many seconds the server wants to be left alone, because this device, or others with the same address
    /// on the internet, asked it too often. Until then `enter` returns None whether somebody let it in or not.
    pub fn seconds_to_wait(dir: &Path) -> Option<u32> {
        let left = SLOWED.lock().unwrap().get(dir)? - crate::now_ms();
        u32::try_from((left + 999) / 1000).ok().filter(|s| *s > 0)
    }
    /// None as long as nobody let this device in. Every 15 seconds is enough: servers limit it. `at` is needed once after `request_to_join`: the
    /// address of the server, or the answer of an administrator, `mdb://join-response/…`.
    pub fn enter(dir: &Path, password: &str, at: Option<&str>) -> Result<Option<Self>> {
        if Self::is_in(dir) {
            return Self::open(dir, password).map(Some);
        }
        let mut w: Waiting = read(&dir.join(REQUEST))?.context("this device did not ask to join a tenant")?;
        if let Some(at) = at.map(str::trim).filter(|a| !a.is_empty()) {
            if at.starts_with("http://") || at.starts_with("https://") {
                w.server = Some(at.trim_end_matches('/').into());
            } else {
                let answer = JoinResponse::from_uri(at)?;
                (w.server, w.tenant) = (Some(answer.server_url.context("the answer does not name a server")?), Some(answer.tenant_id));
            }
        }
        let server = w.server.clone().ok_or(NoServer::NAMED)?;
        // Servers answer an address only a few times in a minute.
        let mut found = match discover(&server, &w.user.unlock(password)?) {
            Err(e) if e.is::<RateLimited>() => {
                slowed(dir, &e);
                vec![]
            }
            found => {
                SLOWED.lock().unwrap().remove(dir);
                found?
            }
        };
        found.retain(|d| w.tenant.as_ref().is_none_or(|t| d.tenant_id.eq_ignore_ascii_case(t)));
        // Its keys are new, so more than one tenant means that somebody let it in more than once.
        ensure!(found.len() < 2, "this device was let into {} tenants: a directory has room for one", found.len());
        let Some(found) = found.pop() else {
            // The address was right.
            if at.is_some() {
                crate::disk::replace(&dir.join(REQUEST), &serde_json::to_vec(&w)?)?;
            }
            return Ok(None);
        };
        let keys = w.user.new_key_bag(password)?;
        let (t, _) = Tenant::enter(&server, &found, &w.user, password, keys, Self::location(dir)?)?;
        let app = Self::keep(t, dir, password, None, Some(server))?;
        crate::disk::delete(&dir.join(REQUEST))?;
        // The person is back in any case, and can name them again.
        let _ = app.renew_recovery_contacts();
        Ok(Some(app))
    }
    /// The account last: with it the tenant exists.
    fn keep(tenant: Tenant, dir: &Path, password: &str, admin: Option<PrivateUserId>, server: Option<String>) -> Result<Self> {
        let (id, admin_key) = (tenant.id().to_string(), tenant.root_admin().to_string());
        let account = Account { tenant: id, admin_key, user: tenant.private_user(password)?, admin, server };
        let admin = AdminState::of(&account, password)?;
        let json = serde_json::to_vec(&account)?;
        let app = Self {
            tenant: others::opened(tenant),
            dir: dir.into(),
            account: Mutex::new(account),
            admin,
            is_guest: false,
            saved: Mutex::new(u64::MAX),
            syncing: Mutex::default(),
            stop: AtomicBool::default(),
            unsettled: AtomicBool::default(),
            erased: AtomicU64::new(u64::MAX),
            stream: OnceLock::new(),
            direct: Mutex::default(),
            known: Mutex::default(),
        };
        app.save_keys()?;
        crate::disk::replace_durably(&dir.join(ACCOUNT), &json)?;
        Ok(app)
    }
    /// `change_password` may have been interrupted: the keys belong to the password of the account.
    fn load_keys(dir: &Path, wrapping: &WrappingKey) -> Result<KeyBag> {
        let (at, next) = (dir.join(KEYS), dir.join(NEXT_KEYS));
        let load = |bytes: &[u8]| KeyBag::load(wrapping.clone(), bytes);
        let found = load(&crate::disk::read(&at)?.context("the keys are gone")?);
        let Some(bytes) = crate::disk::read(&next)? else { return found };
        let keys = match found {
            Ok(keys) => keys,
            // Of both, or it is the wrong password: then both stay.
            Err(e) => {
                let keys = load(&bytes).map_err(|_| e)?;
                crate::disk::replace_durably(&at, &bytes)?;
                keys
            }
        };
        crate::disk::delete(&next)?;
        Ok(keys)
    }
    /// The private keys and the bag of keys are encrypted with the new password. Nothing else
    /// depends on it: databases have keys that come from the private ones. Only for this device.
    /// If it is interrupted, either the old or the new password is right.
    pub fn change_password(&self, old: &str, new: &str) -> Result<()> {
        ensure!(!new.is_empty(), "the new password is empty");
        let (mut account, mut saved) = (self.account.lock().unwrap(), self.saved.lock().unwrap());
        self.check_password_is_ours(&account)?;
        let change = |user: &PrivateUserId| user.change_password(old, new).context("the old password is wrong");
        let next = Account { user: change(&account.user)?, admin: account.admin.as_ref().map(change).transpose()?, ..account.clone() };
        let wrapping = WrappingKey::derive(&next.user.user_encryption_key_pair.private_key, new)?;
        let mut keys = self.tenant.keys();
        let mut other = keys.clone();
        other.set_wrapping(wrapping.clone());
        let bytes = other.save()?;
        crate::disk::replace_durably(&self.dir.join(NEXT_KEYS), &bytes)?;
        crate::disk::replace_durably(&self.dir.join(ACCOUNT), &serde_json::to_vec(&next)?)?;
        // Now the new one is right.
        *account = next;
        keys.set_wrapping(wrapping);
        *saved = u64::MAX;
        // If this fails, `open` or the next `save_keys` does it.
        if crate::disk::replace_durably(&self.dir.join(KEYS), &bytes).is_ok() {
            *saved = keys.cursor();
            let _ = crate::disk::delete(&self.dir.join(NEXT_KEYS));
        }
        Ok(())
    }
    /// The tenant may be open twice. Files with the old password among those with the new one could
    /// not be opened any more.
    fn check_password_is_ours(&self, account: &Account) -> Result<()> {
        ensure!(!self.is_guest, "the app keeps the keys of this tenant");
        let there: Option<Account> = read(&self.dir.join(ACCOUNT))?;
        let salt = |a: &Account| a.user.user_encryption_key_pair.private_key.salt.clone();
        ensure!(there.is_none_or(|t| salt(&t) == salt(account)), "the password was changed elsewhere: open the tenant again");
        Ok(())
    }
    fn save_keys(&self) -> Result<()> {
        let account = self.account.lock().unwrap();
        ensure!(!self.tenant.is_gone(), crate::tenant::GONE);
        if self.is_guest {
            return Ok(());
        }
        let mut saved = self.saved.lock().unwrap();
        let (now, bytes) = {
            let keys = self.tenant.keys();
            (keys.cursor(), keys.save()?)
        };
        if now != *saved {
            self.check_password_is_ours(&account)?;
            crate::disk::replace_durably(&self.dir.join(KEYS), &bytes)?;
            *saved = now;
        }
        Ok(())
    }
    pub fn tenant(&self) -> &Tenant {
        &self.tenant
    }
    /// What people call the tenant. Empty if nobody named it.
    pub fn label(&self) -> Result<String> {
        Ok(self.tenant.label()?.unwrap_or_default())
    }
    /// For what only an administrator may do. None on devices that joined, and where the key is locked, see
    /// `App::admin_key`.
    pub fn admin(&self) -> Option<Arc<Identity>> {
        let who = {
            let mut state = self.admin.lock().unwrap();
            state.close_if_over();
            state.open()?
        };
        // A key of one's own counts as long as the founder says so.
        let counts = || self.tenant.directory().is_ok_and(|d| d.is_admin_at(&who.signing_public_pem, HEAD));
        (self.is_founder(&who) || counts()).then_some(who)
    }
    /// The same with encrypted keys, as it is in the directory.
    pub fn admin_user(&self) -> Option<PrivateUserId> {
        self.account.lock().unwrap().admin.clone()
    }
    pub fn server(&self) -> Option<String> {
        self.account.lock().unwrap().server.clone()
    }
    /// The server that `sync` works with.
    pub fn set_server(&self, url: Option<&str>) -> Result<()> {
        let mut account = self.account.lock().unwrap();
        self.check_password_is_ours(&account)?;
        account.server = url.map(Into::into);
        crate::disk::replace_durably(&self.dir.join(ACCOUNT), &serde_json::to_vec(&*account)?)
    }

    // ---- documents

    /// Returns the id of the new document.
    pub fn create_doc(&self, db: &str, fields: &str) -> Result<String> {
        Ok(self.db(db)?.create_doc(NewDoc { values: object(fields)?, ..Default::default() })?.id)
    }
    /// None if there is no such document.
    pub fn doc(&self, db: &str, id: &str) -> Result<Option<String>> {
        Ok(self.db(db)?.find(id)?.map(|d| d.to_json()).transpose()?.map(|v| v.to_string()))
    }
    /// Sets these fields and leaves the others alone. `null` takes a field away.
    pub fn update_doc(&self, db: &str, id: &str, fields: &str) -> Result<()> {
        let (fields, db) = (object(fields)?, self.db(db)?);
        let mut doc = db.get(id)?;
        db.edit(&mut doc, |d| {
            fields.into_iter().try_for_each(|(name, value)| match value {
                Value::Null => d.remove(name.as_str()),
                value => d.set(name.as_str(), value),
            })
        })
    }
    pub fn delete_doc(&self, db: &str, id: &str) -> Result<()> {
        self.db(db)?.delete(id)
    }
    /// In the format of the TypeScript variant's `queryDocuments`.
    pub fn query(&self, db: &str, query: &str) -> Result<String> {
        let query =
            Query::from_json(&serde_json::from_str(query).context("the query is no JSON")?, &|name| self.db(&draft::beside(db, name)))?;
        Ok(serde_json::to_string(&self.db(db)?.query(&query)?)?)
    }
    /// For browsers, see `summary/elsewhere.rs`: documents a query needs, to be read by other workers.
    pub fn ahead(&self, db: &str, after: Option<i64>) -> Result<Option<crate::summary::Ahead>> {
        self.db(db)?.summary()?.ahead(after)
    }
    pub fn take_in(&self, db: &str, ahead: crate::summary::Ahead, answer: &[u8]) -> Result<()> {
        self.db(db)?.summary()?.take_in(ahead, answer)
    }
    /// The documents that changed after a place, each once and as it is now, to keep something
    /// else up to date: `{ "docs": [{ "docId", "deleted", "at", "fields" }], "next", "more" }`.
    /// `next` is the place to go on from, now if there is `more`, otherwise some day. It is only
    /// good for the database of this device. Without fields a document is deleted or its key is
    /// not here.
    pub fn changes_since(&self, db: &str, after: Option<&str>, limit: usize) -> Result<String> {
        let after = after.map(str::parse).transpose().context("this is no place among the changes")?.unwrap_or(0);
        let db = self.db(db)?;
        let (docs, next, more) = db.changes_part(after, limit)?;
        let one = |c: crate::feed::Change| {
            let mut out = serde_json::json!({ "docId": c.doc_id, "deleted": c.deleted, "at": c.last_modified });
            if !c.deleted && c.readable {
                if let Some(doc) = db.find(&c.doc_id)? {
                    out["fields"] = doc.to_json()?;
                }
            }
            Ok(out)
        };
        let docs = docs.into_iter().map(one).collect::<Result<Vec<Value>>>()?;
        Ok(serde_json::json!({ "docs": docs, "next": next.to_string(), "more": more }).to_string())
    }
    /// Calls `f` after every change, on the thread that writes. It must not use the
    /// database, only arrange that another thread does. Ends with the `Watch`.
    pub fn watch(&self, db: &str, f: impl Fn() + Send + Sync + 'static) -> Result<Watch> {
        self.db(db)?;
        self.watch_all([db.into()].into(), f)
    }
    /// The same for what a query shows, also from other databases. What is wrong with the query
    /// is for `query` to say.
    pub fn watch_query(&self, db: &str, query: &str, f: impl Fn() + Send + Sync + 'static) -> Result<Watch> {
        let dbs = RefCell::new(BTreeSet::from([db.to_string()]));
        let found = Query::from_json(&serde_json::from_str(query).unwrap_or_default(), &|name| {
            let name = draft::beside(db, name);
            let found = self.db(&name);
            dbs.borrow_mut().insert(name);
            found
        });
        drop(found);
        self.watch_all(dbs.into_inner(), f)
    }
    /// The same for a view with this design.
    pub fn watch_view(&self, db: &str, design: &str, f: impl Fn() + Send + Sync + 'static) -> Result<Watch> {
        let (others, here) = show::databases(self.tenant.id(), db, design).into_iter().partition::<Vec<_>, _>(|(t, _)| t.is_some());
        let watch = self.watch_all(here.into_iter().map(|(_, db)| db).collect(), f)?;
        for (tenant, db) in others {
            if let Some(db) = others::find(&tenant.unwrap_or_default()).ok().as_ref().and_then(|t| t.open_db(&db).ok()) {
                watch.add(&db);
            }
        }
        Ok(watch)
    }
    fn watch_all(&self, dbs: BTreeSet<String>, f: impl Fn() + Send + Sync + 'static) -> Result<Watch> {
        let watch = Watch::with_waker(f);
        // One that cannot be opened may be there later.
        dbs.iter().filter_map(|db| self.db(db).ok()).for_each(|db| watch.add(&db));
        // A draft also shows what comes into the live ones.
        dbs.iter().filter_map(|db| self.db(&draft::live(db)?).ok()).for_each(|db| watch.add(&db));
        Ok(watch)
    }

    // ---- others

    /// Brings these databases and those that are here to the state of the server, and what
    /// is new here to the server.
    pub fn sync(&self, dbs: &[&str]) -> Result<Synced> {
        self.sync_with(dbs, &|_| ())
    }
    /// The same and tells how far it is, after each batch and from the thread that has it.
    pub fn sync_with(&self, dbs: &[&str], tell: &(dyn Fn(SyncProgress) + Sync)) -> Result<Synced> {
        self.run_sync(self.to_server()?, dbs, tell)
    }
    fn run_sync(&self, to: Other, dbs: &[&str], tell: &(dyn Fn(SyncProgress) + Sync)) -> Result<Synced> {
        let mut run = self.start(to, dbs)?;
        self.go_on(&mut run, tell, &|| false)?;
        self.result(run)
    }
    /// For a program that has nothing but this thread and other work for it: a `sync` to be done in
    /// parts, by `sync_part`.
    pub fn start_sync(&self, dbs: &[&str]) -> Result<SyncRun> {
        self.start(self.to_server()?, dbs)
    }
    fn to_server(&self) -> Result<Other> {
        Ok(Other::Server(self.server().ok_or(NoServer::SET)?, None))
    }
    /// Goes on until `pause` says so after a batch. The result comes once at the end, also if it was
    /// cancelled in between.
    pub fn sync_part(
        &self,
        mut run: SyncRun,
        tell: &(dyn Fn(SyncProgress) + Sync),
        pause: &(dyn Fn() -> bool + Sync),
    ) -> Result<std::result::Result<Synced, SyncRun>> {
        #[cfg(target_family = "wasm")]
        let _parts = crate::transport::InParts::new();
        // Everything until the next pause may happen again, so there is one after each batch.
        let line = run.to.later();
        let later = line.as_ref().and_then(|l| l.later());
        let done = self.go_on(&mut run, tell, &|| later.is_some() || pause());
        if later.is_some_and(|l| l.is_open()) {
            return Ok(Err(run));
        }
        later.inspect(|l| l.forget());
        done?;
        if run.is_over() || run.done.cancelled {
            return self.result(run).map(Ok);
        }
        Ok(Err(run))
    }
    fn start(&self, to: Other, asked: &[&str]) -> Result<SyncRun> {
        let asked: Vec<String> = asked.iter().map(|d| d.to_string()).collect();
        let first = [DIRECTORY_DB, USER_DIRECTORY_DB];
        let mut rest = self.tenant.db_ids()?;
        rest.extend(asked.iter().cloned());
        rest.retain(|db| !first.contains(&db.as_str()) && db != JOIN_REQUESTS_DB);
        let dbs: Vec<String> = first.map(String::from).into_iter().chain(rest).collect();
        let until = dbs.len() * STEPS;
        Ok(SyncRun {
            to,
            dbs,
            asked,
            done: Synced::default(),
            bytes: 0,
            step: 0,
            part: 0.,
            until,
            closed: None,
            known: None,
            refusals: None,
        })
    }
    fn go_on(&self, run: &mut SyncRun, tell: &(dyn Fn(SyncProgress) + Sync), pause: &(dyn Fn() -> bool + Sync)) -> Result<()> {
        let _one = self.syncing.lock().unwrap();
        self.wipe_if_requested()?;
        self.stop.store(false, Ordering::Relaxed);
        while !run.is_over() && !run.done.cancelled {
            let (i, id) = (run.step / STEPS, run.dbs[run.step / STEPS].clone());
            if self.stays_deleted(&id, run)? {
                (run.step, run.part) = ((i + 1) * STEPS, 0.);
                continue;
            }
            match self.sync_db(&id, run, tell, pause) {
                // One that is closed to this person does not keep the others from syncing.
                Err(e) if i > 1 && e.is::<AccessDenied>() => {
                    (run.step, run.part) = ((i + 1) * STEPS, 0.);
                    run.closed = run.closed.take().or(run.asked.contains(&id).then_some(e));
                }
                done => done?,
            }
            if run.step < (i + 1) * STEPS {
                break;
            }
            if i == 0 {
                self.wipe_if_requested()?;
            }
            if i == 1 {
                self.unsettled.store(true, Ordering::Relaxed);
                self.settle_if_needed()?;
            }
        }
        self.settle_if_needed()
    }
    fn result(&self, run: SyncRun) -> Result<Synced> {
        run.closed.map_or(Ok(run.done), Err)
    }
    /// After something new came for the directories: takes over keys and gives out the own ones.
    fn settle_if_needed(&self) -> Result<()> {
        if self.unsettled.swap(false, Ordering::Relaxed) {
            self.tenant.note_user_directory_fetched();
            self.tenant.reconcile_user_keys(false)?;
            self.tenant.reconcile_keys()?;
            self.save_keys()?;
            self.take_admin_answer()?;
            self.erase_purged()?;
        }
        Ok(())
    }
    /// Ends the `sync` that is running after the batches that are on their way.
    pub fn cancel_sync(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }
    /// Its steps that are not done yet. Not all of them are after it was stopped.
    fn sync_db(&self, id: &str, run: &mut SyncRun, tell: &(dyn Fn(SyncProgress) + Sync), pause: &(dyn Fn() -> bool + Sync)) -> Result<()> {
        let db = self.db(id)?;
        let is_directory = id == DIRECTORY_DB || id == USER_DIRECTORY_DB;
        // Whoever was made an administrator learns here that it is over. The server would not let the key in any more.
        let as_member = id == DIRECTORY_DB && self.admin().is_some_and(|a| !self.is_founder(&a));
        let (docs, files): (Box<dyn Peer>, Box<dyn Peer>) = match &run.to {
            Other::Server(url, who) => {
                let docs = match (who, &self.admin(), id) {
                    (Some(who), ..) => HttpClient::connect(url, self.tenant.id(), id, who),
                    (_, Some(admin), DIRECTORY_DB) if !as_member => HttpClient::connect_as_admin(url, self.tenant.id(), id, admin),
                    _ => HttpClient::connect(url, self.tenant.id(), id, &self.tenant.who),
                };
                (Box::new(docs.clone()), Box::new(docs.of(Kind::Attachments)))
            }
            Other::Device(line) => {
                let at = |kind| crate::rpc::PeerStore::on(line, self.tenant.id(), id, kind);
                let docs = at(Kind::Docs);
                if run.step.is_multiple_of(STEPS) && run.known.is_none() && run.refusals.is_none() {
                    match docs.head() {
                        // It does not have this one.
                        Err(e) if !is_directory && e.is::<crate::rpc::Refused>() => {
                            run.step = (run.step / STEPS + 1) * STEPS;
                            return Ok(());
                        }
                        head => head?,
                    };
                }
                (Box::new(docs), Box::new(at(Kind::Attachments)))
            }
        };
        let is_device = matches!(run.to, Other::Device(_));
        for (is_file, sending) in [(false, false), (false, true), (true, false), (true, true)].into_iter().skip(run.step % STEPS) {
            // Usually only administrators have something for the directory of a server. A device sees for itself.
            let may_have = id != DIRECTORY_DB || is_device || run.asked.iter().any(|db| db == id) || self.is_admin();
            let is_needed = if is_file { !is_directory } else { !sending || may_have };
            if is_needed {
                let (step, steps) = (run.step as f64, (run.dbs.len() * STEPS) as f64);
                let (entries, bytes) = (run.done.received + run.done.sent, run.bytes);
                let (furthest, paused, known) = (Mutex::new(run.part), AtomicBool::default(), Mutex::new(run.known.take()));
                let progress = |p: &Progress| {
                    let part = p.total.filter(|t| *t > 0).map_or(0., |t| (p.scanned as f64 / t as f64).min(1.));
                    let part = if p.phase == Phase::Complete { 1. } else { part };
                    let mut furthest = furthest.lock().unwrap();
                    *furthest = furthest.max(part);
                    tell(SyncProgress {
                        fraction: (step + *furthest) / steps,
                        db: id.into(),
                        files: is_file,
                        sending,
                        entries: entries + p.transferred,
                        bytes: bytes + p.bytes,
                    });
                    // Not before something is done that the next part need not do again: finding out what
                    // the other side has may already take longer than one part should.
                    let is_further = p.transferred > 0 || p.page > 1;
                    #[cfg(target_family = "wasm")]
                    let waits = crate::transport::ends_part();
                    #[cfg(not(target_family = "wasm"))]
                    let waits = false;
                    if p.phase != Phase::Complete && !self.stop.load(Ordering::Relaxed) && (waits || is_further && pause()) {
                        paused.store(true, Ordering::Relaxed);
                        self.stop.store(true, Ordering::Relaxed);
                    }
                };
                // Such a one has one question at a time.
                let parallel = if run.to.later().is_some() { 1 } else { Options::default().parallel };
                let o =
                    Options { progress: Some(&progress), cancel: Some(&self.stop), known: Some(&known), parallel, ..Default::default() };
                let as_admin = match &run.to {
                    Other::Server(url, None) if as_member && sending && !is_file => self.admin().map(|a| (url, a)),
                    _ => None,
                };
                let as_admin = as_admin.map(|(url, a)| HttpClient::connect_as_admin(url, self.tenant.id(), id, &a));
                let peer = match &as_admin {
                    Some(admin) => admin as &dyn Peer,
                    None => &**if is_file { &files } else { &docs },
                };
                let done = if sending { db.push_to(peer, &o) } else { db.pull(peer, &o, is_device) };
                let done: Outcome = done.inspect_err(|_| run.known = known.lock().unwrap().take())?;
                let count = if sending { &mut run.done.sent } else { &mut run.done.received };
                *count += done.transferred;
                run.bytes += done.payload_bytes;
                run.done.refused += if sending { done.rejected.len() } else { 0 };
                if let Some(all) = &run.refusals {
                    all.lock().unwrap().extend(done.rejected);
                }
                if done.cancelled || self.stop.load(Ordering::Relaxed) {
                    let is_done = !done.cancelled;
                    (run.step, run.part) = if is_done { (run.step + 1, 0.) } else { (run.step, *furthest.lock().unwrap()) };
                    run.known = known.into_inner().unwrap().filter(|_| !is_done);
                    run.done.cancelled = !paused.load(Ordering::Relaxed) && !(is_done && run.is_over());
                    return Ok(());
                }
            }
            (run.step, run.part) = (run.step + 1, 0.);
            if let Some(line) = run.to.later() {
                line.later().inspect(|l| l.forget());
            }
            if run.is_over() {
                break;
            }
        }
        Ok(())
    }
    /// Lets everyone in who asked with an invitation link of this tenant. An app should show
    /// the requests and their codes to the administrator first, see `Tenant::join_requests`.
    pub fn admit_everyone(&self) -> Result<Vec<String>> {
        let admin = &*self.need_admin()?;
        let server = self.server().ok_or(NoServer::SET)?;
        self.tenant.sync_join_requests(&server, admin)?;
        let waiting = self.tenant.join_requests(admin, false)?;
        if waiting.is_empty() {
            return Ok(vec![]);
        }
        let admit = Admit { server_url: Some(&server), allow_self_grant: true, ..Default::default() };
        let done = self.tenant.admit_join_requests(admin, &waiting, &admit)?;
        self.sync(&[])?;
        self.tenant.sync_join_requests(&server, admin)?;
        let name = |a: Admitted| match a.error {
            Some(e) => Err(anyhow!("{} was not let in: {e}", a.username.unwrap_or(a.doc_id))),
            None => Ok(a.username.unwrap_or(a.doc_id)),
        };
        done.into_iter().map(name).collect()
    }
    /// Whether this device has the keys of its person. A second device does not when it was let
    /// in: the first one has to approve it, so that an administrator alone cannot add one.
    pub fn is_approved(&self) -> Result<bool> {
        Ok(self.tenant.enrollment()?.state == State::Approved)
    }
    /// For comparing before this device is approved on another one.
    pub fn device_code(&self) -> String {
        code(&self.tenant.my_fingerprint())
    }
    /// Devices of the same person that are not approved yet, after `sync`.
    pub fn waiting_devices(&self) -> Result<Vec<OwnDevice>> {
        if !self.is_approved()? {
            return Ok(vec![]);
        }
        let named =
            |r: crate::person::DeviceRow| OwnDevice { code: code(&r.fingerprint), id: r.fingerprint, label: r.label.unwrap_or_default() };
        Ok(self.tenant.pending_user_key_devices()?.into_iter().map(named).collect())
    }
    /// Whether this device may add others of the same person. Administrators can take that right.
    pub fn can_add_devices(&self) -> Result<bool> {
        Ok(self.tenant.can_certify_devices()? || self.forgotten_right()?.is_some())
    }
    /// Whoever founded a tenant before 0.0.3 does not have it, though nobody took it away.
    fn forgotten_right(&self) -> Result<Option<(Arc<Identity>, String)>> {
        let none = self.tenant.device_self_grant(&self.tenant.my_name()?)?.is_none();
        let Some(admin) = self.admin().filter(|_| none) else { return Ok(None) };
        Ok(self.tenant.device_self_grant_key()?.map(|key| (admin, key)))
    }
    /// Adds another device of the person at this one, without an administrator, and gives it the
    /// person's keys. `request` is what `request_to_join` returned there. Whoever has that device can
    /// read all that this person can: compare the code first, or take the request from its screen.
    pub fn add_own_device(&self, request: &str) -> Result<()> {
        let r = crate::join::JoinRequest::from_uri(request)?;
        let me = self.tenant.my_name()?;
        if let Some(name) = r.username.as_deref().filter(|n| !names::equal(n, &me)) {
            bail!("this device is for {}, not for {}", names::abbreviate(name), names::abbreviate(&me));
        }
        // What the administrator granted, and which devices there are.
        self.sync(&[])?;
        if let Some((admin, key)) = self.forgotten_right()? {
            self.tenant.set_device_self_grant(&admin, &me, Some(&key))?;
        }
        ensure!(self.can_add_devices()?, "this person may not add devices: an administrator has to let the device in");
        self.tenant.certify_device(&r.signing_public_key, &r.encryption_public_key, r.label.as_deref())?;
        self.share_with_new_device(&r)?;
        let done = self.sync(&[])?;
        ensure!(done.refused == 0, "the server did not take the new device");
        Ok(())
    }
    /// Those that were added with `add_own_device`.
    pub fn own_devices(&self) -> Result<Vec<OwnDevice>> {
        let one = |c: crate::certificates::Certificate| OwnDevice {
            code: code(&crate::crypto::fingerprint(&c.encryption_public_key)),
            label: c.label.unwrap_or_default(),
            id: c.doc_id,
        };
        Ok(self.tenant.own_device_certificates()?.into_iter().map(one).collect())
    }
    /// From the next `sync` on it gets nothing any more. What it has it keeps. If it was stolen, an
    /// administrator has to remove it: it can add devices itself.
    pub fn remove_own_device(&self, id: &str) -> Result<()> {
        self.tenant.withdraw_certificate(id).map(|_| ())
    }
    /// The other device learns of it after `sync` on both.
    pub fn decide_device(&self, id: &str, approve: bool) -> Result<()> {
        if approve {
            self.tenant.approve_device(id)
        } else {
            self.tenant.decline_device(id)
        }
    }
    /// When the app goes to the background: the next start is quicker.
    pub fn pause(&self) -> Result<()> {
        self.save_keys()?;
        self.tenant.save_caches()
    }
}

/// Rules for a whole organization or unit go by the name, so it has to say where a person belongs.
fn full_name(name: &str) -> Result<String> {
    let name = names::setup(name).with_context(|| format!("\"{name}\" lacks an organization, as in \"Anna Smith/Acme\""))?;
    names::label(&name)
}
fn code(fingerprint: &str) -> String {
    let digits: Vec<char> = fingerprint.chars().filter(char::is_ascii_hexdigit).take(12).collect();
    digits.chunks(4).map(String::from_iter).collect::<Vec<_>>().join("-")
}
fn object(json: &str) -> Result<Map<String, Value>> {
    serde_json::from_str(json).context("the fields must be a JSON object")
}
fn read<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    let parse = |bytes: Vec<u8>| serde_json::from_slice(&bytes).with_context(|| format!("{} is damaged", path.display()));
    crate::disk::read(path)?.map(parse).transpose()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_founder_without_the_right_to_add_devices() {
        let dir = std::env::temp_dir().join(format!("mdb-founder-{}", ids::object_id()));
        let user = PrivateUserId::create("cn=Anna/o=Team", "pw").unwrap();
        let app = App::found(&dir, "Our team", user, "pw").unwrap();
        assert!(!app.tenant.can_certify_devices().unwrap() && app.can_add_devices().unwrap());
        let (admin, key) = app.forgotten_right().unwrap().unwrap();
        app.tenant.set_device_self_grant(&admin, "cn=Anna/o=Team", Some(&key)).unwrap();
        assert!(app.tenant.can_certify_devices().unwrap() && app.forgotten_right().unwrap().is_none());
        // What an administrator took stays taken.
        app.tenant.set_device_self_grant(&app.admin().unwrap(), "cn=Anna/o=Team", None).unwrap();
        assert!(!app.can_add_devices().unwrap());
        drop(app);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
