use crate::draft::Info;
use crate::{AdminKey, Administration, Database, Draft, Error, Guests, Help, Keys, Provisioning, Recovery, Result};
use mindoodb_core::app::App;
use mindoodb_core::live;
use std::path::Path;
use std::sync::Arc;

#[cfg(feature = "direct")]
pub use mdb_iroh::Reach;
pub use mindoodb_core::app::{Device, JoinRequest, LocalDatabase, OwnDevice, SyncProgress, Synced as SyncResult};
pub use mindoodb_core::store::Storage;

/// The server's news are told as long as this exists.
#[must_use = "nothing is told any more once this is dropped"]
pub struct ServerSubscription(#[allow(dead_code)] live::Subscription);

/// A tenant on this device: the databases that some people share, with the keys of one of them. Everything is in one
/// directory, which only one object may have open at a time: clone this one.
///
/// A server has one for each person whose data it works with. There can be many at the same time.
#[derive(Clone)]
pub struct Tenant(Arc<App>);
impl Tenant {
    // ---- on this device

    /// Whether there is one in this directory.
    pub fn exists(directory: impl AsRef<Path>) -> bool {
        App::is_in(directory.as_ref())
    }
    /// Founds a tenant, of which this device is the administrator. People read its label; its [`id`](Self::id) is made here
    /// and is unique. `name` is the person with their organization, `Anna Smith/Acme` or `cn=Anna Smith/o=Acme`: rules can
    /// then apply to all of Acme. The password protects the keys on this device.
    pub fn create(directory: impl AsRef<Path>, label: &str, name: &str, password: &str) -> Result<Self> {
        Ok(Self(Arc::new(App::create(directory.as_ref(), label, name, password)?)))
    }
    pub fn open(directory: impl AsRef<Path>, password: &str) -> Result<Self> {
        Ok(Self(Arc::new(App::open(directory.as_ref(), password)?)))
    }
    /// How entries are kept, to be said before [`create`](Self::create), [`ask_to_join`](Self::ask_to_join) or
    /// [`request_to_join`](Self::request_to_join). Otherwise it is [`Storage::Encrypted`]. It cannot be changed later.
    pub fn choose_storage(directory: impl AsRef<Path>, storage: Storage) -> Result<()> {
        Ok(App::set_storage(directory.as_ref(), storage)?)
    }
    /// Deletes a tenant from this device without its password, such as when nobody knows it any more. What was not synced
    /// is lost. No object of it may be in use.
    pub fn delete(directory: impl AsRef<Path>) -> Result<()> {
        Ok(App::delete_at(directory.as_ref())?)
    }
    pub fn id(&self) -> &str {
        self.0.tenant().id()
    }
    /// What people call the tenant. Only members can read it.
    pub fn label(&self) -> Result<String> {
        Ok(self.0.label()?)
    }
    pub fn database(&self, name: &str) -> Database {
        Database::new(self.0.clone(), name.into())
    }
    /// Only on this device, and nobody else learns of it. The data stays as it is: the password protects the keys to it. If
    /// the program is ended meanwhile, either the old or the new one is right.
    pub fn change_password(&self, old: &str, new: &str) -> Result<()> {
        Ok(self.0.change_password(old, new)?)
    }
    /// When an app goes to the background: the next start is quicker.
    pub fn pause(&self) -> Result<()> {
        Ok(self.0.pause()?)
    }
    /// The databases that this device has something of, each with how many changes are not on the server yet. There may be
    /// more on the server.
    pub fn databases(&self) -> Result<Vec<LocalDatabase>> {
        Ok(self.0.databases()?)
    }
    /// Deletes a database from this device, with its files and what drafts changed in it. It stays on the server and with
    /// others, and comes back when `sync` gets its name. Fails if there are changes that are not on the server, see
    /// [`Error::is_only_here`], unless `unsent_too`: they are lost then.
    pub fn delete_database(&self, name: &str, unsent_too: bool) -> Result<()> {
        Ok(self.0.delete_database(name, unsent_too)?)
    }
    /// Deletes all of the tenant from this device, also the keys. The server and others keep what they have, but this device
    /// has to join again. Fails if there are changes that are not on the server, or if this device founded the tenant and
    /// so has the only keys of its administrator, unless `anyway`. Then nothing can be done with this object.
    pub fn delete_from_device(&self, anyway: bool) -> Result<()> {
        Ok(self.0.delete_tenant(anyway)?)
    }

    // ---- getting in

    /// Asks to be let into a tenant. Returns a code to compare with the administrator. Then [`enter`](Self::enter) until it
    /// returns something. `name` as in [`create`](Self::create); `device` is what people call this one.
    pub fn ask_to_join(directory: impl AsRef<Path>, link: &str, name: &str, password: &str, device: &str) -> Result<String> {
        Ok(App::ask_to_join(directory.as_ref(), link, name, password, device)?)
    }
    /// The same without a link. Returns a text without secrets for a device that can let this one in: one of the same person
    /// ([`add_own_device`](Self::add_own_device) there), or an administrator's ([`read_request`](Self::read_request)
    /// there). Then [`enter`](Self::enter) with the address of the server.
    pub fn request_to_join(directory: impl AsRef<Path>, name: &str, password: &str, device: &str) -> Result<String> {
        Ok(App::request_to_join(directory.as_ref(), name, password, device)?)
    }
    /// What [`request_to_join`](Self::request_to_join) returned, as long as it is waiting.
    pub fn waiting_request(directory: impl AsRef<Path>) -> Result<Option<String>> {
        Ok(App::waiting_request(directory.as_ref())?)
    }
    /// The code of a request that is still waiting.
    pub fn waiting_code(directory: impl AsRef<Path>) -> Result<Option<String>> {
        Ok(App::waiting(directory.as_ref())?)
    }
    /// So many seconds the server wants to be left alone, if this device, or others with the same address on the internet,
    /// asked it too often. Until then [`enter`](Self::enter) returns None whether somebody let it in or not.
    pub fn seconds_to_wait(directory: impl AsRef<Path>) -> Option<u32> {
        App::seconds_to_wait(directory.as_ref())
    }
    /// None as long as nobody let this device in. Asking every 15 seconds is enough, servers limit it. After
    /// [`request_to_join`](Self::request_to_join) it needs the address of the server once, or what an administrator with
    /// another program answered, `mdb://join-response/…`.
    pub fn enter(directory: impl AsRef<Path>, password: &str, server: Option<&str>) -> Result<Option<Self>> {
        Ok(App::enter(directory.as_ref(), password, server)?.map(|a| Self(Arc::new(a))))
    }
    /// Makes this device one of somebody who has lost all of theirs, with the [`help`](Recovery::help) of two contacts, or
    /// with one sheet and its password. `password` is a new one for this device. None if the server wants to be left alone:
    /// then go on with [`enter`](Self::enter). Contacts are renewed: what the two gave is worthless afterwards.
    pub fn recover(directory: impl AsRef<Path>, password: &str, device: &str, help: &[Help], server: Option<&str>) -> Result<Option<Self>> {
        Ok(App::recover(directory.as_ref(), password, device, help, server)?.map(|a| Self(Arc::new(a))))
    }

    // ---- the server

    pub fn server(&self) -> Option<String> {
        self.0.server()
    }
    /// Also while the key is locked, see [`admin_key`](Self::admin_key).
    pub fn is_admin(&self) -> bool {
        self.0.is_admin()
    }
    /// Puts the tenant on a server. `user` is the identity file of somebody who may create tenants there, as text, with its
    /// password.
    pub fn publish(&self, url: &str, user: Option<(&str, &str)>) -> Result<()> {
        Ok(self.0.publish(url, user)?)
    }
    /// With the server: the databases that are here, and these.
    pub fn sync(&self, databases: &[&str]) -> Result<SyncResult> {
        Ok(self.0.sync(databases)?)
    }
    /// Tells after each batch how far it is.
    pub fn sync_with_progress(&self, databases: &[&str], progress: impl Fn(SyncProgress) + Sync) -> Result<SyncResult> {
        Ok(self.0.sync_with(databases, &progress)?)
    }
    /// Ends the `sync` that is running on another thread, after the batches that are on their way. The next one goes on
    /// from there.
    pub fn cancel_sync(&self) {
        self.0.cancel_sync();
    }
    /// Calls `f` on a thread of its own when something is new on the server, and when the connection is back: time for
    /// [`sync`](Self::sync), which `f` may do itself.
    pub fn on_server_change(&self, f: impl FnMut() + Send + 'static) -> Result<ServerSubscription> {
        Ok(ServerSubscription(self.0.follow_server(f)?))
    }

    // ---- drafts

    /// See [`Draft`].
    pub fn create_draft(&self, label: Option<&str>) -> Result<Draft> {
        let id = self.0.create_draft(label)?;
        self.drafts()?.into_iter().find(|d| d.id() == id).ok_or_else(|| Error::new("the draft is gone"))
    }
    /// The oldest first. They are still there after the program ended.
    pub fn drafts(&self) -> Result<Vec<Draft>> {
        let all: Vec<Info> = serde_json::from_str(&self.0.drafts()?)?;
        Ok(all.into_iter().map(|info| Draft { core: self.0.clone(), info }).collect())
    }

    // ---- directly between devices

    /// From now on other devices of the tenant can sync with this one, without the server. They learn about it by the next
    /// [`sync`](Self::sync). `label` is what people call this device.
    #[cfg(feature = "direct")]
    pub fn start_direct(&self, label: &str, reach: Reach) -> Result<()> {
        Ok(mdb_iroh::start(&self.0, reach, label)?)
    }
    pub fn stop_direct(&self) {
        self.0.stop_direct();
    }
    pub fn is_direct(&self) -> bool {
        self.0.is_direct()
    }
    /// The others that can be reached, as far as this device knows by its last sync.
    pub fn devices(&self) -> Result<Vec<Device>> {
        Ok(self.0.devices()?)
    }
    /// As [`sync_with_progress`](Self::sync_with_progress), with one of these devices.
    pub fn sync_with(&self, device: &Device, databases: &[&str], progress: impl Fn(SyncProgress) + Sync) -> Result<SyncResult> {
        Ok(self.0.sync_device(&device.id, databases, &progress)?)
    }

    // ---- people and devices

    /// Members, groups and rights.
    pub fn administration(&self) -> Administration {
        Administration(self.0.clone())
    }
    pub fn admin_key(&self) -> AdminKey {
        AdminKey(self.0.clone())
    }
    pub fn recovery(&self) -> Recovery {
        Recovery(self.0.clone())
    }
    /// Keys for some people of the tenant.
    pub fn keys(&self) -> Keys {
        Keys(self.0.clone())
    }
    /// Links for people who are not in the tenant.
    pub fn guests(&self) -> Guests {
        Guests(self.0.clone())
    }
    /// Apps, databases and services that administrators set up for others.
    pub fn provisioning(&self) -> Provisioning {
        Provisioning(self.0.clone())
    }
    /// A link with which people can ask to join for so many days. `label` is a note for administrators. With `person`,
    /// such as `Ben Miller/Acme`, it is only for them and needs no code: whoever has the link is taken for them.
    pub fn invite(&self, label: Option<&str>, days: u32, person: Option<&str>) -> Result<String> {
        Ok(self.0.invite(label, days.max(1), person)?)
    }
    /// What [`request_to_join`](Self::request_to_join) returned on another device. Compare the code, then
    /// [`decide_request`](Self::decide_request).
    pub fn read_request(&self, text: &str) -> Result<JoinRequest> {
        Ok(self.0.read_request(text)?)
    }
    pub fn join_requests(&self) -> Result<Vec<JoinRequest>> {
        Ok(self.0.join_requests()?)
    }
    pub fn decide_request(&self, request: &JoinRequest, accept: bool) -> Result<()> {
        Ok(self.0.decide_join_request(&request.id, accept)?)
    }
    /// Whether this device may add others of the same person. Administrators can take that right.
    pub fn can_add_devices(&self) -> Result<bool> {
        Ok(self.0.can_add_devices()?)
    }
    /// Lets another device of the same person in, without an administrator, and gives it the keys. `request` is what
    /// [`request_to_join`](Self::request_to_join) returned there. Whoever has that device can read all that this person can,
    /// so take the request from its screen, or compare the code of [`read_request`](Self::read_request) first.
    pub fn add_own_device(&self, request: &str) -> Result<()> {
        Ok(self.0.add_own_device(request)?)
    }
    /// Those that were added with [`add_own_device`](Self::add_own_device).
    pub fn own_devices(&self) -> Result<Vec<OwnDevice>> {
        Ok(self.0.own_devices()?)
    }
    /// From the next `sync` on it gets nothing any more. If it was stolen, an administrator has to remove it: it can add
    /// devices itself.
    pub fn remove_own_device(&self, device: &OwnDevice) -> Result<()> {
        Ok(self.0.remove_own_device(&device.id)?)
    }
    /// Whether this device has the keys of its person. If an administrator let it in, another one has to approve it.
    pub fn is_approved(&self) -> Result<bool> {
        Ok(self.0.is_approved()?)
    }
    /// For comparing before another device approves this one.
    pub fn device_code(&self) -> String {
        self.0.device_code()
    }
    /// Those of the same person that wait to be approved.
    pub fn waiting_devices(&self) -> Result<Vec<OwnDevice>> {
        Ok(self.0.waiting_devices()?)
    }
    pub fn decide_device(&self, device: &OwnDevice, approve: bool) -> Result<()> {
        Ok(self.0.decide_device(&device.id, approve)?)
    }
}
