//! Devices of the tenant that sync with each other, without a server in between. Each writes
//! down in the user directory where it can be reached; that has to come around once, by a
//! server. What a device may see and write is the same as with one, see `from_device`.
use super::{App, Other, SyncProgress, SyncRun, Synced};
use crate::lock::Mutex;
use crate::rights::USER_DIRECTORY_DB;
use crate::rpc::{answer_with, listen, reply_to, Call, Endpoint, Handler, Line, Listening, Refused, Reply, STORE_METHODS};
use crate::tenant::Kind;
use crate::trust::{DIRECTORY_DB, HEAD};
use anyhow::{bail, ensure, Context, Result};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;

/// Streams at a time, of all devices and of one.
const AT_ONCE: (usize, usize) = (64, 16);

/// Another device of the tenant that can be reached directly.
#[derive(Clone, Debug, PartialEq)]
pub struct Device {
    pub id: String,
    /// Whose it is.
    pub name: String,
    pub label: String,
    /// The person at this device.
    pub is_mine: bool,
    /// In the same network right now. Others may be reachable over the internet.
    pub is_nearby: bool,
}

pub(super) struct Direct {
    id: String,
    /// Without one the program connects by itself, see `App::start_direct_later`.
    endpoint: Option<Arc<dyn Endpoint>>,
    lines: Mutex<HashMap<String, Arc<Line>>>,
}
/// Signing keys by endpoint, and the state of the directories they are from.
#[derive(Default)]
pub(super) struct Known {
    at: Option<(i64, i64)>,
    keys: Arc<HashMap<String, String>>,
}

impl App {
    /// The secret key of this device's endpoint, always the same.
    pub fn endpoint_key(&self) -> [u8; 32] {
        self.tenant.who.endpoint_key(self.tenant.id())
    }
    /// From now on other devices of the tenant can sync with this one, and `sync_device` works.
    /// They learn about it by the next `sync`.
    pub fn start_direct(self: &Arc<Self>, endpoint: Arc<dyn Endpoint>, label: &str) -> Result<()> {
        self.begin_direct(endpoint.id(), Some(endpoint.clone()), label)?;
        let (app, asked) = (Arc::downgrade(self), Arc::downgrade(self));
        let authorize = move |peer: Option<&str>| {
            let known = peer.zip(app.upgrade()).map(|(peer, app)| app.key_of(peer));
            matches!(known, Some(Ok(Some(_))))
        };
        let handler: Arc<Handler> = Arc::new(move |c: &Call| {
            let app = asked.upgrade().context("this device is closing")?;
            app.answer(c).map(Reply::Value)
        });
        let (at_once, per_peer) = AT_ONCE;
        let o = Listening { authorize: Some(Box::new(authorize)), at_once, per_peer, ..Default::default() };
        std::thread::Builder::new().name("devices".into()).spawn(move || listen(&*endpoint, handler, o))?;
        Ok(())
    }
    fn begin_direct(&self, id: &str, endpoint: Option<Arc<dyn Endpoint>>, label: &str) -> Result<()> {
        self.tenant.publish_peer_device(id, Some(label))?;
        let direct = Direct { id: id.to_lowercase(), endpoint, lines: Mutex::default() };
        if let Some(old) = self.direct.lock().unwrap().replace(Arc::new(direct)) {
            old.close();
        }
        Ok(())
    }
    /// The same for a program that must not wait. It has an endpoint with this id and `endpoint_key`, gives each frame of
    /// another device to `reply_to_device`, and does `start_sync_device` in parts, with `rpc::Later`.
    pub fn start_direct_later(&self, id: &str, label: &str) -> Result<()> {
        self.begin_direct(id, None, label)
    }
    /// What the endpoint `peer` gets for a frame. It has to be the one that sent it, by its key.
    pub fn reply_to_device(&self, peer: &str, frame: &[u8]) -> Result<Vec<u8>> {
        // A stream may stay open for longer than this.
        ensure!(self.is_direct(), "this device is not connected directly");
        // `answer` needs nothing that lives longer than this call.
        reply_to(frame, Some(peer), &|c| self.answer(c).map(Reply::Value)).map(|(answer, _)| answer)
    }
    /// As `start_sync`, but with another device.
    pub fn start_sync_device(&self, id: &str, dbs: &[&str]) -> Result<SyncRun> {
        let line = self.line_to_device(id)?;
        self.start(Other::Device(line), dbs)
    }
    pub(super) fn line_to_device(&self, id: &str) -> Result<Arc<Line>> {
        let direct = self.direct.lock().unwrap().clone().context("this device is not connected directly")?;
        // Whom it does not know it does not let in either.
        self.key_of(id)?.context("this device is not known in the tenant")?;
        Ok(direct.line(id))
    }
    /// Nobody can connect any more, and what is running breaks off.
    pub fn stop_direct(&self) {
        if let Some(d) = self.direct.lock().unwrap().take() {
            d.close();
        }
    }
    pub fn is_direct(&self) -> bool {
        self.direct.lock().unwrap().is_some()
    }
    /// Other devices of the tenant that can be reached, as far as this one knows by its last sync.
    pub fn devices(&self) -> Result<Vec<Device>> {
        let (me, near) = match &*self.direct.lock().unwrap() {
            Some(d) => (Some(d.id.clone()), d.endpoint.as_ref().map_or_else(Vec::new, |e| e.nearby())),
            None => (None, vec![]),
        };
        let d = self.tenant.directory()?;
        let mine = (self.tenant.who.signing_public_pem.as_str(), HEAD);
        let mut out = vec![];
        for p in self.tenant.peer_devices(me.as_deref())? {
            // This device under an address it had before.
            if p.signing_public_key == mine.0 {
                continue;
            }
            out.push(Device {
                name: self.tenant.who(&p.signing_public_key, HEAD, false)?.username,
                label: p.label.unwrap_or_default(),
                is_mine: d.is_same_person(mine, (&p.signing_public_key, HEAD)),
                is_nearby: near.contains(&p.endpoint_id),
                id: p.endpoint_id,
            });
        }
        Ok(out)
    }
    /// As `sync_with`, but with another device. Databases that it does not have, or may not
    /// give away, are left out.
    pub fn sync_device(&self, id: &str, dbs: &[&str], tell: &(dyn Fn(SyncProgress) + Sync)) -> Result<Synced> {
        self.run_sync(Other::Device(self.line_to_device(id)?), dbs, tell)
    }
    /// The signing key of the device with this endpoint. None if it does not belong here.
    fn key_of(&self, endpoint: &str) -> Result<Option<String>> {
        let order = |db: &str| Ok::<_, anyhow::Error>(self.tenant.open_db(db)?.store().max_order());
        let now = Some((order(DIRECTORY_DB)?, order(USER_DIRECTORY_DB)?));
        let mut known = self.known.lock().unwrap();
        if known.at != now {
            let mut keys = HashMap::new();
            for p in self.tenant.peer_devices(None)? {
                if self.tenant.wipe_doc(&p.signing_public_key)?.is_none() {
                    keys.insert(p.endpoint_id, p.signing_public_key);
                }
            }
            *known = Known { at: now, keys: Arc::new(keys) };
        }
        Ok(known.keys.get(&endpoint.to_lowercase()).cloned())
    }
    /// One call of another device.
    fn answer(&self, c: &Call) -> Result<Value> {
        let no = |message: String| Refused { message, kind: Some("ACCESS_DENIED".into()), status: Some(403) };
        // Asked again for each call: a stream may live longer than a right.
        let key = c.peer.map(|p| self.key_of(p)).transpose()?.flatten();
        let key = key.ok_or_else(|| no("this device does not belong to the tenant".into()))?;
        let (t, db) = (&self.tenant, c.scope.db_id.as_deref().unwrap_or_default());
        let is_ours = c.scope.tenant_id.as_deref().is_some_and(|id| id.eq_ignore_ascii_case(t.id()));
        let is_base = db == DIRECTORY_DB || db == USER_DIRECTORY_DB;
        // Asking for a database must not make one.
        ensure!(is_ours && (is_base || t.db_ids()?.contains(db)), no(format!("there is no database \"{db}\" here")));
        let kind = match c.scope.store_kind.as_deref() {
            Some("attachments") => Kind::Attachments,
            Some("docs") | None => Kind::Docs,
            Some(other) => bail!("unknown kind of store {other}"),
        };
        let db = t.open_db(db)?;
        if let Some(why) = db.refuses_device(&key)? {
            bail!(no(format!("database \"{}\": {why}", db.id)));
        }
        let methods: Vec<&str> = STORE_METHODS.into_iter().filter(|m| *m != "applyWitnessReceipts").collect();
        let (store, seen) = (db.peer(kind)?, t.visible_to(&key, &db.id, kind)?);
        if !c.method.ends_with("putEntries") {
            return answer_with(c, &db.id, (&store, &seen), &*store, &methods);
        }
        let out = db.take_from_device(kind, |to| answer_with(c, &db.id, (&store, &seen), to, &methods))?;
        if is_base {
            // The next `sync` does it, if one is running now.
            self.unsettled.store(true, Ordering::Relaxed);
            if let Ok(_one) = self.syncing.try_lock() {
                self.settle_if_needed()?;
            }
        }
        Ok(out)
    }
}
impl Direct {
    fn line(&self, id: &str) -> Arc<Line> {
        let id = id.to_lowercase();
        let address = format!("iroh:{id}");
        let new = || {
            Arc::new(match &self.endpoint {
                Some(e) => Line::new(e.clone(), &address),
                None => Line::without_endpoint(&address),
            })
        };
        self.lines.lock().unwrap().entry(id.clone()).or_insert_with(new).clone()
    }
    fn close(&self) {
        self.lines.lock().unwrap().drain().for_each(|(_, l)| l.close());
        self.endpoint.iter().for_each(|e| e.close());
    }
}
impl Drop for App {
    fn drop(&mut self) {
        self.stop_direct();
    }
}
