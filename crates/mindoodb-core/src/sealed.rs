//! Documents for certain people (reference: `userkeys/recipients.ts`,
//! `userkeys/sealedCrypto.ts`, `userkeys/depositKeys.ts` and `mutateRecipients`).
//!
//! Such a document has a key of its own, `$sealed:<doc id>`. An entry that changes who
//! may read carries a [`Block`]: the versions of the key, encrypted for each reader.
//! The newest block decides. Whoever is taken out does not get the next version;
//! whoever is added gets all of them, or on request only the next. The list in the
//! document (`_encryptFor`) says who is meant, only a block gives access.
//!
//! Others may use the key as well: `NewDoc::group` makes a document for the readers of
//! another one. A deposit key lets someone write for them who must not read.
use crate::copy::SEALED;
use crate::crypto::{aes_open, aes_seal, b64, fingerprint, open_sealed_with, random, seal_for, sha256_hex, unb64, Identity, KeyRing};
use crate::db::{Db, NewDoc};
use crate::doc::{is_state, Document, Sifted};
use crate::draft::DraftNotAllowed;
use crate::entry::EntryMeta;
use crate::people::devices;
use crate::trust::{DIRECTORY_DB, HEAD};
use crate::user::OpenPair;
use crate::{clock, names, path, Tenant};
use anyhow::{anyhow, bail, ensure, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

/// The field with the list of readers.
pub const READERS: &str = "_encryptFor";
const DEPOSIT_PREFIX: &str = "dkey_";

pub(crate) fn key_id(doc_id: &str) -> String {
    format!("{SEALED}{doc_id}")
}
fn is_none<T>(v: &Option<T>) -> bool {
    v.is_none()
}

// ---- blocks

/// The key of a block for one reader.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Wrap {
    /// `user` or `device`
    pub kind: String,
    pub key_fingerprint: String,
    wrapped: String,
}
/// For readers who do not get everything: the versions from `from` on.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Tier {
    pub from: u64,
    bundle: String,
    pub wraps: Vec<Wrap>,
}
/// Who can read from here on. Versions are counted from 1, the epoch is the newest.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Block {
    pub epoch: u64,
    bundle: String,
    #[serde(default)]
    pub wraps: Vec<Wrap>,
    /// Keys of changes made at the same time; see `repair_readers`.
    #[serde(default, skip_serializing_if = "is_none")]
    extra: Option<String>,
    /// First version in the bundle, if whoever made it had no older ones.
    #[serde(default, skip_serializing_if = "is_none")]
    pub bundle_from: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub partial: Vec<Tier>,
}
impl Block {
    pub fn of(m: &EntryMeta) -> Option<Self> {
        let b: Self = serde_json::from_value(m.recipients.clone()?).ok()?;
        let any = b.all_wraps().next().is_some();
        any.then_some(b)
    }
    pub fn all_wraps(&self) -> impl Iterator<Item = &Wrap> {
        self.wraps.iter().chain(self.partial.iter().flat_map(|t| &t.wraps))
    }
    fn is_for(&self, print: &str) -> bool {
        self.all_wraps().any(|w| w.key_fingerprint == print)
    }
}
/// The newest first.
fn blocks(metas: &[EntryMeta]) -> Vec<(Block, &EntryMeta)> {
    let mut all: Vec<_> = metas.iter().filter_map(|m| Some((Block::of(m)?, m))).collect();
    all.sort_by_cached_key(|(b, m)| (Reverse(b.epoch), Reverse(m.created_at), m.id.clone()));
    all
}
pub(crate) fn newest_block(metas: &[EntryMeta]) -> Option<Block> {
    blocks(metas).into_iter().next().map(|(b, _)| b)
}

/// One key per version, the versions of concurrent changes apart.
#[derive(Clone, Default)]
pub(crate) struct Series {
    keys: BTreeMap<u64, Vec<u8>>,
    extra: Vec<(u64, Vec<u8>)>,
}
impl Series {
    fn add(&mut self, epoch: u64, key: &[u8]) {
        match self.keys.get(&epoch) {
            Some(k) if k == key => {}
            Some(_) => self.add_extra(epoch, key),
            None => _ = self.keys.insert(epoch, key.into()),
        }
    }
    fn add_extra(&mut self, epoch: u64, key: &[u8]) {
        if !self.keys.values().chain(self.extra.iter().map(|(_, k)| k)).any(|k| k == key) {
            self.extra.push((epoch, key.into()));
        }
    }
    fn top(&self) -> u64 {
        self.keys.keys().next_back().copied().unwrap_or(0)
    }
    /// Without the oldest versions.
    fn is_partial(&self) -> bool {
        (self.keys.len() as u64) < self.top()
    }
    fn put_in(&self, ring: &mut KeyRing, id: &str) {
        let versions = self.keys.values().rev().chain(self.extra.iter().map(|(_, k)| k)).cloned().collect();
        ring.put_sealed(id, versions, self.is_partial());
    }
    /// The unbroken part that ends with the newest, newest first.
    fn run(&self) -> Vec<&[u8]> {
        let top = self.top();
        self.keys.iter().rev().zip(0..).take_while(|((e, _), i)| **e == top - i).map(|((_, k), _)| k.as_slice()).collect()
    }
}

fn pack(key: &[u8], plain: &[u8]) -> Result<String> {
    let iv = random::<12>();
    Ok(b64(&[&iv[..], &aes_seal(key, &iv, plain)?].concat()))
}
fn unpack(key: &[u8], packed: &str) -> Result<Vec<u8>> {
    let data = unb64(packed)?;
    let (iv, data) = data.split_at_checked(12).ok_or_else(|| anyhow!("encrypted data is cut off"))?;
    aes_open(key, iv, data)
}

/// Whom to encrypt for.
#[derive(Clone, Debug)]
struct Target {
    kind: &'static str,
    /// Its name in the list: the user's, or the fingerprint of a device.
    id: String,
    print: String,
    public_key: String,
    label: Option<String>,
    /// First version it may have.
    from: u64,
}
impl Target {
    fn listed(&self, now: i64, by: &str) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("kind".into(), self.kind.into());
        m.insert("addedAt".into(), now.into());
        m.insert("addedBy".into(), by.into());
        m.insert("keyFingerprint".into(), self.print.clone().into());
        if let Some(l) = &self.label {
            m.insert("label".into(), l.clone().into());
        }
        if self.from > 1 {
            m.insert("historyFrom".into(), self.from.into());
        }
        m
    }
    fn is(&self, id: &str, entry: &Value) -> bool {
        base(id) == self.id || entry["label"] == *self.id || entry["keyFingerprint"] == *self.print
    }
}
/// Someone who was added again is listed as `<name>#<epoch>`.
fn base(id: &str) -> &str {
    id.split('#').next().unwrap_or(id)
}

fn bundle(run: &[&[u8]], to: &[&Target], extra: &[(u64, Vec<u8>)]) -> Result<(String, Vec<Wrap>, Option<String>)> {
    let key = random::<32>();
    let wrap =
        |t: &&Target| Ok(Wrap { kind: t.kind.into(), key_fingerprint: t.print.clone(), wrapped: b64(&seal_for(&t.public_key, &key)?) });
    let wraps = to.iter().map(wrap).collect::<Result<_>>()?;
    let extra: Vec<u8> = extra.iter().flat_map(|(e, k)| [&(*e as u32).to_be_bytes()[..], k].concat()).collect();
    let extra = (!extra.is_empty()).then(|| pack(&key, &extra)).transpose()?;
    Ok((pack(&key, &run.concat())?, wraps, extra))
}
/// `run` is the unbroken row of versions that ends with `epoch`, newest first.
fn seal(run: &[&[u8]], epoch: u64, targets: &[Target], extra: &[(u64, Vec<u8>)]) -> Result<Block> {
    let oldest = epoch + 1 - run.len() as u64;
    let mut groups: BTreeMap<u64, Vec<&Target>> = BTreeMap::new();
    for t in targets {
        groups.entry(t.from.clamp(oldest, epoch)).or_default().push(t);
    }
    let part = |from: u64| &run[..=(epoch - from) as usize];
    let mut groups = groups.into_iter();
    let (from, to) = groups.next().ok_or_else(|| anyhow!("a sealed document needs a reader"))?;
    // Whoever does not get everything must not get it this way either.
    let (bundle_, wraps, extra) = bundle(part(from), &to, if from == 1 { extra } else { &[] })?;
    let tier = |(from, to): (u64, Vec<&Target>)| {
        let (bundle, wraps, _) = bundle(part(from), &to, &[])?;
        Ok(Tier { from, bundle, wraps })
    };
    let partial = groups.map(tier).collect::<Result<_>>()?;
    Ok(Block { epoch, bundle: bundle_, wraps, extra, bundle_from: (from > 1).then_some(from), partial })
}

/// What is in a block for one of its readers.
#[derive(Default)]
pub(crate) struct Opened {
    keys: Vec<(u64, Vec<u8>)>,
    extra: Vec<(u64, Vec<u8>)>,
}
fn open_block(b: &Block, print: &str, unwrap: impl Fn(&[u8]) -> Result<Vec<u8>>) -> Option<Opened> {
    let main = std::iter::once((&b.bundle, &b.wraps, true));
    let tiers = main.chain(b.partial.iter().map(|t| (&t.bundle, &t.wraps, false)));
    for (bundle, wraps, is_main) in tiers {
        for w in wraps.iter().filter(|w| w.key_fingerprint == print) {
            let open = || {
                let key = unwrap(&unb64(&w.wrapped)?)?;
                let packed = unpack(&key, bundle)?;
                anyhow::Ok((key, packed))
            };
            let Ok((key, packed)) = open() else { continue };
            let n = (packed.len() / 32) as u64;
            let top = b.epoch.max(n);
            let keys = packed.as_chunks::<32>().0.iter().zip(0..).map(|(k, i)| (top - i, k.to_vec())).collect();
            // Damage there does not cost the versions.
            let extra = b.extra.as_ref().filter(|_| is_main).and_then(|e| unpack(&key, e).ok()).unwrap_or_default();
            let extra = extra.as_chunks::<36>().0.iter().map(|c| (u32::from_be_bytes([c[0], c[1], c[2], c[3]]) as u64, c[4..].to_vec()));
            return Some(Opened { keys, extra: extra.collect() });
        }
    }
    None
}

// ---- what this device can open

/// Private keys (PKCS#8) by the fingerprint of the public half.
type Openers = HashMap<String, Vec<u8>>;

/// Kept while the tenant is open, never stored.
#[derive(Default)]
pub(crate) struct SealedCache {
    /// The keys of the person, and what they were found from.
    openers: Option<(String, Arc<Openers>)>,
    /// By block and reader. RSA is slow, and a listing needs all of them.
    opened: HashMap<(String, String), Arc<Opened>>,
    /// Keys of documents this device wrote for others only, by database and key.
    made: HashMap<(String, String), Vec<u8>>,
    /// For tests: how often keys were looked up and blocks were opened.
    pub counts: (usize, usize),
}

impl Tenant {
    fn openers(&self) -> Result<Arc<Openers>> {
        let state = self.key_state()?;
        if let Some((at, found)) = &self.sealed.lock().unwrap().openers {
            if *at == state {
                return Ok(found.clone());
            }
        }
        let found: Arc<Openers> = Arc::new(self.user_key_openers()?.into_iter().collect());
        let mut cache = self.sealed.lock().unwrap();
        cache.openers = Some((state, found.clone()));
        cache.counts.0 += 1;
        Ok(found)
    }
    /// `private` None is the device's own key.
    fn open_block(&self, b: &Block, print: &str, private: Option<&[u8]>) -> Option<Arc<Opened>> {
        let at = (sha256_hex(b.bundle.as_bytes()), print.to_string());
        if let Some(found) = self.sealed.lock().unwrap().opened.get(&at) {
            return Some(found.clone());
        }
        let opened = Arc::new(open_block(b, print, |w| match private {
            Some(key) => open_sealed_with(key, w),
            None => self.who.open_sealed(w),
        })?);
        let mut cache = self.sealed.lock().unwrap();
        cache.counts.1 += 1;
        cache.opened.insert(at, opened.clone());
        Some(opened)
    }
    fn open_mine(&self, b: &Block) -> Result<Option<Arc<Opened>>> {
        let me = fingerprint(&self.user().user_encryption_public_key);
        if b.is_for(&me) {
            if let Some(o) = self.open_block(b, &me, None) {
                return Ok(Some(o));
            }
        }
        let openers = self.openers()?;
        let mut mine = b.all_wraps().filter_map(|w| Some((&w.key_fingerprint, openers.get(&w.key_fingerprint)?)));
        Ok(mine.find_map(|(print, key)| self.open_block(b, print, Some(key))))
    }
    /// The versions of a key that the block of one entry gives this device.
    pub fn keys_in(&self, m: &EntryMeta) -> Result<Vec<Vec<u8>>> {
        let opened = Block::of(m).map(|b| self.open_mine(&b)).transpose()?.flatten();
        Ok(opened.map_or(vec![], |o| o.keys.iter().chain(&o.extra).map(|(_, k)| k.clone()).collect()))
    }
    /// How often the keys of the person were looked up and blocks were opened, since
    /// the tenant was opened.
    pub fn sealed_work(&self) -> (usize, usize) {
        self.sealed.lock().unwrap().counts
    }
}

/// Finds the keys of sealed documents of one database. Remembers them for one call.
struct Look<'d> {
    db: &'d Db<'d>,
    series: HashMap<String, Option<Series>>,
    deposits: HashMap<String, Option<Arc<Vec<u8>>>>,
}
impl<'d> Look<'d> {
    fn new(db: &'d Db<'d>) -> Result<Self> {
        Ok(Self { db, series: HashMap::new(), deposits: HashMap::new() })
    }
    /// Entries that count. An entry of someone without the right to write must not take
    /// a document away from its readers, nor hand them a key.
    fn metas(&self, doc_id: &str) -> Result<Vec<EntryMeta>> {
        let mut metas = self.db.store().doc_metas(doc_id)?;
        metas.retain(is_state);
        Ok(self.db.sift(None, metas, false)?.metas)
    }
    fn series(&mut self, doc_id: &str) -> Result<Option<Series>> {
        if let Some(s) = self.series.get(doc_id) {
            return Ok(s.clone());
        }
        // Whoever needs itself gets nothing.
        self.series.insert(doc_id.into(), None);
        let found = self.find(doc_id)?;
        self.series.insert(doc_id.into(), found.clone());
        Ok(found)
    }
    fn find(&mut self, doc_id: &str) -> Result<Option<Series>> {
        let id = key_id(doc_id);
        let mut metas = self.metas(doc_id)?;
        metas.retain(|m| m.decryption_key_id == id);
        let all = blocks(&metas);
        let Some((newest, _)) = all.first() else { return Ok(None) };
        let mut s = Series::default();
        if let Some(o) = self.open(newest)? {
            o.keys.iter().for_each(|(e, k)| s.add(*e, k));
            o.extra.iter().for_each(|(e, k)| s.add_extra(*e, k));
        } else {
            let made = self.db.tenant.sealed.lock().unwrap().made.get(&(self.db.id.clone(), id)).cloned();
            let Some(key) = made.filter(|_| newest.epoch == 1) else { return Ok(None) };
            s.add(1, &key);
        }
        let top = s.top();
        for (b, m) in &all[1..] {
            // Two documents with one id, or two changes at the same time.
            let concurrent = m.entry_type == "doc_create" || b.epoch >= top;
            if concurrent || s.is_partial() {
                if let Some(o) = self.open(b)? {
                    o.keys.iter().for_each(|(e, k)| if concurrent { s.add_extra(*e, k) } else { s.add(*e, k) });
                    o.extra.iter().filter(|_| concurrent).for_each(|(e, k)| s.add_extra(*e, k));
                }
            }
        }
        Ok(Some(s))
    }
    fn open(&mut self, b: &Block) -> Result<Option<Arc<Opened>>> {
        if let Some(o) = self.db.tenant.open_mine(b)? {
            return Ok(Some(o));
        }
        for w in b.all_wraps().filter(|w| w.kind == "device") {
            if let Some(key) = self.deposit(&w.key_fingerprint)? {
                if let Some(o) = self.db.tenant.open_block(b, &w.key_fingerprint, Some(&key)) {
                    return Ok(Some(o));
                }
            }
        }
        Ok(None)
    }
    /// The private half of a deposit key, if its group is ours.
    fn deposit(&mut self, print: &str) -> Result<Option<Arc<Vec<u8>>>> {
        if let Some(k) = self.deposits.get(print) {
            return Ok(k.clone());
        }
        self.deposits.insert(print.into(), None);
        let id = deposit_doc_id(print);
        let metas = self.metas(&id)?;
        let group = metas.iter().find(|m| m.entry_type == "doc_create").and_then(|m| m.decryption_key_id.strip_prefix(SEALED));
        let Some(group) = group.map(String::from) else { return Ok(None) };
        let Some(series) = self.series(&group)? else { return Ok(None) };
        let mut ring = KeyRing::default();
        series.put_in(&mut ring, &key_id(&group));
        let doc = Sifted::new(metas, |_| Ok(None)).and_then(|s| Document::load_from(&self.db.store, &ring, &id, s));
        let read = |d: Document| (!d.deleted).then(|| DepositKey::read(&id, &d.to_json().ok()?)).flatten();
        let Some((key, private)) = doc.ok().and_then(read).filter(|(k, _)| k.group == group) else { return Ok(None) };
        // The document must hold the key its id names.
        let key = (fingerprint(&key.public_key) == print).then(|| Arc::new(private));
        self.deposits.insert(print.into(), key.clone());
        Ok(key)
    }
}

impl Db<'_> {
    /// The tenant's keys and those of the sealed documents among `key_ids`. Must not be
    /// called while a store is locked.
    pub(crate) fn ring<'k>(&self, key_ids: impl IntoIterator<Item = &'k str>) -> Result<KeyRing> {
        let mut ring = self.tenant.ring();
        let sealed: HashSet<&str> = key_ids.into_iter().filter(|k| k.starts_with(SEALED)).collect();
        if !sealed.is_empty() {
            let mut look = Look::new(self)?;
            for id in sealed {
                if let Some(s) = look.series(&id[SEALED.len()..])? {
                    s.put_in(&mut ring, id);
                }
            }
        }
        Ok(ring)
    }
    pub(crate) fn ring_for(&self, metas: &[EntryMeta]) -> Result<KeyRing> {
        self.ring(metas.iter().map(|m| m.decryption_key_id.as_str()))
    }
    /// Whether the document these entries make up can be read. Someone who joined a
    /// group later may know its key but not the version a document was written with.
    pub(crate) fn can_read(&self, keys: &KeyRing, metas: &[EntryMeta]) -> bool {
        if !metas.iter().all(|m| keys.has(&m.decryption_key_id)) {
            return false;
        }
        if !metas.iter().any(|m| keys.is_partial(&m.decryption_key_id)) {
            return true;
        }
        let snapshot = metas.iter().filter(|m| m.entry_type == "doc_snapshot").max_by_key(|m| m.created_at);
        let origin = snapshot.or(metas.iter().find(|m| m.entry_type == "doc_create"));
        origin.is_none_or(|m| self.plain(keys, m).is_ok())
    }

    /// The key of the readers of another document.
    fn group_key(&self, group: &str) -> Result<String> {
        let id = key_id(group);
        let create = self.store().doc_metas(group)?.into_iter().find(|m| m.entry_type == "doc_create");
        ensure!(
            create.is_some_and(|m| m.decryption_key_id == id),
            "createDocument: group document \"{group}\" does not exist in this database or was not created with recipients"
        );
        ensure!(self.ring([id.as_str()])?.has(&id), "createDocument: you are not a member of group document \"{group}\"");
        Ok(id)
    }
    fn key_of(&self, n: &NewDoc) -> Result<String> {
        if let Some(id) = n.key_id {
            return Ok(id.into());
        }
        let of_policy = match self.id == DIRECTORY_DB {
            true => None,
            false => self.tenant.directory()?.rules_for(HEAD).default_key(&self.id),
        };
        Ok(of_policy.unwrap_or(crate::keys::DEFAULT_KEY.into()))
    }
    /// The key of a new document, and for one with readers of its own the block and the list.
    pub(crate) fn sealing(&self, n: &NewDoc, id: &str, who: &Identity) -> Result<(String, Option<Sealing>)> {
        if let Some(group) = n.group {
            return Ok((self.group_key(group)?, None));
        }
        let Some(readers) = &n.readers else { return Ok((self.key_of(n)?, None)) };
        let to = self.tenant.targets(readers, !n.without_me, n.strict)?.0;
        let (key, key_id) = (random::<32>(), key_id(id));
        let block = seal(&[&key], 1, &to, &[])?;
        // Whoever writes only for others still sees it until the tenant is closed.
        if self.tenant.open_mine(&block)?.is_none() {
            self.tenant.sealed.lock().unwrap().made.insert((self.id.clone(), key_id.clone()), key.to_vec());
        }
        let now = clock::now();
        let list = to.iter().map(|t| (t.id.clone(), t.listed(now, &who.signing_public_pem).into())).collect::<Map<_, Value>>();
        Ok((key_id, Some(Sealing { key: key.to_vec(), block: serde_json::to_value(block)?, list: list.into() })))
    }
}
/// For one reader who is known only by an RSA key. Needs no tenant.
pub(crate) fn seal_for_key(pem: &str, label: &str, who: &Identity) -> Result<Sealing> {
    let print = fingerprint(pem);
    let to = Target { kind: "device", id: print.clone(), print: print.clone(), public_key: pem.into(), label: Some(label.into()), from: 1 };
    let key = random::<32>();
    let list = json!({ print: to.listed(clock::now(), &who.signing_public_pem) });
    let block = seal(&[&key], 1, &[to], &[])?;
    Ok(Sealing { key: key.to_vec(), block: serde_json::to_value(block)?, list })
}
/// The key versions that a reader's own RSA key opens, collected from several blocks.
impl Series {
    pub fn open(&mut self, block: &Block, who: &Identity) -> Result<bool> {
        let print = fingerprint(&who.encryption_public_pem()?);
        let Some(opened) = open_block(block, &print, |w| who.open_sealed(w)) else { return Ok(false) };
        let before = self.keys.len() + self.extra.len();
        opened.keys.iter().for_each(|(e, k)| self.add(*e, k));
        opened.extra.iter().for_each(|(e, k)| self.add_extra(*e, k));
        Ok(self.keys.len() + self.extra.len() > before)
    }
    pub fn ring(&self, group: &str) -> KeyRing {
        let mut ring = KeyRing::default();
        self.put_in(&mut ring, &key_id(group));
        ring
    }
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}
pub(crate) struct Sealing {
    pub key: Vec<u8>,
    pub block: Value,
    pub list: Value,
}

// ---- readers

/// Whom a document is for.
#[derive(Clone, Debug, PartialEq)]
pub enum Reader {
    /// By name, with an organization: `cn=Jane/o=Acme`.
    User(String),
    /// A device of the tenant by the fingerprint of its encryption key.
    Device { fingerprint: String, label: Option<String> },
    /// Any RSA key, for example of an offline backup.
    Key { pem: String, label: String },
}
impl From<&str> for Reader {
    fn from(name: &str) -> Self {
        Self::User(name.into())
    }
}
impl From<&String> for Reader {
    fn from(name: &String) -> Self {
        Self::User(name.into())
    }
}
impl std::fmt::Display for Reader {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Self::User(n) => write!(f, "user:{n}"),
            Self::Device { fingerprint, .. } => write!(f, "device:{fingerprint}"),
            Self::Key { pem, .. } => write!(f, "devicePem:{pem}"),
        }
    }
}

/// How to change readers.
#[derive(Clone, Copy, Default)]
pub struct ReaderOptions<'a> {
    /// `set_readers` keeps the user otherwise.
    pub without_me: bool,
    /// Fails if one of them has no key yet. They are skipped otherwise.
    pub strict: bool,
    /// New readers see nothing that was written before; see `reveal_history`.
    pub without_history: bool,
    pub signer: Option<&'a Identity>,
}

/// Somebody on the list of a document.
#[derive(Clone, Debug, PartialEq)]
pub struct Listed {
    pub is_device: bool,
    /// The user's name, or the fingerprint of the device.
    pub id: String,
    pub fingerprint: String,
    pub label: Option<String>,
    /// Can really read. Someone may be on the list whose key was not there yet.
    pub sealed: bool,
    /// First version of the key they have, if not all.
    pub history_from: Option<u64>,
}
impl Listed {
    fn read(id: &str, v: &Value, block: Option<&Block>) -> Self {
        let text = |k: &str| v[k].as_str().map(String::from);
        let print = text("keyFingerprint").unwrap_or_default();
        let is_device = v["kind"] == "device";
        Self {
            is_device,
            id: if is_device && !print.is_empty() { print.clone() } else { id.into() },
            label: text("label"),
            sealed: !print.is_empty() && block.is_some_and(|b| b.is_for(&print)),
            history_from: v["historyFrom"].as_u64().filter(|f| *f > 1),
            fingerprint: print,
        }
    }
}

pub type Skipped = (Reader, String);

#[derive(Clone, Debug, Default)]
pub struct ReaderChange {
    pub epoch: u64,
    /// There is a new version of the key: some can no longer read what comes next.
    pub rotated: bool,
    pub added: Vec<Listed>,
    pub removed: Vec<Listed>,
    /// Those that have no key, with the reason.
    pub skipped: Vec<Skipped>,
}
/// What concurrent changes left open.
#[derive(Clone, Debug, PartialEq)]
pub struct Repair {
    /// Two changes replaced the key at the same time.
    pub forked: bool,
    /// On the list, but cannot read.
    pub missing: Vec<String>,
    /// Taken out, but still able to read.
    pub stale: Vec<String>,
}

fn is_removed(entry: &Value) -> bool {
    entry["removedAt"].as_i64().is_some_and(|t| t != 0)
}

impl Document {
    /// Has a key of its own that only its readers have.
    pub fn is_sealed(&self) -> bool {
        self.key_id().strip_prefix(SEALED) == Some(&self.id)
    }
    /// The document whose readers can read this one.
    pub fn group(&self) -> Option<&str> {
        self.key_id().strip_prefix(SEALED).filter(|g| *g != self.id)
    }
    /// Which version of its key is the newest; 0 without a list of its own.
    pub fn readers_epoch(&self) -> u64 {
        self.block.as_ref().map_or(0, |b| b.epoch)
    }
    fn reader_list(&self) -> Result<Map<String, Value>> {
        let list = self.get(READERS)?;
        Ok(list.and_then(|l| l.as_object().cloned()).unwrap_or_default())
    }
    pub fn readers(&self) -> Result<Vec<Listed>> {
        let list = self.reader_list()?;
        let active = list.iter().filter(|(_, e)| !is_removed(e));
        Ok(active.map(|(id, e)| Listed::read(id, e, self.block.as_ref())).collect())
    }
    /// All of these users can read it.
    pub fn is_sealed_for(&self, users: &[&str]) -> Result<bool> {
        let readers = self.readers()?;
        let mut all = self.is_sealed() && !users.is_empty();
        for u in users {
            let name = names::canonicalize(u)?;
            all &= readers.iter().any(|r| !r.is_device && r.sealed && names::canonicalize(&r.id).is_ok_and(|n| n == name));
        }
        Ok(all)
    }
}

impl Tenant {
    fn targets(&self, readers: &[Reader], with_me: bool, strict: bool) -> Result<(Vec<Target>, Vec<Skipped>)> {
        for r in readers {
            if let Reader::User(n) = r {
                names::canonicalize(n)?;
            }
        }
        let mut readers = readers.to_vec();
        if with_me {
            let me = self.my_name()?;
            if !readers.iter().any(|r| matches!(r, Reader::User(n) if names::equal(n, &me))) {
                readers.push(Reader::User(me));
            }
        }
        let (mut out, mut skipped): (Vec<Target>, _) = (vec![], vec![]);
        for r in readers {
            match self.target(&r)? {
                Ok(t) if out.iter().any(|o| o.id == t.id) => {}
                Ok(t) => out.push(t),
                Err(why) if strict => bail!("Recipient {r} could not be resolved: {why}"),
                Err(why) => skipped.push((r, why.to_string())),
            }
        }
        ensure!(
            !out.is_empty(),
            match with_me {
                true => "No published User-Key is available to seal this document to",
                false => "recipients: [] with includeSelf: false would produce a document nobody can read",
            }
        );
        Ok((out, skipped))
    }
    fn target(&self, r: &Reader) -> Result<std::result::Result<Target, &'static str>> {
        let device = |pem: &str, label: Option<String>| {
            let print = fingerprint(pem);
            Target { kind: "device", id: print.clone(), print, public_key: pem.into(), label, from: 1 }
        };
        Ok(match r {
            Reader::User(name) => {
                let id = names::canonicalize(name)?;
                match self.published_user_key(&id)?.filter(|k| !k.pending) {
                    None => Err("no published user key"),
                    Some(k) => {
                        let label = Some(names::label(name)?);
                        Ok(Target { kind: "user", id, print: k.fingerprint, public_key: k.public_key, label, from: 1 })
                    }
                }
            }
            Reader::Key { pem, label } => Ok(device(pem, Some(label.clone()))),
            Reader::Device { fingerprint: print, label } => {
                let d = self.directory()?;
                let grants = d.records.iter().filter(|(_, v)| v["form"] == "useroperation" && v["type"] == "grantaccess");
                let mut active = grants.flat_map(|(_, v)| devices(v)).filter(|d| !d.revoked);
                let found = active.find(|d| fingerprint(&d.encryption_public_key) == *print);
                found.map(|d| device(&d.encryption_public_key, label.clone().or(d.label))).ok_or("device not found")
            }
        })
    }

    // ---- single values

    /// Encrypts a value for some readers, to be kept in a document that others can read.
    pub fn seal_value(&self, value: &[u8], readers: &[Reader], o: &ReaderOptions) -> Result<Value> {
        let to = self.targets(readers, !o.without_me, o.strict)?.0;
        let key = random::<32>();
        let block = seal(&[&key], 1, &to, &[])?;
        let who: Vec<Value> = to.iter().map(|t| json!({ "kind": t.kind, "keyFingerprint": t.print })).collect();
        Ok(json!({ "v": 1, "ciphertext": pack(&key, value)?, "recipients": block, "to": who }))
    }
    /// None if it is for others, or damaged.
    pub fn open_value(&self, sealed: &Value) -> Result<Option<Vec<u8>>> {
        let block = serde_json::from_value::<Block>(sealed["recipients"].clone()).ok().filter(|_| sealed["v"] == 1);
        let (Some(block), Some(data)) = (block, sealed["ciphertext"].as_str()) else { return Ok(None) };
        let opened = self.open_mine(&block)?;
        Ok(opened.and_then(|o| unpack(&o.keys.first()?.1, data).ok()))
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Add,
    Remove,
    Set,
    Reveal,
    Repair,
}

impl Db<'_> {
    /// They can read all of it, with its history and files, unless `without_history`.
    pub fn add_readers(&self, doc: &mut Document, readers: &[Reader], o: &ReaderOptions) -> Result<ReaderChange> {
        self.change_readers(doc, Mode::Add, readers, o)
    }
    /// They keep what they have, but cannot read what is written from now on.
    pub fn remove_readers(&self, doc: &mut Document, readers: &[Reader], o: &ReaderOptions) -> Result<ReaderChange> {
        self.change_readers(doc, Mode::Remove, readers, o)
    }
    /// Exactly these, and the user.
    pub fn set_readers(&self, doc: &mut Document, readers: &[Reader], o: &ReaderOptions) -> Result<ReaderChange> {
        self.change_readers(doc, Mode::Set, readers, o)
    }
    /// Gives readers who were added without the history what the user has of it.
    pub fn reveal_history(&self, doc: &mut Document, readers: &[Reader], o: &ReaderOptions) -> Result<ReaderChange> {
        self.change_readers(doc, Mode::Reveal, readers, o)
    }
    /// Makes a new version of the key for exactly those on the list; see `needs_repair`.
    pub fn repair_readers(&self, doc: &mut Document, o: &ReaderOptions) -> Result<ReaderChange> {
        self.change_readers(doc, Mode::Repair, &[], o)
    }

    /// Whether concurrent changes of the readers left something to repair. None if not,
    /// or if it is not the user's to repair.
    pub fn needs_repair(&self, doc: &Document) -> Result<Option<Repair>> {
        if !doc.is_sealed() || !self.ring([doc.key_id()])?.has(doc.key_id()) {
            return Ok(None);
        }
        let doc = self.get(&doc.id)?;
        let metas = Look::new(self)?.metas(&doc.id)?;
        let all = blocks(&metas);
        let Some((newest, _)) = all.first() else { return Ok(None) };
        let same: HashSet<&str> = all.iter().filter(|(b, _)| b.epoch == newest.epoch).map(|(b, _)| b.bundle.as_str()).collect();
        let list = doc.reader_list()?;
        let print = |e: &Value| e["keyFingerprint"].as_str().unwrap_or_default().to_string();
        let active: HashSet<String> = list.values().filter(|e| !is_removed(e)).map(print).collect();
        let (mut missing, mut stale) = (vec![], vec![]);
        for (id, e) in &list {
            let name = || e["label"].as_str().unwrap_or(id).to_string();
            let wrapped = newest.is_for(&print(e));
            if is_removed(e) {
                // Someone who was added again has the same key.
                if wrapped && !active.contains(&print(e)) {
                    stale.push(name());
                }
            } else if !wrapped {
                // The person may have a newer key by now.
                let now = self.tenant.target(&reader_of(id, e))?;
                if !now.is_ok_and(|t| newest.is_for(&t.print)) {
                    missing.push(name());
                }
            }
        }
        let r = Repair { forked: same.len() > 1, missing, stale };
        Ok((r.forked || !r.missing.is_empty() || !r.stale.is_empty()).then_some(r))
    }

    fn change_readers(&self, doc: &mut Document, mode: Mode, readers: &[Reader], o: &ReaderOptions) -> Result<ReaderChange> {
        let who = o.signer.unwrap_or(&self.tenant.who);
        self.check_writable(who)?;
        if self.draft.is_some() {
            return Err(DraftNotAllowed("Changing who can read a document").into());
        }
        ensure!(doc.key_id().starts_with(SEALED), "Recipient mutators require a document created with `recipients`");
        if let Some(group) = doc.group() {
            bail!("Document {} uses the key series of group document {group}; change the recipients there", doc.id);
        }
        // Each block replaces the one before. Two made at once would lose a reader.
        let _one = self.tenant.changing_readers.lock().unwrap();
        self.refresh(doc)?;
        ensure!(!doc.deleted, crate::doc::Gone::NotFound(doc.id.clone()));
        let (targets, skipped) = match mode {
            Mode::Repair => (vec![], vec![]),
            // Also someone who has no key any more.
            Mode::Remove => (self.tenant.targets(readers, false, o.strict).map_or(vec![], |t| t.0), vec![]),
            _ => self.tenant.targets(readers, mode == Mode::Set && !o.without_me, o.strict)?,
        };
        let names: Vec<String> =
            readers.iter().filter_map(|r| if let Reader::User(n) = r { names::canonicalize(n).ok() } else { None }).collect();
        if mode == Mode::Remove {
            readers.iter().try_for_each(|r| if let Reader::User(n) = r { names::canonicalize(n).map(|_| ()) } else { Ok(()) })?;
        }

        let list = doc.reader_list()?;
        let active: Vec<(&String, &Value)> = list.iter().filter(|(_, e)| !is_removed(e)).collect();
        let is_target = |id: &str, e: &Value| targets.iter().any(|t| t.is(id, e));
        let added: Vec<&Target> = match mode {
            Mode::Add | Mode::Set => targets.iter().filter(|t| !active.iter().any(|(id, _)| base(id) == t.id)).collect(),
            _ => vec![],
        };
        let removed: Vec<&str> = match mode {
            Mode::Remove => {
                active.iter().filter(|(id, e)| is_target(id, e) || names.iter().any(|n| n == base(id))).map(|(id, _)| base(id)).collect()
            }
            Mode::Set => active.iter().filter(|(id, e)| !is_target(id, e)).map(|(id, _)| base(id)).collect(),
            _ => vec![],
        };

        let mut series = Look::new(self)?.series(&doc.id)?;
        let Some(series) = series.as_mut() else { bail!("Cannot change recipients: the current document key is not in this session") };
        let without_history = o.without_history && !added.is_empty();
        let rotated = !removed.is_empty() || without_history || mode == Mode::Repair;
        if rotated {
            series.add(series.top() + 1, &random::<32>());
        }
        let (epoch, run) = (series.top(), series.run());
        // Nobody can hand out more than they have.
        let oldest = epoch + 1 - run.len() as u64;
        let since = |e: &Value| e["historyFrom"].as_u64().unwrap_or(1);
        let revealed: Vec<&str> = match mode {
            Mode::Reveal => active.iter().filter(|(id, e)| since(e) > oldest && is_target(id, e)).map(|(id, _)| id.as_str()).collect(),
            _ => vec![],
        };
        let mut to: Vec<Target> = vec![];
        for (id, e) in active.iter().filter(|(id, _)| !removed.contains(&base(id))) {
            // One without a key now stays on the list; `needs_repair` finds it.
            if let Ok(t) = self.tenant.target(&reader_of(id, e))? {
                to.push(Target { from: if revealed.contains(&id.as_str()) { oldest } else { since(e) }, ..t });
            }
        }
        let from = if without_history { epoch } else { oldest };
        let added: Vec<Target> = added.into_iter().map(|t| Target { from, ..t.clone() }).collect();
        to.extend(added.iter().cloned());
        ensure!(!to.is_empty(), "Refusing to leave a sealed document with no recipients");
        let block = seal(&run, epoch, &to, &series.extra)?;

        let mut keys = self.tenant.ring();
        series.put_in(&mut keys, doc.key_id());
        let (now, by) = (clock::now(), &who.signing_public_pem);
        self.write_with(&keys, who, doc, "doc_change", None, Some((block.clone(), without_history)), |d| {
            if !added.is_empty() && list.is_empty() {
                d.set(READERS, json!({}))?;
            }
            for t in &added {
                // The old entry says that they were taken out, whatever others change now.
                let id = if list.contains_key(&t.id) { format!("{}#{epoch}", t.id) } else { t.id.clone() };
                d.set(path![READERS, id.as_str()], Value::Object(t.listed(now, by)))?;
            }
            for id in &revealed {
                match oldest {
                    1 => d.remove(path![READERS, *id, "historyFrom"])?,
                    n => d.set(path![READERS, *id, "historyFrom"], n)?,
                }
            }
            for (id, _) in active.iter().filter(|(id, _)| removed.contains(&base(id))) {
                d.set(path![READERS, id.as_str(), "removedAt"], now)?;
                d.set(path![READERS, id.as_str(), "removedBy"], by.as_str())?;
            }
            Ok(())
        })?;
        let prints: HashSet<&str> = added.iter().map(|t| t.print.as_str()).collect();
        Ok(ReaderChange {
            epoch,
            rotated,
            added: doc.readers()?.into_iter().filter(|r| prints.contains(r.fingerprint.as_str())).collect(),
            removed: active.iter().filter(|(id, _)| removed.contains(&base(id))).map(|(id, e)| Listed::read(id, e, None)).collect(),
            skipped,
        })
    }
}
/// How to find the present key of someone on the list.
fn reader_of(id: &str, e: &Value) -> Reader {
    let label = e["label"].as_str().map(String::from);
    match e["kind"] == "device" {
        true => Reader::Device { fingerprint: e["keyFingerprint"].as_str().unwrap_or(id).into(), label },
        false => Reader::User(base(id).into()),
    }
}

// ---- deposit keys

/// Lets someone write for the readers of a document without being one: they make
/// documents for the public half with `Reader::Key` and `NewDoc::without_me`.
#[derive(Clone, Debug, PartialEq)]
pub struct DepositKey {
    /// Holds the private half, for the readers of the group.
    pub doc_id: String,
    pub group: String,
    pub public_key: String,
    pub fingerprint: String,
    pub created_at: i64,
}
fn deposit_doc_id(print: &str) -> String {
    format!("{DEPOSIT_PREFIX}{}", print.replace(':', "").to_lowercase())
}
impl DepositKey {
    fn read(doc_id: &str, v: &Value) -> Option<(Self, Vec<u8>)> {
        let text = |k: &str| v[k].as_str().filter(|s| !s.is_empty()).map(String::from);
        let print = text("fingerprint").filter(|p| deposit_doc_id(p) == doc_id && v["form"] == "depositkey")?;
        let created_at = v["createdAt"].as_f64().unwrap_or(0.0) as i64;
        let key = Self { doc_id: doc_id.into(), group: text("group")?, public_key: text("publicKey")?, fingerprint: print, created_at };
        Some((key, unb64(&text("privateKey")?).ok()?))
    }
}
impl Db<'_> {
    /// Replacing one means making another; the old one stays, so that what was written
    /// for it can still be read.
    pub fn create_deposit_key(&self, group: &str) -> Result<DepositKey> {
        if self.draft.is_some() {
            return Err(DraftNotAllowed("Creating a deposit key").into());
        }
        let pair = OpenPair::rsa()?;
        let print = fingerprint(&pair.public_key);
        let (doc_id, now) = (deposit_doc_id(&print), clock::now());
        let values = json!({ "form": "depositkey", "group": group, "publicKey": pair.public_key,
            "privateKey": b64(&pair.private), "fingerprint": print, "createdAt": now });
        let values = values.as_object().cloned().unwrap_or_default();
        self.create_doc(NewDoc { id: Some(&doc_id), assume_unique_id: true, group: Some(group), values, ..Default::default() })?;
        Ok(DepositKey { doc_id, group: group.into(), public_key: pair.public_key, fingerprint: print, created_at: now })
    }
    /// Those the user can open, the newest first.
    pub fn deposit_keys(&self, group: Option<&str>) -> Result<Vec<DepositKey>> {
        let mut out = vec![];
        for id in self.doc_ids(&["dkey"])? {
            let Ok(doc) = self.get(&id) else { continue };
            let Some((key, _)) = DepositKey::read(&id, &doc.to_json()?) else { continue };
            let is_own = doc.key_id() == key_id(&key.group) && fingerprint(&key.public_key) == key.fingerprint;
            if is_own && group.is_none_or(|g| g == key.group) {
                out.push(key);
            }
        }
        out.sort_by(|a, b| (b.created_at, &a.doc_id).cmp(&(a.created_at, &b.doc_id)));
        Ok(out)
    }
}
