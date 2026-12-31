//! For an app that has an account of its own and keeps the keys itself, such as one that worked
//! with another client of the database before. The core gets the open keys and keeps only the data.
//! Such an app moves entries itself, too.
use super::directory::Writing;
use super::person::{reader, Sealing};
use super::{others, App, Other, SyncRun, Synced, STEPS};
use crate::asked::{answer_here, plain, STORE_METHODS};
use crate::crypto::{b64, random, unb64, EncryptedPrivateKey, Identity};
use crate::db::{none_if_gone, NewDoc};
use crate::entry::Entry;
use crate::framing::{put_chunk, put_json, Reader as Chunks};
use crate::keys::{KeyBag, Version, WrappingKey};
use crate::lock::Mutex;
use crate::person::{Half, Held};
use crate::rpc::{connects_later, Line};
use crate::tenant::{Kind, SharedStore};
use crate::user::{KeyPair, PrivateUserId};
use crate::visible::Visible;
use crate::Tenant;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::path::Path;
use std::sync::Arc;

/// Whom to sync a database with.
pub enum With<'a> {
    /// The address.
    Server(&'a str),
    /// Not as the person here. JSON with `username`, `signingPublicKey` as PEM, and `signingKey` and `encryptionKey` as PKCS#8 in
    /// base64. Without the last one it is that of the person here.
    ServerAs(&'a str, &'a str),
    /// The id of its endpoint.
    Device(&'a str),
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct As {
    username: String,
    signing_public_key: String,
    signing_key: String,
    encryption_key: Option<String>,
}

/// PEM, and PKCS#8 as base64
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OpenKey {
    public_key: String,
    /// Missing if it cannot be opened: another device may give it to this one.
    #[serde(default)]
    private: String,
}
impl OpenKey {
    fn half(&self) -> Result<Half> {
        Ok(Half { public_key: self.public_key.clone(), private: Some(unb64(&self.private)?).filter(|p| !p.is_empty()) })
    }
    /// The private part is nowhere to be found.
    fn public(&self) -> KeyPair {
        let none = String::new;
        let private_key =
            EncryptedPrivateKey { ciphertext: none(), iv: none(), tag: none(), salt: none(), iterations: Value::Null, created_at: None };
        KeyPair { public_key: self.public_key.clone(), private_key }
    }
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DocKey {
    id: String,
    /// Base64
    key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    created_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    added_at: Option<i64>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Keys {
    tenant: String,
    admin_key: String,
    username: String,
    signing: OpenKey,
    encryption: OpenKey,
    /// Of the person, for all their devices.
    user_key: Option<OpenKey>,
    self_grant: Option<OpenKey>,
    keys: Vec<DocKey>,
}
fn put_keys(bag: &mut KeyBag, tenant: &str, keys: Vec<DocKey>) -> Result<()> {
    let put = |k: DocKey| bag.set_added(tenant, &k.id, Version { key: unb64(&k.key)?, created_at: k.created_at, added_at: k.added_at });
    keys.into_iter().try_for_each(put)
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct NewOne {
    id: Option<String>,
    id_prefix: Option<String>,
    assume_unique_id: bool,
    decryption_key_id: Option<String>,
    recipients: Option<Vec<Value>>,
    recipient_options: Option<Sealing>,
    group_key_doc_id: Option<String>,
    initial_values: Map<String, Value>,
    #[serde(flatten)]
    how: Writing,
}

/// One of the four parts of syncing a database.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Part {
    pub files: bool,
    pub sending: bool,
}

pub(super) fn state(mut d: crate::doc::Document) -> Result<Value> {
    let mut v = json!({
        "id": d.id, "deleted": d.deleted, "createdAt": d.created_at, "lastModified": d.last_modified, "keyId": d.key_id(),
        "isAwaitingWitness": d.is_awaiting_witness(), "isWitnessed": d.is_witnessed(), "heads": d.heads(), "data": d.to_json()?,
    });
    if d.is_sealed() {
        let epoch = d.readers_epoch();
        v["recipients"] = d.readers()?.iter().map(|r| super::database::recipient(r, epoch)).collect();
        v["epoch"] = json!(epoch);
    }
    Ok(v)
}
fn kind(files: bool) -> Kind {
    if files {
        Kind::Attachments
    } else {
        Kind::Docs
    }
}

impl App {
    /// `keys` is JSON. New keys come out of `keys_since` again.
    pub fn open_with(dir: &Path, keys: &str) -> Result<Self> {
        let k: Keys = serde_json::from_str(keys).context("the keys are not valid")?;
        let user = PrivateUserId {
            username: k.username.clone(),
            user_signing_key_pair: k.signing.public(),
            user_encryption_key_pair: k.encryption.public(),
            user_key_pair: None,
            device_self_grant_key_pair: None,
        };
        let who = Identity::from_pkcs8(&k.username, &k.signing.public_key, &unb64(&k.signing.private)?, &unb64(&k.encryption.private)?)?;
        let held = Held {
            user_key: k.user_key.as_ref().map(OpenKey::half).transpose()?,
            self_grant: k.self_grant.as_ref().map(OpenKey::half).transpose()?,
            ..Default::default()
        };
        // It is never saved.
        let mut bag = KeyBag::new(WrappingKey::of(random::<32>()));
        put_keys(&mut bag, &k.tenant, k.keys)?;
        let tenant = Tenant::open_with(&k.tenant, &k.admin_key, &user, who, held, bag, Self::location(dir)?)?;
        let account = super::Account { tenant: k.tenant, admin_key: k.admin_key, user, admin: None, server: None };
        Ok(Self {
            tenant: others::opened(tenant),
            dir: dir.into(),
            account: Mutex::new(account),
            admin: Mutex::new(super::AdminState::Closed),
            is_guest: true,
            saved: Mutex::default(),
            syncing: Mutex::default(),
            stop: Default::default(),
            unsettled: Default::default(),
            erased: std::sync::atomic::AtomicU64::new(u64::MAX),
            stream: Default::default(),
            direct: Mutex::default(),
            known: Mutex::default(),
        })
    }
    /// Takes `[{ "id", "key", "createdAt", "addedAt" }]` of this tenant.
    pub fn take_keys(&self, keys: &str) -> Result<()> {
        put_keys(&mut self.tenant.keys(), self.tenant.id(), serde_json::from_str(keys)?)
    }
    /// `{ "cursor", "keys": [..] }` with all versions of what changed after `cursor`.
    pub fn keys_since(&self, cursor: u64) -> Value {
        let bag = self.tenant.keys();
        let mut ids: Vec<&str> = bag.changes_since(cursor).iter().filter(|c| c.tenant == self.tenant.id()).map(|c| &*c.key_id).collect();
        ids.sort_unstable();
        ids.dedup();
        let of = |id: &str| -> Vec<DocKey> {
            let one = |v: &&Version| DocKey { id: id.into(), key: b64(&v.key), created_at: v.created_at, added_at: v.added_at };
            bag.versions(self.tenant.id(), id).iter().map(one).collect()
        };
        json!({ "cursor": bag.cursor(), "keys": ids.into_iter().flat_map(of).collect::<Vec<_>>() })
    }

    // ---- entries

    fn entries_of(&self, db: &str, files: bool) -> Result<SharedStore> {
        super::draft::entries(&self.tenant, db, kind(files))
    }
    /// All of them, or those of one document, without their content.
    pub fn entry_metas(&self, db: &str, files: bool, doc: Option<&str>) -> Result<Value> {
        let store = self.entries_of(db, files)?;
        let store = store.lock().unwrap();
        let found = match doc {
            Some(doc) => store.doc_metas(doc)?,
            None => store.scan(None, usize::MAX)?.0,
        };
        Ok(serde_json::to_value(found)?)
    }
    pub fn entry_ids(&self, db: &str, files: bool) -> Result<Vec<String>> {
        self.entries_of(db, files)?.lock().unwrap().all_ids()
    }
    /// For each one its metadata as JSON and its content, both with their length in front.
    pub fn entries(&self, db: &str, files: bool, ids: &[String]) -> Result<Vec<u8>> {
        let mut out = vec![];
        for e in self.entries_of(db, files)?.lock().unwrap().get(ids)? {
            put_json(&mut out, &e.meta)?;
            put_chunk(&mut out, &e.data);
        }
        Ok(out)
    }
    /// The same the other way. They count like those from a server. How many were refused comes back.
    pub fn take_entries(&self, db: &str, files: bool, entries: &[u8]) -> Result<u32> {
        Ok(self.db(db)?.take_entries(kind(files), unpack(entries)?)?.rejected.len() as u32)
    }
    /// Reads chunks of a file that the app has from somebody else and that do not stay here, see `Db::read_chunks`.
    pub fn read_chunks(&self, db: &str, id: &str, file: &str, entries: &[u8]) -> Result<Vec<u8>> {
        let db = self.db(db)?;
        db.read_chunks(&db.get(id)?, file, unpack(entries)?)
    }
    /// A program that kept its entries itself before gives them to `take_entries` once, and its drafts here.
    /// `info` is one of those that `drafts` lists.
    pub fn take_draft(&self, info: &str) -> Result<()> {
        self.tenant.take_draft(&serde_json::from_str(info).context("this is no draft")?)
    }
    /// How far it is with that, in its own words. Notes `place` first, if there is one. Whatever deletes the
    /// tenant deletes the notes.
    pub fn taken(&self, what: &str, place: Option<&str>) -> Result<Option<String>> {
        let (store, key) = (self.tenant.store(crate::trust::DIRECTORY_DB, Kind::Docs)?, format!("taken:{what}"));
        let mut store = store.lock().unwrap();
        place.map_or(Ok(()), |p| store.set_meta(&key, p))?;
        store.meta(&key)
    }
    /// What another device may ask of a store, with the names and arguments of `STORE_METHODS`, for a
    /// client that has the connection itself. Bytes are base64 here. Entries go through `entries` and
    /// `take_entries`, receipts through `take_receipts`.
    pub fn ask_store(&self, db: &str, files: bool, method: &str, args: &str) -> Result<String> {
        const ELSEWHERE: [&str; 3] = ["getEntries", "putEntries", "applyWitnessReceipts"];
        let allowed: Vec<&str> = STORE_METHODS.into_iter().filter(|m| !ELSEWHERE.contains(m)).collect();
        let args: Vec<Value> = serde_json::from_str(args).context("the arguments are not valid")?;
        let store = self.entries_of(db, files)?;
        let mut out = answer_here(method, &args, db, (&store, &Visible::default()), &*store, &allowed)?;
        plain(&mut out);
        Ok(out.to_string())
    }
    /// Whether content and signature of an entry are right, and somebody signed it who may: now, or if
    /// `db` is given, when a server got it. `entry` is one as in `entries`.
    pub fn is_genuine(&self, db: Option<&str>, entry: &[u8]) -> Result<bool> {
        let (all, d) = (unpack(entry)?, self.tenant.directory()?);
        let [e] = &all[..] else { bail!("this needs one entry") };
        let (m, by) = (&e.meta, &e.meta.created_by_public_key);
        let proven = db.map(|db| d.proven_time(m, db)).transpose()?.flatten();
        let then = proven.is_some_and(|at| d.is_admin_at(by, at) || d.is_granted_at(by, at));
        let is_guest = || db.map_or(Ok(false), |db| self.tenant.is_guest_entry(m, db));
        if !(then || self.tenant.is_trusted(by)? || is_guest()?) {
            return Ok(false);
        }
        let too_old = m.metadata_signature.is_none() && d.needs_metadata_signature(m.received_at.unwrap_or(m.created_at));
        Ok(!too_old && e.verify().is_ok())
    }
    /// Why the first of the entries, from another device, must not be stored whatever the rules say,
    /// see `Db::refuses_from_peer`. The others came with it.
    pub fn refuses_from_device(&self, db: &str, entries: &[u8]) -> Result<Option<String>> {
        let all = unpack(entries)?;
        let first = all.first().context("this needs an entry")?;
        Ok(self.db(db)?.refuses_from_peer(first, &all[1..])?.map(String::from))
    }
    /// The entries that no server has accepted yet, as far as is known here.
    pub fn waiting_ids(&self, db: &str, files: bool) -> Result<Vec<String>> {
        let all = self.entries_of(db, files)?.lock().unwrap().scan(None, usize::MAX)?.0;
        Ok(all.into_iter().filter(|m| m.received_at.is_none()).map(|m| m.id).collect())
    }
    /// What servers said about entries that are here already. `metas` as `entry_metas` gives them.
    pub fn take_receipts(&self, db: &str, files: bool, metas: &str) -> Result<()> {
        self.entries_of(db, files)?.lock().unwrap().apply_receipts(&serde_json::from_str::<Vec<_>>(metas)?)
    }
    /// One database with one other, only the parts from `first` to `last`. Then `sync_part`.
    pub fn start_sync_of(&self, with: With, db: &str, first: Part, last: Part) -> Result<SyncRun> {
        let step = |p: Part| usize::from(p.files) * 2 + usize::from(p.sending);
        let to = match with {
            With::Server(url) => Other::Server(url.trim_end_matches('/').into(), None),
            With::ServerAs(url, who) => {
                let who: As = serde_json::from_str(who).context("this is nobody")?;
                let mine = || Ok(b64(&self.tenant.who.encryption_pkcs8()?));
                let encryption = who.encryption_key.map_or_else(mine, anyhow::Ok)?;
                let who = Identity::from_pkcs8(&who.username, &who.signing_public_key, &unb64(&who.signing_key)?, &unb64(&encryption)?)?;
                Other::Server(url.trim_end_matches('/').into(), Some(Box::new(who)))
            }
            // Whom to trust is up to the program.
            With::Device(id) if connects_later() => Other::Device(Arc::new(Line::without_endpoint(&format!("iroh:{id}")))),
            With::Device(id) => Other::Device(self.line_to_device(id)?),
        };
        let asked = vec![db.to_string()];
        debug_assert!(step(last) < STEPS);
        Ok(SyncRun {
            to,
            dbs: asked.clone(),
            asked,
            done: Synced::default(),
            bytes: 0,
            step: step(first),
            part: 0.,
            until: step(last) + 1,
            closed: None,
            known: None,
            refusals: Some(Arc::default()),
        })
    }

    /// The documents that changed after a place, without their fields. See `changes_since`.
    pub fn changed_docs(&self, db: &str, after: u64, limit: usize) -> Result<Value> {
        let (docs, next, more) = self.db(db)?.changes_part(after as i64, limit)?;
        let one = |c: crate::feed::Change| json!({ "docId": c.doc_id, "lastModified": c.last_modified, "isDeleted": c.deleted, "isReadable": c.readable, "at": c.cursor });
        Ok(json!({ "docs": docs.into_iter().map(one).collect::<Vec<_>>(), "next": next, "more": more }))
    }

    // ---- documents with all that is known about them

    /// `docIds`, or those of deleted documents.
    pub fn doc_ids(&self, db: &str, deleted: bool) -> Result<Vec<String>> {
        let db = self.db(db)?;
        if deleted {
            return db.deleted_doc_ids(&[]);
        }
        // Without checking every entry again.
        match db.summary()?.all_ids()? {
            Some(ids) => Ok(ids),
            None => db.doc_ids(&[]),
        }
    }
    /// None if there is none. A deleted one is there, and says so.
    pub fn doc_state(&self, db: &str, id: &str) -> Result<Option<Value>> {
        let db = self.db(db)?;
        none_if_gone(db.load(id, db.until))?.map(state).transpose()
    }
    /// The same for a time of the past.
    pub fn doc_state_at(&self, db: &str, id: &str, at: i64) -> Result<Option<Value>> {
        self.db(db)?.get_at(id, at)?.map(state).transpose()
    }
    /// Changes one after the other from the one numbered `from` on, with the document as it was right
    /// after them.
    pub fn revisions(&self, db: &str, id: &str, from: usize, limit: usize) -> Result<Value> {
        let db = self.db(db)?;
        let one = |r: Result<crate::history::Revision>| {
            let r = r?;
            Ok(json!({
                "entryId": r.entry.id, "createdAt": r.entry.created_at, "author": r.entry.created_by_public_key,
                "dependencyIds": r.entry.dependency_ids, "attribution": r.attribution, "state": state(r.doc)?,
            }))
        };
        db.history(id)?.skip(from).take(limit).map(one).collect()
    }
    /// All documents with the time they were created, the oldest first.
    pub fn created(&self, db: &str) -> Result<Value> {
        let all = self.db(db)?.list(&[])?;
        Ok(all.into_iter().map(|d| json!({ "docId": d.id, "createdAt": d.created_at, "isDeleted": d.deleted })).collect())
    }
    /// Those whose key is not here.
    pub fn unreadable(&self, db: &str) -> Result<Value> {
        let all = self.db(db)?.unreadable(&[])?;
        let one = |d: crate::db::Unreadable| json!({ "docId": d.id, "createdAt": d.created_at, "decryptionKeyId": d.key_id, "createdByPublicKey": d.author });
        Ok(all.into_iter().map(one).collect())
    }
    /// Whether the rules allow it, without doing it: `create` with the fields, `change` with the whole
    /// document as it would be, `delete` or `undelete`.
    pub fn may(&self, db: &str, what: &str, id: Option<&str>, fields: Option<&str>) -> Result<Value> {
        let db = self.db(db)?;
        let fields: Map<String, Value> = fields.map(serde_json::from_str).transpose()?.unwrap_or_default();
        let doc = || db.load(id.context("which document?")?, None);
        let d = match what {
            "create" => db.can_create(&NewDoc { values: fields, ..Default::default() })?,
            "change" => db.can_change(&doc()?, &fields.into(), None)?,
            "delete" => db.can_delete(&doc()?, None)?,
            "undelete" => db.can_undelete(&doc()?, None)?,
            _ => anyhow::bail!("unknown: {what}"),
        };
        Ok(
            json!({ "allowed": d.allowed, "reason": d.reason, "matchedRuleId": d.rule, "tier": if d.by_fields { "tier2" } else { "tier1" } }),
        )
    }
    /// With the options of the TypeScript variant's `createDocument`. Returns the id.
    pub fn create_doc_with(&self, db: &str, options: &str) -> Result<String> {
        let o: NewOne = serde_json::from_str(options).context("the options are not valid")?;
        let (db, signer) = (o.how.to(self.db(db)?)?, o.how.signer(&self.tenant)?);
        let sealing = o.recipient_options.unwrap_or_default();
        let new = NewDoc {
            id: o.id.as_deref(),
            id_prefix: o.id_prefix.as_deref(),
            assume_unique_id: o.assume_unique_id,
            key_id: o.decryption_key_id.as_deref(),
            readers: o.recipients.map(|r| r.iter().map(reader).collect()).transpose()?,
            without_me: sealing.include_self == Some(false),
            strict: sealing.strict,
            signer: signer.as_ref(),
            group: o.group_key_doc_id.as_deref(),
            values: o.initial_values,
            ..Default::default()
        };
        Ok(db.create_doc(new)?.id)
    }
}

fn unpack(entries: &[u8]) -> Result<Vec<Entry>> {
    let (mut from, mut all) = (Chunks(entries), vec![]);
    while let Some(meta) = from.next_chunk()? {
        all.push(Entry { meta: serde_json::from_slice(meta)?, data: from.require()?.to_vec() });
    }
    Ok(all)
}
