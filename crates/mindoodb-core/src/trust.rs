//! Who may sign what, derived from the tenant's `directory` database
//! (docs/accesscontrol.md §5.4, §6.4, §6.5, §6.13 in the TypeScript repo).
//!
//! The root admin key is the only fixed anchor. From it follow delegated admin
//! keys, trusted witnesses and user grants, each with the times at which they
//! were valid. Entries are judged at their trusted time, so revoking a device
//! does not rewrite its earlier work.
//!
//! Devices certified by a person count like those on the grant (`certificates`).
//! Guests have no grant; what they may leave counts by their ticket (`guests`).
//! In `joinrequests` also the server counts that takes them (`is_join_server`).
//! WHAT an author may do is decided by `access`; `judge` does not ask it yet.
use crate::access::{decisive, group_name, is_rule_type, is_write_rule, Rules};
use crate::certificates::{self, Certificate};
use crate::crypto::{sha256_hex, KeyRing};
use crate::entry::EntryMeta;
use crate::guests::Guests;
use crate::lock::Mutex;
use crate::people::devices;
use crate::rights::JOIN_REQUESTS_DB;
use crate::shares::AllShares;
use crate::{foreign, now_ms, Store};
use anyhow::{ensure, Context, Result};
use automerge::{AutoCommit, AutoSerde};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

pub const DIRECTORY_DB: &str = "directory";
/// "Now" as a decision time: the newest known directory state.
pub const HEAD: i64 = i64::MAX;
const CLOCK_SKEW_MS: i64 = 5 * 60 * 1000;
pub(crate) const ADMIN_KEY: &str = "acl_adminkey_";
pub(crate) const WITNESS: &str = "acl_trustedwitness_";
pub(crate) const DEFAULT_POLICY: &str = "acl_defaultpolicy";
pub(crate) const DB_POLICY: &str = "acl_dbpolicy_";

/// Why an entry does not count.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    InvalidSignature,
    UntrustedAuthor,
    InvalidWitnessReceipt,
    /// Builds on an entry that does not count.
    CascadeDependent,
    /// A second `doc_create`.
    OpTypeMismatch,
    /// The fixed rules of the user directory do not allow it.
    Forbidden,
    /// A rule about fields of the document forbids it. Servers cannot see that.
    Tier2Denied,
    /// Another rule forbids it, or the policy.
    Tier1RecheckDenied,
}
impl Reason {
    pub fn name(self) -> &'static str {
        match self {
            Reason::InvalidSignature => "invalid_signature",
            Reason::UntrustedAuthor => "untrusted_author",
            Reason::InvalidWitnessReceipt => "invalid_witness_receipt",
            Reason::CascadeDependent => "cascade_dependent",
            Reason::OpTypeMismatch => "op_type_mismatch",
            Reason::Forbidden => "forbidden",
            Reason::Tier2Denied => "tier2_denied",
            Reason::Tier1RecheckDenied => "tier1_recheck_denied",
        }
    }
    pub fn explain(self) -> &'static str {
        match self {
            Reason::InvalidSignature => "has no valid signature",
            Reason::UntrustedAuthor => "its author was not trusted at the time",
            Reason::InvalidWitnessReceipt => "witness receipt did not verify",
            Reason::CascadeDependent => "causally depends on a quarantined entry",
            Reason::OpTypeMismatch => "signed doc_create but not a genesis change",
            Reason::Forbidden => "breaks a fixed rule of this database",
            Reason::Tier2Denied | Reason::Tier1RecheckDenied => "denied by the tenant's rules",
        }
    }
}

/// Document state after one entry; `data` is None while deleted.
pub(crate) struct Revision {
    pub at: i64,
    pub data: Option<Value>,
}

/// Hashes of the members, by the name of the group.
pub(crate) type Members = BTreeMap<String, BTreeSet<String>>;

/// PEM without whitespace, the form in which keys are compared.
pub(crate) fn norm(pem: &str) -> String {
    pem.split_whitespace().collect()
}

impl EntryMeta {
    /// Order in which a document's entries are replayed.
    pub(crate) fn replay_order(&self) -> (i64, &str) {
        (self.received_at.unwrap_or(self.created_at), &self.id)
    }
    pub(crate) fn is_replay(&self) -> bool {
        matches!(self.entry_type.as_str(), "doc_create" | "doc_change" | "doc_delete" | "doc_undelete")
    }
    pub fn receipt_time(&self) -> Option<i64> {
        self.received_by_public_key.as_ref().and(self.received_date_signature.as_ref()).and(self.received_at)
    }
}

#[derive(Default)]
pub struct Directory {
    pub(crate) root: String,
    /// Keys this device writes with.
    own: HashSet<String>,
    /// Signing key -> [from, to) spans in which some grant listed it.
    grants: HashMap<String, Vec<(i64, i64)>>,
    /// Signing key -> [from, to) with the hash of the user it belonged to.
    owners: HashMap<String, Vec<(i64, i64, String)>>,
    /// Signing key -> since when a grant names it as revoked, with the hash of its user.
    retired: HashMap<String, Vec<(i64, String)>>,
    /// The part of `grants` that comes from certificates.
    certified: HashMap<String, Vec<(i64, i64)>>,
    pub(crate) certificates: Vec<Certificate>,
    /// What people and teams share.
    pub(crate) shares: AllShares,
    /// Read last, because who may let guests in follows from all the rest.
    pub(crate) guests: Guests,
    witnesses: HashMap<String, Vec<(i64, i64)>>,
    /// The keys of all witnesses there ever were, as they were written.
    witness_pems: BTreeSet<String>,
    pub(crate) admins: HashMap<String, States>,
    /// The last change to these has no receipt yet.
    pub(crate) unstamped_admins: HashSet<String>,
    /// A default policy exists and does not switch the checks off.
    enforced: bool,
    /// From this trusted time on, entries need the signature over the metadata.
    metadata_signature_since: Option<i64>,
    /// The same for the keys of people; see `person.rs`.
    generation_signature_since: Option<i64>,
    /// All other `acl_` documents by id: policies, rules, key distributions, purges.
    acl: Vec<(String, States)>,
    /// When the rules changed, and what they were from each time on.
    epochs: Vec<i64>,
    by_epoch: Mutex<HashMap<usize, Arc<Rules>>>,
    groups_by_epoch: Mutex<HashMap<usize, Arc<Members>>>,
    /// Another one each time the directory is read.
    pub(crate) serial: u64,
    /// Current user grants, groups and settings by document id, oldest first.
    pub(crate) records: Vec<(String, Value)>,
    /// Current invitations by document id.
    pub(crate) invitations: Vec<(String, Value)>,
    /// All versions of the documents about groups.
    groups: Vec<States>,
    /// All versions of what is not in `acl`, with the times of servers: grants, groups, witnesses and administrators.
    other_versions: Vec<(String, States)>,
    /// Documents left out for lack of a key.
    pub unreadable: Vec<String>,
    /// Directory entries that were ignored.
    pub refused: Vec<(String, Reason)>,
}

/// The directory at one time. Keys are without whitespace.
pub struct State {
    pub rules: Arc<Rules>,
    /// Signing keys of all devices with a grant.
    pub devices: BTreeSet<String>,
    pub witnesses: BTreeSet<String>,
    /// Hashes of the members, by the name of the group.
    pub groups: BTreeMap<String, BTreeSet<String>>,
}

impl Directory {
    /// Trusts these signing keys at all times and knows nothing else.
    pub(crate) fn of_keys(root_admin_pem: &str, keys: &[String]) -> Self {
        let grants = keys.iter().map(|k| (norm(k), vec![(0, HEAD)])).collect();
        Self { root: norm(root_admin_pem), grants, ..Default::default() }
    }
    /// `personal` is the store of `userdirectory`, with the devices people added
    /// themselves. Without it only those on grants count.
    pub fn load(store: &Store, personal: Option<&Store>, keys: &KeyRing, root_admin_pem: &str) -> Result<Self> {
        Self::load_for(store, personal, keys, root_admin_pem, HashSet::new(), &mut Docs::default())
    }
    /// `own`: signing keys of this device, without whitespace.
    pub(crate) fn load_for(
        store: &Store,
        personal: Option<&Store>,
        keys: &KeyRing,
        root_admin_pem: &str,
        own: HashSet<String>,
        docs: &mut Docs,
    ) -> Result<Self> {
        let certificates = personal.map(|p| certificates::load(p, keys)).transpose()?.unwrap_or_default();
        let shares = personal.map(|p| AllShares::load(p, keys)).transpose()?.unwrap_or_default();
        static READ: AtomicU64 = AtomicU64::new(1);
        let serial = READ.fetch_add(1, Ordering::Relaxed);
        let mut d = Self { root: norm(root_admin_pem), own, certificates, shares, serial, ..Default::default() };
        docs.read(store, keys)?;
        d.refused.extend(docs.all.values().flat_map(|doc| &doc.forged).map(|id| (id.clone(), Reason::InvalidSignature)));
        // First what only the root may write. It decides about all other entries.
        let (root_only, other): (Vec<_>, Vec<_>) =
            docs.all.iter_mut().partition(|(id, _)| id.starts_with(ADMIN_KEY) || id.starts_with(WITNESS));
        // Witnesses as the admin check sees them: un-stamped entries count from
        // their author time, because the check must not depend on itself.
        let mut stamped_by: HashMap<String, Vec<(i64, i64)>> = HashMap::new();
        for (id, doc) in root_only {
            let (mine, foreign): (Vec<_>, Vec<_>) = doc.metas.iter().cloned().partition(|m| norm(&m.created_by_public_key) == d.root);
            d.refused.extend(foreign.into_iter().map(|m| (m.id, Reason::UntrustedAuthor)));
            if id.starts_with(ADMIN_KEY) {
                let last = mine.iter().max_by(|a, b| a.replay_order().cmp(&b.replay_order()));
                let unstamped = last.is_some_and(|m| m.receipt_time().is_none());
                let revs = doc.states(store, keys, &mine, |m| m.received_at.unwrap_or(m.created_at))?;
                let key = revs.iter().rev().find_map(|r| text(r.data.as_ref()?, "signingPublicKey")).map(norm);
                // The document id is derived from the key it speaks for.
                if let Some(k) = key.filter(|k| *id == admin_doc_id(k)) {
                    d.unstamped_admins.extend(unstamped.then(|| k.clone()));
                    d.other_versions.push((id.clone(), doc.states(store, keys, &mine, |m| m.trusted_time(HEAD))?));
                    d.admins.insert(k, revs);
                }
            } else {
                let named = |v: &Value| {
                    let key = text(v, "witnessPublicKey").filter(|_| is_acl(v, "trustedwitness"));
                    key.map(norm).into_iter().collect::<Vec<_>>()
                };
                let revs = doc.states(store, keys, &mine, |m| m.received_at.unwrap_or(m.created_at))?;
                let found = revs.iter().filter_map(|r| r.data.as_ref()).filter(|v| is_acl(v, "trustedwitness"));
                d.witness_pems.extend(found.filter_map(|v| text(v, "witnessPublicKey")).map(String::from));
                add_spans(&mut stamped_by, &revs, named);
                let revs = doc.states(store, keys, &mine, |m| m.trusted_time(HEAD))?;
                add_spans(&mut d.witnesses, &revs, named);
                d.other_versions.push((id.clone(), revs));
            }
        }
        for (id, doc) in other {
            let mut good = vec![];
            for m in &doc.metas {
                match d.judge_directory_entry(m, &stamped_by)? {
                    None => good.push(m.clone()),
                    Some(r) => d.refused.push((m.id.clone(), r)),
                }
            }
            // Servers lack the tenant key. A grant or setting they cannot read
            // gives nothing, so it is left out. An access rule must not vanish
            // that way: then reading the directory fails.
            if !id.starts_with("acl_") && good.iter().any(|m| !keys.has(&m.decryption_key_id)) {
                d.unreadable.push(id.clone());
                continue;
            }
            let revs = doc.states(store, keys, &good, |m| m.trusted_time(HEAD))?;
            let mut spans: HashMap<String, Vec<(i64, i64)>> = HashMap::new();
            add_spans(&mut spans, &revs, granted_keys);
            let hash = revs.iter().rev().find_map(|r| r.data.as_ref()?["username_hash"].as_str()).unwrap_or_default();
            for r in revs.iter() {
                let Some(grant) = r.data.as_ref().filter(|v| v["form"] == "useroperation" && v["type"] == "grantaccess") else { continue };
                for device in devices(grant).iter().filter(|d| d.revoked) {
                    d.retired.entry(norm(&device.signing_public_key)).or_default().push((r.at, hash.to_string()));
                }
            }
            for c in &d.certificates {
                let valid = certified_spans(&revs, c);
                if !valid.is_empty() {
                    d.certified.entry(norm(&c.signing_public_key)).or_default().extend(&valid);
                    spans.entry(norm(&c.signing_public_key)).or_default().extend(valid);
                }
            }
            for (key, spans) in spans {
                d.owners.entry(key.clone()).or_default().extend(spans.iter().map(|(from, to)| (*from, *to, hash.to_string())));
                d.grants.entry(key).or_default().extend(spans);
            }
            if let Some(v) = revs
                .last()
                .and_then(|r| r.data.as_ref())
                .filter(|v| matches!(v["form"].as_str(), Some("useroperation" | "group" | "dbsettings" | "tenantsettings")))
            {
                d.records.push((id.clone(), v.clone()));
            }
            if let Some(v) = revs.last().and_then(|r| r.data.as_ref()).filter(|_| id.starts_with(crate::invitations::PREFIX)) {
                d.invitations.push((id.clone(), v.clone()));
                continue;
            }
            if !id.starts_with("acl_") {
                d.other_versions.push((id.clone(), revs.clone()));
            }
            if !id.starts_with("acl_") && revs.iter().any(|r| r.data.as_ref().is_some_and(is_group)) {
                d.epochs.extend(revs.iter().map(|r| r.at));
                d.groups.push(revs);
                continue;
            }
            if id == DEFAULT_POLICY {
                let head = revs.iter().rev().find_map(|r| r.data.as_ref()).filter(|v| is_acl(v, "defaultpolicy"));
                d.enforced = head.is_some_and(|v| v["disableAllAccessChecksAndPolicies"] != true);
                let since = |k: &str| head.and_then(|v| v[k].as_f64()).map(|v| v as i64);
                d.metadata_signature_since = since("requireMetadataSignatureSince");
                d.generation_signature_since = since("requireUserKeyGenerationSignatureSince");
            }
            if id.starts_with("acl_") {
                d.acl.push((id.clone(), revs));
            }
        }
        let changed = d.acl.iter().flat_map(|(_, revs)| revs.iter().map(|r| r.at));
        d.epochs.extend(changed);
        d.epochs.sort_unstable();
        d.epochs.dedup();
        Ok(d)
    }

    /// An administrator's entry without a receipt counts on the device that wrote it.
    fn counts_here(&self, by: &str) -> bool {
        self.own.contains(&norm(by)) && self.is_admin_at(by, HEAD)
    }
    /// A delegated admin's entry counts elsewhere only with the receipt of a witness
    /// that was trusted then. An offline or backdated one never makes it in.
    fn judge_directory_entry(&self, m: &EntryMeta, witnesses: &HashMap<String, Vec<(i64, i64)>>) -> Result<Option<Reason>> {
        if norm(&m.created_by_public_key) == self.root {
            return Ok(None);
        }
        let Some(at) = m.receipt_time() else {
            return Ok((!self.counts_here(&m.created_by_public_key)).then_some(Reason::UntrustedAuthor));
        };
        if !self.is_admin_at(&m.created_by_public_key, at) {
            return Ok(Some(Reason::UntrustedAuthor));
        }
        Ok((!receipt_ok(m, DIRECTORY_DB, witnesses)?).then_some(Reason::InvalidWitnessReceipt))
    }

    /// Whether a user grant listed the key as an active device at `at`.
    pub fn is_granted_at(&self, pem: &str, at: i64) -> bool {
        covers(&self.grants, pem, at)
    }
    /// Whether the person had added the device themselves.
    pub fn is_certified_at(&self, pem: &str, at: i64) -> bool {
        covers(&self.certified, pem, at)
    }
    pub fn is_witness_at(&self, pem: &str, at: i64) -> bool {
        covers(&self.witnesses, pem, at)
    }

    /// The keys themselves of all witnesses that counted then.
    pub(crate) fn witness_keys_at(&self, at: i64) -> BTreeSet<&str> {
        self.witness_pems.iter().map(String::as_str).filter(|k| self.is_witness_at(k, at)).collect()
    }
    /// Whether join requests with this signature count: of a witness, or of the server
    /// that an administrator named in an invitation. For no other database.
    pub fn is_join_server(&self, pem: &str) -> bool {
        let key = norm(pem);
        let named = |v: &Value| text(v, "serverSigningPublicKey").is_some_and(|k| norm(k) == key);
        self.is_witness_at(pem, HEAD) || self.invitations.iter().any(|(_, v)| named(v))
    }

    /// Every version of every document about people, groups and rights, by the id of the document.
    pub(crate) fn versions(&self) -> impl Iterator<Item = (&str, &States)> {
        self.acl.iter().chain(&self.other_versions).map(|(id, revs)| (id.as_str(), revs))
    }
    /// Policies and rules as they were at `at`.
    pub fn rules_at(&self, at: i64) -> Rules {
        let mut out = Rules::default();
        for (id, revs) in &self.acl {
            let past = &revs[..revs.partition_point(|r| r.at <= at)];
            if id == DEFAULT_POLICY || id.starts_with(DB_POLICY) {
                // Deleting a policy does not lift it: the last version stays.
                let mut versions = past.iter().rev().filter_map(|r| r.data.as_ref());
                let Some(policy) = versions.find(|v| is_acl(v, "defaultpolicy")).cloned() else { continue };
                match id.strip_prefix(DB_POLICY).and_then(unescape) {
                    Some(db) => _ = out.databases.insert(db, policy),
                    None if id == DEFAULT_POLICY => out.default = Some(policy),
                    None => {}
                }
                continue;
            }
            let rule = past.last().and_then(|r| r.data.as_ref()).filter(|v| v["form"] == "accesscontrol" && v["ruleId"].is_string());
            out.rules.extend(rule.filter(|v| is_rule_type(v["type"].as_str().unwrap_or_default())).cloned());
        }
        out
    }
    /// The same, without putting them together each time.
    pub(crate) fn rules_for(&self, at: i64) -> Arc<Rules> {
        let epoch = self.epochs.partition_point(|e| *e <= at);
        self.by_epoch.lock().unwrap().entry(epoch).or_insert_with(|| Arc::new(self.rules_at(at))).clone()
    }
    /// Members of the groups at `at`, as hashes. Several documents may be about one group.
    pub(crate) fn groups_at(&self, at: i64) -> BTreeMap<String, BTreeSet<String>> {
        let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let then = self.groups.iter().filter_map(|revs| revs[..revs.partition_point(|r| r.at <= at)].last()?.data.as_ref());
        for g in then.filter(|v| is_group(v)) {
            let Some(name) = text(g, "groupName") else { continue };
            let members = g["members_hashes"].as_array().into_iter().flatten().filter_map(Value::as_str);
            out.entry(group_name(name)).or_default().extend(members.map(String::from));
        }
        out
    }
    /// The same, without putting them together each time.
    pub(crate) fn groups_for(&self, at: i64) -> Arc<Members> {
        let epoch = self.epochs.partition_point(|e| *e <= at);
        self.groups_by_epoch.lock().unwrap().entry(epoch).or_insert_with(|| Arc::new(self.groups_at(at))).clone()
    }
    /// Everything that verdicts about the entries of a database read as of the time of the
    /// entry, by the time from which it counts, in no order. What they read as of now is in
    /// `Tenant::signers`.
    pub(crate) fn verdict_inputs(&self, db: &str) -> Vec<(i64, String)> {
        let mut out = vec![];
        for (id, revs) in &self.acl {
            let of = id.strip_prefix(DB_POLICY).and_then(unescape);
            if id == DEFAULT_POLICY || of.as_deref() == Some(db) {
                out.extend(revs.iter().map(|r| (r.at, format!("{id} {:?}", r.data.as_ref().map(decisive)))));
            } else if of.is_none() {
                // Of interest as long as it is about this database, and when that ends.
                let mut before = None;
                for r in revs.iter() {
                    let rule = r.data.as_ref().filter(|v| is_write_rule(v, db)).map(Value::to_string);
                    if rule != before {
                        out.push((r.at, format!("{id} {rule:?}")));
                    }
                    before = rule;
                }
            }
        }
        for revs in &self.groups {
            let of = |r: &Revision| r.data.as_ref().filter(|v| is_group(v)).map(|v| format!("{} {}", v["groupName"], v["members_hashes"]));
            let name = revs.iter().find_map(of);
            out.extend(revs.iter().map(|r| (r.at, format!("group {name:?} {:?}", of(r)))));
        }
        for (key, revs) in &self.admins {
            out.extend(revs.iter().map(|r| (r.at, format!("admin {key} {:?}", r.data.as_ref().map(Value::to_string)))));
        }
        let mut spans = |what: &str, key: &str, from: i64, to: i64| {
            out.extend([(from, format!("{what} {key}")), (to, format!("{what} {key} ends"))]);
        };
        for (what, all) in [("granted", &self.grants), ("certified", &self.certified), ("witness", &self.witnesses)] {
            all.iter().for_each(|(key, list)| list.iter().for_each(|(from, to)| spans(what, key, *from, *to)));
        }
        for (key, list) in &self.owners {
            list.iter().for_each(|(from, to, hash)| spans(hash, key, *from, *to));
        }
        out
    }
    /// The administrators whose appointment covers this moment.
    pub(crate) fn admins_now(&self) -> Vec<String> {
        let mut all: Vec<String> = self.admins.keys().filter(|k| self.is_admin_at(k, HEAD)).cloned().collect();
        all.sort();
        all
    }
    /// Every user a device ever belonged to, as hashes.
    pub(crate) fn owners_of(&self, key: &str) -> impl Iterator<Item = &str> {
        self.owners.get(key).into_iter().flatten().map(|(_, _, hash)| hash.as_str())
    }
    /// What the directory said at `at`.
    pub fn state_at(&self, at: i64) -> State {
        let then = |all: &HashMap<String, Vec<(i64, i64)>>| all.keys().filter(|k| covers(all, k, at)).cloned().collect();
        State { rules: self.rules_for(at), devices: then(&self.grants), witnesses: then(&self.witnesses), groups: self.groups_at(at) }
    }
    /// Current documents of one kind, such as `keydistribution`.
    pub(crate) fn acl_docs<'a>(&'a self, kind: &'a str) -> impl Iterator<Item = (&'a String, &'a Value)> {
        self.acl.iter().filter_map(|(id, revs)| Some((id, revs.last()?.data.as_ref()?))).filter(move |(_, v)| is_acl(v, kind))
    }

    /// Hash of the name of the user a device belonged to.
    pub fn user_hash_at(&self, pem: &str, at: i64) -> Option<&str> {
        let spans = self.owners.get(&norm(pem)).into_iter().flatten();
        let then = spans.filter(|(from, to, _)| *from <= at && (at < *to || *to == HEAD)).max_by_key(|(from, _, _)| *from);
        then.map(|(_, _, hash)| hash.as_str())
    }
    /// The person who made something with this device, also if they lost it since.
    pub fn creator_hash_at(&self, pem: &str, at: i64) -> Option<&str> {
        let key = norm(pem);
        let spans = self.owners.get(&key).into_iter().flatten().map(|(from, _, hash)| (from, hash));
        let latest = spans.filter(|(from, _)| **from <= at).max_by_key(|(from, _)| **from);
        // Granted and revoked at one time, it was theirs at no time. The grant still names it.
        let retired = || self.retired.get(&key)?.iter().filter(|(from, _)| *from <= at).max_by_key(|(from, _)| *from).map(|(_, hash)| hash);
        latest.map(|(_, hash)| hash).or_else(retired).map(String::as_str)
    }
    /// Whether the author of the first entry is the person who signed the second
    /// one, perhaps with another device. The first may have lost the device since.
    pub fn is_same_person(&self, creator: (&str, i64), signer: (&str, i64)) -> bool {
        match (self.creator_hash_at(creator.0, creator.1), self.user_hash_at(signer.0, signer.1)) {
            (Some(a), Some(b)) => a == b,
            (None, None) => norm(creator.0) == norm(signer.0),
            _ => false,
        }
    }

    pub fn is_enforced(&self) -> bool {
        self.enforced
    }
    /// Whether an entry that arrives now needs the signature over its metadata.
    pub fn needs_metadata_signature(&self, now: i64) -> bool {
        self.metadata_signature_since.is_some_and(|since| now >= since)
    }

    pub fn metadata_signature_since(&self) -> Option<i64> {
        self.metadata_signature_since
    }
    pub(crate) fn generation_signature_since(&self) -> Option<i64> {
        self.generation_signature_since
    }
    /// Whether an administrator signed the entry: at the time a server confirmed it, or
    /// as of now without a receipt.
    pub(crate) fn is_signed_by_admin(&self, m: &EntryMeta, db_id: &str) -> Result<bool> {
        let by = &m.created_by_public_key;
        match m.receipt_time() {
            _ if norm(by) == self.root => Ok(true),
            Some(at) => Ok(self.is_admin_at(by, at) && receipt_ok(m, db_id, &self.witnesses)?),
            None => Ok(self.counts_here(by)),
        }
    }

    /// When a witness trusted at that time received the entry.
    pub(crate) fn proven_time(&self, m: &EntryMeta, db_id: &str) -> Result<Option<i64>> {
        Ok(if receipt_ok(m, db_id, &self.witnesses)? { m.receipt_time() } else { None })
    }

    /// Judges one entry of a data database. Expects a valid content hash and
    /// author signature (`Entry::verify`), which every pull checks.
    ///
    /// With access control on, an author must have been trusted at the entry's
    /// trusted time, and that time needs a valid receipt. With it off, tenants may
    /// have no trusted witness at all, so grants are judged as of now.
    pub fn judge(&self, m: &EntryMeta, db_id: &str) -> Result<Option<Reason>> {
        let claimed = m.received_at.is_some() || m.received_by_public_key.is_some() || m.received_date_signature.is_some();
        let receipt = claimed && receipt_ok(m, db_id, &self.witnesses)?;
        // An incomplete receipt is an invalid one: `receivedAt` picks the time an
        // author is judged at and is not covered by the author's signature.
        if self.enforced && claimed && !receipt {
            return Ok(Some(Reason::InvalidWitnessReceipt));
        }
        let at = if self.enforced || receipt { m.trusted_time(HEAD) } else { HEAD };
        let by = &m.created_by_public_key;
        // What a device signed before the person withdrew its certificate stays valid.
        let granted = self.is_granted_at(by, if self.enforced { at } else { HEAD }) || receipt && self.is_certified_at(by, at)
            // Otherwise a replica set up after an administrator revoked the device could
            // not read the person's key, and an administrator's key in parts was lost with it. And
            // the person could not take back a sheet that a lost device had made, or a
            // device that it had added.
            || receipt
                && db_id == crate::rights::USER_DIRECTORY_DB
                && ["userkey_", "wks_", "rcv_", "rpp_", "dcert_"].iter().any(|p| m.doc_id.starts_with(p))
                && self.is_granted_at(by, at);
        if !granted
            && !self.is_admin_at(&m.created_by_public_key, at)
            && !self.guests.wrote(m, db_id)
            && !(db_id == JOIN_REQUESTS_DB && self.is_join_server(by))
        {
            return Ok(Some(Reason::UntrustedAuthor));
        }
        if m.metadata_signature.is_none() && self.metadata_signature_since.is_some_and(|since| m.trusted_time(HEAD) >= since) {
            return Ok(Some(Reason::InvalidSignature));
        }
        Ok(None)
    }
}

/// Directory plus the database whose entries are judged.
#[derive(Clone, Copy)]
pub struct Trust<'a> {
    pub directory: &'a Directory,
    pub db_id: &'a str,
}

fn receipt_ok(m: &EntryMeta, db_id: &str, witnesses: &HashMap<String, Vec<(i64, i64)>>) -> Result<bool> {
    let (Some(at), Some(by)) = (m.receipt_time(), &m.received_by_public_key) else {
        return Ok(false);
    };
    Ok(m.receipt_scheme().is_none_or(|s| s == crate::receipt::SCHEME)
        && at <= now_ms().saturating_add(CLOCK_SKEW_MS)
        && covers(witnesses, by, at)
        && m.verify_witness(db_id))
}

fn covers(spans: &HashMap<String, Vec<(i64, i64)>>, pem: &str, at: i64) -> bool {
    // An open span ends at HEAD and includes it.
    spans.get(&norm(pem)).into_iter().flatten().any(|(from, to)| *from <= at && (at < *to || *to == HEAD))
}

fn add_spans(out: &mut HashMap<String, Vec<(i64, i64)>>, revs: &[Revision], keys: impl Fn(&Value) -> Vec<String>) {
    for (i, r) in revs.iter().enumerate() {
        let to = revs.get(i + 1).map_or(HEAD, |n| n.at);
        // Of several revisions at one time only the last counts.
        if to == r.at && i + 1 < revs.len() {
            continue;
        }
        // An open span includes HEAD. One that a change without a receipt ends must not.
        let to = if i + 1 < revs.len() { to.min(HEAD - 1) } else { to };
        for k in r.data.iter().flat_map(&keys) {
            out.entry(k).or_default().push((r.at, to));
        }
    }
}

/// When a certificate counted, by the versions of the grant it belongs to.
fn certified_spans(revs: &[Revision], c: &Certificate) -> Vec<(i64, i64)> {
    // An open span includes HEAD. One that ends there must not.
    let end = c.withdrawn_at.map(|t| t.min(HEAD - 1));
    let mut out = vec![];
    for (i, r) in revs.iter().enumerate() {
        let next = revs.get(i + 1).map_or(HEAD, |n| n.at);
        let Some(grant) = r.data.as_ref().filter(|_| i + 1 == revs.len() || next != r.at) else { continue };
        let (from, to) = (r.at.max(c.issued_at), end.map_or(next, |e| e.min(next)));
        let ok = c.is_from(grant)
            && !granted_keys(grant).is_empty()
            && !devices(grant).iter().any(|d| d.revoked && norm(&d.signing_public_key) == norm(&c.signing_public_key));
        if ok && (from < to || (from, to) == (HEAD, HEAD) && i + 1 == revs.len()) {
            out.push((from, to));
        }
    }
    out
}

/// All versions of a document, shared with everyone who reads the directory.
pub(crate) type States = Arc<Vec<Revision>>;

/// The documents of the directory as read last. Checking signatures and decrypting is
/// most of the work, so only what is new goes through it again.
#[derive(Default)]
pub(crate) struct Docs {
    all: BTreeMap<String, Doc>,
    keys: KeyRing,
    /// The last entry and how often some were deleted.
    at: (i64, u64),
}
#[derive(Default)]
struct Doc {
    metas: Vec<EntryMeta>,
    /// Entries without a valid signature.
    forged: Vec<String>,
    /// By the entries and the times they were put together with. Never more than two.
    states: Vec<(Vec<(i64, String)>, States)>,
}
impl Docs {
    fn read(&mut self, store: &Store, keys: &KeyRing) -> Result<()> {
        if self.keys != *keys || self.at.1 != store.removals() {
            *self = Self { keys: keys.clone(), ..Default::default() };
        }
        let at = (store.max_order(), store.removals());
        for (id, _) in store.changed_docs(self.at.0, None)? {
            let mut doc = Doc::default();
            for e in store.doc_entries(&id)?.into_iter().filter(|e| e.meta.is_replay()) {
                match e.verify() {
                    Ok(()) => doc.metas.push(e.meta),
                    Err(_) => doc.forged.push(e.meta.id),
                }
            }
            self.all.insert(id, doc);
        }
        self.at = at;
        Ok(())
    }
}
impl Doc {
    /// States after each of some of the entries, in the order of `time`.
    fn states(&mut self, store: &Store, keys: &KeyRing, of: &[EntryMeta], time: impl Fn(&EntryMeta) -> i64) -> Result<States> {
        let mut order: Vec<_> = of.iter().map(|m| (time(m), m.created_at, m.id.clone())).collect();
        order.sort();
        let order: Vec<(i64, String)> = order.into_iter().map(|(at, _, id)| (at, id)).collect();
        if let Some((_, known)) = self.states.iter().find(|(o, _)| *o == order) {
            return Ok(known.clone());
        }
        let ids: Vec<String> = order.iter().map(|(_, id)| id.clone()).collect();
        let entries = store.get(&ids)?;
        ensure!(entries.len() == ids.len(), "directory entries disappeared while they were read");
        let (mut am, mut deleted, mut out) = (AutoCommit::new(), false, vec![]);
        for ((at, _), e) in order.iter().zip(&entries) {
            // Failing is safer than skipping: this could be a revocation.
            let plain = keys.decrypt(&e.meta.decryption_key_id, &e.data).with_context(|| format!("directory entry {}", e.meta.id))?;
            foreign::add(&mut am, &plain).with_context(|| format!("directory entry {}", e.meta.id))?;
            match e.meta.entry_type.as_str() {
                "doc_delete" => deleted = true,
                "doc_create" | "doc_undelete" => deleted = false,
                _ => {}
            }
            let data = if deleted { None } else { Some(foreign::guarded(|| Ok(serde_json::to_value(AutoSerde::from(&am))?))?) };
            out.push(Revision { at: *at, data });
        }
        let out = Arc::new(out);
        if self.states.len() > 1 {
            self.states.remove(0);
        }
        self.states.push((order, out.clone()));
        Ok(out)
    }
}

/// Lower-case letters and digits stay, any other byte becomes `_xx`.
pub(crate) fn escape(name: &str) -> String {
    let one = |b: u8| if b.is_ascii_lowercase() || b.is_ascii_digit() { (b as char).to_string() } else { format!("_{b:02x}") };
    name.bytes().map(one).collect()
}
/// `_xx` stands for a byte that document ids cannot contain.
pub(crate) fn unescape(id: &str) -> Option<String> {
    let mut parts = id.split('_');
    let mut out = parts.next()?.as_bytes().to_vec();
    for p in parts {
        out.push(u8::from_str_radix(p.get(..2)?, 16).ok()?);
        out.extend_from_slice(&p.as_bytes()[2..]);
    }
    String::from_utf8(out).ok()
}

pub(crate) fn text<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v[key].as_str().filter(|s| !s.trim().is_empty())
}
pub(crate) fn is_group(v: &Value) -> bool {
    v["form"] == "group" && v["type"] == "group"
}
pub(crate) fn is_acl(v: &Value, kind: &str) -> bool {
    v["form"] == "accesscontrol" && v["type"] == kind
}

/// `acl_adminkey_` + fingerprint; the fingerprint is lower-case hex, which the
/// document id encoding leaves as it is.
pub(crate) fn admin_doc_id(normalized_pem: &str) -> String {
    format!("{ADMIN_KEY}{}", sha256_hex(normalized_pem.as_bytes()))
}

/// Active device keys of a grant document. Once the current list form exists it
/// decides alone, also when it is empty (that is a full revocation).
fn granted_keys(v: &Value) -> Vec<String> {
    if v["form"] != "useroperation" || v["type"] != "grantaccess" || !v["username_hash"].is_string() {
        return vec![];
    }
    let pems: Vec<&str> = if v["userKeyPairs"].is_array() || v["revokedUserKeyPairs"].is_array() {
        v["userKeyPairs"].as_array().into_iter().flatten().filter_map(|p| text(p, "signingPublicKey")).collect()
    } else if let Some(list) = v["userSigningPublicKeys"].as_array() {
        list.iter().filter_map(Value::as_str).collect()
    } else {
        text(v, "userSigningPublicKey").into_iter().collect()
    };
    let mut out: Vec<String> = pems.into_iter().map(norm).filter(|k| !k.is_empty()).collect();
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // ts: AccessControlSchema › default policy id is a valid custom doc id
    // ts: AccessControlSchema › produces regex-valid, reversible ids for component %j
    // ts: AccessControlSchema › encodes distinct components to distinct ids (injective)
    #[test]
    fn names_in_document_ids() {
        let fine =
            |id: &str| id.starts_with(|c: char| c.is_ascii_lowercase()) && id.chars().all(|c| matches!(c, 'a'..='z' | '0'..='9' | '_'));
        assert!(fine(DEFAULT_POLICY));
        let names = "directory|test-db|a.b/c|weird id with spaces|0190-uuid-7-style|under_score|ünïcode|TestDatabase|ALLCAPS";
        for name in names.split('|') {
            let id = escape(name);
            assert!(fine(&format!("{DB_POLICY}{id}")), "{id}");
            assert_eq!(unescape(&id).as_deref(), Some(name));
        }
        assert_eq!((escape("test-db"), escape("a_b"), escape("Sales")), ("test_2ddb".into(), "a_5fb".into(), "_53ales".into()));
        assert_ne!(escape("ab"), escape("a_b"));
    }
}
