//! What a client with its own idea of a database asks beyond reading and writing: readers, history,
//! conflicts, copies, searching. The calls and answers of `MindooDB` in the TypeScript variant, as JSON;
//! see `person.rs` for the tenant.
use super::directory::{Call, Writing};
use super::edit::change_by_steps;
use super::host::state;
use super::person::{reader, refs, Sealing};
use super::{others, App};
use crate::archive::{Archive, ExportOptions, Files, ImportOptions};
use crate::conflicts::{Conflict, Search, Side};
use crate::copy::{Copied, CopyOptions, Feasibility, Obstacle, Selector, Strategy, Target};
use crate::crypto::{b64, unb64};
use crate::db::{Db, StoppedInPart};
use crate::edit::{At, DocumentUpdate, Move, Path, Seg};
use crate::entry::EntryMeta;
use crate::framing::{put_chunk, Reader as Chunks};
use crate::fulltext::TextSearch;
use crate::graph::Graph;
use crate::sealed::{DepositKey, Listed, Reader, ReaderChange, ReaderOptions};
use crate::Identity;
use anyhow::{bail, ensure, Context, Result};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Map, Value};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Readers {
    include_self: bool,
    strict: bool,
    /// "all" or "none"
    history: String,
}
impl Default for Readers {
    fn default() -> Self {
        Self { include_self: true, strict: false, history: "all".into() }
    }
}
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Paging {
    cursor: Option<Offset>,
    limit: Option<f64>,
    include_attribution: bool,
}
#[derive(Deserialize)]
struct Offset {
    offset: f64,
}
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Marks {
    heads: Option<Vec<String>>,
    #[serde(rename = "move")]
    to: Move,
}
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Copying {
    mode: Option<String>,
    target_doc_id: Option<String>,
    id_prefix: Option<String>,
    assume_unique_target_doc_id: bool,
    authorship: Option<String>,
    decryption_key_id: Option<String>,
    provenance: Option<bool>,
    at_timestamp: Option<i64>,
    include_attachments: Option<bool>,
    batch_size: usize,
    bypass_access_control_precheck: bool,
    recipients: Option<Vec<Value>>,
    recipient_options: Sealing,
}
impl Copying {
    fn readers(&self) -> Result<Option<Vec<Reader>>> {
        self.recipients.as_ref().map(|r| r.iter().map(reader).collect()).transpose()
    }
    fn options<'a>(&'a self, readers: Option<&'a [Reader]>, signer: Option<&'a Identity>) -> CopyOptions<'a> {
        let (without_me, strict) = (self.recipient_options.include_self == Some(false), self.recipient_options.strict);
        CopyOptions {
            history: self.mode.as_deref() == Some("history"),
            target: match self.target_doc_id.as_deref() {
                None | Some("new") => Target::New,
                Some("same") => Target::Same,
                Some(id) => Target::Named(id),
            },
            id_prefix: self.id_prefix.as_deref(),
            assume_unique_id: self.assume_unique_target_doc_id,
            keep_authors: self.authorship.as_deref() == Some("preserve"),
            key_id: self.decryption_key_id.as_deref(),
            without_provenance: self.provenance == Some(false),
            without_attachments: self.include_attachments == Some(false),
            at: self.at_timestamp,
            batch: self.batch_size,
            skip_rules: self.bypass_access_control_precheck,
            signer,
            readers,
            reader_options: ReaderOptions { without_me, strict, ..Default::default() },
            ..Default::default()
        }
    }
}
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Which {
    doc_ids: Vec<String>,
    id_prefix: Option<Value>,
}
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Archiving {
    location: Option<String>,
    tenant_label: Option<String>,
    note: Option<String>,
    decryption_key_id: Option<String>,
    doc_ids: Option<Vec<String>>,
    bypass_access_control_precheck: bool,
}
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Searching {
    fields: Option<Vec<String>>,
    prefix: Option<bool>,
    fuzzy: Value,
    combine_with: Option<String>,
    limit: Option<usize>,
}
pub(super) fn recipient(l: &Listed, epoch: u64) -> Value {
    let mut v = json!({
        "kind": if l.is_device { "device" } else { "user" }, "id": l.id, "keyFingerprint": l.fingerprint, "addedInEpoch": epoch, "sealed": l.sealed,
    });
    if let Some(label) = &l.label {
        v["label"] = json!(label);
    }
    if let Some(from) = l.history_from {
        v["historyFrom"] = json!(from);
    }
    v
}
fn spec(r: &Reader) -> Value {
    match r {
        Reader::User(user) => json!(user),
        Reader::Device { fingerprint, label } => json!({ "device": fingerprint, "label": label }),
        Reader::Key { pem, label } => json!({ "devicePem": pem, "label": label }),
    }
}
fn changed(c: &ReaderChange, entry: &str) -> Value {
    let all = |l: &[Listed]| l.iter().map(|l| recipient(l, c.epoch)).collect::<Vec<_>>();
    let skipped: Vec<_> = c.skipped.iter().map(|(r, why)| json!({ "spec": spec(r), "reason": why })).collect();
    json!({ "epoch": c.epoch, "rotated": c.rotated, "added": all(&c.added), "removed": all(&c.removed), "skipped": skipped, "entryId": entry })
}
fn deposit(k: DepositKey) -> Value {
    json!({ "docId": k.doc_id, "groupDocId": k.group, "publicKeyPem": k.public_key, "fingerprint": k.fingerprint, "createdAt": k.created_at })
}
/// The change an entry stands for, as Automerge names it.
fn hash(id: &str) -> Option<&str> {
    id.rsplit_once('_').map(|(_, h)| h)
}
fn list(m: &EntryMeta, name: &str) -> Value {
    m.extra.get(name).cloned().filter(Value::is_array).unwrap_or(json!([]))
}
fn graph(doc: &str, at: i64, g: &Graph) -> Value {
    let lane = |n: &usize| format!("lane-{n}");
    let entry = |n: &crate::graph::Node| {
        let (m, state) = (&n.entry, if n.deleted { "deleted" } else { "alive" });
        let mut lanes = n.lanes.clone();
        lanes.sort();
        json!({
            "entryId": m.id, "entryType": m.entry_type, "createdAt": m.created_at, "createdByPublicKey": m.created_by_public_key,
            "automergeActorId": n.actor, "dependencyIds": m.dependency_ids, "childEntryIds": n.children,
            "snapshotHeadEntryIds": list(m, "snapshotHeadEntryIds"),
            "snapshotHeadHashes": list(m, "snapshotHeadHashes"),
            "automergeHash": hash(&m.id).filter(|_| m.is_replay()), "isActiveHead": g.heads.contains(&m.id), "isDeleted": n.deleted,
            "isUndelete": m.entry_type == "doc_undelete", "liveStateAfter": state, "branchHeadEntryIds": n.heads,
            "graphLaneIds": lanes.iter().map(lane).collect::<Vec<_>>(), "primaryGraphLaneId": n.lanes.first().map(lane),
            "isMergePoint": n.merge, "isForkPoint": n.fork,
        })
    };
    let branch = |b: &crate::graph::Branch| {
        let of = |id: &str| g.node(id).map(|n| &n.entry);
        let (head, snapshot) = (of(&b.head), b.snapshot.as_deref().and_then(of));
        json!({
            "headEntryId": b.head, "headCreatedAt": head.map(|m| m.created_at), "headCreatedByPublicKey": head.map(|m| &m.created_by_public_key),
            "ancestorEntryIds": b.entries, "compatibleSnapshotEntryId": b.snapshot, "compatibleSnapshotCreatedAt": snapshot.map(|m| m.created_at),
            "isDeleted": b.deleted,
        })
    };
    json!({
        "docId": doc, "timestamp": at, "activeHeadEntryIds": g.heads, "graphLaneIds": (0..g.lanes).map(|n| lane(&n)).collect::<Vec<_>>(),
        "entries": g.nodes.iter().map(entry).collect::<Vec<_>>(), "branches": g.branches.iter().map(branch).collect::<Vec<_>>(),
    })
}

fn feasible(f: &Feasibility) -> Value {
    let reason = |o: &Obstacle| {
        let code = match o {
            Obstacle::DirectoryDatabase => "directory_database",
            Obstacle::SameDocument => "same_database_same_doc_id",
            Obstacle::Flat => "flatten_mode",
            Obstacle::DifferentTenant => "different_tenant",
            Obstacle::DifferentDocId => "different_doc_id",
            Obstacle::DifferentKey => "different_key",
        };
        json!({ "code": code, "message": o.to_string() })
    };
    json!({
        "allowed": f.allowed, "strategy": strategy(f.strategy), "authorshipPreserved": f.keeps_authors(), "willMergeIntoExisting": f.merges,
        "sameStore": f.same_store, "requiresReEncryption": f.reencrypts, "reasons": f.obstacles.iter().map(reason).collect::<Vec<_>>(),
    })
}
fn strategy(s: Strategy) -> &'static str {
    match s {
        Strategy::Flatten => "flatten",
        Strategy::Graft => "graft",
        Strategy::Replay => "replay",
    }
}
fn copied(c: &Copied) -> Value {
    json!({
        "sourceDocId": c.source_id, "targetDocId": c.doc_id, "strategy": strategy(c.strategy), "authorshipPreserved": c.strategy == Strategy::Graft,
        "mergedIntoExisting": c.merged, "copiedEntries": c.entries, "copiedBytes": c.bytes, "copiedAttachments": c.attachments,
        "cancelled": c.cancelled,
    })
}

/// `rows[0].name`
pub(super) fn named(p: &Path) -> String {
    p.0.iter().fold(String::new(), |s, seg| match seg {
        Seg::Index(i) => format!("{s}[{i}]"),
        Seg::Key(k) if s.is_empty() => k.clone(),
        Seg::Key(k) => format!("{s}.{k}"),
    })
}
fn at_entry(m: &EntryMeta) -> Map<String, Value> {
    let Value::Object(v) = json!({
        "entryId": m.id, "createdAt": m.created_at, "receiptOrder": m.receipt_order, "createdByPublicKey": m.created_by_public_key,
    }) else {
        unreachable!()
    };
    v
}
/// The first one is shown.
fn sides(all: &[Side]) -> Value {
    let one = |(i, s): (usize, &Side)| {
        let preview = s.value.as_str().map_or_else(|| s.value.to_string(), String::from);
        json!({ "conflictId": s.id, "preview": preview, "value": s.value, "isWinner": i == 0 })
    };
    all.iter().enumerate().map(one).collect()
}
/// One for each entry that made conflicts, however many fields it is about.
fn conflicts(doc: &str, found: &[Conflict], values: bool) -> Vec<Value> {
    let mut out: Vec<(String, Value)> = vec![];
    for c in found {
        let mut path = json!({ "path": c.path, "pathString": named(&c.path) });
        if values {
            path["values"] = sides(&c.sides);
        }
        if let Some((_, v)) = out.last_mut().filter(|(id, _)| *id == c.entry.id) {
            v["paths"].as_array_mut().expect("made below").push(path);
            continue;
        }
        let mut location = at_entry(&c.entry);
        let heads: Vec<&str> = c.sides.iter().map(|s| s.entry_id.as_str()).filter(|s| !s.is_empty()).collect();
        location.insert("kind".into(), json!("entry-after"));
        location.insert("automergeHeads".into(), heads.iter().filter_map(|h| hash(h)).collect());
        location.insert("headEntryIds".into(), json!(heads));
        out.push((c.entry.id.clone(), json!({ "docId": doc, "location": location, "paths": [path], "open": c.open })));
    }
    out.into_iter().map(|(_, v)| v).collect()
}

impl App {
    /// Answers one call. `None`: this call does not exist here. Bytes are base64.
    pub fn database(&self, db: &str, request: &str) -> Result<Option<String>> {
        let c: Call = serde_json::from_str(request).context("the request is not valid")?;
        Ok(self.answer_for(self.db(db)?, &c.call, &c.args)?.map(|v| v.to_string()))
    }
    fn answer_for(&self, db: Db, call: &str, args: &[Value]) -> Result<Option<Value>> {
        fn arg<T: DeserializeOwned>(args: &[Value], i: usize) -> Result<T> {
            serde_json::from_value(args.get(i).cloned().unwrap_or_default()).with_context(|| format!("argument {} is not valid", i + 1))
        }
        fn options<T: DeserializeOwned + Default>(args: &[Value], i: usize) -> Result<T> {
            Ok(arg::<Option<T>>(args, i)?.unwrap_or_default())
        }
        let text = |i: usize| arg::<String>(args, i);
        let ids = |i: usize| arg::<Vec<String>>(args, i);
        // The last argument of what writes: `Writing`.
        let how: Writing =
            args.last().filter(|v| v.is_object()).map(|v| serde_json::from_value(v.clone())).transpose()?.unwrap_or_default();
        let (db, signer) = (how.to(db)?, how.signer(&self.tenant)?);
        let who = signer.as_ref().unwrap_or(&self.tenant.who);
        let doc = || db.get(&text(0)?);
        Ok(Some(match call {
            "deleteDocument" => db.delete_as(who, &text(0)?).map(|()| Value::Null)?,
            // `[[id, change]]`: an update, or steps as in `write_doc`. If a later part fails, the ones before it are named.
            // `undeleteDocuments` gets the ids, and how many of them are one part.
            "applyDocumentUpdates" | "changeDocuments" | "undeleteDocuments" => {
                let done = if call == "changeDocuments" {
                    change_by_steps(&db, who, arg(args, 0)?)
                } else if call == "undeleteDocuments" {
                    let ids = ids(0)?;
                    db.undelete_all_with(who, &ids.iter().map(String::as_str).collect::<Vec<_>>(), arg(args, 1)?)
                } else {
                    let updates: Vec<(String, DocumentUpdate)> = arg(args, 0)?;
                    let updates: Vec<_> = updates.iter().map(|(id, u)| (id.as_str(), u.clone())).collect();
                    db.update_all_with(who, &updates)
                };
                match done.map_err(|e| e.downcast::<StoppedInPart>()) {
                    Ok(done) => serde_json::to_value(done)?,
                    Err(Ok(s)) => json!({ "changed": s.done.changed, "skipped": s.done.skipped, "failed": format!("{:#}", s.cause) }),
                    Err(Err(e)) => return Err(e),
                }
            }
            "undeleteDocument" => db.undelete_as(who, &text(0)?).map(|()| Value::Null)?,

            // ---- who can read it
            "addRecipients" | "removeRecipients" | "setRecipients" | "repairRecipients" | "revealHistory" => {
                let o: Readers = options(args, 2)?;
                let who: Vec<Reader> = arg::<Vec<Value>>(args, 1)?.iter().map(reader).collect::<Result<_>>()?;
                let (without_me, without_history) = (!o.include_self, o.history == "none");
                let given = ReaderOptions { without_me, strict: o.strict, without_history, signer: signer.as_ref() };
                let mut doc = db.get(&text(0)?)?;
                let done = match call {
                    "addRecipients" => db.add_readers(&mut doc, &who, &given),
                    "removeRecipients" => db.remove_readers(&mut doc, &who, &given),
                    "setRecipients" => db.set_readers(&mut doc, &who, &given),
                    "revealHistory" => db.reveal_history(&mut doc, &who, &given),
                    _ => db.repair_readers(&mut doc, &given),
                }?;
                let heads = doc.heads();
                let last = db.store().doc_metas(&doc.id)?.into_iter().rev().find(|m| heads.iter().any(|h| hash(&m.id) == Some(h)));
                changed(&done, &last.map(|m| m.id).unwrap_or_default())
            }
            "recipientsNeedRepair" => match db.needs_repair(&doc()?)? {
                Some(r) => json!({ "forked": r.forked, "missing": r.missing, "stale": r.stale }),
                None => Value::Null,
            },
            "createDepositKey" => deposit(db.create_deposit_key(&text(0)?)?),
            "listDepositKeys" => db.deposit_keys(arg::<Option<String>>(args, 0)?.as_deref())?.into_iter().map(deposit).collect(),

            // ---- what was before
            "getDocumentHistoryPage" => {
                let o: Paging = options(args, 1)?;
                let from = o.cursor.map_or(0, |c| c.offset.max(0.) as usize);
                let page = db.history_page(&text(0)?, from, o.limit.unwrap_or(100.).max(1.) as usize, o.include_attribution)?;
                let one = |e: crate::history::Event| {
                    let m = e.entry;
                    let mut v = json!({
                        "entryId": m.id, "entryType": m.entry_type, "changeCreatedAt": m.created_at, "changeCreatedByPublicKey": m.created_by_public_key,
                        "dependencyIds": m.dependency_ids, "isDeleted": e.deleted,
                    });
                    if let Some(a) = e.attribution {
                        v["attribution"] = json!(a);
                    }
                    v
                };
                let entries: Vec<Value> = page.events.into_iter().map(one).collect();
                json!({ "entries": entries, "nextCursor": page.next.map(|n| json!({ "offset": n })), "hasMore": page.next.is_some() })
            }
            "restoreDocumentToEntry" => {
                let (id, entry) = (text(0)?, text(1)?);
                let r = db.restore_as(who, &id, &entry)?;
                json!({
                    "docId": id, "restoredFromEntryId": entry, "undeleted": r.undeleted, "changedFields": r.changed, "removedFields": r.removed,
                    "restoredAttachmentIds": r.files_restored, "removedAttachmentIds": r.files_removed,
                })
            }
            // The document at some entries: `[doc, heads, at]`, also if it is deleted then.
            "materialize" => {
                let id = text(0)?;
                let Some(b) = db.branch(&id, &refs(&ids(1)?), args.get(2).and_then(Value::as_f64).map(|t| t as i64))? else {
                    return Ok(Some(Value::Null));
                };
                let last = b.heads.last().context("there is no head")?;
                json!({
                    "docId": id, "headEntryId": last.id, "headEntryIds": b.heads.iter().map(|m| &m.id).collect::<Vec<_>>(),
                    "headCreatedAt": last.created_at, "headCreatedByPublicKey": last.created_by_public_key, "snapshotEntryId": b.snapshot,
                    "entryIdsApplied": b.applied, "branchEntryIds": b.entries, "state": state(b.doc)?,
                })
            }
            "getAllDocumentIdsAtTimestamp" => json!(db.doc_ids_at(arg::<f64>(args, 0)? as i64)?),
            "analyzeDocumentDagAtTimestamp" => {
                let (id, at) = (text(0)?, args.get(1).and_then(Value::as_f64).map(|t| t as i64));
                graph(&id, at.unwrap_or_else(crate::clock::now), &db.graph_with_actors(&id, at)?)
            }
            "describeDocumentDagEntry" => {
                let (id, entry) = (text(0)?, text(1)?);
                let Some(m) = db.store().get_meta(&entry)?.filter(|m| m.doc_id == id && (m.is_replay() || m.entry_type == "doc_snapshot"))
                else {
                    return Ok(Some(Value::Null));
                };
                let decoded = match m.is_replay().then(|| db.describe(&id, &entry)).transpose()?.flatten() {
                    Some(d) => {
                        let mut v = d.decoded;
                        v["touchedPaths"] = json!(d.touched);
                        v["message"] = json!(d.message);
                        if let Some(a) = d.attribution {
                            v["attribution"] = json!(a);
                        }
                        v
                    }
                    None => Value::Null,
                };
                json!({
                    "docId": id, "entryId": m.id, "entryType": m.entry_type, "createdAt": m.created_at, "createdByPublicKey": m.created_by_public_key,
                    "dependencyIds": m.dependency_ids, "snapshotHeadEntryIds": list(&m, "snapshotHeadEntryIds"),
                    "snapshotHeadHashes": list(&m, "snapshotHeadHashes"),
                    "automergeHash": hash(&m.id).filter(|_| m.is_replay()), "decodedChange": decoded,
                })
            }
            // `{ conflicts, resolutions, entries }` of one document
            "conflicts" => {
                let (id, o) = (text(0)?, args.get(1).cloned().unwrap_or_default());
                let search = Search {
                    since: o["since"]["changeSeqAsOf"].as_f64().map(|n| n as i64),
                    open: o["includeUnresolvedFromBefore"] == true,
                    first_only: o["mode"] != "full",
                };
                let found = db.conflicts(&id, &search)?;
                let solved = |r: &crate::conflicts::Resolved| {
                    let mut v = at_entry(&r.entry);
                    for (k, x) in [("type", json!("conflictResolved")), ("docId", json!(id)), ("automergeHash", json!(hash(&r.entry.id)))] {
                        v.insert(k.into(), x);
                    }
                    let mut path = json!({ "path": r.path, "pathString": named(&r.path) });
                    if o["detail"] == "values" {
                        path["values"] = sides(&r.sides);
                    }
                    v.insert("path".into(), path);
                    Value::Object(v)
                };
                json!({
                    "conflicts": conflicts(&id, &found.found, o["detail"] == "values"), "resolutions": found.resolved.iter().map(solved).collect::<Vec<_>>(),
                    "entries": db.store().doc_metas(&id)?.len(),
                })
            }
            "latestChange" => json!({ "changeSeqAsOf": db.latest_change(), "takenAt": crate::clock::now() }),
            // `[{ location, path }]`: what the fields were before
            "getDocumentConflictBaseValues" => {
                let id = text(0)?;
                let found = db.conflicts(&id, &Search { open: true, ..Default::default() })?.found;
                let one = |q: Value| -> Result<Value> {
                    let path: Path = serde_json::from_value(q["path"].clone()).context("the path is not valid")?;
                    let here = found
                        .iter()
                        .rev()
                        .find(|c| c.path == path && (q["location"]["entryId"].is_null() || q["location"]["entryId"] == c.entry.id));
                    let base = here.map(|c| db.before_conflict(&id, c)).transpose()?.flatten();
                    let mut v = json!({ "pathString": named(&path), "baseEntryId": null, "status": "no-base", "preview": null });
                    if let Some(mut d) = base {
                        let head = d.heads().pop();
                        let entry = db.store().doc_metas(&id)?.into_iter().find(|m| hash(&m.id) == head.as_deref());
                        v["baseEntryId"] = json!(entry.map(|m| m.id));
                        v["status"] = json!("no-prior-value");
                        if let Some(value) = d.get(&path)? {
                            v["status"] = json!("available");
                            v["preview"] = json!(value.as_str().map_or_else(|| value.to_string(), String::from));
                            v["value"] = value;
                        }
                    }
                    Ok(v)
                };
                arg::<Vec<Value>>(args, 1)?.into_iter().map(one).collect::<Result<_>>()?
            }
            // Which documents have new changes: `{ docIds, next }`
            "revisedSince" => {
                let all = db.revisions_since(args.first().and_then(Value::as_f64).unwrap_or(0.) as i64)?;
                json!({ "docIds": all.doc_ids(), "next": all.cursor })
            }
            // Those of one document: `{ revisions, next }`
            "docRevisionsSince" => {
                let mut all = db.doc_revisions_since(&text(0)?, args.get(1).and_then(Value::as_f64).unwrap_or(0.) as i64)?;
                let one = |r: crate::history::Revision| -> Result<Value> {
                    let m = r.entry;
                    Ok(json!({
                        "docId": m.doc_id, "entryId": m.id, "entryType": m.entry_type, "trustedTime": r.trusted_time, "witnessed": m.received_at.is_some(),
                        "createdByPublicKey": m.created_by_public_key, "state": state(r.doc)?,
                    }))
                };
                let found: Vec<Value> = all.by_ref().map(|r| one(r?)).collect::<Result<_>>()?;
                json!({ "revisions": found, "next": all.cursor })
            }

            // ---- for editors
            "getTextCursors" => {
                let (path, o): (Path, Marks) = (arg(args, 1)?, options(args, 3)?);
                let mut doc = doc()?;
                let at = |v: &Value| match (v.as_str(), v.as_f64()) {
                    (Some("start"), _) => Ok(At::Start),
                    (Some("end"), _) => Ok(At::End),
                    (_, Some(n)) => Ok(At::Index(n.max(0.) as usize)),
                    _ => bail!("not a position: {v}"),
                };
                let at: Vec<At> = arg::<Vec<Value>>(args, 2)?.iter().map(at).collect::<Result<_>>()?;
                let cursors = doc.cursors(&path, &at, o.to, o.heads.as_deref())?;
                json!({ "path": path, "heads": o.heads.unwrap_or_else(|| doc.heads()), "cursors": cursors })
            }
            "resolveTextCursors" => {
                let (path, o): (Path, Marks) = (arg(args, 1)?, options(args, 3)?);
                let mut doc = doc()?;
                let positions = doc.resolve_cursors(&path, &ids(2)?, o.heads.as_deref())?;
                json!({ "path": path, "heads": o.heads.unwrap_or_else(|| doc.heads()), "positions": positions })
            }
            "exportAutomergeSnapshot" => {
                let mut doc = doc()?;
                json!({ "binary": b64(&doc.to_automerge()), "heads": doc.heads() })
            }
            "applyAutomergeChanges" => {
                let (mut doc, o) = (doc()?, args.get(1).cloned().unwrap_or_default());
                let changes: Vec<Vec<u8>> = ids_of(&o["changes"])?.iter().map(|c| unb64(c)).collect::<Result<_>>()?;
                ensure!(!changes.is_empty(), "Automerge changes patch must include at least one change byte sequence");
                db.merge(&mut doc, &changes)?;
                let since = match &o["replicaHeads"] {
                    Value::Null => Value::Null,
                    heads => {
                        let heads = ids_of(heads)?;
                        let new: Vec<String> = doc.changes_since(&heads)?.iter().map(|c| b64(c)).collect();
                        json!({ "sinceHeads": heads, "changes": new })
                    }
                };
                json!({ "changesSince": since })
            }

            // ---- words
            "unreadFiles" => json!(db.fulltext()?.unread_files(&text(0)?, arg(args, 1)?)?),
            "takeFileText" => db.fulltext()?.take_file_text(&text(0)?, arg::<Option<String>>(args, 1)?.as_deref()).map(|()| Value::Null)?,
            "searchText" => {
                let o: Searching = options(args, 1)?;
                let search = TextSearch {
                    query: text(0)?,
                    fields: o.fields,
                    prefix: o.prefix.unwrap_or(true),
                    fuzzy: if o.fuzzy == true { 0.2 } else { o.fuzzy.as_f64().unwrap_or(0.) },
                    any: o.combine_with.is_some_and(|c| c.eq_ignore_ascii_case("or")),
                };
                json!(db.fulltext()?.search(&search, o.limit)?)
            }

            // ---- copies
            "canCopyDocumentTo" | "copyDocumentTo" | "copyDocumentsTo" => {
                let (tenant, name, o): (Option<String>, String, Copying) = (arg(args, 1)?, text(2)?, options(args, 3)?);
                let readers = o.readers()?;
                let o = o.options(readers.as_deref(), signer.as_ref());
                let elsewhere = tenant.filter(|t| t != self.tenant.id()).map(|t| others::find(&t)).transpose()?;
                let to = match &elsewhere {
                    Some(t) => super::draft::database(t, &name)?,
                    None => self.db(&name)?,
                };
                if call == "canCopyDocumentTo" {
                    return Ok(Some(feasible(&db.can_copy_doc(&text(0)?, &to, &o)?)));
                }
                if call == "copyDocumentTo" {
                    return Ok(Some(copied(&db.copy_doc(&text(0)?, &to, &o)?)));
                }
                let which: Which = arg(args, 0)?;
                let prefixes = match which.id_prefix {
                    None => vec![],
                    Some(Value::String(p)) => vec![p],
                    Some(p) => ids_of(&p)?,
                };
                let r = db.copy_docs(&Selector { ids: &refs(&which.doc_ids), prefixes: &refs(&prefixes) }, &to, &o)?;
                let done: Vec<&Copied> = r.documents.iter().filter(|c| !c.cancelled).collect();
                json!({
                    "documents": r.documents.iter().map(copied).collect::<Vec<_>>(), "copiedDocIds": done.iter().map(|c| &c.doc_id).collect::<Vec<_>>(),
                    "failed": r.failed.iter().map(|(id, e)| json!({ "docId": id, "error": e })).collect::<Vec<_>>(),
                    "copiedEntries": r.entries(), "copiedBytes": r.bytes(), "copiedAttachments": r.attachments(), "cancelled": r.cancelled,
                })
            }

            // ---- taking care
            "getQuarantineLog" => json!(db.quarantine_log()?),
            "getInaccessibleDocumentCount" => json!(db.unreadable_docs()?),
            "purgeDocumentHistory" => {
                let p = db.purge(&text(0)?)?;
                json!({ "docEntriesPurged": p.entries, "attachmentChunksPurged": p.chunks, "attachmentChunksRetained": p.chunks_kept })
            }
            "requestPurgeOfDeletedDocuments" => json!(db.request_purge(&refs(&ids(0)?))?),
            "reclaimIncompleteAttachmentUploads" => {
                let o = args.first().cloned().unwrap_or_default();
                let r = db.reclaim_uploads(o["minAgeMs"].as_f64().unwrap_or(300_000.) as i64)?;
                json!({
                    "scannedLedgers": r.uploads + r.kept + r.recent, "reclaimedUploads": r.uploads, "reclaimedChunks": r.chunks,
                    "keptCommittedUploads": r.kept, "keptRecentUploads": r.recent,
                })
            }
            "getPurgeRequestedDocIds" => json!(db.purge_requested(args.first().is_some_and(|o| o["onlyAccepted"] == true))?),
            "getDocumentPayloads" => match db.payloads(&text(0)?)? {
                None => Value::Null,
                Some(p) => json!({
                    "docId": text(0)?, "changes": p.changes.iter().map(|c| b64(c)).collect::<Vec<_>>(), "heads": p.heads, "decryptionKeyId": p.key_id,
                    "estimate": p.load.bytes().map(|bytes| json!({ "ops": p.load.ops(), "bytes": bytes })),
                }),
            },
            "deleteDocumentWithChange" => {
                db.delete_by(&text(0)?, &unb64(&text(1)?)?, arg::<Option<String>>(args, 2)?.as_deref()).map(|()| Value::Null)?
            }
            _ => return Ok(None),
        }))
    }

    /// Documents with their history and files in a form for keeping. Name and content of each file,
    /// both with their length in front. `options` is JSON.
    pub fn export_archive(&self, db: &str, docs: &[String], options: &str) -> Result<Vec<u8>> {
        let o: Archiving = serde_json::from_str(options).context("the options are not valid")?;
        let given = ExportOptions {
            location: o.location.as_deref(),
            tenant_label: o.tenant_label.as_deref(),
            note: o.note.as_deref(),
            cancel: None,
        };
        let mut out = vec![];
        self.db(db)?.write_archive(&refs(docs), &given, &mut |name, data| {
            put_chunk(&mut out, name.as_bytes());
            put_chunk(&mut out, &data);
            Ok(())
        })?;
        Ok(out)
    }
    /// `files` as `export_archive` returns them. With `only_check` nothing is written, and the answer
    /// is what is there already.
    pub fn import_archive(&self, db: &str, files: &[u8], options: &str, only_check: bool) -> Result<Value> {
        let o: Archiving = serde_json::from_str(options).context("the options are not valid")?;
        let (mut from, mut all) = (Chunks(files), Files::new());
        while let Some(name) = from.next_chunk()? {
            all.insert(String::from_utf8(name.to_vec())?, from.require()?.to_vec());
        }
        let (archive, db) = (Archive::read(all)?, self.db(db)?);
        if only_check {
            let c = db.check_archive(&archive)?;
            return Ok(json!({ "existingDocIds": c.existing, "newDocIds": c.new }));
        }
        let only = o.doc_ids.as_deref().map(refs);
        let given = ImportOptions {
            key_id: o.decryption_key_id.as_deref(),
            doc_ids: only.as_deref(),
            skip_rules: o.bypass_access_control_precheck,
            ..Default::default()
        };
        let r = db.import_archive(&archive, &given)?;
        ensure!(!r.cancelled, "the import was stopped");
        Ok(json!({ "importedDocIds": r.doc_ids, "importedEntries": r.entries, "importedChunks": r.chunks }))
    }
}
fn ids_of(v: &Value) -> Result<Vec<String>> {
    serde_json::from_value(v.clone()).context("this needs a list of texts")
}
