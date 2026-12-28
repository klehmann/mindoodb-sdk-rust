//! Fixed rules of the databases every tenant has (reference:
//! `builtinDbInvariants.ts`). No policy lifts them.
use crate::login::same_key;
use crate::rights::{JOIN_REQUESTS_DB, USER_DIRECTORY_DB};
use crate::trust::{ADMIN_KEY, DIRECTORY_DB, WITNESS};
use anyhow::Result;
use automerge::{AutoCommit, ObjType, ReadDoc, Value, ROOT};

/// Documents in the user directory that belong to the person who made them.
/// Only the owner can read most of them.
const PERSONAL_DOCS: [&str; 13] =
    ["wks_", "dev_", "qtn_", "dcert_", "rcv_", "rpp_", "sgk_", "pbox_", "tbox_", "ptkt_", "pgst_", "pgrv_", "pgex_"];

pub fn is_personal_doc(id: &str) -> bool {
    PERSONAL_DOCS.iter().any(|p| id.starts_with(p))
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Write<'a> {
    pub db: &'a str,
    /// Entry type.
    pub op: &'a str,
    pub doc: &'a str,
    pub signer: &'a str,
    pub root_admin: &'a str,
    /// Delegated administrator when the entry was written.
    pub is_admin: bool,
    /// Hash of the signer's name, if the directory knows the device.
    pub signer_hash: Option<&'a str>,
    /// `username_hash` in the document.
    pub doc_hash: Option<&'a str>,
    /// Hash of who created the document, for personal ones.
    pub creator_hash: Option<&'a str>,
    /// Signed by the server that takes join requests.
    pub by_join_server: bool,
}

/// Why the entry is refused.
pub fn refuse(w: &Write) -> Option<&'static str> {
    let op = match w.op {
        "doc_snapshot" => "doc_change",
        "doc_create" | "doc_change" | "doc_delete" | "doc_undelete" => w.op,
        _ if w.db == DIRECTORY_DB => w.op,
        _ => return None,
    };
    let root = same_key(w.signer, w.root_admin);
    let admin = root || w.is_admin;
    let unless = |ok: bool, why| (!ok).then_some(why);
    if w.db == DIRECTORY_DB {
        if !admin {
            return Some("Admin-only database: only the admin key can modify data");
        }
        let root_only = w.doc.starts_with(ADMIN_KEY) || w.doc.starts_with(WITNESS);
        return unless(root || !root_only, "Only the root admin key may write admin keys and trusted witnesses");
    }
    if w.db == JOIN_REQUESTS_DB {
        return match op {
            "doc_create" if !w.doc.starts_with("jr_") => Some("joinrequests: document ids must start with \"jr_\""),
            "doc_create" => unless(w.by_join_server, "joinrequests: only the server stores join requests"),
            "doc_delete" => unless(admin || w.by_join_server, "joinrequests: only an admin or the server can delete"),
            _ => unless(admin, "joinrequests: only an admin can change a join request"),
        };
    }
    if w.db != USER_DIRECTORY_DB {
        return None;
    }
    let personal = is_personal_doc(w.doc);
    let owner = if personal { w.creator_hash } else { w.doc_hash };
    let mine = owner.is_some() && owner == w.signer_hash;
    match (op, personal) {
        ("doc_create", true) => unless(admin || w.signer_hash.is_some(), "userdirectory: personal documents require a granted device"),
        ("doc_create", false) => unless(admin || mine, "userdirectory: create requires the admin or a matching username_hash"),
        ("doc_delete", true) => unless(admin || mine, "userdirectory: only the owning person or the admin can delete a personal document"),
        ("doc_delete", false) => unless(admin, "userdirectory: only the admin can delete"),
        ("doc_undelete", true) => {
            unless(admin || mine, "userdirectory: only the owning person or the admin can undelete a personal document")
        }
        ("doc_undelete", false) => unless(admin || mine, "userdirectory: undelete requires the admin or a matching username_hash"),
        _ if mine => None,
        (_, true) if admin => Some("userdirectory: the admin cannot change a personal document"),
        (_, false) if admin => Some("userdirectory: the admin cannot change userkey documents"),
        (_, true) if owner.is_none() => Some("userdirectory: personal document owner could not be resolved"),
        (_, false) if owner.is_none() => Some("userdirectory: document username_hash could not be resolved"),
        _ if w.signer_hash.is_none() => Some("userdirectory: signer is not a granted device"),
        (_, true) => Some("userdirectory: only the owning person can change a personal document"),
        (_, false) => Some("userdirectory: only the owning person can change"),
    }
}

/// `username_hash` from the decrypted first entry of a document.
pub fn username_hash(first: &[u8]) -> Result<Option<String>> {
    let hash = crate::foreign::guarded(|| {
        let mut am = AutoCommit::new();
        crate::foreign::check_record(first)?;
        am.load_incremental(first)?;
        Ok(match am.get(ROOT, "username_hash")? {
            Some((Value::Object(ObjType::Text), id)) => Some(am.text(&id)?),
            Some((v, _)) => v.as_str().map(String::from),
            None => None,
        })
    })?;
    Ok(hash.filter(|h| !h.is_empty()))
}
