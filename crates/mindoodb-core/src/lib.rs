//! Spike: MindooDB core in Rust. Wire- and format-compatible with the
//! TypeScript implementation (entry layout v1, sync-v5, SQLite store schema v1).
pub mod access;
pub mod activity;
pub mod admin_parts;
pub mod admins;
pub mod admissions;
pub mod app;
pub mod archive;
mod asked;
pub mod attribution;
pub mod audience;
pub mod bloom;
pub mod builtin;
pub mod cache;
pub mod certificates;
pub mod clock;
pub mod collate;
pub mod conflicts;
mod contents;
pub mod copy;
pub mod crash;
pub mod crypto;
pub mod db;
mod dense;
pub mod disk;
pub mod distribution;
pub mod doc;
pub mod draft;
pub mod edit;
pub mod entry;
pub mod error;
pub mod expr;
pub mod feed;
pub mod fields;
pub mod files;
pub mod filing;
mod foreign;
pub mod framing;
mod from_device;
pub mod fulltext;
pub mod gate;
pub mod graph;
pub mod guard;
pub mod guest;
pub mod guest_link;
pub mod guests;
pub mod history;
pub mod ids;
pub mod invitations;
pub mod join;
pub mod join_inbox;
pub mod keys;
mod late;
pub mod live;
pub mod load;
pub mod lock;
pub mod log;
pub mod login;
mod merge;
pub mod names;
pub mod parallel;
pub mod past;
pub mod payloads;
pub mod peer_devices;
pub mod people;
pub mod person;
pub mod personal;
pub mod pin;
pub mod plan;
pub mod policy;
pub mod purge;
pub mod quarantine;
pub mod query;
pub mod receipt;
pub mod recovery;
pub mod rescue;
pub mod rights;
pub mod rpc;
pub mod schema;
pub mod sealed;
pub mod server_admin;
pub mod session;
pub mod settings;
pub mod shamir;
pub mod shares;
pub mod sort_key;
pub mod sqlite;
pub mod statement;
pub mod store;
pub mod summary;
pub mod sync;
pub mod tenant;
pub mod time;
pub mod timeline;
pub mod transfer;
mod transport;
#[cfg(target_family = "wasm")]
pub use transport::{answer, forget_answers, is_waiting};
pub mod trust;
pub mod uri;
pub mod user;
pub mod validate;
pub mod value;
pub mod view;
pub mod visible;
pub mod watch;
pub mod written;

pub use crypto::{Identity, KeyRing};
pub use entry::{Entry, EntryMeta};
pub use store::Store;
pub use sync::HttpClient;
pub use tenant::Tenant;
pub use trust::{Directory, Trust};

#[cfg(target_family = "wasm")]
pub fn now_ms() -> i64 {
    js_sys::Date::now() as i64
}
#[cfg(not(target_family = "wasm"))]
pub fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}
