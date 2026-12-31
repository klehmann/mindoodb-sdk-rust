//! MindooDB is a database that people share: documents and files that are on the device, work without a
//! connection, and sync with others through a server that cannot read them.
//!
//! ```no_run
//! use mindoodb::{field, Query, Sort, Tenant};
//! use serde::{Deserialize, Serialize};
//!
//! #[derive(Serialize, Deserialize)]
//! struct Item { title: String, done: bool }
//!
//! # fn main() -> mindoodb::Result<()> {
//! let team = Tenant::create("data/team", "Our shopping", "Anna Smith/Acme", "secret")?;
//! let list = team.database("shopping");
//! list.create(&Item { title: "Milk".into(), done: false })?;
//! for item in list.query::<Item>(Query::from(field("done").eq(false)).sort(Sort::ascending("title")))? {
//!     println!("{} {}", item.id, item.fields.title);
//! }
//! # Ok(()) }
//! ```
//!
//! # Threads and async
//!
//! Calls wait for the disk or the network. [`Tenant`] and [`Database`] can be cloned and used from all threads. In
//! an async program run them where waiting is allowed, such as `tokio::task::spawn_blocking`; what tells about
//! changes takes a closure, which can wake a task.
mod admin_key;
mod administration;
mod database;
mod draft;
mod edit;
mod error;
mod guests;
mod history;
mod keys;
mod live;
mod navigator;
mod provisioning;
mod query;
mod recovery;
mod tenant;
mod values;
mod view;

pub use admin_key::{AdminAccess, AdminKey, AdminKeyRequest, AdminKeySheet, AdminKeyState};
pub use administration::{
    Access, AccessOperation, AccessRule, Admin, AdminRequest, AdminStatus, Administration, GroupMail, Member, MemberDevice, MemberGroup,
    Purge, TeamMailbox, TrustedServer,
};
pub use database::{
    Attachment, BulkChange, Change, ChangedDocument, ChangedDocuments, Conflict, Copying, Creating, Database, Doc, FileWriter, History,
    Hit, ReadableFile, Reader, UnreadFile,
};
pub use draft::{Draft, DraftChanges, DraftDifference, DraftDocument, DraftField, DraftKind};
pub use edit::{EditableText, Edits, Place, Span};
pub use error::{Error, ErrorKind, Result};
pub use guests::{
    CreatedGuestLink, GuestAccess, GuestContent, GuestFile, GuestLink, GuestLinkInfo, GuestLinkOptions, GuestLinkUsage, GuestRefused,
    Guests,
};
pub use history::{
    Agent, AgentRun, AgentRunDocument, AgentRuns, AgentRunsQuery, Bucket, ChangeStat, ChangeStats, ChangesBy, Durations, Entries, Entry,
    HistoryCoverage, HistoryQuery, HistoryRange, HistoryRow, HistoryRows, HistorySetup, HistoryTime, Transition, Transitions, Trend,
    TrendPoint, TrendQuery, ValueDuration,
};
pub use keys::{Keys, NamedKey};
pub use live::{Live, LiveChannel, LiveMessage, Subscription};
pub use navigator::{Children, MergedList, Navigate, Only, RowMarks, ViewNavigator, ViewUpdate};
pub use provisioning::{Audience, Provisioning, PublishedApp, Service, SyncSetup, SyncedDatabase};
pub use query::{field, Filter, Geo, Near, Query, Sort};
pub use recovery::{Help, Recovery, RecoveryContacts, RecoveryProtection};
#[cfg(feature = "direct")]
pub use tenant::Reach;
pub use tenant::{Device, JoinRequest, LocalDatabase, OwnDevice, ServerSubscription, Storage, SyncProgress, SyncResult, Tenant};
pub use values::{Atomic, Bytes, Counter, Timestamp, Vector};
pub use view::{EntryId, ViewPage, ViewRow, ViewRows};

/// The JSON this library speaks, in the version it uses.
pub use serde_json::{self, json, Value};
/// A JSON object.
pub type Object = serde_json::Map<String, Value>;
