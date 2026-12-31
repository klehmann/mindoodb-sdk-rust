//! What kind of failure an error is, for programs that do something about it: ask for the password again, wait, or
//! say that there is no connection. The text of an error is for people and says more.
//!
//! This is the only place that decides it. Whoever adds a type of error that a program can react to adds it here, too.
use crate::archive::ArchiveError;
use crate::draft::DraftNotAllowed;
use crate::expr::SyntaxError;
use crate::query::QueryError;
use crate::rescue::{Problem, RecoveryError};
use crate::{app, doc, guard, guest, join_inbox, load, rpc, schema, server_admin, sqlite, statement, store, sync, tenant, transfer};
use anyhow::Error;
use std::fmt;
use std::io;
use std::time::Duration;

/// There may be more of them in later versions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// It opens nothing: neither the tenant on this device, nor the key of an administrator, nor a sheet for recovery.
    WrongPassword,
    /// No server is set, or none was named.
    NoServer,
    /// The server or the other device cannot be reached, or the connection broke. Trying again later may help.
    Network,
    /// The server was reached, but failed or gave an answer that was not expected.
    Server,
    /// The server wants to be left alone for a while, see [`ErrorInfo::retry_after`].
    RateLimited,
    /// The rules of the tenant do not allow it.
    AccessDenied,
    /// The server does not let this device in: it does not know it, or not any more. The device itself has not heard of being
    /// revoked. Programs best treat both alike.
    NotMember,
    /// An administrator took the access away, and this device knows it from the directory.
    Revoked,
    /// An administrator had the tenant deleted from this device, and that is done.
    Wiped,
    /// Deleting would lose changes that are only on this device.
    OnlyHere,
    /// There is no such document, or nothing in it counts.
    NotFound,
    /// The document was deleted.
    Deleted,
    /// Something it needs has not been synced to this device yet.
    NotHereYet,
    /// Too large for this device or for the server.
    TooLarge,
    /// A newer version of the program wrote the data.
    UpdateNeeded,
    /// A file is damaged, or encrypted with another key.
    Damaged,
    /// A file of this device cannot be read or written, for example because the disk is full.
    Storage,
    /// An invitation or a guest's link is not good any more, or the PIN is wrong; see [`ErrorInfo::attempts_left`].
    LinkRefused,
    /// Coming back after the loss of all devices does not work like this.
    RecoveryRefused,
    /// The call is wrong, for example a query or a formula. It is for whoever writes the program.
    Invalid,
    /// A panic: a mistake in this library.
    Bug,
    /// Anything else.
    Other,
}
impl ErrorKind {
    pub const ALL: [Self; 22] = [
        Self::WrongPassword,
        Self::NoServer,
        Self::Network,
        Self::Server,
        Self::RateLimited,
        Self::AccessDenied,
        Self::NotMember,
        Self::Revoked,
        Self::Wiped,
        Self::OnlyHere,
        Self::NotFound,
        Self::Deleted,
        Self::NotHereYet,
        Self::TooLarge,
        Self::UpdateNeeded,
        Self::Damaged,
        Self::Storage,
        Self::LinkRefused,
        Self::RecoveryRefused,
        Self::Invalid,
        Self::Bug,
        Self::Other,
    ];
    /// For other languages. A name never changes.
    pub fn name(self) -> &'static str {
        match self {
            Self::WrongPassword => "wrongPassword",
            Self::NoServer => "noServer",
            Self::Network => "network",
            Self::Server => "server",
            Self::RateLimited => "rateLimited",
            Self::AccessDenied => "accessDenied",
            Self::NotMember => "notMember",
            Self::Revoked => "revoked",
            Self::Wiped => "wiped",
            Self::OnlyHere => "onlyHere",
            Self::NotFound => "notFound",
            Self::Deleted => "deleted",
            Self::NotHereYet => "notHereYet",
            Self::TooLarge => "tooLarge",
            Self::UpdateNeeded => "updateNeeded",
            Self::Damaged => "damaged",
            Self::Storage => "storage",
            Self::LinkRefused => "linkRefused",
            Self::RecoveryRefused => "recoveryRefused",
            Self::Invalid => "invalid",
            Self::Bug => "bug",
            Self::Other => "other",
        }
    }
}
impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// What a program can know about an error besides its text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ErrorInfo {
    pub kind: ErrorKind,
    /// How long the server wants to be left alone, if it said so.
    pub retry_after: Option<Duration>,
    /// So many wrong PINs are left, if the server said so.
    pub attempts_left: Option<u32>,
    /// Too many wrong PINs: the link is locked.
    pub is_locked: bool,
}
impl From<ErrorKind> for ErrorInfo {
    fn from(kind: ErrorKind) -> Self {
        Self { kind, retry_after: None, attempts_left: None, is_locked: false }
    }
}

/// The password does not open what it should. The text says what that was.
#[derive(Debug)]
pub struct WrongPassword(pub &'static str);
impl WrongPassword {
    pub(crate) const HERE: Self = Self("AES-GCM authentication failed");
}
impl fmt::Display for WrongPassword {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for WrongPassword {}

#[derive(Debug)]
pub struct NoServer(pub &'static str);
impl NoServer {
    pub(crate) const SET: Self = Self("no server is set");
    pub(crate) const NAMED: Self = Self("the address of the server is missing");
}
impl fmt::Display for NoServer {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for NoServer {}

/// Also finds what was given a context, and what is one.
fn find<T: std::error::Error + Send + Sync + 'static>(e: &Error) -> Option<&T> {
    e.downcast_ref().or_else(|| e.chain().find_map(|c| c.downcast_ref()))
}

pub fn kind(e: &Error) -> ErrorKind {
    info(e).kind
}
pub fn info(e: &Error) -> ErrorInfo {
    if let Some(r) = find::<transfer::RateLimited>(e) {
        return ErrorInfo { retry_after: r.wait, ..ErrorKind::RateLimited.into() };
    }
    if let Some(r) = find::<guest::GuestRefused>(e) {
        return ErrorInfo { attempts_left: r.attempts_left, is_locked: r.locked, ..ErrorKind::LinkRefused.into() };
    }
    ours(e).or_else(|| foreign(e)).unwrap_or(ErrorKind::Other).into()
}
/// Types of this library. They say more than what caused them, so they come first.
fn ours(e: &Error) -> Option<ErrorKind> {
    use ErrorKind::{
        AccessDenied, Damaged, Deleted, Invalid, Network, NotFound, NotHereYet, NotMember, Other, RateLimited, RecoveryRefused, Revoked,
        Server, TooLarge, UpdateNeeded,
    };
    macro_rules! any {
        ($($t:ty)|+) => { $(find::<$t>(e).is_some())||+ };
    }
    Some(if any!(app::Wiped) {
        ErrorKind::Wiped
    } else if any!(tenant::DeviceAccessRevoked) {
        Revoked
    } else if any!(app::OnlyHere) {
        ErrorKind::OnlyHere
    } else if any!(self::WrongPassword) {
        ErrorKind::WrongPassword
    } else if any!(self::NoServer) {
        ErrorKind::NoServer
    } else if let Some(r) = find::<RecoveryError>(e) {
        match r.problem {
            Problem::WrongPassword => ErrorKind::WrongPassword,
            Problem::NoServer => ErrorKind::NoServer,
            _ => RecoveryRefused,
        }
    } else if let Some(r) = find::<join_inbox::InvitationRefused>(e) {
        match r.status {
            429 => RateLimited,
            500.. => Server,
            _ => ErrorKind::LinkRefused,
        }
    } else if any!(guard::AccessDenied | transfer::AccessDenied) {
        AccessDenied
    } else if any!(transfer::SignInRefused | transfer::InvalidToken) {
        NotMember
    } else if any!(transfer::TooLarge | load::TooLarge) {
        TooLarge
    } else if let Some(r) = find::<sync::Failed>(e) {
        by_status(r.status)
    } else if let Some(r) = find::<server_admin::AdminRefused>(e) {
        by_status(r.status)
    } else if let Some(r) = find::<rpc::Refused>(e) {
        match (r.kind.as_deref(), r.status) {
            (Some("INVALID_TOKEN" | "USER_REVOKED" | "USER_NOT_FOUND"), _) => NotMember,
            (Some("ACCESS_DENIED"), _) => AccessDenied,
            (Some("NETWORK_ERROR"), _) => Network,
            (Some("PAYLOAD_TOO_LARGE"), _) => TooLarge,
            (Some("RATE_LIMITED"), _) => RateLimited,
            (Some("SERVER_ERROR"), _) => Server,
            (Some("MISSING_DEPENDENCY"), _) => NotHereYet,
            (_, Some(status)) => by_status(status),
            (_, None) => Other,
        }
    } else if let Some(gone) = find::<doc::Gone>(e) {
        match gone {
            doc::Gone::Deleted(_) => Deleted,
            doc::Gone::NotFound(_) => NotFound,
        }
    } else if any!(store::MissingDependency) {
        NotHereYet
    } else if any!(schema::SchemaTooNew) {
        UpdateNeeded
    } else if any!(sqlite::NotReadable) {
        Damaged
    } else if let Some(a) = find::<ArchiveError>(e) {
        match a {
            ArchiveError::Format(_) => Damaged,
            ArchiveError::Exists(_) => Invalid,
        }
    } else if any!(QueryError | SyntaxError | DraftNotAllowed | statement::UnknownPurpose | rpc::NotYet) {
        Invalid
    } else {
        return None;
    })
}
/// What a server means that names no reason we know.
fn by_status(status: u16) -> ErrorKind {
    match status {
        401 => ErrorKind::NotMember,
        403 => ErrorKind::AccessDenied,
        413 => ErrorKind::TooLarge,
        429 => ErrorKind::RateLimited,
        _ => ErrorKind::Server,
    }
}
/// Errors of the libraries below: network, SQLite, files.
fn foreign(e: &Error) -> Option<ErrorKind> {
    use rusqlite::ffi::ErrorCode::{DatabaseCorrupt, NotADatabase};
    #[cfg(not(target_family = "wasm"))]
    if let Some(e) = find::<ureq::Error>(e) {
        return Some(if matches!(e, ureq::Error::BadUri(_)) { ErrorKind::Invalid } else { ErrorKind::Network });
    }
    if let Some(e) = find::<rusqlite::Error>(e) {
        let is_damaged = matches!(e.sqlite_error_code(), Some(DatabaseCorrupt | NotADatabase));
        return Some(if is_damaged { ErrorKind::Damaged } else { ErrorKind::Storage });
    }
    // Direct connections fail with these as well, see `rpc::broken`. Files never do with such a kind.
    find::<io::Error>(e).map(|e| match e.kind() {
        io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionRefused
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::NotConnected
        | io::ErrorKind::HostUnreachable
        | io::ErrorKind::NetworkUnreachable
        | io::ErrorKind::NetworkDown
        | io::ErrorKind::TimedOut => ErrorKind::Network,
        _ => ErrorKind::Storage,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::{anyhow, Context};

    #[test]
    fn names_are_different() {
        let names: std::collections::HashSet<_> = ErrorKind::ALL.iter().map(|k| k.name()).collect();
        assert_eq!(names.len(), ErrorKind::ALL.len());
    }
    #[test]
    fn what_a_program_can_react_to() {
        let recovery = |p| anyhow!(RecoveryError::new(p, "no"));
        let refused = |kind: Option<&str>, status| anyhow!(rpc::Refused { message: "no".into(), kind: kind.map(String::from), status });
        let invitation = |status| anyhow!(join_inbox::InvitationRefused { status, code: None, message: "no".into() });
        let failed = |status| anyhow!(sync::Failed { status, message: "no".into() });
        let sqlite = |code| anyhow!(rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(code), None));
        let all = [
            (anyhow!(WrongPassword("no")), ErrorKind::WrongPassword),
            (recovery(Problem::WrongPassword), ErrorKind::WrongPassword),
            (anyhow!(NoServer::SET), ErrorKind::NoServer),
            (recovery(Problem::NoServer), ErrorKind::NoServer),
            (recovery(Problem::TooFew), ErrorKind::RecoveryRefused),
            (rpc::broken("gone"), ErrorKind::Network),
            (failed(500), ErrorKind::Server),
            (failed(404), ErrorKind::Server),
            (failed(401), ErrorKind::NotMember),
            (anyhow!(server_admin::AdminRefused { status: 403, message: "no".into() }), ErrorKind::AccessDenied),
            (anyhow!(transfer::AccessDenied("no".into())), ErrorKind::AccessDenied),
            (anyhow!(transfer::SignInRefused("no".into())), ErrorKind::NotMember),
            (anyhow!(transfer::InvalidToken("no".into())), ErrorKind::NotMember),
            (anyhow!(transfer::TooLarge("no".into())), ErrorKind::TooLarge),
            (refused(Some("ACCESS_DENIED"), Some(403)), ErrorKind::AccessDenied),
            (refused(Some("MISSING_DEPENDENCY"), None), ErrorKind::NotHereYet),
            (refused(None, Some(413)), ErrorKind::TooLarge),
            (refused(None, None), ErrorKind::Other),
            (invitation(410), ErrorKind::LinkRefused),
            (invitation(429), ErrorKind::RateLimited),
            (invitation(502), ErrorKind::Server),
            (anyhow!(tenant::DeviceAccessRevoked { username: "a".into(), wipe_requested: true }), ErrorKind::Revoked),
            (anyhow!(app::Wiped), ErrorKind::Wiped),
            (anyhow!(app::OnlyHere("no".into())), ErrorKind::OnlyHere),
            (anyhow!(doc::Gone::Deleted("a".into())), ErrorKind::Deleted),
            (anyhow!(doc::Gone::NotFound("a".into())), ErrorKind::NotFound),
            (anyhow!(sqlite::NotReadable("a".into())), ErrorKind::Damaged),
            (anyhow!(ArchiveError::Format("no".into())), ErrorKind::Damaged),
            (anyhow!(QueryError { message: "no".into(), code: None }), ErrorKind::Invalid),
            (anyhow!(SyntaxError { message: "no".into(), index: 0 }), ErrorKind::Invalid),
            (sqlite(rusqlite::ffi::SQLITE_FULL), ErrorKind::Storage),
            (sqlite(rusqlite::ffi::SQLITE_CORRUPT), ErrorKind::Damaged),
            (io::Error::from(io::ErrorKind::StorageFull).into(), ErrorKind::Storage),
            (io::Error::from(io::ErrorKind::PermissionDenied).into(), ErrorKind::Storage),
            (anyhow!("anything"), ErrorKind::Other),
        ];
        for (e, expected) in all {
            assert_eq!(kind(&e), expected, "{e:?}");
            // The reason may be further down.
            let e = e.context("while syncing").context("in the evening");
            assert_eq!(kind(&e), expected, "{e:?}");
        }
        // Or be a context itself.
        let e = Err::<(), _>(anyhow!("tag")).context(WrongPassword("no")).context("opening").unwrap_err();
        assert_eq!(kind(&e), ErrorKind::WrongPassword);
    }
    #[test]
    fn what_comes_with_it() {
        let wait = Some(Duration::from_secs(7));
        let e = anyhow!(transfer::RateLimited { message: "slow".into(), wait }).context("while syncing");
        assert_eq!(info(&e), ErrorInfo { retry_after: wait, ..ErrorKind::RateLimited.into() });
        let e = anyhow!(guest::GuestRefused { message: "PIN".into(), locked: false, attempts_left: Some(2) });
        assert_eq!(info(&e), ErrorInfo { attempts_left: Some(2), ..ErrorKind::LinkRefused.into() });
        let e = anyhow!(guest::GuestRefused { message: "PIN".into(), locked: true, attempts_left: None });
        assert!(info(&e).is_locked);
    }
}
