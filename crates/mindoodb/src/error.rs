use mindoodb_core::error;
pub use mindoodb_core::error::ErrorKind;
use std::fmt;
use std::time::Duration;

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// What went wrong, in words for people. For what a program can react to there is [`kind`](Self::kind).
///
/// ```no_run
/// # use mindoodb::{ErrorKind, Tenant};
/// # let password = "";
/// match Tenant::open("data/team", password) {
///     Ok(team) => { /* go on */ }
///     Err(e) if e.kind() == ErrorKind::WrongPassword => { /* ask again */ }
///     Err(e) => eprintln!("{e}"),
/// }
/// ```
pub struct Error(pub(crate) anyhow::Error);
impl Error {
    pub fn kind(&self) -> ErrorKind {
        error::kind(&self.0)
    }
    /// With [`ErrorKind::RateLimited`]: how long the server wants to be left alone, if it said so.
    pub fn retry_after(&self) -> Option<Duration> {
        error::info(&self.0).retry_after
    }
    /// With [`ErrorKind::LinkRefused`] after a wrong PIN: how many more may be wrong, if the server said so.
    pub fn attempts_left(&self) -> Option<u32> {
        error::info(&self.0).attempts_left
    }
    /// With [`ErrorKind::LinkRefused`]: there were too many wrong PINs.
    pub fn is_locked(&self) -> bool {
        error::info(&self.0).is_locked
    }
    /// Deleting was refused, for something is only on this device.
    pub fn is_only_here(&self) -> bool {
        self.kind() == ErrorKind::OnlyHere
    }
    /// An administrator had the tenant deleted from this device, and `sync` did that.
    pub fn is_wiped(&self) -> bool {
        self.kind() == ErrorKind::Wiped
    }
    pub(crate) fn new(text: &'static str) -> Self {
        Self(anyhow::Error::msg(text))
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{:#}", self.0)
    }
}
impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{:?}", self.0)
    }
}
impl std::error::Error for Error {}
impl From<anyhow::Error> for Error {
    fn from(e: anyhow::Error) -> Self {
        Self(e)
    }
}
impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Self(e.into())
    }
}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self(e.into())
    }
}
