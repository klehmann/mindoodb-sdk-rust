use mindoodb_core::app::{OnlyHere, Wiped};
use std::fmt;

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// What went wrong, in words for people.
pub struct Error(pub(crate) anyhow::Error);
impl Error {
    /// Deleting was refused, for something is only on this device.
    pub fn is_only_here(&self) -> bool {
        self.0.downcast_ref::<OnlyHere>().is_some()
    }
    /// An administrator had the tenant deleted from this device, and `sync` did that.
    pub fn is_wiped(&self) -> bool {
        self.0.downcast_ref::<Wiped>().is_some()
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
