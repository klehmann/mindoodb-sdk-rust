//! Calls for a program that must not wait, as in a browser: there the answer only comes when nothing else runs. The first
//! time a call ends with `NotYet`. Whoever made it takes the `question`, brings the `answer`, and does everything again:
//! what was asked before is then answered at once. So only what may happen twice can be done this way, as a part of a sync.
use super::{broken, read_answer, request, Scope};
use crate::crypto::sha256;
use crate::lock::Mutex;
use anyhow::Result;
use serde_json::Value;
use std::collections::HashMap;

/// The answer comes later.
#[derive(Debug)]
pub struct NotYet;
impl std::fmt::Display for NotYet {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("this address can only be used for a sync here")
    }
}
impl std::error::Error for NotYet {}

#[derive(Clone, Debug, PartialEq)]
pub struct Question {
    /// Of the endpoint.
    pub address: String,
    /// For a stream of its own, which sends one frame back.
    pub frame: Vec<u8>,
}
/// There is nothing else on the stream.
const ID: u64 = 1;

/// What was asked at one address.
#[derive(Default)]
pub struct Later(Mutex<All>);
#[derive(Default)]
struct All {
    /// By the frame that asked.
    answers: HashMap<[u8; 32], Result<Vec<u8>, String>>,
    open: Option<Vec<u8>>,
}
impl Later {
    pub(super) fn ask(&self, method: &str, args: Value, scope: &Scope) -> Result<Value> {
        let mut all = self.0.lock().unwrap();
        // One at a time: what comes after it may depend on it.
        if all.open.is_some() {
            return Err(NotYet.into());
        }
        let frame = request(ID, method, args, scope)?;
        match all.answers.get(&sha256(&frame)) {
            Some(Ok(answer)) => read_answer(ID, answer),
            Some(Err(why)) => Err(broken(why)),
            None => {
                all.open = Some(frame);
                Err(NotYet.into())
            }
        }
    }
    /// Whether something waits for an answer. Then nothing counts that went wrong since.
    pub fn is_open(&self) -> bool {
        self.0.lock().unwrap().open.is_some()
    }
    pub(super) fn question(&self) -> Option<Vec<u8>> {
        self.0.lock().unwrap().open.clone()
    }
    /// To the open question: the frame that came back, or why none came.
    pub fn answer(&self, a: Result<Vec<u8>, String>) {
        let mut all = self.0.lock().unwrap();
        if let Some(frame) = all.open.take() {
            all.answers.insert(sha256(&frame), a);
        }
    }
    /// What was done so far is not done again. The same question from now on is a new one.
    pub fn forget(&self) {
        *self.0.lock().unwrap() = All::default();
    }
}
