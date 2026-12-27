//! Holds requests to one server back: a client syncs many databases at a time and would
//! otherwise run into the server's limits. Whoever waits longest goes first.
use crate::now_ms;
use crate::transport::origin;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Condvar, LazyLock, Mutex};
use std::time::Duration;

const AT_ONCE: usize = 6;
/// A server may ask for more, but nobody waits that long for a sync.
const LONGEST_PAUSE: Duration = Duration::from_secs(30);
/// For a server that does not say how long.
const USUAL_PAUSE: Duration = Duration::from_secs(1);

pub struct Gate {
    at_once: usize,
    longest: Duration,
    state: Mutex<State>,
    changed: Condvar,
}
#[derive(Default)]
struct State {
    running: usize,
    /// Numbers of those that wait, in the order they came.
    queue: VecDeque<u64>,
    next: u64,
    /// In milliseconds. Browsers have no `Instant`.
    until: i64,
}
impl State {
    /// Also if the clock was set back, it is not longer than `most`.
    fn pause(&self, most: Duration) -> Duration {
        Duration::from_millis((self.until - now_ms()).max(0) as u64).min(most)
    }
}
impl Default for Gate {
    fn default() -> Self {
        Self::new(AT_ONCE, LONGEST_PAUSE)
    }
}

/// The server asked for a pause, and there is no way to wait here.
#[derive(Debug)]
pub struct Paused(pub Duration);

/// Lets the next one through when it goes away.
pub struct Pass<'a>(&'a Gate);
impl Drop for Pass<'_> {
    fn drop(&mut self) {
        self.0.state.lock().unwrap().running -= 1;
        self.0.changed.notify_all();
    }
}

impl Gate {
    pub fn new(at_once: usize, longest: Duration) -> Self {
        Self { at_once: at_once.max(1), longest, state: Mutex::default(), changed: Condvar::new() }
    }
    /// The one for the server of this address, the same for all its tenants.
    pub fn of(url: &str) -> Arc<Self> {
        static ALL: LazyLock<Mutex<HashMap<String, Arc<Gate>>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
        ALL.lock().unwrap().entry(origin(url).unwrap_or_else(|| url.into())).or_default().clone()
    }

    /// Waits for its turn. Without threads (in a browser) nobody can wait.
    pub fn enter(&self) -> Result<Pass<'_>, Paused> {
        let mut s = self.state.lock().unwrap();
        let me = s.next;
        if cfg!(target_family = "wasm") {
            let pause = s.pause(self.longest);
            if !pause.is_zero() {
                return Err(Paused(pause));
            }
        } else {
            s.next += 1;
            s.queue.push_back(me);
            loop {
                let pause = s.pause(self.longest);
                let my_turn = s.queue.front() == Some(&me) && s.running < self.at_once;
                if my_turn && pause.is_zero() {
                    break;
                }
                s = if my_turn { self.changed.wait_timeout(s, pause).unwrap().0 } else { self.changed.wait(s).unwrap() };
            }
            s.queue.pop_front();
        }
        s.running += 1;
        drop(s);
        // There may be room for one more.
        self.changed.notify_all();
        Ok(Pass(self))
    }

    /// Nothing new starts for so long. Never shortens a pause.
    pub fn pause(&self, how_long: Duration) {
        let until = now_ms().saturating_add(how_long.min(self.longest).as_millis().min(i64::MAX as u128) as i64);
        let mut s = self.state.lock().unwrap();
        s.until = s.until.max(until);
    }
    /// What the server asked for in its answer.
    pub fn pause_as_told(&self, how_long: Option<Duration>) {
        self.pause(how_long.filter(|d| !d.is_zero()).unwrap_or(USUAL_PAUSE));
    }
    pub fn is_paused(&self) -> bool {
        !self.state.lock().unwrap().pause(self.longest).is_zero()
    }
    pub fn running(&self) -> usize {
        self.state.lock().unwrap().running
    }
    pub fn waiting(&self) -> usize {
        self.state.lock().unwrap().queue.len()
    }
}
