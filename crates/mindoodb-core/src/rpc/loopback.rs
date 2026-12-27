//! Endpoints within one process, for tests and for programs that hold both sides.
use super::{broken, Connection, Endpoint, Locator, Stream};
use crate::crypto::random;
use anyhow::{anyhow, Result};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex, Weak};
use std::time::{Duration, Instant};

struct Queue<T> {
    state: Mutex<(VecDeque<T>, bool)>,
    changed: Condvar,
}
impl<T> Default for Queue<T> {
    fn default() -> Self {
        Self { state: Mutex::new((VecDeque::new(), false)), changed: Condvar::new() }
    }
}
impl<T> Queue<T> {
    /// False if it is closed.
    fn push(&self, v: T) -> bool {
        let mut s = self.state.lock().unwrap();
        if !s.1 {
            s.0.push_back(v);
            self.changed.notify_all();
        }
        !s.1
    }
    /// What is there comes out even after the end.
    fn pop(&self, patience: Option<Duration>) -> Result<Option<T>> {
        let until = patience.map(|p| Instant::now() + p);
        let mut s = self.state.lock().unwrap();
        loop {
            if let Some(v) = s.0.pop_front() {
                return Ok(Some(v));
            }
            if s.1 {
                return Ok(None);
            }
            s = match until {
                None => self.changed.wait(s).unwrap(),
                Some(u) => {
                    let left = u.checked_duration_since(Instant::now()).ok_or_else(|| broken("no answer in time"))?;
                    self.changed.wait_timeout(s, left).unwrap().0
                }
            };
        }
    }
    fn close(&self) {
        self.state.lock().unwrap().1 = true;
        self.changed.notify_all();
    }
}

type Frames = Arc<Queue<Vec<u8>>>;
struct Pipe {
    incoming: Frames,
    outgoing: Frames,
    peer: String,
}
impl Stream for Pipe {
    fn send(&self, frame: &[u8]) -> Result<()> {
        self.outgoing.push(frame.into()).then_some(()).ok_or_else(|| broken("ConnectionLost(ApplicationClosed)"))
    }
    fn recv(&self, patience: Option<Duration>) -> Result<Option<Vec<u8>>> {
        self.incoming.pop(patience)
    }
    fn close(&self) {
        self.incoming.close();
        self.outgoing.close();
    }
    fn peer(&self) -> Option<&str> {
        Some(&self.peer)
    }
}
impl Drop for Pipe {
    fn drop(&mut self) {
        self.close();
    }
}

/// Reaches every other one in this process.
#[derive(Clone)]
pub struct Loopback(Arc<Inner>);
struct Inner {
    id: String,
    ticket: String,
    waiting: Queue<Arc<dyn Stream>>,
    /// How many connections and streams this one has opened.
    connections: AtomicUsize,
    streams: AtomicUsize,
}
static ALL: LazyLock<Mutex<HashMap<String, Weak<Inner>>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

fn base32(b: &[u8]) -> String {
    let (mut out, mut bits, mut have) = (String::new(), 0u32, 0);
    for b in b {
        bits = bits << 8 | *b as u32;
        have += 8;
        while have >= 5 {
            have -= 5;
            out.push(b"abcdefghijklmnopqrstuvwxyz234567"[(bits >> have & 31) as usize] as char);
        }
    }
    if have > 0 {
        out.push(b"abcdefghijklmnopqrstuvwxyz234567"[(bits << (5 - have) & 31) as usize] as char);
    }
    out
}
impl Default for Loopback {
    fn default() -> Self {
        let key: [u8; 32] = random();
        let ticket = format!("endpoint{}", base32(&key));
        let id = Locator::id_of(&ticket).expect("a whole key");
        let (waiting, connections, streams) = Default::default();
        let new = Arc::new(Inner { id: id.clone(), ticket, waiting, connections, streams });
        ALL.lock().unwrap().insert(id, Arc::downgrade(&new));
        Self(new)
    }
}
impl Drop for Inner {
    fn drop(&mut self) {
        ALL.lock().unwrap().remove(&self.id);
    }
}
impl Loopback {
    /// Connections and streams that were opened from here.
    pub fn opened(&self) -> (usize, usize) {
        (self.0.connections.load(Ordering::SeqCst), self.0.streams.load(Ordering::SeqCst))
    }
}

struct To {
    from: Arc<Inner>,
    to: Weak<Inner>,
}
impl Connection for To {
    fn open(&self) -> Result<Arc<dyn Stream>> {
        let to = self.to.upgrade().ok_or_else(|| broken("ConnectionLost"))?;
        let (a, b) = (Frames::default(), Frames::default());
        let here = Pipe { incoming: a.clone(), outgoing: b.clone(), peer: to.id.clone() };
        let there = Pipe { incoming: b, outgoing: a, peer: self.from.id.clone() };
        if !to.waiting.push(Arc::new(there)) {
            return Err(broken("ConnectionLost"));
        }
        self.from.streams.fetch_add(1, Ordering::SeqCst);
        Ok(Arc::new(here))
    }
    fn close(&self) {}
}
impl Endpoint for Loopback {
    fn id(&self) -> &str {
        &self.0.id
    }
    fn ticket(&self) -> Result<String> {
        Ok(self.0.ticket.clone())
    }
    fn connect(&self, ticket: &str) -> Result<Arc<dyn Connection>> {
        let id = Locator::id_of(ticket).ok_or_else(|| anyhow!("{ticket} is not a ticket"))?;
        let to = ALL.lock().unwrap().get(&id).cloned().filter(|w| w.strong_count() > 0);
        let to = to.ok_or_else(|| broken(format!("Unknown loopback peer {ticket}")))?;
        self.0.connections.fetch_add(1, Ordering::SeqCst);
        Ok(Arc::new(To { from: self.0.clone(), to }))
    }
    fn accept(&self) -> Option<Arc<dyn Stream>> {
        self.0.waiting.pop(None).ok().flatten()
    }
    fn close(&self) {
        self.0.waiting.close();
    }
}
