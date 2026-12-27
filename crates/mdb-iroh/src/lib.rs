//! Direct connections over Iroh: encrypted, found by public key, through a relay where no
//! direct way exists (reference: `nativeIrohStreamIO.ts`).
//!
//! By default the public relays and name servers of n0 help to find each other. They see
//! who talks to whom, but not what.
use anyhow::{anyhow, ensure, Context, Result};
use iroh::address_lookup::memory::MemoryLookup;
use iroh::endpoint::{presets, Connection as Quic, PortmapperConfig, RecvStream, RelayMode, SendStream};
use iroh::{EndpointAddr, EndpointId, SecretKey, TransportAddr};
use iroh_tickets::endpoint::EndpointTicket;
use mindoodb_core::app::App;
use mindoodb_core::crypto::{random, unb64};
use mindoodb_core::log;
use mindoodb_core::rpc::{broken, Connection, Endpoint, Locator, Stream, MAX_FRAME, PROTOCOL};
use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::runtime::{Handle, Runtime};
use tokio::sync::{mpsc, watch, Mutex, Semaphore};
use tokio::time::timeout;

#[cfg(target_os = "android")]
mod android;
mod near;
pub use near::SERVICE;
use near::{Around, Near};

// Iroh asks it for the name servers.
#[cfg(target_os = "ios")]
#[link(name = "resolv")]
unsafe extern "C" {}

const CONNECT: Duration = Duration::from_secs(30);
/// A device that is only known by its id may just have been switched off.
const CONNECT_DEVICE: Duration = Duration::from_secs(10);
/// How long to wait for a relay before the address is made known.
const ONLINE: Duration = Duration::from_secs(10);
/// A peer that does not take what it asked for.
const SEND: Duration = Duration::from_secs(120);
const MAX_CONNECTIONS: usize = 1024;
/// Streams that nobody has picked up yet.
const WAITING: usize = 64;

/// The key in this file, a new one if there is none. It is the identity of the endpoint:
/// whoever has it can pose as this server's address.
pub fn secret_key(file: &Path) -> Result<[u8; 32]> {
    match std::fs::read_to_string(file) {
        Ok(text) => {
            let text = text.trim();
            let hex = |i: usize| text.get(2 * i..2 * i + 2).and_then(|h| u8::from_str_radix(h, 16).ok());
            let bytes = if text.len() == 64 { (0..32).map(hex).collect() } else { unb64(text).ok() };
            bytes.and_then(|b: Vec<u8>| b.try_into().ok()).with_context(|| format!("{} holds no key of 32 bytes", file.display()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let key: [u8; 32] = random();
            if let Some(dir) = file.parent() {
                std::fs::create_dir_all(dir)?;
            }
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
            let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
            let mut f = o.open(file).with_context(|| format!("cannot create {}", file.display()))?;
            f.write_all(hex.as_bytes())?;
            f.sync_all()?;
            Ok(key)
        }
        Err(e) => Err(anyhow!(e).context(format!("cannot read {}", file.display()))),
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Reach {
    /// With the relays and name servers of n0.
    Everywhere,
    /// Only who can reach this machine's addresses.
    Network,
    /// Only programs on this machine.
    Machine,
}

pub struct IrohEndpoint {
    endpoint: iroh::Endpoint,
    id: String,
    /// Where endpoints are that no name server knows.
    known: MemoryLookup,
    around: Around,
    near: std::sync::Mutex<Option<Near>>,
    incoming: std::sync::Mutex<mpsc::Receiver<Arc<dyn Stream>>>,
    reach: Reach,
    // Last, for the rest needs it.
    rt: Own,
}
/// Ends its threads also where somebody else's runtime drops it.
struct Own(Option<Runtime>);
impl std::ops::Deref for Own {
    type Target = Runtime;
    fn deref(&self) -> &Runtime {
        self.0.as_ref().expect("only taken at the end")
    }
}
impl Drop for Own {
    fn drop(&mut self) {
        let rt = self.0.take();
        aside(move || drop(rt));
    }
}
/// Tokio does not let its threads wait, so another one does it for them.
fn aside(f: impl FnOnce() + Send) {
    if Handle::try_current().is_ok() {
        std::thread::scope(|s| _ = s.spawn(f).join());
    } else {
        f();
    }
}
/// Other devices of the tenant can sync with this one, and this one with them. `label` is what
/// people call it. Without the search for devices nearby, those are still reached over the internet.
pub fn start(app: &Arc<App>, reach: Reach, label: &str) -> Result<()> {
    let endpoint = IrohEndpoint::bind(app.endpoint_key(), reach)?;
    if let Err(e) = endpoint.look_around() {
        ensure!(reach == Reach::Everywhere, "cannot look for devices nearby: {e:#}");
        log!(Warn, "cannot look for devices nearby: {e:#}");
    }
    app.start_direct(Arc::new(endpoint), label)
}
impl IrohEndpoint {
    pub fn bind(key: [u8; 32], reach: Reach) -> Result<Self> {
        #[cfg(target_os = "android")]
        android::prepare();
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(1).thread_name("iroh").enable_all().build()?;
        let known = MemoryLookup::new();
        let endpoint = rt.block_on(async {
            // Without asking the router for an open port, which only helps those outside of the network.
            let alone = || {
                let b = iroh::Endpoint::builder(presets::Minimal).relay_mode(RelayMode::Disabled);
                b.portmapper_config(PortmapperConfig::Disabled)
            };
            let b = match reach {
                Reach::Everywhere => iroh::Endpoint::builder(presets::N0),
                Reach::Network => alone(),
                Reach::Machine => {
                    let local = (std::net::Ipv4Addr::LOCALHOST, 0);
                    alone().clear_ip_transports().bind_addr(local).map_err(|e| anyhow!("{e}"))?
                }
            };
            let bound = b.address_lookup(known.clone()).secret_key(SecretKey::from_bytes(&key)).alpns(vec![PROTOCOL.into()]).bind().await;
            let endpoint = bound.map_err(|e| anyhow!("Iroh cannot start: {e:#}"))?;
            if reach == Reach::Everywhere {
                // Without a relay it still works within the network.
                _ = timeout(ONLINE, endpoint.online()).await;
            }
            // The addresses of this machine are found in the background. A ticket without
            // any leads nowhere.
            let start = Instant::now();
            while endpoint.addr().is_empty() && start.elapsed() < ONLINE {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            anyhow::Ok(endpoint)
        })?;
        let (tx, rx) = mpsc::channel(WAITING);
        rt.spawn(accept(endpoint.clone(), tx));
        let around = Around::new(endpoint.id(), known.clone());
        Ok(Self {
            id: endpoint.id().to_string(),
            endpoint,
            known,
            around,
            near: None.into(),
            reach,
            incoming: rx.into(),
            rt: Own(Some(rt)),
        })
    }
}
impl IrohEndpoint {
    /// Where another endpoint is, by its id. What was said before does not count any more.
    pub fn locate(&self, id: &str, at: &[SocketAddr]) -> Result<()> {
        let id: EndpointId = id.parse().map_err(|e| anyhow!("not an endpoint id: {e}"))?;
        if at.is_empty() {
            self.known.remove_endpoint_info(id);
        } else {
            self.known.set_endpoint_info(EndpointAddr::from_parts(id, at.iter().copied().map(TransportAddr::Ip)));
        }
        Ok(())
    }
    /// Announces this endpoint in the network and looks for others there, until it is closed.
    pub fn look_around(&self) -> Result<()> {
        let mut near = self.near.lock().unwrap();
        if near.is_none() {
            let port = self.endpoint.bound_sockets().iter().find(|a| a.is_ipv4()).context("no IPv4")?.port();
            *near = Some(Near::start(self.around.clone(), port, self.reach == Reach::Machine)?);
        }
        Ok(())
    }
    /// The addresses under which it is reached from this machine or its network.
    pub fn addresses(&self) -> Vec<SocketAddr> {
        self.endpoint.addr().ip_addrs().copied().collect()
    }
}
async fn accept(endpoint: iroh::Endpoint, tx: mpsc::Sender<Arc<dyn Stream>>) {
    let places = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    while let Some(incoming) = endpoint.accept().await {
        let Ok(place) = places.clone().try_acquire_owned() else {
            incoming.refuse();
            continue;
        };
        let tx = tx.clone();
        tokio::spawn(async move {
            let _place = place;
            let Ok(Ok(c)) = timeout(CONNECT, incoming).await else { return };
            let peer = c.remote_id().to_string();
            while let Ok((send, recv)) = c.accept_bi().await {
                if tx.send(Arc::new(Bi::new(send, recv, &peer))).await.is_err() {
                    return;
                }
            }
        });
    }
}
impl Endpoint for IrohEndpoint {
    fn id(&self) -> &str {
        &self.id
    }
    fn ticket(&self) -> Result<String> {
        Ok(EndpointTicket::new(self.endpoint.addr()).to_string())
    }
    fn connect(&self, ticket: &str) -> Result<Arc<dyn Connection>> {
        let to = Locator::parse(ticket)?;
        let patience = if to.ticket.is_empty() { CONNECT_DEVICE } else { CONNECT };
        let addr = match to.endpoint_id {
            // Name servers and `locate` know the rest.
            Some(id) if to.ticket.is_empty() => id.parse::<EndpointId>().map_err(|e| anyhow!("not an endpoint id: {e}"))?.into(),
            _ => {
                let ticket: EndpointTicket = to.ticket.parse().map_err(|e| anyhow!("not a valid ticket: {e}"))?;
                ticket.endpoint_addr().clone()
            }
        };
        let done = self.rt.block_on(async { timeout(patience, self.endpoint.connect(addr, PROTOCOL.as_bytes())).await });
        let connection = done.map_err(|_| broken("no connection in time"))?.map_err(|e| broken(format!("no connection: {e:#}")))?;
        Ok(Arc::new(To { connection, rt: self.rt.handle().clone() }))
    }
    fn accept(&self) -> Option<Arc<dyn Stream>> {
        self.incoming.lock().unwrap().blocking_recv()
    }
    fn nearby(&self) -> Vec<String> {
        self.around.ids()
    }
    fn close(&self) {
        self.near.lock().unwrap().take();
        aside(|| self.rt.block_on(self.endpoint.close()));
    }
}

struct To {
    connection: Quic,
    rt: Handle,
}
impl Connection for To {
    fn open(&self) -> Result<Arc<dyn Stream>> {
        let opened = self.rt.block_on(async { timeout(CONNECT, self.connection.open_bi()).await });
        let (send, recv) = opened.map_err(|_| broken("no stream in time"))?.map_err(|e| broken(e.to_string()))?;
        Ok(Arc::new(self.rt.block_on(async { Bi::new(send, recv, &self.connection.remote_id().to_string()) })))
    }
    fn close(&self) {
        self.connection.close(0u32.into(), b"");
    }
}

struct Bi {
    rt: Handle,
    send: Arc<Mutex<SendStream>>,
    recv: Arc<Mutex<RecvStream>>,
    closed: watch::Sender<bool>,
    peer: String,
}
impl Bi {
    /// Within the runtime.
    fn new(send: SendStream, recv: RecvStream, peer: &str) -> Self {
        let (send, recv) = (Arc::new(Mutex::new(send)), Arc::new(Mutex::new(recv)));
        Self { rt: Handle::current(), send, recv, closed: watch::channel(false).0, peer: peer.into() }
    }
}
/// None at the end of the stream, if it does not come in the middle of a frame.
async fn frame(s: &mut RecvStream) -> Result<Option<Vec<u8>>> {
    let (mut head, mut have) = ([0; 4], 0);
    while have < 4 {
        match s.read(&mut head[have..]).await.map_err(|e| broken(e.to_string()))? {
            Some(n) => have += n,
            None if have == 0 => return Ok(None),
            None => return Err(broken("Iroh stream closed")),
        }
    }
    let size = u32::from_be_bytes(head) as usize;
    ensure!(size <= MAX_FRAME, "Iroh frame too large: {size}");
    // Memory only for what has arrived: anybody can announce a lot.
    let mut out = vec![];
    while out.len() < size {
        let at = out.len();
        out.resize(size.min(at + (64 << 10)), 0);
        let n = s.read(&mut out[at..]).await.map_err(|e| broken(e.to_string()))?;
        out.truncate(at + n.ok_or_else(|| broken("Iroh stream closed"))?);
    }
    Ok(Some(out))
}
impl Stream for Bi {
    fn send(&self, frame: &[u8]) -> Result<()> {
        ensure!(frame.len() <= MAX_FRAME, "Iroh frame too large: {}", frame.len());
        let mut closed = self.closed.subscribe();
        self.rt.block_on(async {
            let mut s = self.send.lock().await;
            let all = async {
                s.write_all(&(frame.len() as u32).to_be_bytes()).await?;
                s.write_all(frame).await
            };
            tokio::select! {
                _ = closed.wait_for(|c| *c) => Err(broken("ConnectionLost")),
                done = timeout(SEND, all) => done.map_err(|_| broken("the other side takes nothing"))?.map_err(|e| broken(e.to_string())),
            }
        })
    }
    fn recv(&self, patience: Option<Duration>) -> Result<Option<Vec<u8>>> {
        let mut closed = self.closed.subscribe();
        self.rt.block_on(async {
            let mut s = self.recv.lock().await;
            let late = async {
                match patience {
                    Some(p) => tokio::time::sleep(p).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                _ = closed.wait_for(|c| *c) => Ok(None),
                f = frame(&mut s) => f,
                _ = late => Err(broken("no answer in time")),
            }
        })
    }
    fn close(&self) {
        if self.closed.send_replace(true) {
            return;
        }
        let (send, recv) = (self.send.clone(), self.recv.clone());
        self.rt.spawn(async move {
            // What was sent still arrives.
            _ = send.lock().await.finish();
            _ = recv.lock().await.stop(0u32.into());
        });
    }
    fn peer(&self) -> Option<&str> {
        Some(&self.peer)
    }
}
impl Drop for Bi {
    fn drop(&mut self) {
        self.close();
    }
}
