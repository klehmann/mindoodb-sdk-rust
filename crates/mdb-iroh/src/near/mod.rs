//! Devices in the same network find each other by themselves, also where there is no internet.
//! Each announces its endpoint by DNS-SD, which Apple calls Bonjour. On Apple's systems the
//! system does it, for an app may not send to a whole network itself; elsewhere a library does.
//! Whoever listens in the network learns that there is an endpoint with this id, and no more.
use iroh::address_lookup::memory::MemoryLookup;
use iroh::{EndpointAddr, EndpointId, TransportAddr};
use mindoodb_core::lock::Mutex;
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

#[cfg(target_vendor = "apple")]
mod apple;
#[cfg(target_vendor = "apple")]
pub(crate) use apple::Near;
#[cfg(not(target_vendor = "apple"))]
mod multicast;
#[cfg(not(target_vendor = "apple"))]
pub(crate) use multicast::Near;

/// An app for iOS names it in its Info.plist, below `NSBonjourServices`.
pub const SERVICE: &str = "_mindoodb._udp";

/// Who is here right now.
#[derive(Clone)]
pub(crate) struct Around {
    me: EndpointId,
    seen: Arc<Mutex<BTreeMap<EndpointId, Vec<SocketAddr>>>>,
    known: MemoryLookup,
}
impl Around {
    pub fn new(me: EndpointId, known: MemoryLookup) -> Self {
        Self { me, seen: Arc::default(), known }
    }
    /// An id is too long for a name in hex digits.
    pub fn my_name(&self) -> String {
        self.me.to_z32()
    }
    /// None for this device and what is no endpoint.
    pub fn read(&self, name: &str) -> Option<EndpointId> {
        EndpointId::from_z32(&name.to_lowercase()).ok().filter(|id| *id != self.me)
    }
    pub fn found(&self, id: EndpointId, ip: Ipv4Addr, port: u16) {
        let at = SocketAddr::from((ip, port));
        let mut seen = self.seen.lock().unwrap();
        let all = seen.entry(id).or_default();
        if all.contains(&at) {
            return;
        }
        // After a restart it has another port.
        all.retain(|a| a.port() == port);
        all.push(at);
        self.known.set_endpoint_info(EndpointAddr::from_parts(id, all.iter().copied().map(TransportAddr::Ip)));
    }
    pub fn gone(&self, id: EndpointId) {
        self.seen.lock().unwrap().remove(&id);
        self.known.remove_endpoint_info(id);
    }
    pub fn ids(&self) -> Vec<String> {
        self.seen.lock().unwrap().keys().map(|id| id.to_string()).collect()
    }
}
