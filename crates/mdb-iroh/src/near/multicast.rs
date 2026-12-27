use super::{Around, SERVICE};
use anyhow::Result;
use mdns_sd::{IfKind, ScopedIp, ServiceDaemon, ServiceEvent, ServiceInfo};
#[cfg(target_os = "android")]
use mindoodb_core::log;
use std::net::IpAddr;

pub(crate) struct Near {
    daemon: ServiceDaemon,
    /// Without it Android's Wi-Fi drops what is not for this device alone.
    #[cfg(target_os = "android")]
    _lock: Option<crate::android::MulticastLock>,
}
impl Near {
    pub fn start(around: Around, port: u16, only_here: bool) -> Result<Self> {
        #[cfg(target_os = "android")]
        let _lock = crate::android::MulticastLock::acquire()
            .inspect_err(|e| log!(Warn, "devices nearby may not be found, is CHANGE_WIFI_MULTICAST_STATE in the manifest? {e:#}"))
            .ok();
        let (daemon, name, service) = (ServiceDaemon::new()?, around.my_name(), format!("{SERVICE}.local."));
        if only_here {
            daemon.disable_interface(IfKind::All)?;
            daemon.enable_interface(IfKind::LoopbackV4)?;
        } else {
            daemon.disable_interface(IfKind::IPv6)?;
        }
        let me = ServiceInfo::new(&service, &name, &format!("{name}.local."), "", port, &[("v", "1")][..])?.enable_addr_auto();
        daemon.register(me)?;
        let events = daemon.browse(&service)?;
        std::thread::Builder::new().name("nearby".into()).spawn(move || {
            let who = |full: &str| around.read(full.split('.').next().unwrap_or_default());
            // Ends with the daemon.
            while let Ok(e) = events.recv() {
                match e {
                    ServiceEvent::ServiceResolved(s) => {
                        let Some(id) = who(s.get_fullname()) else { continue };
                        for ip in s.get_addresses().iter().map(ScopedIp::to_ip_addr) {
                            if let IpAddr::V4(ip) = ip {
                                around.found(id, ip, s.get_port());
                            }
                        }
                    }
                    ServiceEvent::ServiceRemoved(_, full) => _ = who(&full).map(|id| around.gone(id)),
                    _ => {}
                }
            }
        })?;
        Ok(Self {
            daemon,
            #[cfg(target_os = "android")]
            _lock,
        })
    }
}
impl Drop for Near {
    fn drop(&mut self) {
        // Says goodbye to the others first.
        if let Ok(done) = self.daemon.shutdown() {
            _ = done.recv_timeout(std::time::Duration::from_secs(1));
        }
    }
}
