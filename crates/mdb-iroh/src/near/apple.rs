//! `dns_sd.h` of the system. All calls and answers are on one thread, over one connection to the
//! system's service, so nothing here is used by two at a time.
use super::{Around, SERVICE};
use anyhow::{anyhow, ensure, Context, Result};
use iroh::EndpointId;
use mindoodb_core::log;
use std::collections::HashMap;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::ptr::{null, null_mut};
use std::sync::mpsc;

type Ref = *mut c_void;
type OnRegister = extern "C" fn(Ref, u32, i32, *const c_char, *const c_char, *const c_char, *mut c_void);
type OnBrowse = extern "C" fn(Ref, u32, u32, i32, *const c_char, *const c_char, *const c_char, *mut c_void);
type OnResolve = extern "C" fn(Ref, u32, u32, i32, *const c_char, *const c_char, u16, u16, *const u8, *mut c_void);
type OnAddress = extern "C" fn(Ref, u32, u32, i32, *const c_char, *const libc::sockaddr, u32, *mut c_void);
unsafe extern "C" {
    fn DNSServiceCreateConnection(r: *mut Ref) -> i32;
    fn DNSServiceRefSockFD(r: Ref) -> c_int;
    fn DNSServiceProcessResult(r: Ref) -> i32;
    fn DNSServiceRefDeallocate(r: Ref);
    fn DNSServiceRegister(
        r: *mut Ref,
        flags: u32,
        interface: u32,
        name: *const c_char,
        kind: *const c_char,
        domain: *const c_char,
        host: *const c_char,
        port: u16,
        txt_len: u16,
        txt: *const c_void,
        f: OnRegister,
        context: *mut c_void,
    ) -> i32;
    fn DNSServiceBrowse(
        r: *mut Ref,
        flags: u32,
        interface: u32,
        kind: *const c_char,
        domain: *const c_char,
        f: OnBrowse,
        context: *mut c_void,
    ) -> i32;
    fn DNSServiceResolve(
        r: *mut Ref,
        flags: u32,
        interface: u32,
        name: *const c_char,
        kind: *const c_char,
        domain: *const c_char,
        f: OnResolve,
        context: *mut c_void,
    ) -> i32;
    fn DNSServiceGetAddrInfo(
        r: *mut Ref,
        flags: u32,
        interface: u32,
        protocol: u32,
        host: *const c_char,
        f: OnAddress,
        context: *mut c_void,
    ) -> i32;
}
const ADD: u32 = 0x2;
const SHARED: u32 = 0x4000;
const IPV4: u32 = 1;
/// `kDNSServiceInterfaceIndexLocalOnly`: nothing goes to the network.
const ONLY_HERE: u32 = u32::MAX;

/// Where an endpoint announces itself: its id and the network interface.
type Place = (EndpointId, u32);
struct State {
    around: Around,
    connection: Ref,
    /// One question for each place: first which port, then which address.
    asking: HashMap<Place, Box<Question>>,
}
struct Question {
    state: *mut State,
    place: Place,
    port: u16,
    /// The question for the port, then the one for the address.
    refs: [Ref; 2],
}
impl Drop for Question {
    fn drop(&mut self) {
        for r in self.refs.into_iter().filter(|r| !r.is_null()) {
            unsafe { DNSServiceRefDeallocate(r) }
        }
    }
}
extern "C" fn registered(_: Ref, _: u32, e: i32, _: *const c_char, _: *const c_char, _: *const c_char, _: *mut c_void) {
    if e != 0 {
        refused(e);
    }
}
fn refused(e: i32) {
    // PolicyDenied and NoAuth.
    let why = match e {
        -65570 => "the user does not allow this app to look into the local network",
        -65555 => "the app's Info.plist does not name _mindoodb._udp below NSBonjourServices",
        _ => "the system refuses",
    };
    log!(Warn, "devices nearby are not found: {why} ({e})");
}
extern "C" fn browsed(
    _: Ref,
    flags: u32,
    interface: u32,
    e: i32,
    name: *const c_char,
    kind: *const c_char,
    domain: *const c_char,
    context: *mut c_void,
) {
    if e != 0 {
        return refused(e);
    }
    let s = unsafe { &mut *(context as *mut State) };
    let Some(id) = unsafe { CStr::from_ptr(name) }.to_str().ok().and_then(|n| s.around.read(n)) else { return };
    let place = (id, interface);
    s.asking.remove(&place);
    if flags & ADD == 0 {
        if !s.asking.keys().any(|(other, _)| *other == id) {
            s.around.gone(id);
        }
        return;
    }
    let mut q = Box::new(Question { state: s, place, port: 0, refs: [s.connection, null_mut()] });
    let context = &mut *q as *mut Question as *mut c_void;
    let e = unsafe { DNSServiceResolve(&mut q.refs[0], SHARED, interface, name, kind, domain, resolved, context) };
    if e == 0 {
        s.asking.insert(place, q);
    } else {
        // It was never made.
        q.refs[0] = null_mut();
    }
}
extern "C" fn resolved(
    _: Ref,
    _: u32,
    interface: u32,
    e: i32,
    _: *const c_char,
    host: *const c_char,
    port: u16,
    _: u16,
    _: *const u8,
    context: *mut c_void,
) {
    if e != 0 {
        return;
    }
    let q = unsafe { &mut *(context as *mut Question) };
    q.port = u16::from_be(port);
    if interface == ONLY_HERE {
        return unsafe { (*q.state).around.found(q.place.0, Ipv4Addr::LOCALHOST, q.port) };
    }
    let old = std::mem::replace(&mut q.refs[1], unsafe { (*q.state).connection });
    if !old.is_null() {
        unsafe { DNSServiceRefDeallocate(old) }
    }
    if unsafe { DNSServiceGetAddrInfo(&mut q.refs[1], SHARED, interface, IPV4, host, addressed, context) } != 0 {
        q.refs[1] = null_mut();
    }
}
extern "C" fn addressed(_: Ref, flags: u32, _: u32, e: i32, _: *const c_char, at: *const libc::sockaddr, _: u32, context: *mut c_void) {
    if e != 0 || flags & ADD == 0 || at.is_null() || unsafe { (*at).sa_family } as i32 != libc::AF_INET {
        return;
    }
    let q = unsafe { &*(context as *const Question) };
    let ip = Ipv4Addr::from(u32::from_be(unsafe { (*(at as *const libc::sockaddr_in)).sin_addr.s_addr }));
    unsafe { (*q.state).around.found(q.place.0, ip, q.port) }
}

pub(crate) struct Near {
    /// Its end is the sign to stop.
    stop: Option<OwnedFd>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl Near {
    pub fn start(around: Around, port: u16, only_here: bool) -> Result<Self> {
        let mut ends = [0; 2];
        ensure!(unsafe { libc::pipe(ends.as_mut_ptr()) } == 0, "no pipe: {}", std::io::Error::last_os_error());
        let [until, stop] = ends.map(|fd| unsafe { OwnedFd::from_raw_fd(fd) });
        let (tx, rx) = mpsc::channel();
        let thread = std::thread::Builder::new().name("nearby".into()).spawn(move || {
            let mut s = State { around, connection: null_mut(), asking: HashMap::new() };
            let r = unsafe { ask(&mut s, port, if only_here { ONLY_HERE } else { 0 }) };
            let is_fine = r.is_ok();
            _ = tx.send(r);
            if is_fine {
                unsafe { follow(&s, until.as_raw_fd()) }
            }
            s.asking.clear();
            if !s.connection.is_null() {
                // With it goes what was announced.
                unsafe { DNSServiceRefDeallocate(s.connection) }
            }
        })?;
        rx.recv().context("the search for devices ended")??;
        Ok(Self { stop: Some(stop), thread: Some(thread) })
    }
}
impl Drop for Near {
    fn drop(&mut self) {
        self.stop = None;
        _ = self.thread.take().map(|t| t.join());
    }
}
/// Announces this device and asks for others. `s` must stay where it is.
unsafe fn ask(s: *mut State, port: u16, interface: u32) -> Result<()> {
    let ok = |e: i32, what: &str| if e == 0 { Ok(()) } else { Err(anyhow!("{what}: Bonjour error {e}")) };
    let (kind, name) = (CString::new(SERVICE)?, CString::new(unsafe { (*s).around.my_name() })?);
    let context = s as *mut c_void;
    unsafe {
        ok(DNSServiceCreateConnection(&mut (*s).connection), "no connection")?;
        let mut r = (*s).connection;
        let txt = b"\x03v=1";
        let (len, txt) = (txt.len() as u16, txt.as_ptr() as *const c_void);
        let port = port.to_be();
        ok(
            DNSServiceRegister(
                &mut r,
                SHARED,
                interface,
                name.as_ptr(),
                kind.as_ptr(),
                null(),
                null(),
                port,
                len,
                txt,
                registered,
                context,
            ),
            "announcing",
        )?;
        let mut r = (*s).connection;
        ok(DNSServiceBrowse(&mut r, SHARED, interface, kind.as_ptr(), null(), browsed, context), "searching")
    }
}
unsafe fn follow(s: *const State, until: c_int) {
    let connection = unsafe { (*s).connection };
    let wait = |fd| libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    let mut fds = [wait(unsafe { DNSServiceRefSockFD(connection) }), wait(until)];
    loop {
        if unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) } < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return;
        }
        if fds[1].revents != 0 {
            return;
        }
        if fds[0].revents != 0 && unsafe { DNSServiceProcessResult(connection) } != 0 {
            log!(Warn, "the search for devices nearby broke off");
            return;
        }
    }
}
