//! Sends the web connections of hotspot devices to our own listener, so nothing has to be set
//! up on the device. Uses the WinDivert driver, which is loaded for the test and removed after.
//!
//! Device -> website packets get our listener as destination. Replies get the website's address
//! back as sender. `Nat` remembers which connection was meant for which website.
//!
//! UDP packets are taken out here and carried by `udp`.
//!
//! `Divert::listen` only looks at copies. Windows' own way of listening (raw sockets) does not see
//! the packets it forwards for the hotspot, and its packet monitor does not see the answers.

use std::collections::HashMap;
use std::ffi::{CString, c_char, c_void};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde::Serialize;
use windows::Win32::Foundation::{GetLastError, HANDLE, HMODULE, INVALID_HANDLE_VALUE};
use windows::Win32::Security::Cryptography::{BCRYPT_SHA256_ALG_HANDLE, BCryptHash};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::UI::Shell::IsUserAnAdmin;
use windows::core::{BOOL, HSTRING, PCSTR};

use crate::hotspot::Res;
use crate::divert::is_stand_in;
use crate::names::{Connection, Event, Names};
use crate::proxy::Watch;
use crate::udp::{self, UdpRelay};

/// WinDivert 2.2.2-A, x64. This runs as administrator, so load nothing else.
const FILES: [(&str, &str); 2] = [
    ("WinDivert.dll", "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2"),
    ("WinDivert64.sys", "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2"),
];

const LAYER_NETWORK: u32 = 0;
const LAYER_FORWARD: u32 = 1;
/// Look at copies only.
const SNIFF: u64 = 0x1 | 0x4;
const BATCH: usize = 64;
const BUFFER: usize = 1024 * 1024;
const FORGET_AFTER: Duration = Duration::from_secs(900);

// ── Which connection was meant for which website ──────────────────────────────────────────

/// A device may use one of its ports for several websites at once, but all of its connections go
/// to one listener here. So a second website gets another port in its place.
#[derive(Default)]
pub struct Nat(Mutex<Connections>);

#[derive(Default)]
struct Connections {
    /// The port that stands in for a device's own, per device port and website.
    ports: HashMap<(SocketAddrV4, SocketAddrV4), u16>,
    /// The device's own port and the website, by device and stand-in port.
    meant: HashMap<SocketAddrV4, (SocketAddrV4, SocketAddrV4, Instant)>,
}

const MAX_REMEMBERED: usize = 16 * 1024;

impl Nat {
    pub fn lookup(&self, device: SocketAddr) -> Option<SocketAddrV4> {
        let SocketAddr::V4(device) = device else { return None };
        self.meant(device).map(|m| m.1)
    }

    /// The device's own address and the website.
    fn meant(&self, stand_in: SocketAddrV4) -> Option<(SocketAddrV4, SocketAddrV4)> {
        self.0.lock().unwrap().meant.get(&stand_in).map(|m| (m.0, m.1))
    }

    /// Returns the address to use in place of the device's own. The same one if possible.
    fn remember(&self, device: SocketAddrV4, website: SocketAddrV4) -> SocketAddrV4 {
        let mut guard = self.0.lock().unwrap();
        let c = &mut *guard;
        if let Some(&port) = c.ports.get(&(device, website)) {
            let stand_in = SocketAddrV4::new(*device.ip(), port);
            c.meant.insert(stand_in, (device, website, Instant::now()));
            return stand_in;
        }
        if c.meant.len() >= MAX_REMEMBERED {
            // Everything old, or else the oldest quarter.
            let mut ages: Vec<_> = c.meant.values().map(|m| m.2).collect();
            let (_, &mut quarter, _) = ages.select_nth_unstable(MAX_REMEMBERED / 4);
            let limit = Instant::now().checked_sub(FORGET_AFTER).map_or(quarter, |old| old.max(quarter));
            c.meant.retain(|_, m| m.2 > limit);
            let meant = &c.meant;
            c.ports.retain(|(d, _), port| meant.contains_key(&SocketAddrV4::new(*d.ip(), *port)));
        }
        let mut stand_in = device;
        while c.meant.contains_key(&stand_in) {
            stand_in.set_port(stand_in.port().checked_add(1).unwrap_or(1024));
        }
        c.ports.insert((device, website), stand_in.port());
        c.meant.insert(stand_in, (device, website, Instant::now()));
        stand_in
    }
}

// ── Packets ───────────────────────────────────────────────────────────────────────────────

/// Just enough of an IPv4 TCP packet to change its addresses.
struct Packet<'a>(&'a mut [u8]);

impl<'a> Packet<'a> {
    fn new(bytes: &'a mut [u8]) -> Option<Self> {
        let header = (*bytes.first()? & 0x0f) as usize * 4;
        let ok = bytes[0] >> 4 == 4 && header >= 20 && bytes.len() >= header + 20 && bytes[9] == 6;
        ok.then_some(Self(bytes))
    }

    fn tcp(&self) -> usize {
        (self.0[0] & 0x0f) as usize * 4
    }

    fn get(&self, ip: usize, port: usize) -> SocketAddrV4 {
        let a: [u8; 4] = self.0[ip..ip + 4].try_into().unwrap();
        SocketAddrV4::new(a.into(), u16::from_be_bytes([self.0[port], self.0[port + 1]]))
    }

    fn set(&mut self, ip: usize, port: usize, to: SocketAddrV4) {
        self.0[ip..ip + 4].copy_from_slice(&to.ip().octets());
        self.0[port..port + 2].copy_from_slice(&to.port().to_be_bytes());
    }

    fn source(&self) -> SocketAddrV4 {
        self.get(12, self.tcp())
    }

    fn destination(&self) -> SocketAddrV4 {
        self.get(16, self.tcp() + 2)
    }

    fn set_source(&mut self, to: SocketAddrV4) {
        self.set(12, self.tcp(), to);
    }

    fn set_destination(&mut self, to: SocketAddrV4) {
        self.set(16, self.tcp() + 2, to);
    }

    fn flags(&self) -> String {
        let f = self.0[self.tcp() + 13];
        [(0x02, "SYN"), (0x10, "ACK"), (0x01, "FIN"), (0x04, "RST")]
            .iter()
            .filter(|(bit, _)| f & bit != 0)
            .map(|(_, name)| *name)
            .collect::<Vec<_>>()
            .join("+")
    }

    fn data_len(&self) -> usize {
        let headers = self.tcp() + (self.0[self.tcp() + 12] >> 4) as usize * 4;
        self.0.len().saturating_sub(headers)
    }

    /// A SYN without ACK opens a connection.
    fn opens_connection(&self) -> bool {
        self.0[self.tcp() + 13] & 0x12 == 0x02
    }
}

#[derive(Debug, PartialEq)]
enum Rewrite {
    ToUs { new: bool },
    ToDevice,
    Unknown,
}

fn rewrite(bytes: &mut [u8], listener: SocketAddrV4, nat: &Nat) -> Rewrite {
    let Some(mut p) = Packet::new(bytes) else { return Rewrite::Unknown };
    if p.source() == listener {
        let Some((device, website)) = nat.meant(p.destination()) else { return Rewrite::Unknown };
        p.set_source(website);
        p.set_destination(device);
        return Rewrite::ToDevice;
    }
    let stand_in = nat.remember(p.source(), p.destination());
    p.set_source(stand_in);
    p.set_destination(listener);
    Rewrite::ToUs { new: p.opens_connection() }
}

// ── WinDivert ─────────────────────────────────────────────────────────────────────────────

/// WINDIVERT_ADDRESS.
#[repr(C)]
#[derive(Clone, Copy)]
struct Address {
    timestamp: i64,
    /// Layer in bits 0-7, event in 8-15, then one-bit flags.
    bits: u32,
    reserved: u32,
    if_index: u32,
    sub_if_index: u32,
    rest: [u32; 14],
}

impl Address {
    const EMPTY: Self = Self { timestamp: 0, bits: 0, reserved: 0, if_index: 0, sub_if_index: 0, rest: [0; 14] };

    /// An address that makes Windows treat the packet as arriving on `if_index` for this PC.
    fn arriving_on(if_index: u32) -> Self {
        Self { if_index, ..Self::EMPTY }
    }
}

type Open = unsafe extern "C" fn(*const c_char, u32, i16, u64) -> HANDLE;
type RecvEx = unsafe extern "C" fn(HANDLE, *mut u8, u32, *mut u32, u64, *mut Address, *mut u32, *mut c_void) -> BOOL;
type SendEx = unsafe extern "C" fn(HANDLE, *const u8, u32, *mut u32, u64, *const Address, u32, *mut c_void) -> BOOL;
type Shutdown = unsafe extern "C" fn(HANDLE, u32) -> BOOL;
type Close = unsafe extern "C" fn(HANDLE) -> BOOL;
type SetParam = unsafe extern "C" fn(HANDLE, u32, u64) -> BOOL;
type Checksums = unsafe extern "C" fn(*mut u8, u32, *mut Address, u64) -> BOOL;

#[derive(Clone, Copy)]
struct Api {
    open: Open,
    recv: RecvEx,
    send: SendEx,
    shutdown: Shutdown,
    close: Close,
    set_param: SetParam,
    checksums: Checksums,
}

/// Next to the program, or in the project folder when running from `target`.
fn folder() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    exe.ancestors()
        .skip(1)
        .flat_map(|d| [d.join("windivert"), d.join("vendor").join("windivert")])
        .find(|d| d.join(FILES[0].0).is_file())
}

pub fn sha256(data: &[u8]) -> Res<String> {
    let mut hash = [0u8; 32];
    unsafe { BCryptHash(BCRYPT_SHA256_ALG_HANDLE, None, data, &mut hash) }.ok()?;
    Ok(hash.iter().map(|b| format!("{b:02x}")).collect())
}

fn load() -> Res<(Api, HMODULE)> {
    let dir = folder().ok_or("the WinDivert files are missing; they belong in a windivert folder next to the program")?;
    for (name, expected) in FILES {
        if sha256(&std::fs::read(dir.join(name))?)? != expected {
            return Err(format!("{name} is not the version this program was tested with, so it was not loaded").into());
        }
    }
    unsafe {
        let dll = LoadLibraryW(&HSTRING::from(dir.join(FILES[0].0).as_os_str()))?;
        macro_rules! f {
            ($name:literal, $t:ty) => {{
                let p = GetProcAddress(dll, PCSTR(concat!($name, "\0").as_ptr())).ok_or(concat!($name, " is missing"))?;
                std::mem::transmute::<unsafe extern "system" fn() -> isize, $t>(p)
            }};
        }
        let api = Api {
            open: f!("WinDivertOpen", Open),
            recv: f!("WinDivertRecvEx", RecvEx),
            send: f!("WinDivertSendEx", SendEx),
            shutdown: f!("WinDivertShutdown", Shutdown),
            close: f!("WinDivertClose", Close),
            set_param: f!("WinDivertSetParam", SetParam),
            checksums: f!("WinDivertHelperCalcChecksums", Checksums),
        };
        Ok((api, dll))
    }
}

/// Can this work here at all? Checked before the hotspot starts.
pub fn ready(option: &str) -> Res<()> {
    if !unsafe { IsUserAnAdmin() }.as_bool() {
        return Err(format!("{option} loads a network driver, so it needs a terminal that runs as administrator").into());
    }
    load().map(|_| ())
}

struct Filters {
    network: String,
    forward: String,
    /// Windows' answers to devices that look up a name.
    lookups: String,
    /// What devices ask Windows.
    questions: String,
    /// Answers that reach a device straight from the internet. Connection sharing takes a device's
    /// packets before WinDivert does and sends them on as well, so sites answer those too. Such an
    /// answer (mostly a reset) fits the connection that the device has with us, and would end it.
    stray: String,
}

/// What to get copies of, for the network and the forwarding layer: all that devices send, and of
/// the answers only looked up names and refusals. Those are few, and the rest can be a lot.
fn listening_filters(ip: Ipv4Addr, prefix: u8) -> (String, String) {
    let mask = u32::MAX.checked_shl(32 - prefix as u32).unwrap_or(0);
    let first = u32::from(ip) & mask;
    let (first, last) = (Ipv4Addr::from(first), Ipv4Addr::from(first | !mask));
    let sent = format!("ip.SrcAddr >= {first} and ip.SrcAddr <= {last} and ip.SrcAddr != {ip}");
    let answer = format!("ip.DstAddr >= {first} and ip.DstAddr <= {last} and (udp.SrcPort == 53 or tcp.Rst)");
    (
        format!("ip and ((inbound and {sent}) or (outbound and {answer}))"),
        format!("ip and (({sent}) or ({answer}))"),
    )
}

/// `nearby`: networks this PC is part of, with its own address in each.
fn filters(listener: SocketAddrV4, prefix: u8, nearby: &[(IpAddr, u8)]) -> Filters {
    let mask = u32::MAX.checked_shl(32 - prefix as u32).unwrap_or(0);
    let first = u32::from(*listener.ip()) & mask;
    let (first, last) = (Ipv4Addr::from(first), Ipv4Addr::from(first | !mask));
    let from_device = format!("ip.SrcAddr >= {first} and ip.SrcAddr <= {last} and ip.SrcAddr != {}", listener.ip());
    // Leave private and special addresses to Windows. The listener would refuse them anyway.
    let special = [
        ("0.0.0.0", "0.255.255.255"),
        ("10.0.0.0", "10.255.255.255"),
        ("100.64.0.0", "100.127.255.255"),
        ("127.0.0.0", "127.255.255.255"),
        ("169.254.0.0", "169.254.255.255"),
        ("172.16.0.0", "172.31.255.255"),
        ("192.0.0.0", "192.0.0.255"),
        ("192.168.0.0", "192.168.255.255"),
        // 198.18.x.x is ours: it stands for names that are sent elsewhere.
        ("198.19.0.0", "198.19.255.255"),
        ("224.0.0.0", "255.255.255.255"),
    ]
    .map(|(a, b)| (a.parse::<Ipv4Addr>().unwrap(), b.parse::<Ipv4Addr>().unwrap()));
    // Those can be public too. Some tunnels claim the whole internet, so skip very large ones.
    let own = nearby.iter().filter_map(|&(ip, prefix)| match ip {
        IpAddr::V4(ip) if (8..=32).contains(&prefix) => {
            let mask = u32::MAX << (32 - prefix);
            Some((Ipv4Addr::from(u32::from(ip) & mask), Ipv4Addr::from(u32::from(ip) | !mask)))
        }
        _ => None,
    });
    let own: Vec<_> = own.filter(|o| !special.iter().any(|s| s.0 <= o.0 && o.1 <= s.1)).collect();
    // A filter can only be so long.
    let ranges = special.iter().chain(own.iter().take(8));
    let public =
        ranges.map(|(a, b)| format!("(ip.DstAddr < {a} or ip.DstAddr > {b})")).collect::<Vec<_>>().join(" and ");
    let from_public = public.replace("ip.DstAddr", "ip.SrcAddr");
    let to_web = format!("{from_device} and {public}");
    Filters {
        network: format!(
            "ip and tcp and ((outbound and ip.SrcAddr == {} and tcp.SrcPort == {}) or (inbound and {to_web}))",
            listener.ip(),
            listener.port()
        ),
        forward: format!("ip and (tcp or udp) and {to_web}"),
        // Windows' connection sharing injects these, so WinDivert calls them impostors.
        stray: format!("ip and (tcp or udp) and ip.DstAddr >= {first} and ip.DstAddr <= {last} and {from_public}"),
        questions: format!("inbound and ip and udp.DstPort == 53 and ip.DstAddr == {} and {from_device}", listener.ip()),
        lookups: format!("outbound and ip and udp.SrcPort == 53 and ip.DstAddr >= {first} and ip.DstAddr <= {last}"),
    }
}

// ── Running it ────────────────────────────────────────────────────────────────────────────

/// How far do the packets get? Only counts, no addresses.
#[derive(Debug, Default, Serialize)]
pub struct Counts {
    /// Packets from devices, by the place where they were caught.
    pub caught_arriving: AtomicU64,
    pub caught_forwarding: AtomicU64,
    pub new_connections: AtomicU64,
    pub replies: AtomicU64,
    pub replies_unknown: AtomicU64,
    /// Answers that sites sent to a device directly. Those are stopped.
    pub stray: AtomicU64,
    pub largest_packet: AtomicU64,
    pub send_errors: AtomicU64,
    pub last_send_error: AtomicU32,
    pub udp_flows: AtomicU64,
    pub udp_from_devices: AtomicU64,
    pub udp_to_devices: AtomicU64,
    pub udp_bytes_to_devices: AtomicU64,
    pub udp_errors: AtomicU64,
    /// Held back so that the browser uses a connection that can be decrypted.
    pub quic_held_back: AtomicU64,
    /// What our listener did with the connections.
    pub accepted: AtomicU64,
    pub without_destination: AtomicU64,
    pub website_connected: AtomicU64,
    pub website_failed: AtomicU64,
    pub last_website_error: Mutex<Option<String>>,
    pub bytes_from_devices: AtomicU64,
    pub bytes_from_websites: AtomicU64,
    /// The first packets, one line each: time, connection number, direction, flags, data size.
    pub trace: Mutex<Trace>,
}

#[derive(Debug, Default, Serialize)]
pub struct Trace {
    #[serde(skip)]
    started: Option<Instant>,
    /// Devices' ports in order of appearance. Only the position is shown.
    #[serde(skip)]
    connections: Vec<SocketAddrV4>,
    lines: Vec<String>,
}

impl Counts {
    pub fn website_failed(&self, e: &std::io::Error) {
        self.website_failed.fetch_add(1, Relaxed);
        // The kind and code only: the full text could name an address.
        *self.last_website_error.lock().unwrap() = Some(format!("{:?}, code {:?}", e.kind(), e.raw_os_error()));
    }

    fn note(&self, device: SocketAddrV4, arrow: &str, p: &Packet) {
        const MAX_LINES: usize = 240;
        const PER_CONNECTION: usize = 24;
        let mut t = self.trace.lock().unwrap();
        if t.lines.len() >= MAX_LINES {
            return;
        }
        let id = t.connections.iter().position(|c| *c == device).unwrap_or_else(|| {
            t.connections.push(device);
            t.connections.len() - 1
        });
        let tag = format!(" #{id} ");
        if t.lines.iter().filter(|l| l.contains(&tag)).count() >= PER_CONNECTION {
            return;
        }
        let ms = t.started.get_or_insert_with(Instant::now).elapsed().as_millis();
        let port = if p.opens_connection() { format!(" port={}", p.destination().port()) } else { String::new() };
        t.lines.push(format!("{ms}ms{tag}{arrow} {} data={}{port}", p.flags(), p.data_len()));
    }
}

impl Counts {
    fn stray(&self, packets: &[u8]) {
        for p in split(packets) {
            self.stray.fetch_add(1, Relaxed);
            if let Some(p) = Packet::new(&mut p.to_vec()) {
                self.note(p.destination(), "<-site", &p);
            }
        }
    }
}

#[derive(Clone, Copy)]
struct Handle(HANDLE);
// WinDivert handles may be used from several threads.
unsafe impl Send for Handle {}

/// Everything in use of the driver. Dropping this undoes it.
pub struct Divert {
    api: Api,
    handles: Vec<Handle>,
    threads: Vec<JoinHandle<()>>,
    driver_was_loaded: bool,
    stop: Arc<AtomicBool>,
    names: Arc<Mutex<Names>>,
}

impl Divert {
    fn new(ip: Ipv4Addr, prefix: u8) -> Res<Self> {
        let (api, _) = load()?;
        Ok(Self {
            api,
            handles: Vec::new(),
            threads: Vec::new(),
            driver_was_loaded: driver_loaded(),
            stop: Arc::default(),
            names: Arc::new(Mutex::new(Names::new(ip, prefix))),
        })
    }

    /// Packets from devices to somewhere beyond this PC. Some are counted at two places.
    pub fn passing(&self) -> u64 {
        self.names.lock().unwrap().passing
    }

    /// What a connection was called, once that is known.
    pub fn known(&self, id: &Connection) -> Option<String> {
        self.names.lock().unwrap().known(id)
    }

    /// Reports what devices connect to, and leaves their traffic alone. `ip` is this PC's address
    /// on the hotspot.
    pub fn listen(ip: Ipv4Addr, prefix: u8, events: Sender<Event>) -> Res<Self> {
        let mut me = Self::new(ip, prefix)?;
        let (network, forward) = listening_filters(ip, prefix);
        // One at a time, as below.
        let network = me.open(&network, LAYER_NETWORK, SNIFF)?;
        let forward = me.open(&forward, LAYER_FORWARD, SNIFF)?;
        let api = me.api;
        for from in [network, forward] {
            let (names, events) = (me.names.clone(), events.clone());
            me.threads.push(std::thread::spawn(move || {
                receive(api, from, |packets, _| report(&names, packets, &events));
            }));
        }
        let (names, stop) = (me.names.clone(), me.stop.clone());
        me.threads.push(std::thread::spawn(move || {
            let mut checked = Instant::now();
            while !stop.load(Relaxed) {
                std::thread::sleep(Duration::from_millis(100));
                if checked.elapsed() > Duration::from_secs(1) {
                    checked = Instant::now();
                    for s in names.lock().unwrap().overdue() {
                        let _ = events.send(Event::Connection(s));
                    }
                }
            }
        }));
        Ok(me)
    }

    pub fn redirect(
        listener: SocketAddrV4,
        prefix: u8,
        if_index: u32,
        nat: Arc<Nat>,
        counts: Arc<Counts>,
        watch: Watch,
    ) -> Res<Self> {
        let filters = filters(listener, prefix, &crate::sys::networks());
        let mut me = Self::new(*listener.ip(), prefix)?;
        let (api, names) = (me.api, me.names.clone());
        // One at a time: WinDivert 2.2.2 can crash Windows if opened twice while still loading.
        let network = me.open(&filters.network, LAYER_NETWORK, 0)?;
        let forward = me.open(&filters.forward, LAYER_FORWARD, 0)?;
        let lookups = me.open(&filters.lookups, LAYER_NETWORK, SNIFF)?;
        let questions = me.open(&filters.questions, LAYER_NETWORK, 0)?;
        let stray = me.open(&filters.stray, LAYER_FORWARD, 0)?;
        // Not sent on, so this is where they stop.
        let c = counts.clone();
        me.threads.push(std::thread::spawn(move || receive(api, stray, |packets, _| c.stray(packets))));

        for (from, forwarding) in [(network, false), (forward, true)] {
            let counts = counts.clone();
            let mut path = Route {
                api,
                listener,
                nat: nat.clone(),
                counts: counts.clone(),
                forwarded_from: forwarding.then_some(if_index),
                udp: UdpRelay::new(to_device(api, network, counts.clone()), counts.clone(), watch.meters.clone()),
                to_device: to_device(api, network, counts.clone()),
                names: names.clone(),
                watch: watch.clone(),
            };
            me.threads.push(std::thread::spawn(move || {
                receive(api, from, |packets, addresses| {
                    let kept = path.handle_batch(packets, addresses);
                    send(api, network, &packets[..kept.0], &addresses[..kept.1], &counts);
                });
            }));
        }
        let (to_device, counts) = (to_device(api, network, counts.clone()), counts.clone());
        me.threads.push(std::thread::spawn(move || {
            receive(api, questions, |packets, addresses| {
                for (p, address) in split(packets).zip(addresses.iter()) {
                    match crate::dns::reply(p, |name| watch.address(source(p), name)) {
                        Some(mut answer) => to_device(&mut answer),
                        None => send(api, questions, p, std::slice::from_ref(address), &counts),
                    }
                }
            });
        }));
        me.threads.push(std::thread::spawn(move || {
            receive(api, lookups, |packets, _| {
                for p in split(packets) {
                    names.lock().unwrap().packet(p);
                }
            });
        }));
        Ok(me)
    }

    fn open(&mut self, filter: &str, layer: u32, flags: u64) -> Res<Handle> {
        let text = CString::new(filter)?;
        let h = unsafe { (self.api.open)(text.as_ptr(), layer, 0, flags) };
        if h == INVALID_HANDLE_VALUE {
            let e = unsafe { GetLastError() };
            return Err(format!("Windows did not open the WinDivert driver: {}", e.to_hresult().message()).into());
        }
        self.handles.push(Handle(h));
        // Largest queues WinDivert allows, so short pauses don't lose packets.
        unsafe {
            let _ = (self.api.set_param)(h, 0, 16384);
            let _ = (self.api.set_param)(h, 2, 33_554_432);
        }
        Ok(Handle(h))
    }
}

impl Drop for Divert {
    fn drop(&mut self) {
        self.stop.store(true, Relaxed);
        unsafe {
            for h in &self.handles {
                let _ = (self.api.shutdown)(h.0, 3);
            }
            for t in self.threads.drain(..) {
                let _ = t.join();
            }
            for h in &self.handles {
                let _ = (self.api.close)(h.0);
            }
        }
        if !self.driver_was_loaded && driver_loaded() {
            // WinDivert already marked it for deletion, so stopping also removes it.
            sc("stop");
        }
    }
}

fn sc(action: &str) -> bool {
    const NO_WINDOW: u32 = 0x0800_0000;
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    std::process::Command::new(Path::new(&root).join("System32").join("sc.exe"))
        .args([action, "WinDivert"])
        .creation_flags(NO_WINDOW)
        .output()
        .is_ok_and(|o| o.status.success())
}

fn driver_loaded() -> bool {
    sc("query")
}

/// Calls `handle` with every batch until the handle is shut down.
fn receive(api: Api, from: Handle, mut handle: impl FnMut(&mut [u8], &mut [Address])) {
    let mut packets = vec![0u8; BUFFER];
    let mut addresses = [Address::EMPTY; BATCH];
    loop {
        let mut len = 0u32;
        let mut address_bytes = size_of_val(&addresses) as u32;
        let ok = unsafe {
            (api.recv)(
                from.0,
                packets.as_mut_ptr(),
                BUFFER as u32,
                &mut len,
                0,
                addresses.as_mut_ptr(),
                &mut address_bytes,
                std::ptr::null_mut(),
            )
        };
        if !ok.as_bool() {
            return;
        }
        let n = address_bytes as usize / size_of::<Address>();
        handle(&mut packets[..len as usize], &mut addresses[..n]);
    }
}

fn report(names: &Mutex<Names>, packets: &[u8], events: &Sender<Event>) {
    for p in split(packets) {
        let seen = names.lock().unwrap().packet(p);
        if let Some(s) = seen {
            let _ = events.send(Event::Connection(s));
        }
    }
}

/// The packets in a batch.
fn split(mut packets: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        let (one, rest) = packets.split_at(packet_len(packets)?);
        packets = rest;
        Some(one)
    })
}

fn send(api: Api, to: Handle, packets: &[u8], addresses: &[Address], counts: &Counts) {
    if addresses.is_empty() {
        return;
    }
    let ok = unsafe {
        (api.send)(
            to.0,
            packets.as_ptr(),
            packets.len() as u32,
            std::ptr::null_mut(),
            0,
            addresses.as_ptr(),
            size_of_val(addresses) as u32,
            std::ptr::null_mut(),
        )
    };
    if !ok.as_bool() {
        counts.last_send_error.store(unsafe { GetLastError() }.0, Relaxed);
        counts.send_errors.fetch_add(1, Relaxed);
    }
}

/// The device that sent an IPv4 packet.
fn source(packet: &[u8]) -> Ipv4Addr {
    Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15])
}

fn packet_len(bytes: &[u8]) -> Option<usize> {
    let n = u16::from_be_bytes([*bytes.get(2)?, *bytes.get(3)?]) as usize;
    (n >= 20 && n <= bytes.len()).then_some(n)
}

/// Everything needed to handle the packets from one WinDivert handle.
struct Route {
    api: Api,
    listener: SocketAddrV4,
    nat: Arc<Nat>,
    counts: Arc<Counts>,
    /// Set for forwarded packets: the hotspot adapter's index.
    forwarded_from: Option<u32>,
    udp: UdpRelay,
    to_device: udp::Inject,
    names: Arc<Mutex<Names>>,
    watch: Watch,
}

impl Route {
    fn show(&self, seen: Option<crate::names::Seen>) {
        if let Some(s) = seen {
            let _ = self.watch.events.send(Event::Connection(s));
        }
    }

    /// QUIC from a device that wants its web addresses shown. Browsers then use TCP.
    fn hold_back(&self, packet: &[u8]) -> bool {
        udp::destination_port(packet) == Some(443) && self.watch.decrypts(source(packet))
    }

    /// Rewrites a batch in place and moves the packets worth sending to the front.
    /// Returns how many bytes and packets those are.
    fn handle_batch(&mut self, packets: &mut [u8], addresses: &mut [Address]) -> (usize, usize) {
        let counts = &*self.counts;
        let (mut at, mut kept_bytes, mut kept) = (0, 0, 0);
        for i in 0..addresses.len() {
            let Some(len) = packet_len(&packets[at..]) else { break };
            let packet = &mut packets[at..at + len];
            let mut address = addresses[i];
            // Before anything is rewritten. Packets from our own listener are not a device's.
            let seen = self.names.lock().unwrap().packet(packet);
            if packet[9] == udp::PROTOCOL {
                let site = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
                // Browsers use TCP when this gets no answer, and that can be sent elsewhere.
                if self.watch.gate.holds(source(packet)) || is_stand_in(site) {
                    at += len;
                    continue;
                }
                // A device that does not ask Windows, but a server on the internet.
                if let Some(mut answer) = crate::dns::reply(packet, |name| self.watch.address(source(packet), name)) {
                    (self.to_device)(&mut answer);
                    at += len;
                    continue;
                }
                if self.hold_back(packet) {
                    counts.quic_held_back.fetch_add(1, Relaxed);
                    at += len;
                    continue;
                }
                self.show(seen);
                // Goes on through a socket of our own, so the packet itself stops here.
                self.udp.outgoing(packet);
                at += len;
                continue;
            }
            self.show(seen);
            counts.largest_packet.fetch_max(len as u64, Relaxed);
            if let Some(p) = Packet::new(packet) {
                if p.source() != self.listener {
                    counts.note(p.source(), "phone->", &p);
                } else if let Some((device, _)) = self.nat.meant(p.destination()) {
                    counts.note(device, "<-pc", &p);
                }
            }
            let keep = match rewrite(packet, self.listener, &self.nat) {
                Rewrite::ToUs { new } => {
                    match self.forwarded_from {
                        Some(if_index) => {
                            address = Address::arriving_on(if_index);
                            counts.caught_forwarding.fetch_add(1, Relaxed);
                        }
                        None => _ = counts.caught_arriving.fetch_add(1, Relaxed),
                    }
                    counts.new_connections.fetch_add(new as u64, Relaxed);
                    true
                }
                Rewrite::ToDevice => {
                    counts.replies.fetch_add(1, Relaxed);
                    true
                }
                Rewrite::Unknown => {
                    counts.replies_unknown.fetch_add(1, Relaxed);
                    false
                }
            };
            if keep {
                unsafe {
                    let _ = (self.api.checksums)(packet.as_mut_ptr(), len as u32, &mut address, 0);
                }
                packets.copy_within(at..at + len, kept_bytes);
                addresses[kept] = address;
                kept_bytes += len;
                kept += 1;
            }
            at += len;
        }
        (kept_bytes, kept)
    }
}

/// How UDP answers get to the device: as packets this PC sends out.
fn to_device(api: Api, network: Handle, counts: Arc<Counts>) -> udp::Inject {
    const OUTBOUND: u32 = 1 << 17;
    // WinDivert handles may be used from several threads.
    let network = network.0.0 as usize;
    Arc::new(move |packet: &mut [u8]| {
        let mut address = Address { bits: OUTBOUND, ..Address::EMPTY };
        unsafe {
            let _ = (api.checksums)(packet.as_mut_ptr(), packet.len() as u32, &mut address, 0);
        }
        send(api, Handle(HANDLE(network as *mut c_void)), packet, &[address], &counts);
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const LISTENER: &str = "192.168.137.1:5000";
    const PHONE: &str = "192.168.137.20:40000";
    const SITE: &str = "151.101.1.91:443";

    fn a(s: &str) -> SocketAddrV4 {
        s.parse().unwrap()
    }

    fn packet(from: &str, to: &str, flags: u8) -> Vec<u8> {
        let mut p = vec![0u8; 44];
        (p[0], p[3], p[8], p[9], p[32], p[33]) = (0x45, 44, 64, 6, 0x50, flags);
        let mut w = Packet::new(&mut p).unwrap();
        w.set_source(a(from));
        w.set_destination(a(to));
        p
    }

    #[test]
    fn there_and_back() {
        let nat = Nat::default();
        let mut out = packet(PHONE, SITE, 0x02);
        assert_eq!(rewrite(&mut out, a(LISTENER), &nat), Rewrite::ToUs { new: true });
        let p = Packet::new(&mut out).unwrap();
        assert_eq!((p.source(), p.destination()), (a(PHONE), a(LISTENER)));
        assert_eq!(nat.lookup(a(PHONE).into()), Some(a(SITE)));

        let mut back = packet(LISTENER, PHONE, 0x12);
        assert_eq!(rewrite(&mut back, a(LISTENER), &nat), Rewrite::ToDevice);
        let p = Packet::new(&mut back).unwrap();
        assert_eq!((p.source(), p.destination()), (a(SITE), a(PHONE)));

        // The same port on the phone, at the same time, for another website.
        const OTHER: &str = "151.101.1.92:443";
        let mut second = packet(PHONE, OTHER, 0x02);
        rewrite(&mut second, a(LISTENER), &nat);
        let stand_in = Packet::new(&mut second).unwrap().source();
        assert!(stand_in != a(PHONE) && stand_in.ip() == a(PHONE).ip());
        assert_eq!(nat.lookup(stand_in.into()), Some(a(OTHER)));
        for (port, website) in [(a(PHONE), SITE), (stand_in, OTHER), (a(PHONE), SITE)] {
            let mut back = packet(LISTENER, &port.to_string(), 0x10);
            assert_eq!(rewrite(&mut back, a(LISTENER), &nat), Rewrite::ToDevice);
            let p = Packet::new(&mut back).unwrap();
            assert_eq!((p.source(), p.destination()), (a(website), a(PHONE)));
        }
        // Someone who really uses the stand-in port gets another one.
        let mut third = packet(&stand_in.to_string(), SITE, 0x02);
        rewrite(&mut third, a(LISTENER), &nat);
        assert!(![a(PHONE), stand_in].contains(&Packet::new(&mut third).unwrap().source()));

        let mut stray = packet(LISTENER, "192.168.137.21:1", 0x10);
        assert_eq!(rewrite(&mut stray, a(LISTENER), &nat), Rewrite::Unknown);
    }

    #[test]
    fn remembers_a_limited_number_of_connections() {
        let nat = Nat::default();
        for n in 0..3 * MAX_REMEMBERED as u32 {
            nat.remember(SocketAddrV4::new((0xc0a8_8900 + n % 200).into(), 50_000), SocketAddrV4::new(n.into(), 443));
        }
        let c = nat.0.lock().unwrap();
        assert!(c.meant.len() <= MAX_REMEMBERED && c.ports.len() == c.meant.len(), "{} {}", c.meant.len(), c.ports.len());
        assert!(c.meant.values().any(|m| u32::from(*m.1.ip()) == 3 * MAX_REMEMBERED as u32 - 1));
    }

    #[test]
    fn reports_copies_once() {
        let names = Mutex::new(Names::new(*a(LISTENER).ip(), 24));
        let (events, shown) = std::sync::mpsc::channel();
        let mut get = packet(PHONE, "151.101.1.91:80", 0x18);
        get.truncate(40);
        get.extend(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
        // The sequence number after the opening packet's.
        (get[3], get[27]) = (get.len() as u8, 1);
        let call = udp::test_packet(a(PHONE), a("151.101.1.92:3478"), b"data");
        let open = packet(PHONE, "151.101.1.91:80", 0x02);
        // Windows can show a packet at both places.
        let batch = [&open[..], &open, &get, &get, &call, &call].concat();
        report(&names, &batch, &events);
        report(&names, &[&batch[..], &[0x45, 0, 0xff]].concat(), &events);
        let got: Vec<_> = shown.try_iter().map(|e| match e {
            Event::Connection(s) => format!("{} {}:{}", s.device, s.name, s.port),
            _ => panic!("something else"),
        }).collect();
        assert!(got.contains(&"192.168.137.20 example.com:80".into()), "{got:?}");
        assert_eq!(got.iter().filter(|g| g.ends_with(":3478")).count(), 1, "{got:?}");
        assert_eq!(names.lock().unwrap().passing, 12);
    }

    #[test]
    fn broken_packets_are_ignored() {
        let nat = Nat::default();
        for mut bad in [vec![], vec![0x45; 3], vec![0x45; 30], vec![0x4f; 50], vec![0x60; 60]] {
            assert_eq!(rewrite(&mut bad, a(LISTENER), &nat), Rewrite::Unknown);
        }
        assert_eq!(packet_len(&[0x45, 0, 0xff, 0xff]), None);
        assert_eq!(packet_len(&[]), None);
    }

    #[test]
    fn address_matches_windivert() {
        assert_eq!((size_of::<Address>(), std::mem::offset_of!(Address, if_index)), (80, 16));
    }

    /// Everything that can be checked with the real library but without its driver.
    #[test]
    fn with_the_real_library() {
        if folder().is_none() {
            eprintln!("skipped: no WinDivert files");
            return;
        }
        let (api, dll) = load().unwrap();
        type Compile =
            unsafe extern "C" fn(*const c_char, u32, *mut c_char, u32, *mut *const c_char, *mut u32) -> BOOL;
        type Eval = unsafe extern "C" fn(*const c_char, *const u8, u32, *const Address) -> BOOL;
        let (compile, eval) = unsafe {
            let get = |n: &'static [u8]| GetProcAddress(dll, PCSTR(n.as_ptr())).unwrap();
            (
                std::mem::transmute::<unsafe extern "system" fn() -> isize, Compile>(get(b"WinDivertHelperCompileFilter\0")),
                std::mem::transmute::<unsafe extern "system" fn() -> isize, Eval>(get(b"WinDivertHelperEvalFilter\0")),
            )
        };
        let nearby = [("145.1.2.3", 24), ("192.168.0.7", 16), ("8.8.4.4", 0), ("145.9.0.1", 32), ("fe80::1", 64)];
        let nearby: Vec<_> = nearby.iter().map(|n| (n.0.parse().unwrap(), n.1)).collect();
        let f = filters(a(LISTENER), 24, &nearby);
        let (near, far) = listening_filters(*a(LISTENER).ip(), 24);
        let all = [&f.network, &f.lookups, &near].map(|t| (t, LAYER_NETWORK));
        for (text, layer) in all.into_iter().chain([&f.forward, &far, &f.stray].map(|t| (t, LAYER_FORWARD))) {
            let c = CString::new(text.as_str()).unwrap();
            let (mut why, mut at) = (std::ptr::null(), 0);
            let ok = unsafe { compile(c.as_ptr(), layer, std::ptr::null_mut(), 0, &mut why, &mut at) };
            let why = if why.is_null() { "".into() } else { unsafe { std::ffi::CStr::from_ptr(why) }.to_string_lossy() };
            assert!(ok.as_bool(), "{why} at {at}: {text}");
        }

        const OUTBOUND: u32 = 1 << 17;
        let matches = |text: &str, bits: u32, mut p: Vec<u8>| {
            let c = CString::new(text).unwrap();
            let mut address = Address { bits, ..Address::EMPTY };
            unsafe {
                let _ = (api.checksums)(p.as_mut_ptr(), p.len() as u32, &mut address, 0);
                eval(c.as_ptr(), p.as_ptr(), p.len() as u32, &address).as_bool()
            }
        };
        assert!(matches(&f.network, 0, packet(PHONE, SITE, 2)));
        assert!(matches(&f.network, 0, packet(PHONE, "198.18.0.1:443", 2)), "a name that is sent elsewhere");
        assert!(matches(&f.network, OUTBOUND, packet(LISTENER, PHONE, 0x12)));
        assert!(matches(&f.forward, LAYER_FORWARD, packet(PHONE, SITE, 2)));
        let udp = |from: &str, to: &str| udp::test_packet(a(from), a(to), b"data");
        assert!(matches(&f.questions, 0, udp(PHONE, "192.168.137.1:53")));
        assert!(!matches(&f.questions, 0, udp(PHONE, "192.168.137.1:54")));
        assert!(!matches(&f.questions, OUTBOUND, udp("192.168.137.1:53", PHONE)));
        assert!(!matches(&f.questions, 0, udp("192.168.0.9:5000", "192.168.137.1:53")));
        // All UDP to the internet is caught, but not to local addresses, and not the PC's own.
        for to in [SITE, "151.101.1.91:3478"] {
            assert!(matches(&f.forward, LAYER_FORWARD, udp(PHONE, to)));
        }
        assert!(!matches(&f.forward, LAYER_FORWARD, udp(PHONE, "192.168.0.1:53")));
        assert!(!matches(&f.network, OUTBOUND, udp("192.168.0.5:50000", SITE)));
        assert!(matches(&f.lookups, OUTBOUND, udp("192.168.137.1:53", PHONE)));
        assert!(!matches(&f.lookups, OUTBOUND, udp("192.168.137.1:53", "192.168.0.7:9")));
        assert!(!matches(&f.lookups, OUTBOUND, udp("192.168.137.1:54", PHONE)));
        // What sites send a device themselves is stopped, but not what we, the PC or the local network send it.
        const IMPOSTOR: u32 = 1 << 19;
        for p in [packet(SITE, PHONE, 0x12), udp(SITE, PHONE)] {
            assert!(matches(&f.stray, LAYER_FORWARD | IMPOSTOR, p.clone()) && matches(&f.stray, LAYER_FORWARD, p));
        }
        for from in ["192.168.137.1:53", LISTENER, "192.168.0.1:80", "10.0.0.1:80"] {
            assert!(!matches(&f.stray, LAYER_FORWARD | IMPOSTOR, packet(from, PHONE, 0x12)), "{from}");
        }
        assert!(!matches(&f.stray, LAYER_FORWARD | IMPOSTOR, packet(PHONE, SITE, 2)));
        // Listening: everything from devices, and only a few answers.
        for p in [packet(PHONE, SITE, 2), udp(PHONE, SITE), udp(PHONE, "192.168.137.1:53")] {
            assert!(matches(&near, 0, p.clone()) && matches(&far, LAYER_FORWARD, p));
        }
        for p in [packet(SITE, PHONE, 0x14), udp("8.8.8.8:53", PHONE)] {
            assert!(matches(&near, OUTBOUND, p.clone()) && matches(&far, LAYER_FORWARD, p));
        }
        for p in [packet(SITE, PHONE, 0x10), udp(SITE, PHONE), packet("192.168.0.5:50000", SITE, 2)] {
            assert!(!matches(&near, OUTBOUND, p.clone()) && !matches(&far, LAYER_FORWARD, p));
        }
        // The PC's own traffic, the test page, local addresses and other devices stay untouched.
        assert!(!matches(&f.network, OUTBOUND, packet("192.168.0.5:50000", SITE, 2)));
        assert!(!matches(&f.network, OUTBOUND, packet("192.168.137.1:6000", PHONE, 0x12)));
        assert!(!matches(&f.network, 0, packet(SITE, "192.168.0.5:50000", 0x12)));
        for local in ["192.168.137.1:6000", "192.168.0.1:80", "10.0.0.1:80", "100.100.100.100:80", "172.21.0.1:80",
            "145.1.2.200:80", "145.9.0.1:80", "198.19.0.1:80", "192.0.0.1:80"] {
            assert!(!matches(&f.network, 0, packet(PHONE, local, 2)), "{local}");
            assert!(!matches(&f.forward, LAYER_FORWARD, packet(PHONE, local, 2)), "{local}");
        }

        // A batch with UDP and a stray reply in the middle: those go, the others close up.
        let counts = Arc::new(Counts::default());
        let (events, shown) = std::sync::mpsc::channel();
        let mut route = Route {
            api,
            listener: a(LISTENER),
            nat: Arc::default(),
            counts: counts.clone(),
            forwarded_from: Some(14),
            udp: UdpRelay::new(Arc::new(|_| {}), counts.clone(), Arc::default()),
            to_device: Arc::new(|_| {}),
            names: Arc::new(Mutex::new(Names::new(*a(LISTENER).ip(), 24))),
            watch: Watch::new(events, None),
        };
        let stray = packet(LISTENER, "192.168.137.9:9", 0x10);
        let site = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        site.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let to_site = udp(PHONE, &site.local_addr().unwrap().to_string());
        let mut batch = [packet(PHONE, SITE, 2), to_site, stray, packet(LISTENER, PHONE, 0x12)].concat();
        let mut addresses = [Address::EMPTY; 4];
        let kept = route.handle_batch(&mut batch, &mut addresses);
        let mut got = [0u8; 9];
        assert_eq!(site.recv(&mut got).unwrap(), 4, "UDP went on through our own socket");
        assert_eq!(kept, (88, 2));
        assert_eq!(addresses[0].if_index, 14);
        assert_eq!(Packet::new(&mut batch[44..88]).unwrap().source(), a(SITE));
        for p in batch[..88].chunks(44) {
            assert_eq!(ones_complement(&p[..20]), 0xffff, "IP checksum");
            let pseudo = [&p[12..20], &[0, 6, 0, 24], &p[20..]].concat();
            assert_eq!(ones_complement(&pseudo), 0xffff, "TCP checksum");
        }
        assert_eq!((counts.new_connections.load(Relaxed), counts.replies_unknown.load(Relaxed)), (1, 1));
        assert_eq!(counts.udp_from_devices.load(Relaxed), 1);
        assert!(matches!(shown.try_recv(), Ok(Event::Connection(s)) if s.how.starts_with("UDP") && s.port == site.local_addr().unwrap().port()));
        assert!(shown.try_recv().is_err(), "a connection without data has no name yet");

        // QUIC is only held back for a device that asked to have its addresses shown.
        use crate::intercept::{Authority, Intercept};
        let folder = std::env::temp_dir().join(format!("hotspot-probe-quic-{}", std::process::id()));
        let authority = Authority::load_or_create(&crate::store::Store::at(folder.clone())).unwrap();
        std::fs::remove_dir_all(folder).unwrap();
        let (events, _shown) = std::sync::mpsc::channel();
        let intercept = Intercept::start(authority, Ipv4Addr::LOCALHOST, "x", false, events.clone()).unwrap();
        intercept.add(*a(PHONE).ip());
        route.watch = Watch::new(events, Some(intercept));
        let mut send = |from: &str, to: &str| {
            assert_eq!(route.handle_batch(&mut udp(from, to), &mut [Address::EMPTY]), (0, 0));
            (counts.quic_held_back.load(Relaxed), counts.udp_from_devices.load(Relaxed))
        };
        assert_eq!(send(PHONE, "127.0.0.1:443"), (1, 1));
        assert_eq!(send(PHONE, "127.0.0.1:9"), (1, 2));
        assert_eq!(send("192.168.137.21:40000", "127.0.0.1:443"), (1, 3));

        let shown = serde_json::to_string(&*counts).unwrap();
        assert!(shown.contains(" #0 phone-> SYN data=4 port=443") && shown.contains(" #0 <-pc SYN+ACK data=4"), "{shown}");
        assert!(!shown.contains("192.168") && !shown.contains("151.101"), "{shown}");
    }

    fn ones_complement(b: &[u8]) -> u32 {
        let mut s: u32 = b.chunks(2).map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32).sum();
        while s > 0xffff {
            s = (s & 0xffff) + (s >> 16);
        }
        s
    }
}
