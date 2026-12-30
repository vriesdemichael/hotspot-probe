//! Carries UDP for hotspot devices: QUIC, calls, games. Every port on a device gets its own
//! socket on this PC, which then talks to any number of servers, like a home router does.

use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::os::windows::io::AsRawSocket;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows::Win32::Networking::WinSock::{SO_RCVBUF, SO_SNDBUF, SOCKET, SOL_SOCKET, setsockopt};

use crate::meter::{Meter, Meters};
use crate::redirect::Counts;

const IP_HEADER: usize = 20;
const UDP_HEADER: usize = 8;
pub const PROTOCOL: u8 = 17;
const MAX_FLOWS: usize = 512;
const IDLE: Duration = Duration::from_secs(120);
/// Many devices use a new port for every name they look up.
const IDLE_LOOKUP: Duration = Duration::from_secs(10);
/// How often a waiting flow checks whether it should stop.
const TICK: Duration = Duration::from_millis(500);
const SOCKET_BUFFER: i32 = 4 * 1024 * 1024;

/// Sends a finished packet to the device. Fills in the checksums.
pub type Inject = Arc<dyn Fn(&mut [u8]) + Send + Sync>;

struct Flow {
    socket: UdpSocket,
    shared: Arc<FlowState>,
    thread: JoinHandle<()>,
}

struct FlowState {
    /// Only servers the device has contacted may answer.
    servers: Mutex<HashMap<SocketAddrV4, Arc<Meter>>>,
    last_used: Mutex<Instant>,
    /// Only used to look up names so far.
    lookup: AtomicBool,
    /// Set by either side to end it.
    done: AtomicBool,
}

pub struct UdpRelay {
    flows: HashMap<SocketAddrV4, Flow>,
    /// Told to stop, which can take a moment.
    leaving: Vec<Flow>,
    inject: Inject,
    counts: Arc<Counts>,
    meters: Arc<Meters>,
    stop: Arc<AtomicBool>,
}

impl UdpRelay {
    pub fn new(inject: Inject, counts: Arc<Counts>, meters: Arc<Meters>) -> Self {
        Self { flows: HashMap::new(), leaving: Vec::new(), inject, counts, meters, stop: Arc::default() }
    }

    /// Takes a packet from a device and sends its contents on from this PC.
    /// The caller decides which destinations are allowed.
    pub fn outgoing(&mut self, packet: &[u8]) {
        let Some((device, server, data)) = parse(packet) else { return };
        if self.flows.get(&device).is_none_or(|f| f.shared.done.load(Relaxed)) {
            self.flows.retain(|_, f| !f.shared.done.load(Relaxed));
            self.leaving.retain(|f| !f.thread.is_finished());
            if self.leaving.len() >= MAX_FLOWS {
                // Far more than any normal device needs, so slow it down.
                self.counts.udp_errors.fetch_add(1, Relaxed);
                return;
            }
            if self.flows.len() >= MAX_FLOWS
                && let Some(quietest) =
                    self.flows.iter().min_by_key(|(_, f)| *f.shared.last_used.lock().unwrap()).map(|(d, _)| *d)
                && let Some(f) = self.flows.remove(&quietest)
            {
                f.shared.done.store(true, Relaxed);
                self.leaving.push(f);
            }
            match self.open(device) {
                Ok(f) => _ = self.flows.insert(device, f),
                Err(_) => {
                    self.counts.udp_errors.fetch_add(1, Relaxed);
                    return;
                }
            }
        }
        let flow = &self.flows[&device];
        let meter = {
            let mut servers = flow.shared.servers.lock().unwrap();
            let new = || if server.port() == 53 { Arc::default() } else { self.meters.following((PROTOCOL, device, server)) };
            servers.entry(server).or_insert_with(new).clone()
        };
        meter.sent.fetch_add(data.len() as u64, Relaxed);
        *flow.shared.last_used.lock().unwrap() = Instant::now();
        if server.port() != 53 {
            flow.shared.lookup.store(false, Relaxed);
        }
        self.counts.udp_from_devices.fetch_add(1, Relaxed);
        if flow.socket.send_to(data, server).is_err() {
            self.counts.udp_errors.fetch_add(1, Relaxed);
        }
    }

    fn open(&self, device: SocketAddrV4) -> std::io::Result<Flow> {
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        socket.set_read_timeout(Some(TICK))?;
        for option in [SO_RCVBUF, SO_SNDBUF] {
            // The default of 64 KB overflows at high speed. Failing to raise it is not fatal.
            unsafe {
                setsockopt(SOCKET(socket.as_raw_socket() as usize), SOL_SOCKET, option, Some(&SOCKET_BUFFER.to_ne_bytes()));
            }
        }
        let shared = Arc::new(FlowState {
            servers: Mutex::default(),
            last_used: Mutex::new(Instant::now()),
            lookup: AtomicBool::new(true),
            done: AtomicBool::new(false),
        });
        self.counts.udp_flows.fetch_add(1, Relaxed);
        let (from, state, inject) = (socket.try_clone()?, shared.clone(), self.inject.clone());
        let (counts, stop) = (self.counts.clone(), self.stop.clone());
        let thread = std::thread::Builder::new().spawn(move || {
            answers(&from, device, &state, &inject, &counts, &stop);
            state.done.store(true, Relaxed);
        })?;
        Ok(Flow { socket, shared, thread })
    }
}

impl Drop for UdpRelay {
    fn drop(&mut self) {
        self.stop.store(true, Relaxed);
        for f in self.flows.drain().map(|(_, f)| f).chain(self.leaving.drain(..)) {
            let _ = f.thread.join();
        }
    }
}

/// Passes answers back to the device until nothing happens for a while.
fn answers(from: &UdpSocket, device: SocketAddrV4, state: &FlowState, inject: &Inject, counts: &Counts, stop: &AtomicBool) {
    const DATA: usize = IP_HEADER + UDP_HEADER;
    let mut packet = vec![0u8; u16::MAX as usize];
    let mut id = 0u16;
    while !stop.load(Relaxed) && !state.done.load(Relaxed) {
        let (n, server) = match from.recv_from(&mut packet[DATA..]) {
            Ok((n, SocketAddr::V4(server))) => (n, server),
            Ok(_) => continue,
            Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                let idle = if state.lookup.load(Relaxed) { IDLE_LOOKUP } else { IDLE };
                if state.last_used.lock().unwrap().elapsed() > idle {
                    return;
                }
                continue;
            }
            // Windows reports a server that refused an earlier packet here. Others may still answer.
            Err(e) if e.kind() == ErrorKind::ConnectionReset => continue,
            Err(_) => return,
        };
        // Some servers answer from another port.
        let meter = {
            let servers = state.servers.lock().unwrap();
            let same = || servers.iter().find(|(s, _)| s.ip() == server.ip()).map(|(_, m)| m);
            servers.get(&server).or_else(same).cloned()
        };
        let Some(meter) = meter else { continue };
        meter.received.fetch_add(n as u64, Relaxed);
        *state.last_used.lock().unwrap() = Instant::now();
        id = id.wrapping_add(1);
        write_headers(&mut packet[..DATA + n], server, device, id);
        counts.udp_to_devices.fetch_add(1, Relaxed);
        counts.udp_bytes_to_devices.fetch_add(n as u64, Relaxed);
        inject(&mut packet[..DATA + n]);
    }
}

/// Device, server and contents of an IPv4 UDP packet.
pub fn parse(p: &[u8]) -> Option<(SocketAddrV4, SocketAddrV4, &[u8])> {
    let header = (*p.first()? & 0x0f) as usize * 4;
    if p[0] >> 4 != 4 || header < IP_HEADER || p.len() < header + UDP_HEADER || p[9] != PROTOCOL {
        return None;
    }
    let u16_at = |i: usize| u16::from_be_bytes([p[i], p[i + 1]]);
    let ip = |i: usize| Ipv4Addr::new(p[i], p[i + 1], p[i + 2], p[i + 3]);
    let data = p.get(header + UDP_HEADER..header + u16_at(header + 4) as usize)?;
    Some((SocketAddrV4::new(ip(12), u16_at(header)), SocketAddrV4::new(ip(16), u16_at(header + 2)), data))
}

pub fn destination_port(packet: &[u8]) -> Option<u16> {
    parse(packet).map(|(_, server, _)| server.port())
}

/// Leaves the checksums at zero.
pub fn write_headers(p: &mut [u8], from: SocketAddrV4, to: SocketAddrV4, id: u16) {
    let total = p.len() as u16;
    p[..IP_HEADER + UDP_HEADER].fill(0);
    p[0] = 0x45;
    p[2..4].copy_from_slice(&total.to_be_bytes());
    p[4..6].copy_from_slice(&id.to_be_bytes());
    p[8] = 64;
    p[9] = PROTOCOL;
    p[12..16].copy_from_slice(&from.ip().octets());
    p[16..20].copy_from_slice(&to.ip().octets());
    p[20..22].copy_from_slice(&from.port().to_be_bytes());
    p[22..24].copy_from_slice(&to.port().to_be_bytes());
    p[24..26].copy_from_slice(&(total - IP_HEADER as u16).to_be_bytes());
}

#[cfg(test)]
pub fn test_packet(from: SocketAddrV4, to: SocketAddrV4, data: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; IP_HEADER + UDP_HEADER];
    p.extend_from_slice(data);
    write_headers(&mut p, from, to, 1);
    p
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::channel;

    fn server(answer: &'static [u8]) -> (UdpSocket, SocketAddrV4) {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let SocketAddr::V4(at) = s.local_addr().unwrap() else { unreachable!() };
        let own = s.try_clone().unwrap();
        std::thread::spawn(move || {
            let mut b = [0u8; 2000];
            while let Ok((_, from)) = s.recv_from(&mut b) {
                let _ = s.send_to(answer, from);
            }
        });
        (own, at)
    }

    #[test]
    fn answers_come_back_from_the_right_server() {
        let (tx, rx) = channel();
        let tx = Mutex::new(tx);
        let counts = Arc::new(Counts::default());
        let mut relay = UdpRelay::new(Arc::new(move |p: &mut [u8]| tx.lock().unwrap().send(p.to_vec()).unwrap()), counts.clone(), Arc::default());
        let phone: SocketAddrV4 = "192.168.137.20:40000".parse().unwrap();
        let ((_a, one), (_b, two)) = (server(b"from one"), server(b"from two"));

        // One port on the phone, two servers: a call does this.
        for (to, answer) in [(one, b"from one"), (two, b"from two")] {
            relay.outgoing(&test_packet(phone, to, b"hi"));
            let back = rx.recv_timeout(Duration::from_secs(3)).unwrap();
            assert_eq!(parse(&back), Some((to, phone, &answer[..])));
        }
        assert_eq!((counts.udp_flows.load(Relaxed), counts.udp_from_devices.load(Relaxed)), (1, 2));
        assert_eq!(counts.udp_bytes_to_devices.load(Relaxed), 16);

        // A server nobody contacted gets nothing through.
        let port = relay.flows[&phone].socket.local_addr().unwrap().port();
        if let Ok(stranger) = UdpSocket::bind("127.0.0.2:0") {
            stranger.send_to(b"unasked", ("127.0.0.1", port)).unwrap();
            assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
        }
    }

    #[test]
    fn a_busy_device_keeps_working() {
        let counts = Arc::new(Counts::default());
        let mut relay = UdpRelay::new(Arc::new(|_: &mut [u8]| {}), counts.clone(), Arc::default());
        // Does not answer, so the order in which they were used is clear.
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let SocketAddr::V4(at) = silent.local_addr().unwrap() else { unreachable!() };
        for port in 0..MAX_FLOWS as u16 + 20 {
            relay.outgoing(&test_packet(SocketAddrV4::new([192, 168, 137, 20].into(), 20_000 + port), at, b"hi"));
        }
        assert_eq!((relay.flows.len(), counts.udp_errors.load(Relaxed)), (MAX_FLOWS, 0));
        assert!(!relay.flows.keys().any(|d| d.port() < 20_020), "the quietest ones go first");
        assert!(relay.leaving.len() <= 20);
    }

    /// How fast can answers be carried, without the driver's share of the work?
    #[test]
    #[ignore = "speed measurement, run with --release"]
    fn speed() {
        let counts = Arc::new(Counts::default());
        let mut relay = UdpRelay::new(Arc::new(|_: &mut [u8]| {}), counts.clone(), Arc::default());
        let phone: SocketAddrV4 = "192.168.137.20:40000".parse().unwrap();
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let SocketAddr::V4(at) = s.local_addr().unwrap() else { unreachable!() };
        relay.outgoing(&test_packet(phone, at, b"go"));
        let (_, back) = s.recv_from(&mut [0u8; 9]).unwrap();
        let (started, mut sent) = (Instant::now(), 0u64);
        while started.elapsed() < Duration::from_secs(3) {
            for _ in 0..100 {
                sent += s.send_to(&[0u8; 1250], back).is_ok() as u64;
            }
        }
        std::thread::sleep(Duration::from_millis(300));
        let got = counts.udp_to_devices.load(Relaxed);
        println!("carried {:.0} Mbit/s, {got} of {sent} packets", got as f64 * 1250.0 * 8.0 / 3e6);
    }

    #[test]
    fn broken_packets_are_ignored() {
        let (a, b) = ("10.0.0.1:1".parse().unwrap(), "10.0.0.2:2".parse().unwrap());
        let good = test_packet(a, b, b"data");
        assert_eq!(parse(&good), Some((a, b, &b"data"[..])));
        for cut in 0..good.len() {
            assert_eq!(parse(&good[..cut]), None, "{cut}");
        }
        let mut too_short = good.clone();
        too_short[24..26].copy_from_slice(&3u16.to_be_bytes());
        assert_eq!(parse(&too_short), None);
    }
}
