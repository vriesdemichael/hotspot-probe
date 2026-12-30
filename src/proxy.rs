//! Small web proxy for devices on the hotspot. The PC opens the connections to the internet
//! itself, so Windows' connection sharing is not involved.
//!
//! It only reaches public addresses. Services on this PC, the local network or a VPN stay
//! out of reach, except for the test page itself.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::time::{Duration, Instant};

use std::sync::mpsc::Sender;

use std::os::windows::io::AsRawSocket;

use windows::Win32::Networking::WinSock::{
    IPPROTO_TCP, SO_KEEPALIVE, SOCKET, SOL_SOCKET, TCP_KEEPCNT, TCP_KEEPIDLE, TCP_KEEPINTVL, setsockopt,
};

use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::IO::CancelIoEx;

use crate::devices::Gate;
use crate::divert::{Diverts, is_stand_in};
use crate::elsewhere::{self, Diverted};
use crate::http::{Reporter, address, is_method};
use crate::intercept::{Authority, Intercept, Plan, Stand};
use crate::meter::{Meter, Meters};
use crate::names::{Event, Seen};
use crate::redirect::{Counts, Nat};
use crate::store::Store;

const PORT: u16 = 8888;
const MAX_CONNECTIONS: usize = 1024;
const MAX_HEADER: u64 = 32 * 1024;
/// How long one direction may stay silent after the other has ended.
const HALF_OPEN: Duration = Duration::from_secs(300);
/// How long to use the same list of this PC's networks.
const NETWORKS: Duration = Duration::from_secs(10);
/// Quiet connections are normal: that is how messages reach a phone. Windows checks whether the
/// other side is still there, so this is only a last resort.
const QUIET: Duration = Duration::from_secs(12 * 3600);

/// Where to report what devices do.
#[derive(Clone)]
pub struct Watch {
    pub events: Sender<Event>,
    /// Set when full web addresses are wanted.
    pub intercept: Option<Arc<Intercept>>,
    /// Who agreed to be shown.
    pub gate: Arc<Gate>,
    pub diverts: Arc<Diverts>,
    pub meters: Arc<Meters>,
    /// Made when it is first needed.
    stand: Arc<OnceLock<Stand>>,
}

impl Watch {
    /// Shows everyone and diverts nothing.
    pub fn new(events: Sender<Event>, intercept: Option<Arc<Intercept>>) -> Self {
        let gate = Gate::everyone();
        Self { events, intercept, gate, diverts: Arc::default(), meters: Arc::default(), stand: Arc::default() }
    }

    pub fn decrypts(&self, device: Ipv4Addr) -> bool {
        self.intercept.as_ref().is_some_and(|i| i.wants(device)) && self.gate.shows(device)
    }

    /// The address of ours to give a device that looks up a name.
    pub fn address(&self, device: Ipv4Addr, name: &str) -> Option<Ipv4Addr> {
        self.diverts.address(name).filter(|_| self.gate.shows(device))
    }

    pub fn stand(&self) -> io::Result<&Stand> {
        if self.stand.get().is_none() {
            let made = Store::new().and_then(|s| Stand::new(Authority::load_or_create(&s)?, Ipv4Addr::LOCALHOST));
            let _ = self.stand.set(made.map_err(|e| io::Error::other(e.to_string()))?);
        }
        Ok(self.stand.get().expect("it was just made"))
    }

    #[cfg(test)]
    pub fn with_stand(self, stand: Stand) -> Self {
        let _ = self.stand.set(stand);
        self
    }
}

pub struct Proxy {
    pub addr: SocketAddr,
    shared: Arc<Shared>,
}

/// This PC's addresses, with the prefix length of each network.
type Networks = Vec<(IpAddr, u8)>;

struct Shared {
    watch: Watch,
    networks: Mutex<Option<(Instant, Networks)>>,
    test_page: SocketAddr,
    /// Set for connections that were redirected here: says which website each was meant for.
    redirected: Option<(Arc<Nat>, Arc<Counts>)>,
    stop: AtomicBool,
    connections: AtomicUsize,
    /// Bytes exchanged with the internet, not counting the test page.
    internet_bytes: AtomicU64,
}

impl Proxy {
    /// For devices that have this address set as their proxy.
    pub fn start(ip: Ipv4Addr, test_page: SocketAddr, watch: Watch) -> io::Result<Self> {
        Self::run(TcpListener::bind((ip, PORT)).or_else(|_| TcpListener::bind((ip, 0)))?, test_page, watch, None)
    }

    /// For connections that were redirected here without the device knowing.
    pub fn start_redirected(
        ip: Ipv4Addr,
        test_page: SocketAddr,
        watch: Watch,
        nat: Arc<Nat>,
        counts: Arc<Counts>,
    ) -> io::Result<Self> {
        Self::run(TcpListener::bind((ip, 0))?, test_page, watch, Some((nat, counts)))
    }

    fn run(
        listener: TcpListener,
        test_page: SocketAddr,
        watch: Watch,
        redirected: Option<(Arc<Nat>, Arc<Counts>)>,
    ) -> io::Result<Self> {
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let shared = Arc::new(Shared {
            watch,
            networks: Mutex::default(),
            test_page,
            redirected,
            stop: AtomicBool::new(false),
            connections: AtomicUsize::new(0),
            internet_bytes: AtomicU64::new(0),
        });
        let s = shared.clone();
        std::thread::spawn(move || {
            while !s.stop.load(Relaxed) {
                let Ok((client, device)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                };
                if s.connections.fetch_add(1, Relaxed) >= MAX_CONNECTIONS {
                    s.connections.fetch_sub(1, Relaxed);
                    continue;
                }
                let again = s.clone();
                let s = s.clone();
                let started = std::thread::Builder::new().spawn(move || {
                    let _ = match &s.redirected {
                        Some((nat, counts)) => s.serve_redirected(client, device, nat.lookup(device), counts),
                        None => s.serve(client, device),
                    };
                    s.connections.fetch_sub(1, Relaxed);
                });
                if started.is_err() {
                    again.connections.fetch_sub(1, Relaxed);
                }
            }
        });
        Ok(Self { addr, shared })
    }

    pub fn internet_bytes(&self) -> u64 {
        self.shared.internet_bytes.load(Relaxed)
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.shared.stop.store(true, Relaxed);
    }
}

impl Shared {
    fn serve(self: &Arc<Self>, client: TcpStream, device: SocketAddr) -> io::Result<()> {
        client.set_nonblocking(false)?;
        client.set_nodelay(true)?;
        client.set_read_timeout(Some(Duration::from_secs(30)))?;
        let mut reply = client.try_clone()?;
        let mut input = BufReader::with_capacity(16 * 1024, client);

        let head = read_head(&mut input)?;
        let Some(request) = Request::parse(&head) else {
            return refuse(&mut reply, "400 Bad Request");
        };
        let device = v4(device);
        const ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection established\r\n\r\n";
        let tunnel = request.forward.is_none();
        if let Some(i) = &self.watch.intercept
            && tunnel
            && request.host == i.check.ip().to_string()
            && request.port == i.check.port()
        {
            reply.write_all(ESTABLISHED)?;
            return i.answer_check(input.into_inner(), device);
        }
        let own = request.port == self.test_page.port() && request.host == self.test_page.ip().to_string();
        if let (true, Some(i), Some((_, path))) = (own, &self.watch.intercept, &request.line)
            && i.is_off(path)
        {
            // Answered here, because the page itself would think that this PC is asking.
            i.off(device);
            return refuse(&mut reply, "204 No Content");
        }
        let seen = |how: &str| {
            let name = request.host.chars().map(|c| if c.is_ascii_graphic() { c } else { '·' }).collect();
            let _ = self.watch.events.send(Event::Connection(Seen { device, name, port: request.port, how: how.into() }));
        };
        let rules = match self.watch.gate.shows(device) {
            true => self.watch.diverts.matching(&request.host, request.port),
            false => Vec::new(),
        };
        let meter = self.watch.meters.named(device, &request.host);
        if !own && !rules.is_empty() {
            let mut first = request.forward.clone().unwrap_or_default();
            first.extend_from_slice(input.buffer());
            if tunnel {
                reply.write_all(ESTABLISHED)?;
            }
            let d = Diverted { device, host: &request.host, port: request.port, rules, first, meter: &meter };
            let real = || self.connect(&request.host, request.port);
            return elsewhere::answer(input.into_inner(), d, &self.watch, real);
        }
        // A device waits for our answer before it sends more, so nothing is left in `input`.
        if tunnel && request.port == 443 && input.buffer().is_empty() && self.watch.decrypts(device) {
            // Find out first whether the site can be reached, so the device gets a proper answer.
            let server = match self.connect(&request.host, request.port) {
                Ok(s) => s,
                Err(e) => {
                    seen(failure(&e));
                    return refuse(&mut reply, refusal(&e));
                }
            };
            seen("tunnel");
            reply.write_all(ESTABLISHED)?;
            let again = || self.connect(&request.host, request.port);
            return self.decrypt(input.into_inner(), device, &request.host, Some(server), again, None, meter);
        }
        let server = match self.connect(&request.host, request.port) {
            Ok(s) => s,
            Err(e) => {
                seen(failure(&e));
                return refuse(&mut reply, refusal(&e));
            }
        };
        if !own {
            seen(if tunnel { "tunnel" } else { "not secure" });
            if let (true, Some(line)) = (self.watch.decrypts(device), &request.line) {
                let url = address("http", &request.host, &line.1);
                let _ = self.watch.events.send(Event::Page { device, method: line.0.clone(), url });
            }
        }
        server.set_nodelay(true)?;
        let counted = server.peer_addr()? != self.test_page;

        // Before anything is sent, so that the page knows it when it reads the request.
        let _for_device = own.then(|| server.local_addr().map(|a| self.watch.gate.speaks_for(a, device))).transpose()?;
        let mut to_server = server.try_clone()?;
        match &request.forward {
            Some(head) => to_server.write_all(head)?,
            None => reply.write_all(ESTABLISHED)?,
        }
        // The client may already have sent more than the request head.
        to_server.write_all(input.buffer())?;
        self.join(input.into_inner(), server, counted, None, None, meter)
    }

    /// Sends a device that did not choose yet to the page that asks. Phones look for such a page
    /// themselves when they join a network, and open it.
    fn ask(&self, client: TcpStream, port: u16) -> io::Result<()> {
        if port == 80 {
            client.set_read_timeout(Some(Duration::from_secs(5)))?;
            let mut out = client.try_clone()?;
            read_head(&mut BufReader::new(client.try_clone()?))?;
            let page = format!("http://{}/{}", self.test_page, crate::server::WELCOME);
            let answer = format!(
                "HTTP/1.1 302 Found\r\nLocation: {page}\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            out.write_all(answer.as_bytes())?;
            let _ = out.shutdown(Shutdown::Write);
        } else {
            end_now(&client);
        }
        Ok(())
    }

    /// Carries a secure connection, decrypted on this PC if that works out and untouched if not.
    /// `server` is used for the first attempt, `again` when another connection is needed.
    #[allow(clippy::too_many_arguments)]
    fn decrypt(
        self: &Arc<Self>,
        client: TcpStream,
        device: Ipv4Addr,
        website: &str,
        server: Option<TcpStream>,
        again: impl Fn() -> io::Result<TcpStream>,
        counts: Option<Arc<Counts>>,
        meter: Arc<Meter>,
    ) -> io::Result<()> {
        let Some(intercept) = &self.watch.intercept else { return Ok(()) };
        let mut server = server;
        let plan = intercept.prepare(device, client.try_clone()?, website, || match server.take() {
            Some(s) => Ok(s),
            None => again(),
        })?;
        let count = |also: Option<&AtomicU64>, meter: &AtomicU64, n: usize| {
            meter.fetch_add(n as u64, Relaxed);
            self.internet_bytes.fetch_add(n as u64, Relaxed);
            if let Some(also) = also {
                also.fetch_add(n as u64, Relaxed);
            }
        };
        let c = counts.as_ref();
        match plan {
            Plan::Refused => Ok(()),
            Plan::Decrypt(ready) => intercept.carry(
                *ready,
                |n| count(c.map(|c| &c.bytes_from_devices), &meter.sent, n),
                |n| count(c.map(|c| &c.bytes_from_websites), &meter.received, n),
            ),
            Plan::Pass(first) => {
                // Still there if the attempt never got as far as the website.
                let mut server = match server.take() {
                    Some(s) => s,
                    None => again()?,
                };
                server.set_nodelay(true)?;
                server.write_all(&first)?;
                count(c.map(|c| &c.bytes_from_devices), &meter.sent, first.len());
                self.join(client, server, true, counts, None, meter)
            }
        }
    }

    fn serve_redirected(
        self: &Arc<Self>,
        client: TcpStream,
        device: SocketAddr,
        website: Option<SocketAddrV4>,
        counts: &Arc<Counts>,
    ) -> io::Result<()> {
        counts.accepted.fetch_add(1, Relaxed);
        let Some(website) = website else {
            counts.without_destination.fetch_add(1, Relaxed);
            return Ok(());
        };
        client.set_nonblocking(false)?;
        client.set_nodelay(true)?;
        let SocketAddr::V4(from) = device else { return Ok(()) };
        let device = *from.ip();
        if self.watch.gate.holds(device) {
            return self.ask(client, website.port());
        }
        if is_stand_in(*website.ip()) {
            let Some(name) = self.watch.diverts.name(*website.ip()) else { return Ok(()) };
            let rules = self.watch.diverts.matching(&name, website.port());
            let meter = self.watch.meters.named(device, &name);
            let real = || self.connect(&name, website.port());
            if rules.is_empty() {
                // The lookup covers all ports, and perhaps the rule is gone by now.
                let how = match real() {
                    Ok(server) => {
                        self.report(device, &name, website.port(), "passed on: no rule for this port");
                        return self.join(client, server, true, None, None, meter);
                    }
                    Err(e) => failure(&e),
                };
                self.report(device, &name, website.port(), how);
                return Ok(());
            }
            let d = Diverted { device, host: &name, port: website.port(), rules, first: Vec::new(), meter: &meter };
            return elsewhere::answer(client, d, &self.watch, real);
        }
        let host = website.ip().to_string();
        let meter = self.watch.meters.following((IPPROTO_TCP.0 as u8, from, website));
        let server = self.connect(&host, website.port()).inspect_err(|e| {
            counts.website_failed(e);
            self.report(device, &host, website.port(), failure(e));
        })?;
        counts.website_connected.fetch_add(1, Relaxed);
        server.set_nodelay(true)?;
        if website.port() == 443 && self.watch.decrypts(device) {
            let again = || self.connect(&host, website.port());
            return self.decrypt(client, device, &host, Some(server), again, Some(counts.clone()), meter);
        }
        let reporter = self.watch.intercept.as_ref().filter(|i| website.port() == 80 && i.wants(device)).map(|i| Reporter {
            device,
            scheme: "http",
            parts: i.parts,
            events: self.watch.events.clone(),
            requests: Default::default(),
        });
        self.join(client, server, true, Some(counts.clone()), reporter, meter)
    }

    fn report(&self, device: Ipv4Addr, name: &str, port: u16, how: &str) {
        let _ = self.watch.events.send(Event::Connection(Seen { device, name: name.into(), port, how: how.into() }));
    }

    /// Passes data both ways until both sides are done.
    #[allow(clippy::too_many_arguments)]
    fn join(
        self: &Arc<Self>,
        client: TcpStream,
        server: TcpStream,
        counted: bool,
        counts: Option<Arc<Counts>>,
        reporter: Option<Reporter>,
        meter: Arc<Meter>,
    ) -> io::Result<()> {
        let reply = client.try_clone()?;
        let to_server = server.try_clone()?;
        for s in [&client, &server] {
            endure(s)?;
        }
        let up = self.clone();
        let (up_counts, up_meter) = (counts.clone(), meter.clone());
        let pair = Arc::new(Pair::new(HALF_OPEN));
        let up_pair = pair.clone();
        let upload = std::thread::spawn(move || {
            let also = up_counts.as_ref().map(|c| &c.bytes_from_devices);
            up.relay(client, to_server, &up_pair, counted, also, &up_meter.sent, reporter);
        });
        self.relay(server, reply, &pair, counted, counts.as_ref().map(|c| &c.bytes_from_websites), &meter.received, None);
        let _ = upload.join();
        Ok(())
    }

    fn connect(&self, host: &str, port: u16) -> io::Result<TcpStream> {
        let mut last = io::Error::from(io::ErrorKind::PermissionDenied);
        // Check the addresses actually used, so a name that points to a private one is refused too.
        for addr in (host, port).to_socket_addrs()? {
            if addr != self.test_page && !(is_public(addr.ip()) && !self.is_nearby(addr.ip())) {
                continue;
            }
            match TcpStream::connect_timeout(&addr, Duration::from_secs(8)) {
                Ok(s) => return settled(s),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// Networks this PC is part of can have public addresses too, above all with IPv6.
    fn is_nearby(&self, ip: IpAddr) -> bool {
        let mut known = self.networks.lock().unwrap();
        let networks = match &mut *known {
            Some((at, networks)) if at.elapsed() < NETWORKS => networks,
            old => &mut old.insert((Instant::now(), crate::sys::networks())).1,
        };
        networks.iter().any(|&(own, prefix)| same_network(ip, own, prefix))
    }

    #[allow(clippy::too_many_arguments)]
    fn relay(
        &self,
        mut from: TcpStream,
        mut to: TcpStream,
        pair: &Pair,
        counted: bool,
        also: Option<&AtomicU64>,
        meter: &AtomicU64,
        mut reporter: Option<Reporter>,
    ) {
        let end = {
            let both = [from.try_clone(), to.try_clone()];
            move || both.iter().flatten().for_each(end_now)
        };
        let mut buf = vec![0u8; 128 * 1024];
        while !self.stop.load(Relaxed) {
            match from.read(&mut buf) {
                Ok(n) if n > 0 && to.write_all(&buf[..n]).is_ok() => {
                    pair.progress();
                    meter.fetch_add(n as u64, Relaxed);
                    if let Some(also) = also {
                        also.fetch_add(n as u64, Relaxed);
                    }
                    // The device may have stopped taking part since this connection began.
                    if let Some(r) = reporter.as_mut().filter(|r| self.watch.decrypts(r.device)) {
                        r.feed(&buf[..n]);
                    }
                    if counted {
                        self.internet_bytes.fetch_add(n as u64, Relaxed);
                    }
                }
                Ok(0) => {
                    // One side is done sending; the other may still have something to say.
                    let _ = to.shutdown(Shutdown::Write);
                    return pair.finished(&end);
                }
                _ => break,
            }
        }
        end();
        pair.finished(&end);
    }
}

/// The two directions of a connection. When one has ended and the other stays silent, that one
/// has to end as well, or forgotten connections pile up.
pub struct Pair {
    patience: Duration,
    progress: AtomicU64,
    finished: Mutex<u8>,
    changed: Condvar,
}

impl Pair {
    fn new(patience: Duration) -> Self {
        Self { patience, progress: AtomicU64::new(0), finished: Mutex::new(0), changed: Condvar::new() }
    }

    pub fn progress(&self) {
        self.progress.fetch_add(1, Relaxed);
    }

    /// Call this when a direction has ended. Waits for the other one, and ends it if needed.
    pub fn finished(&self, end: impl Fn()) {
        let mut finished = self.finished.lock().unwrap();
        *finished += 1;
        self.changed.notify_all();
        let mut before = self.progress.load(Relaxed);
        while *finished < 2 {
            let (guard, result) = self.changed.wait_timeout(finished, self.patience).unwrap();
            finished = guard;
            let now = self.progress.load(Relaxed);
            if result.timed_out() && now == before {
                return end();
            }
            before = now;
        }
    }
}

impl Default for Pair {
    fn default() -> Self {
        Self::new(HALF_OPEN)
    }
}

/// On a busy PC, Windows can call a new connection "not connected" for a moment. A copy of the
/// socket made in that moment stays that way: it carries data, but can never be closed.
pub fn settled(s: TcpStream) -> io::Result<TcpStream> {
    for _ in 0..200 {
        if s.peer_addr().is_ok() {
            return Ok(s);
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    s.peer_addr().map(|_| s)
}

/// Ends a connection, also for a thread that is waiting for data from it.
pub fn end_now(s: &TcpStream) {
    let _ = s.shutdown(Shutdown::Both);
    // Unlike elsewhere, on Windows shutting down does not wake up who is already waiting.
    unsafe {
        let _ = CancelIoEx(HANDLE(s.as_raw_socket() as *mut _), None);
    }
}

/// Keeps a quiet connection, unless the other side has disappeared.
pub fn endure(s: &TcpStream) -> io::Result<()> {
    s.set_read_timeout(Some(QUIET))?;
    s.set_write_timeout(Some(QUIET))?;
    let socket = SOCKET(s.as_raw_socket() as usize);
    let tcp = IPPROTO_TCP.0;
    // After a quiet minute, ask six times with ten seconds in between.
    for (level, option, value) in
        [(SOL_SOCKET, SO_KEEPALIVE, 1i32), (tcp, TCP_KEEPIDLE, 60), (tcp, TCP_KEEPINTVL, 10), (tcp, TCP_KEEPCNT, 6)]
    {
        if unsafe { setsockopt(socket, level, option, Some(&value.to_ne_bytes())) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn v4(device: SocketAddr) -> Ipv4Addr {
    match device {
        SocketAddr::V4(d) => *d.ip(),
        SocketAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
    }
}

fn failure(e: &io::Error) -> &'static str {
    match e.kind() {
        io::ErrorKind::PermissionDenied => "blocked: not a public address",
        io::ErrorKind::ConnectionRefused => "refused",
        io::ErrorKind::TimedOut => "no answer",
        _ => "could not be reached",
    }
}

fn refusal(e: &io::Error) -> &'static str {
    if e.kind() == io::ErrorKind::PermissionDenied { "403 Forbidden" } else { "502 Bad Gateway" }
}

fn read_head(input: &mut BufReader<TcpStream>) -> io::Result<Vec<u8>> {
    let mut head = Vec::new();
    let mut limited = input.take(MAX_HEADER);
    loop {
        let before = head.len();
        if limited.read_until(b'\n', &mut head)? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if matches!(&head[before..], b"\r\n" | b"\n") {
            return Ok(head);
        }
    }
}

#[derive(Debug, PartialEq)]
struct Request {
    host: String,
    port: u16,
    /// Method and address, for plain HTTP.
    line: Option<(String, String)>,
    /// For plain HTTP: the request to pass on. `None` for CONNECT, which HTTPS uses.
    forward: Option<Vec<u8>>,
}

impl Request {
    fn parse(head: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(head).ok()?;
        let mut lines = text.lines();
        let mut first = lines.next()?.split(' ');
        let (method, target, version) = (first.next()?, first.next()?, first.next()?);
        if first.next().is_some() || !version.starts_with("HTTP/1.") || !is_method(method) {
            return None;
        }
        if method == "CONNECT" {
            let (host, port) = split_host(target, None)?;
            return Some(Self { host, port, line: None, forward: None });
        }
        let rest = target.strip_prefix("http://")?;
        let cut = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, path) = rest.split_at(cut);
        let (host, port) = split_host(authority, Some(80))?;
        let slash = if path.starts_with('/') { "" } else { "/" };
        // One request per connection keeps this simple and always correct.
        let mut out = format!("{method} {slash}{path} {version}\r\nConnection: close\r\n");
        for line in lines.take_while(|l| !l.is_empty()) {
            let name = line.split(':').next().unwrap_or_default().to_ascii_lowercase();
            if !matches!(name.as_str(), "connection" | "proxy-connection" | "keep-alive" | "proxy-authorization") {
                out.push_str(line);
                out.push_str("\r\n");
            }
        }
        out.push_str("\r\n");
        let line = Some((method.into(), format!("{slash}{path}")));
        Some(Self { host, port, line, forward: Some(out.into_bytes()) })
    }
}

fn split_host(s: &str, default_port: Option<u16>) -> Option<(String, u16)> {
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        (host, after.strip_prefix(':'))
    } else {
        match s.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (s, None),
        }
    };
    let port = match port {
        Some(p) => p.parse().ok()?,
        None => default_port?,
    };
    (!host.is_empty() && !host.contains('@')).then(|| (host.to_string(), port))
}

fn refuse(out: &mut TcpStream, status: &str) -> io::Result<()> {
    write!(out, "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
}

fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_public_v4(v4),
            None => is_public_v6(v6),
        },
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_documentation()
        || a == 0
        || a >= 224
        || (a == 100 && (64..128).contains(&b)) // shared range, also used by Tailscale
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (b == 18 || b == 19)))
}

/// `own` is this PC's address in a network.
fn same_network(ip: IpAddr, own: IpAddr, prefix: u8) -> bool {
    match (ip.to_canonical(), own) {
        // Some tunnels claim the whole internet. Of those, only this PC itself is nearby.
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            a == b || prefix >= 8 && (a.to_bits() ^ b.to_bits()).leading_zeros() >= prefix.into()
        }
        // Providers give a home up to a /56, which the router spreads over several networks.
        (IpAddr::V6(a), IpAddr::V6(b)) => is_public_v6(b) && (a.to_bits() ^ b.to_bits()).leading_zeros() >= 56,
        _ => false,
    }
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    // Only the global range, minus documentation, Teredo and 6to4, which can wrap private addresses.
    (s[0] & 0xe000) == 0x2000 && !(s[0] == 0x2001 && (s[1] == 0xdb8 || s[1] == 0)) && s[0] != 0x2002
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_addresses() {
        for ok in ["1.1.1.1", "151.101.1.91", "2606:4700:4700::1111", "::ffff:1.1.1.1"] {
            assert!(is_public(ok.parse().unwrap()), "{ok}");
        }
        for bad in [
            "127.0.0.1", "192.168.0.1", "10.0.0.1", "172.21.0.1", "169.254.1.1", "100.100.100.100", "0.0.0.0",
            "255.255.255.255", "224.0.0.1", "::1", "::", "fe80::1", "fd7a:115c:a1e0::53", "::ffff:127.0.0.1",
            "2002:7f00:1::", "64:ff9b::7f00:1",
        ] {
            assert!(!is_public(bad.parse().unwrap()), "{bad}");
        }
    }

    #[test]
    fn networks_of_this_pc() {
        let near = |ip: &str, own: &str, prefix| same_network(ip.parse().unwrap(), own.parse().unwrap(), prefix);
        assert!(near("2a02:1:2:3400::5", "2a02:1:2:34ff::1", 64) && near("2a02:1:2:3400::5", "2a02:1:2:3400::5", 128));
        assert!(!near("2a02:1:2:3500::5", "2a02:1:2:3400::1", 64) && !near("2606:4700::1", "fe80::1", 64));
        assert!(near("145.1.2.200", "145.1.2.3", 24) && near("::ffff:145.1.2.200", "145.1.2.3", 24));
        assert!(!near("145.1.3.1", "145.1.2.3", 24) && !near("8.8.8.8", "100.64.0.1", 0) && !near("8.8.8.8", "8.8.4.4", 32));
        let own = crate::sys::networks();
        assert!(own.iter().any(|n| n.0.is_loopback()) && own.iter().any(|n| n.0.is_ipv4()));
    }

    #[test]
    fn a_silent_other_half_is_ended() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (mut other, _) = l.accept().unwrap();
        let (pair, started) = (Pair::new(Duration::from_millis(300)), Instant::now());
        std::thread::scope(|s| {
            s.spawn(|| pair.finished(|| end_now(&c)));
            s.spawn(|| {
                // Still busy at first, so it has to be left alone for that long.
                for _ in 0..5 {
                    std::thread::sleep(Duration::from_millis(150));
                    pair.progress();
                }
            });
            let mut mine = c.try_clone().unwrap();
            assert!(!matches!(mine.read(&mut [0; 9]), Ok(n) if n > 0), "nothing was sent");
            pair.finished(|| {});
        });
        assert!((900..5000).contains(&started.elapsed().as_millis()), "{:?}", started.elapsed());
        let _ = (c.write(b"x"), other.write(b"x"));
    }

    #[test]
    fn parses_requests() {
        let r = Request::parse(b"CONNECT example.com:443 HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        assert_eq!((r.host.as_str(), r.port, r.forward), ("example.com", 443, None));

        let r = Request::parse(
            b"GET http://example.com/a?b=1 HTTP/1.1\r\nHost: example.com\r\nProxy-Connection: keep-alive\r\n\r\n",
        )
        .unwrap();
        assert_eq!((r.host.as_str(), r.port), ("example.com", 80));
        assert_eq!(
            String::from_utf8(r.forward.unwrap()).unwrap(),
            "GET /a?b=1 HTTP/1.1\r\nConnection: close\r\nHost: example.com\r\n\r\n"
        );
        assert_eq!(split_host("[2606::1]:443", None), Some(("2606::1".into(), 443)));
        for bad in ["GET / HTTP/1.1\r\n\r\n", "CONNECT example.com HTTP/1.1\r\n\r\n", "CONNECT :443 HTTP/1.1\r\n\r\n", "x\r\n\r\n",
            "\x1b[2J http://example.com/ HTTP/1.1\r\n\r\n"] {
            assert_eq!(Request::parse(bad.as_bytes()), None, "{bad}");
        }
    }

    fn watch() -> Watch {
        Watch::new(std::sync::mpsc::channel().0, None)
    }

    /// Answers one connection with everything it received.
    fn echo() -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let mut got = Vec::new();
            c.read_to_end(&mut got).unwrap();
            c.write_all(&got).unwrap();
        });
        addr
    }

    fn through(proxy: &Proxy, raw: &str) -> String {
        let mut c = TcpStream::connect(proxy.addr).unwrap();
        c.write_all(raw.as_bytes()).unwrap();
        c.shutdown(Shutdown::Write).unwrap();
        let mut out = String::new();
        let _ = c.read_to_string(&mut out);
        out
    }

    /// Real internet through the proxy, with curl as the client.
    #[test]
    #[ignore = "needs internet and downloads about 100 MB"]
    fn reaches_the_internet() {
        let proxy = Proxy::start(Ipv4Addr::LOCALHOST, "127.0.0.1:9".parse().unwrap(), watch()).unwrap();
        let via = format!("http://{}", proxy.addr);
        for url in ["http://example.com/", "https://example.com/", "https://speed.cloudflare.com/__down?bytes=50000000"] {
            let run = |extra: &[&str]| {
                let format = "%{http_code} %{size_download} bytes %{speed_download} B/s";
                let out = std::process::Command::new("curl.exe")
                    .args(["-sS", "-m", "40", "-o", "NUL", "-w", format])
                    .args(extra)
                    .arg(url)
                    .output()
                    .unwrap();
                String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr)
            };
            let proxied = run(&["-x", &via]);
            println!("{url}\n  proxy:  {proxied}\n  direct: {}", run(&["--noproxy", "*"]));
            assert!(proxied.starts_with("200 "), "{proxied}");
        }
        assert!(proxy.internet_bytes() > 50_000_000);
    }

    /// Real websites, decrypted along the way and compared with a direct visit.
    #[test]
    #[ignore = "needs internet"]
    fn full_addresses_of_real_websites() {
        use crate::intercept::Authority;
        use crate::store::Store;

        let folder = std::env::temp_dir().join(format!("hotspot-probe-sites-{}", std::process::id()));
        let authority = Authority::load_or_create(&Store::at(folder.clone())).unwrap();
        let file = folder.join("ca.pem");
        std::fs::write(&file, format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", base64(&authority.certificate)))
            .unwrap();
        let (events, happened) = std::sync::mpsc::channel();
        let intercept = Intercept::start(authority, Ipv4Addr::LOCALHOST, "secret", false, events.clone()).unwrap();
        let watch = Watch::new(events, Some(intercept.clone()));
        let proxy = Proxy::start(Ipv4Addr::LOCALHOST, "127.0.0.1:9".parse().unwrap(), watch).unwrap();
        let curl = |url: &str, more: &[&str]| {
            let started = std::time::Instant::now();
            let out = std::process::Command::new(std::env::var("CURL").unwrap_or("curl.exe".into()))
                .args(["-sSL", "-m", "12", "-o", "NUL", "-w", "%{http_code} %{ssl_verify_result} %{size_download} bytes"])
                .args(more)
                .arg(url)
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned() + " " + String::from_utf8_lossy(&out.stderr).trim();
            format!("{text} in {:.0?}", started.elapsed())
        };
        let (via, ca) = (format!("http://{}", proxy.addr), file.display().to_string());
        // Before the device asks for it, its connections must be untouched.
        assert!(curl("https://example.com/", &["-x", &via]).starts_with("200 0"));
        intercept.add(Ipv4Addr::LOCALHOST);
        let _ = happened.try_iter().count();
        let sites = std::env::var("SITES").unwrap_or("https://tweakers.net/pricewatch/ https://www.wikipedia.org/ https://www.cloudflare.com/".into());
        for site in sites.split_whitespace() {
            println!("\n{site}\n  decrypted: {}\n  direct:    {}", curl(site, &["-x", &via, "--cacert", &ca, "--ssl-no-revoke"]), curl(site, &[]));
            let all: Vec<_> = happened.try_iter().collect();
            all.iter().for_each(|e| println!("  {e:?}"));
            assert!(all.iter().any(|e| matches!(e, Event::Page { url, .. } if url.starts_with(site))), "address not seen");
        }
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// Real websites in a real browser, decrypted along the way.
    #[test]
    #[ignore = "needs internet, starts Edge without a window"]
    fn full_addresses_in_a_real_browser() {
        use crate::intercept::Authority;
        use crate::store::Store;

        let folder = std::env::temp_dir().join(format!("hotspot-probe-browser-{}", std::process::id()));
        let authority = Authority::load_or_create(&Store::at(folder.join("store"))).unwrap();
        let (events, happened) = std::sync::mpsc::channel();
        let intercept = Intercept::start(authority, Ipv4Addr::LOCALHOST, "secret", false, events.clone()).unwrap();
        intercept.add(Ipv4Addr::LOCALHOST);
        let hash = crate::redirect::sha256(&intercept.key_info()).unwrap();
        let bytes: Vec<u8> = (0..64).step_by(2).map(|i| u8::from_str_radix(&hash[i..i + 2], 16).unwrap()).collect();
        let watch = Watch::new(events, Some(intercept));
        let proxy = Proxy::start(Ipv4Addr::LOCALHOST, "127.0.0.1:9".parse().unwrap(), watch).unwrap();
        let sites = std::env::var("SITES").unwrap_or("https://tweakers.net/pricewatch/ https://www.wikipedia.org/ https://www.cloudflare.com/".into());
        for (n, site) in sites.split_whitespace().enumerate() {
            let started = std::time::Instant::now();
            let mut edge = std::process::Command::new(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")
                .args(["--headless", "--no-first-run", "--disable-gpu", "--disable-background-networking", "--timeout=12000"])
                .args(["--dump-dom", "--disable-component-update", "--disable-sync"])
                .arg(format!("--user-data-dir={}", folder.join(n.to_string()).display()))
                .arg(format!("--proxy-server=http://{}", proxy.addr))
                .arg(format!("--ignore-certificate-errors-spki-list={}", base64(&bytes)))
                .arg(site)
                .stdout(std::fs::File::create(folder.join(format!("{n}.html"))).unwrap())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap();
            while started.elapsed() < Duration::from_secs(20) && edge.try_wait().unwrap().is_none() {
                std::thread::sleep(Duration::from_millis(50));
            }
            let _ = edge.kill();
            let _ = edge.wait();
            let page = std::fs::read(folder.join(format!("{n}.html"))).unwrap();
            let title = String::from_utf8_lossy(&page).split("<title").nth(1).map(|t| t.chars().take(80).collect::<String>());
            println!("\n{site}: {:?}, {} bytes, title{title:?}", started.elapsed(), page.len());
            let all: Vec<_> = happened.try_iter().collect();
            for e in &all {
                println!("  {e:?}");
            }
            assert!(all.iter().any(|e| matches!(e, Event::Page { url, .. } if url.starts_with(site))), "address not seen");
        }
        std::thread::sleep(Duration::from_secs(1));
        let _ = std::fs::remove_dir_all(folder);
    }

    /// Firefox judges certificates itself, stricter than most. Uses a temporary profile.
    #[test]
    #[ignore = "needs internet, starts Firefox without a window"]
    fn full_addresses_in_firefox() {
        use crate::intercept::Authority;
        use crate::store::Store;

        let folder = std::env::temp_dir().join(format!("hotspot-probe-firefox-{}", std::process::id()));
        let profile = folder.join("profile");
        std::fs::create_dir_all(&profile).unwrap();
        let (events, happened) = std::sync::mpsc::channel();
        let authority = Authority::load_or_create(&Store::at(folder.join("store"))).unwrap();
        let intercept = Intercept::start(authority, Ipv4Addr::LOCALHOST, "secret", false, events.clone()).unwrap();
        intercept.add(Ipv4Addr::LOCALHOST);
        let certificate = base64(intercept.certificate());
        let watch = Watch::new(events, Some(intercept));
        let proxy = Proxy::start(Ipv4Addr::LOCALHOST, "127.0.0.1:9".parse().unwrap(), watch).unwrap();
        let control = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let settings = format!(
            "user_pref('marionette.port', {});\nuser_pref('network.proxy.type', 1);\n\
             user_pref('network.proxy.ssl', '127.0.0.1');\nuser_pref('network.proxy.ssl_port', {});\n\
             user_pref('app.update.enabled', false);\nuser_pref('datareporting.policy.dataSubmissionEnabled', false);\n",
            control.port(),
            proxy.addr.port()
        );
        std::fs::write(profile.join("user.js"), settings).unwrap();
        let mut firefox = std::process::Command::new(r"C:\Program Files\Mozilla Firefox\firefox.exe")
            .args(["-headless", "-no-remote", "-marionette", "-profile"])
            .env("MOZ_REMOTE_ALLOW_SYSTEM_ACCESS", "1")
            .arg(&profile)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let started = Instant::now();
        let mut c = loop {
            match TcpStream::connect(control) {
                Ok(c) => break c,
                Err(e) => assert!(started.elapsed() < Duration::from_secs(20), "Firefox did not start: {e}"),
            }
            std::thread::sleep(Duration::from_millis(200));
        };
        c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let read = |c: &mut TcpStream| -> String {
            let (mut len, mut one) = (0, [0u8]);
            while c.read_exact(&mut one).is_ok() && one[0].is_ascii_digit() {
                len = len * 10 + (one[0] - b'0') as usize;
            }
            let mut text = vec![0u8; len];
            c.read_exact(&mut text).unwrap();
            String::from_utf8(text).unwrap()
        };
        read(&mut c);
        let mut ask = |command: &str, with: serde_json::Value| {
            let text = serde_json::json!([0, 1, command, with]).to_string();
            write!(c, "{}:{text}", text.len()).unwrap();
            read(&mut c)
        };
        ask("WebDriver:NewSession", serde_json::json!({}));
        let visit = serde_json::json!({ "url": "https://tweakers.net/pricewatch/" });
        let before = ask("WebDriver:Navigate", visit.clone());
        ask("Marionette:SetContext", serde_json::json!({ "value": "chrome" }));
        let script = "Cc['@mozilla.org/security/x509certdb;1'].getService(Ci.nsIX509CertDB).addCertFromBase64(arguments[0], 'CT,,')";
        let trusted = ask("WebDriver:ExecuteScript", serde_json::json!({ "script": script, "args": [certificate] }));
        ask("Marionette:SetContext", serde_json::json!({ "value": "content" }));
        // The first site was refused, so it is left alone from now on.
        let after = ask("WebDriver:Navigate", serde_json::json!({ "url": "https://www.wikipedia.org/" }));
        let title = ask("WebDriver:GetTitle", serde_json::json!({}));
        let again = ask("WebDriver:Navigate", visit);
        let _ = firefox.kill();
        let _ = firefox.wait();
        println!("not trusted: {before:.300}\ntrusting: {trusted:.200}\ntrusted: {after:.300} {title:.200}\nrefused before: {again:.200}");
        let all: Vec<_> = happened.try_iter().map(|e| format!("{e:?}")).filter(|e| !e.contains("mozilla")).collect();
        println!("{}", all.join("\n"));
        std::thread::sleep(Duration::from_secs(1));
        let _ = std::fs::remove_dir_all(folder);
        assert!(before.contains("insecure certificate") && title.contains("Wikipedia") && !again.contains("error\""));
        assert!(all.iter().any(|e| e.contains("url: \"https://www.wikipedia.org/\"")));
    }

    fn base64(data: &[u8]) -> String {
        const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for c in data.chunks(3) {
            let n = u32::from_be_bytes([0, c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)]);
            (0..4).for_each(|i| out.push(if i <= c.len() { DIGITS[(n >> (18 - 6 * i)) as usize & 63] as char } else { '=' }));
        }
        out
    }

    #[test]
    fn redirected_connections_reach_the_original_address() {
        let page = echo();
        let SocketAddr::V4(page_v4) = page else { unreachable!() };
        let counts = Arc::new(Counts::default());
        let proxy = Proxy::start_redirected(Ipv4Addr::LOCALHOST, page, watch(), Arc::default(), counts.clone()).unwrap();
        // The device's side of a connection that was redirected on its way to `website`.
        let talk = |website: Option<SocketAddrV4>| {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let mut c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
            let (ours, device) = l.accept().unwrap();
            let (shared, counts) = (proxy.shared.clone(), counts.clone());
            std::thread::spawn(move || shared.serve_redirected(ours, device, website, &counts));
            let _ = c.write_all(b"hello");
            let _ = c.shutdown(Shutdown::Write);
            let mut out = String::new();
            let _ = c.read_to_string(&mut out);
            out
        };
        assert_eq!(talk(Some(page_v4)), "hello");
        let SocketAddr::V4(other) = echo() else { unreachable!() };
        assert_eq!(talk(Some(other)), "", "other local services stay out of reach");
        assert_eq!(talk(None), "");
        let n = |c: &AtomicU64| c.load(Relaxed);
        assert_eq!((n(&counts.accepted), n(&counts.website_connected), n(&counts.website_failed)), (3, 1, 1));
        assert_eq!((n(&counts.bytes_from_devices), n(&counts.bytes_from_websites)), (5, 5));
    }

    #[test]
    fn the_page_knows_who_asks_through_the_proxy() {
        let page = TcpListener::bind("127.0.0.1:0").unwrap();
        let to = page.local_addr().unwrap();
        let watch = watch();
        let gate = watch.gate.clone();
        let proxy = Proxy::start(Ipv4Addr::LOCALHOST, to, watch).unwrap();
        let seen = std::thread::spawn(move || {
            let (mut c, peer) = page.accept().unwrap();
            let mut start = [0u8; 13];
            c.read_exact(&mut start).unwrap();
            let who = gate.behind(peer);
            c.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
            drop(c);
            (start, who, gate, peer)
        });
        through(&proxy, &format!("GET http://{to}/welcome HTTP/1.1\r\nHost: {to}\r\n\r\n"));
        let (start, who, gate, peer) = seen.join().unwrap();
        assert_eq!((&start, who), (b"GET /welcome ", Some(Ipv4Addr::LOCALHOST)));
        let ended = (0..100).any(|_| {
            std::thread::sleep(Duration::from_millis(20));
            gate.behind(peer).is_none()
        });
        assert!(ended, "it is forgotten when the connection ends");
    }

    #[test]
    fn devices_choose_first_and_sites_can_be_elsewhere() {
        use crate::devices::Choice;
        use crate::divert::Rule;
        let folder = std::env::temp_dir().join(format!("hotspot-probe-held-{}", std::process::id()));
        let page = echo();
        let mut watch = watch();
        watch.gate = Gate::new(Store::at(folder.clone()), true);
        watch.gate.is_at(Ipv4Addr::LOCALHOST, "02000000aa01");
        watch.diverts = Diverts::of(vec![Rule::parse("api.vendor.example:80", "reply:200:still here").unwrap()]);
        let (gate, meters) = (watch.gate.clone(), watch.meters.clone());
        assert!(watch.address(Ipv4Addr::LOCALHOST, "api.vendor.example").is_none(), "nothing changes before it chose");
        let proxy = Proxy::start_redirected(Ipv4Addr::LOCALHOST, page, watch.clone(), Arc::default(), Arc::default()).unwrap();
        let talk = |website: &str, port: u16| {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let mut c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
            let (ours, device) = l.accept().unwrap();
            let (shared, website) = (proxy.shared.clone(), SocketAddrV4::new(website.parse().unwrap(), port));
            std::thread::spawn(move || shared.serve_redirected(ours, device, Some(website), &Arc::default()));
            let _ = c.write_all(b"GET /generate_204 HTTP/1.1\r\nHost: x\r\n\r\n");
            let mut out = String::new();
            let _ = c.read_to_string(&mut out);
            out
        };
        // Even the test page itself is out of reach through here, so nothing gets out.
        let answer = talk("192.0.2.1", 80);
        assert!(answer.starts_with("HTTP/1.1 302") && answer.contains(&format!("Location: http://{page}/welcome\r\n")), "{answer}");
        assert_eq!(talk("192.0.2.1", 443), "");

        gate.choose(Ipv4Addr::LOCALHOST, Choice::Show, "").unwrap();
        let ip = watch.address(Ipv4Addr::LOCALHOST, "api.vendor.example").unwrap().to_string();
        assert!(talk(&ip, 80).ends_with("still here"));
        assert_eq!(meters.collect(|_| None)[0].site, "api.vendor.example");
        // Someone who does not want to be shown is not meddled with either.
        gate.choose(Ipv4Addr::LOCALHOST, Choice::Private, "").unwrap();
        assert!(watch.address(Ipv4Addr::LOCALHOST, "api.vendor.example").is_none());
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn tunnels_to_the_test_page_and_nothing_else_local() {
        let page = echo();
        let proxy = Proxy::start(Ipv4Addr::LOCALHOST, page, watch()).unwrap();
        let reply = through(&proxy, &format!("CONNECT {page} HTTP/1.1\r\n\r\nearly data"));
        assert!(reply.starts_with("HTTP/1.1 200") && reply.ends_with("early data"), "{reply}");
        assert_eq!(proxy.internet_bytes(), 0);

        let other = echo();
        for target in [other.to_string(), format!("localhost:{}", other.port())] {
            assert!(through(&proxy, &format!("CONNECT {target} HTTP/1.1\r\n\r\n")).starts_with("HTTP/1.1 403"));
        }
    }
}
