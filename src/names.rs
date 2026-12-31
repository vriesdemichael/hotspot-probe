//! Works out which sites hotspot devices connect to, by reading only the start of a connection.
//! Nothing is decrypted that is meant to be secret, and the traffic itself is left alone.

use std::collections::{BTreeMap, HashMap};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

use crate::quic;

const MAX_FLOWS: usize = 2048;
const FORGET_AFTER: Duration = Duration::from_secs(300);
/// A start larger than this is not going to contain a name.
const MAX_START: usize = 32 * 1024;
/// The name Cloudflare's sites show when the real one is encrypted.
pub const HIDDEN: &str = "cloudflare-ech.com";

/// Where Apple devices send what iCloud Private Relay hides: Safari, and all ordinary lookups.
pub fn is_private_relay(name: &str) -> bool {
    matches!(name, "mask.icloud.com" | "mask-h2.icloud.com")
}

/// A device that gets no answer tries again after about 1, 3 and 7 seconds.
const NO_ANSWER: Duration = Duration::from_secs(6);

/// What to show on screen.
#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    Connection(Seen),
    Page { device: Ipv4Addr, method: String, url: String },
    Note(String),
}

impl Event {
    pub fn device(&self) -> Option<Ipv4Addr> {
        match self {
            Event::Connection(s) => Some(s.device),
            Event::Page { device, .. } => Some(*device),
            Event::Note(_) => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Seen {
    pub device: Ipv4Addr,
    pub name: String,
    /// 0 for a ping.
    pub port: u16,
    pub how: String,
}

// ── Reading ───────────────────────────────────────────────────────────────────────────────

pub struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, at: 0 }
    }

    pub fn at(&self) -> usize {
        self.at
    }

    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let out = self.data.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(out)
    }

    pub fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    fn u16(&mut self) -> Option<usize> {
        self.take(2).map(|b| (b[0] as usize) << 8 | b[1] as usize)
    }

    /// A field with its length in one byte before it.
    pub fn take8(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()? as usize;
        self.take(n)
    }

    fn take16(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()?;
        self.take(n)
    }

    /// QUIC's variable-length number.
    pub fn varint(&mut self) -> Option<usize> {
        let first = self.u8()?;
        let rest = self.take((1 << (first >> 6)) - 1)?;
        Some(rest.iter().fold((first & 0x3f) as usize, |n, &b| n << 8 | b as usize))
    }
}

/// Pieces of a stream that may arrive in any order.
#[derive(Default)]
pub struct Chunks(BTreeMap<usize, Vec<u8>>);

impl Chunks {
    pub fn add(&mut self, offset: usize, data: &[u8]) {
        if !data.is_empty() && offset.saturating_add(data.len()) <= MAX_START && self.0.len() < 256 {
            let piece = self.0.entry(offset).or_default();
            if piece.len() < data.len() {
                *piece = data.to_vec();
            }
        }
    }

    /// Everything from the start up to the first gap.
    fn start(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (&offset, piece) in &self.0 {
            if offset > out.len() {
                break;
            }
            if let Some(new) = piece.get(out.len() - offset..) {
                out.extend_from_slice(new);
            }
        }
        out
    }
}

#[derive(Debug, PartialEq)]
enum Found {
    Name(String),
    /// There is no name in it.
    Nothing,
    /// Part of it has not arrived yet.
    More,
}

/// Names come from the device, so only accept what a hostname can contain.
fn clean(name: &[u8]) -> Option<String> {
    let ok = !name.is_empty()
        && name.len() <= 253
        && name.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    ok.then(|| String::from_utf8_lossy(name).trim_end_matches('.').to_ascii_lowercase()).filter(|n| !n.is_empty())
}

/// The message that opens a TLS connection.
#[derive(Debug, PartialEq)]
pub enum Hello {
    Read { name: Option<String>, protocols: Vec<Vec<u8>> },
    Other,
    /// Part of it has not arrived yet.
    More,
}

impl From<Hello> for Found {
    fn from(h: Hello) -> Self {
        match h {
            Hello::Read { name: Some(name), .. } => Found::Name(name),
            Hello::More => Found::More,
            _ => Found::Nothing,
        }
    }
}

fn client_hello(message: &[u8]) -> Hello {
    let Some(&[kind, a, b, c]) = message.first_chunk::<4>() else {
        return if matches!(message.first(), None | Some(1)) { Hello::More } else { Hello::Other };
    };
    let len = u32::from_be_bytes([0, a, b, c]) as usize;
    if kind != 1 || len > MAX_START {
        return Hello::Other;
    }
    let Some(body) = message.get(4..4 + len) else { return Hello::More };
    let mut r = Reader::new(body);
    let mut extensions = || {
        r.take(2 + 32)?;
        r.take8()?;
        r.take16()?;
        r.take8()?;
        r.take16()
    };
    let (mut name, mut protocols) = (None, Vec::new());
    let mut r = Reader::new(extensions().unwrap_or_default());
    while let (Some(kind), Some(data)) = (r.u16(), r.take16()) {
        let mut d = Reader::new(data);
        match kind {
            0 => name = d.u16().and(d.u8()).filter(|&kind| kind == 0).and_then(|_| d.take16()).and_then(clean),
            16 => {
                d.u16();
                while let Some(p) = d.take8() {
                    protocols.push(p.to_vec());
                }
            }
            _ => {}
        }
    }
    Hello::Read { name, protocols }
}

/// The same, still wrapped in the records TLS uses over TCP.
pub fn hello(stream: &[u8]) -> Hello {
    let (mut r, mut message) = (Reader::new(stream), Vec::new());
    while let Some(kind) = r.u8() {
        if kind != 22 {
            return Hello::Other;
        }
        let Some(len) = r.take(2).and_then(|_| r.u16()) else { break };
        let there = (stream.len() - r.at()).min(len);
        message.extend_from_slice(r.take(there).unwrap_or_default());
        // A device that was here before may send data along, which is not part of this.
        match client_hello(&message) {
            Hello::More => {}
            done => return done,
        }
    }
    Hello::More
}

fn tls(stream: &[u8]) -> Found {
    hello(stream).into()
}

const METHODS: [&[u8]; 7] = [b"GET ", b"POST ", b"HEAD ", b"PUT ", b"OPTIONS ", b"PATCH ", b"DELETE "];

fn is_http(stream: &[u8]) -> bool {
    METHODS.iter().any(|m| stream.starts_with(m))
}

fn http(stream: &[u8]) -> Found {
    for line in stream.split_inclusive(|&b| b == b'\n').skip(1) {
        if !line.ends_with(b"\n") {
            break;
        }
        let line = line.trim_ascii();
        if line.is_empty() {
            return Found::Nothing;
        }
        if let Some((key, value)) = line.split_at_checked(5)
            && key.eq_ignore_ascii_case(b"host:")
        {
            let host = value.trim_ascii().split(|&b| b == b':').next().unwrap_or_default();
            return clean(host).map_or(Found::Nothing, Found::Name);
        }
    }
    Found::More
}

struct Answer {
    name: String,
    ips: Vec<Ipv4Addr>,
    /// There is no such name, or it has no address.
    missing: bool,
}

fn dns_answer(p: &[u8]) -> Option<Answer> {
    let mut r = Reader::new(p);
    r.take(2)?;
    let (flags, questions, answers) = (r.u16()?, r.u16()?, r.u16()?);
    r.take(4)?;
    if flags & 0x8000 == 0 || questions != 1 {
        return None;
    }
    let mut name = Vec::new();
    loop {
        match r.take8()? {
            [] => break,
            label if label.len() < 64 => {
                name.extend_from_slice(label);
                name.push(b'.');
            }
            _ => return None,
        }
    }
    let (kind, _) = (r.u16()?, r.take(2)?);
    let mut found = Vec::new();
    for _ in 0..answers {
        // Skip the record's own name: labels, or a two-byte reference to an earlier one.
        loop {
            match r.u8()? {
                0 => break,
                n if n >= 0xc0 => {
                    r.u8()?;
                    break;
                }
                n => _ = r.take(n as usize)?,
            }
        }
        let kind = r.u16()?;
        r.take(6)?;
        let data = r.take16()?;
        if let (1, Ok(ip)) = (kind, <[u8; 4]>::try_from(data)) {
            found.push(ip.into());
        }
    }
    // Only a question for an IPv4 address says something. Many sites have nothing else, and some
    // servers then say that the whole name does not exist.
    let missing = kind == 1 && found.is_empty() && matches!(flags & 0xf, 0 | 3);
    Some(Answer { name: clean(&name)?, ips: found, missing })
}

// ── Following connections ─────────────────────────────────────────────────────────────────

/// Protocol, device and site.
pub type Connection = (u8, SocketAddrV4, SocketAddrV4);

enum State {
    Tcp { first: u32, data: Chunks, opened: Instant, answered: bool },
    Quic { start: quic::Start, packets: u8 },
    /// With the name it got.
    Done(String),
}

pub struct Names {
    own: Ipv4Addr,
    prefix: u8,
    flows: HashMap<Connection, (State, Instant)>,
    /// What each device was told about an address.
    dns: HashMap<(Ipv4Addr, Ipv4Addr), String>,
    /// Names that a device could not find, and when that was last reported.
    missing: HashMap<(Ipv4Addr, String), Instant>,
    /// Packets from devices to somewhere beyond this PC.
    pub passing: u64,
}

impl Names {
    /// `own` is this PC's address on the hotspot.
    pub fn new(own: Ipv4Addr, prefix: u8) -> Self {
        Self { own, prefix, flows: HashMap::new(), dns: HashMap::new(), missing: HashMap::new(), passing: 0 }
    }

    /// Looks at an IPv4 packet. Returns something the first time a connection's name is known, and when
    /// a name that a device looks up does not exist.
    pub fn packet(&mut self, p: &[u8]) -> Option<Seen> {
        let header = (*p.first()? & 0x0f) as usize * 4;
        // Later parts of a split packet have no ports.
        if p[0] >> 4 != 4 || header < 20 || p.len() < header + 8 || (p[6] & 0x1f, p[7]) != (0, 0) {
            return None;
        }
        let total = u16::from_be_bytes([p[2], p[3]]) as usize;
        let p = p.get(..total).filter(|p| p.len() >= header + 8).unwrap_or(p);
        let ip = |i: usize| Ipv4Addr::new(p[i], p[i + 1], p[i + 2], p[i + 3]);
        let port = |i: usize| u16::from_be_bytes([p[header + i], p[header + i + 1]]);
        let (from, to) = (SocketAddrV4::new(ip(12), port(0)), SocketAddrV4::new(ip(16), port(2)));
        let (protocol, segment) = (p[9], &p[header..]);

        if protocol == 17 && from.port() == 53 && self.is_device(*to.ip()) {
            let Answer { name, ips, missing } = dns_answer(&segment[8..])?;
            if missing {
                return self.not_found(*to.ip(), name);
            }
            if self.dns.len() > 8192 {
                self.dns.clear();
            }
            self.dns.extend(ips.into_iter().map(|ip| ((*to.ip(), ip), name.clone())));
            return None;
        }
        const RST: u8 = 4;
        // Someone refusing a connection the device just tried to open.
        if protocol == 6 && self.is_device(*to.ip()) && segment.get(13).is_some_and(|f| f & RST != 0) {
            let id = (protocol, to, from);
            let trying = matches!(self.flows.get(&id), Some((State::Tcp { answered: false, .. }, _)));
            return trying.then(|| self.report(id, Found::Nothing, "refused")).flatten();
        }
        let elsewhere = !self.on_hotspot(*to.ip()) && !to.ip().is_multicast() && !to.ip().is_broadcast();
        // Whoever takes care of a diverted connection also reports it.
        if !self.is_device(*from.ip()) || !elsewhere || crate::divert::is_stand_in(*to.ip()) {
            return None;
        }
        self.passing += 1;
        let id = (protocol, from, to);
        match protocol {
            6 => self.tcp(id, segment),
            17 if to.port() != 53 => self.udp(id, &segment[8..]),
            // An echo request. It has no ports, so leave out what was read in their place.
            1 if segment[0] == 8 => {
                let id = (1, SocketAddrV4::new(*from.ip(), 0), SocketAddrV4::new(*to.ip(), 0));
                if self.flows.contains_key(&id) { None } else { self.report(id, Found::Nothing, "ping") }
            }
            _ => None,
        }
    }

    fn not_found(&mut self, device: Ipv4Addr, name: String) -> Option<Seen> {
        // Questions that devices ask about the network itself.
        if name.ends_with(".arpa") || name.starts_with('_') {
            return None;
        }
        if self.missing.len() > 1024 {
            self.missing.clear();
        }
        // Devices ask the same thing several times in a row.
        let before = self.missing.insert((device, name.clone()), Instant::now());
        let again = before.is_some_and(|t| t.elapsed() < Duration::from_secs(10));
        (!again).then(|| Seen { device, name, port: 0, how: "could not find this name".into() })
    }

    /// Connections that got nowhere. Call this about once a second.
    pub fn overdue(&mut self) -> Vec<Seen> {
        let ids: Vec<_> = self
            .flows
            .iter()
            .filter(|(_, (state, _))| matches!(state, State::Tcp { opened, answered: false, .. } if opened.elapsed() > NO_ANSWER))
            .map(|(id, _)| *id)
            .collect();
        ids.into_iter().filter_map(|id| self.report(id, Found::Nothing, "could not connect")).collect()
    }

    /// What a connection was called, once that is known.
    pub fn known(&self, id: &Connection) -> Option<String> {
        match self.flows.get(id) {
            Some((State::Done(name), _)) => Some(name.clone()),
            _ => None,
        }
    }

    fn on_hotspot(&self, ip: Ipv4Addr) -> bool {
        crate::sys::overlaps((ip, 32), (self.own, self.prefix))
    }

    fn is_device(&self, ip: Ipv4Addr) -> bool {
        ip != self.own && self.on_hotspot(ip)
    }

    fn tcp(&mut self, id: Connection, segment: &[u8]) -> Option<Seen> {
        let headers = (*segment.get(12)? >> 4) as usize * 4;
        let sequence = u32::from_be_bytes(segment[4..8].try_into().ok()?);
        let flags = *segment.get(13)?;
        let data = segment.get(headers.max(20)..)?;
        const SYN: u8 = 2;
        const RST: u8 = 4;
        if flags & RST != 0 {
            // iPhones end most connections like this, and what was used still has to get its name.
            if !matches!(self.flows.get(&id), Some((State::Done(_), _))) {
                self.flows.remove(&id);
            }
            return None;
        }
        if flags & SYN != 0 {
            let opened = match self.flows.get(&id) {
                // The same attempt once more.
                Some((State::Tcp { first, opened, .. }, _)) if *first == sequence.wrapping_add(1) => *opened,
                _ => Instant::now(),
            };
            let first = sequence.wrapping_add(1);
            self.track(id, State::Tcp { first, data: Chunks::default(), opened, answered: false });
            return None;
        }
        if let Some((State::Tcp { answered, .. }, _)) = self.flows.get_mut(&id) {
            *answered = true;
        }
        if data.is_empty() {
            return None;
        }
        // Without its opening packet, only follow a connection that clearly starts here.
        if !self.flows.contains_key(&id) && (data.starts_with(&[22, 3]) || is_http(data)) {
            let opened = Instant::now();
            self.track(id, State::Tcp { first: sequence, data: Chunks::default(), opened, answered: true });
        }
        let (state, used) = self.flows.get_mut(&id)?;
        *used = Instant::now();
        let State::Tcp { first, data: chunks, .. } = state else { return None };
        let offset = sequence.wrapping_sub(*first) as usize;
        chunks.add(offset, data);
        let start = chunks.start();
        let (found, how) = match start.first() {
            None => (Found::More, ""),
            Some(22) => (tls(&start), "secure"),
            Some(_) if is_http(&start) => (http(&start), "not secure"),
            Some(_) => (Found::Nothing, ""),
        };
        if found == Found::More && offset < MAX_START {
            return None;
        }
        self.report(id, found, how)
    }

    fn udp(&mut self, id: Connection, data: &[u8]) -> Option<Seen> {
        if let Some((state, used)) = self.flows.get_mut(&id) {
            *used = Instant::now();
            let State::Quic { start, packets } = state else { return None };
            start.add(data);
            *packets += 1;
        } else if let Some(start) = quic::Start::new(data) {
            self.track(id, State::Quic { start, packets: 1 });
        } else {
            return self.report(id, Found::Nothing, "UDP");
        }
        let Some((State::Quic { start, packets }, _)) = self.flows.get(&id) else { return None };
        let found = Found::from(client_hello(&start.hello.start()));
        if found == Found::More && *packets < 16 {
            return None;
        }
        self.report(id, found, "secure, QUIC")
    }

    fn track(&mut self, id: Connection, state: State) {
        if self.flows.len() >= MAX_FLOWS && !self.flows.contains_key(&id) {
            self.flows.retain(|_, (_, used)| used.elapsed() < FORGET_AFTER);
            if self.flows.len() >= MAX_FLOWS {
                let oldest = self.flows.iter().min_by_key(|(_, (_, used))| *used).map(|(id, _)| *id);
                oldest.map(|id| self.flows.remove(&id));
            }
        }
        self.flows.insert(id, (state, Instant::now()));
    }

    fn report(&mut self, id: Connection, found: Found, how: &str) -> Option<Seen> {
        let (_, from, to) = id;
        let device = *from.ip();
        let looked_up = self.dns.get(&(device, *to.ip())).cloned();
        let (name, source) = match (found, looked_up) {
            (Found::Name(n), Some(real)) if n == HIDDEN && real != HIDDEN => (real, "name hidden, known from its lookup"),
            (Found::Name(n), _) if n == HIDDEN => (n, "a Cloudflare site that hides its name"),
            (Found::Name(n), _) => (n, ""),
            (_, Some(n)) => (n, "name known from its lookup"),
            (_, None) => (to.ip().to_string(), "no name sent"),
        };
        self.track(id, State::Done(name.clone()));
        let how = [how, source].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(", ");
        Some(Seen { device, name, port: to.port(), how })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PHONE: &str = "192.168.137.20:40000";
    const SITE: &str = "151.101.1.91:443";

    fn names() -> Names {
        Names::new(Ipv4Addr::new(192, 168, 137, 1), 24)
    }

    fn a(s: &str) -> SocketAddrV4 {
        s.parse().unwrap()
    }

    fn udp(from: &str, to: &str, data: &[u8]) -> Vec<u8> {
        crate::udp::test_packet(a(from), a(to), data)
    }

    fn tcp(from: &str, to: &str, sequence: u32, flags: u8, data: &[u8]) -> Vec<u8> {
        let mut s = [0u8; 12];
        s[..4].copy_from_slice(&sequence.to_be_bytes());
        (s[8], s[9]) = (0x50, flags);
        // The UDP helper writes the ports and 4 more bytes, which is where the sequence goes.
        let mut p = udp(from, to, &[&s[4..], &[0; 4], data].concat());
        p[9] = 6;
        p[24..28].copy_from_slice(&s[..4]);
        p
    }

    fn hello(name: &str) -> Vec<u8> {
        let v16 = |b: &[u8]| [&(b.len() as u16).to_be_bytes()[..], b].concat();
        let name = v16(&[&[0][..], &v16(name.as_bytes())].concat());
        // A large extension first, like browsers send, so that the name is not in the first packet.
        let extensions = [&[0, 51][..], &v16(&[7; 1500]), &[0, 0], &v16(&name)].concat();
        let body = [&[3, 3][..], &[9; 32], &[0], &v16(&[0x13, 1]), &[1, 0], &v16(&extensions)].concat();
        [&[1, 0][..], &(body.len() as u16).to_be_bytes(), &body].concat()
    }

    fn record(message: &[u8]) -> Vec<u8> {
        [&[22, 3, 1][..], &(message.len() as u16).to_be_bytes(), message].concat()
    }

    fn seen(name: &str, port: u16, how: &str) -> Option<Seen> {
        Some(Seen { device: *a(PHONE).ip(), name: name.into(), port, how: how.into() })
    }

    #[test]
    fn a_secure_site_over_several_packets() {
        let r = record(&hello("Www.Example.com"));
        for order in [[0, 1], [1, 0]] {
            let mut n = names();
            let first = u32::MAX - 100;
            assert_eq!(n.packet(&tcp(PHONE, SITE, first, 2, &[])), None);
            let parts = [(0, &r[..1448]), (1448, &r[1448..])].map(|(at, d)| tcp(PHONE, SITE, first.wrapping_add(1 + at), 0x10, d));
            assert_eq!(n.packet(&parts[order[0]]), None);
            // The same packet again changes nothing.
            assert_eq!(n.packet(&parts[order[0]]), None);
            assert_eq!(n.packet(&parts[order[1]]), seen("www.example.com", 443, "secure"));
            assert_eq!(n.packet(&tcp(PHONE, SITE, first.wrapping_add(3000), 0x10, b"\x17\x03\x03")), None);
            // The name outlives an abrupt end, but not the next connection from the same port.
            n.packet(&tcp(PHONE, SITE, first.wrapping_add(3003), 4, &[]));
            assert_eq!(n.known(&(6, a(PHONE), a(SITE))).as_deref(), Some("www.example.com"));
            n.packet(&tcp(PHONE, SITE, 9, 2, &[]));
            assert_eq!(n.known(&(6, a(PHONE), a(SITE))), None);
        }
    }

    #[test]
    fn quic_over_several_packets() {
        let message = hello("video.example.com");
        let crypto = |at: usize, d: &[u8]| {
            let v = |n: usize| [0x40 | (n >> 8) as u8, n as u8];
            [&[6][..], &v(at), &v(d.len()), d].concat()
        };
        let (one, two) = message.split_at(900);
        // The end first, with a ping and padding around it.
        let packets = [[&[1][..], &crypto(900, two), &[0; 40]].concat(), crypto(0, one)];
        let mut n = names();
        let id = b"\x83\x94\xc8\xf0\x3e\x51\x57\x08";
        assert_eq!(n.packet(&udp(PHONE, SITE, &quic::seal(id, 0, &packets[0]))), None);
        assert_eq!(n.packet(&udp(PHONE, SITE, &quic::seal(id, 1, &packets[1]))), seen("video.example.com", 443, "secure, QUIC"));
        assert_eq!(n.packet(&udp(PHONE, SITE, b"\x40later")), None);
    }

    #[test]
    fn names_from_lookups_and_plain_http() {
        let mut n = names();
        let site = "151.101.1.91:80";
        let get = tcp(PHONE, site, 5, 0x18, b"GET / HTTP/1.1\r\nhost: example.org:80\r\n\r\n");
        assert_eq!(n.packet(&get), seen("example.org", 80, "not secure"));

        // Not TLS or HTTP, and nothing looked up yet.
        let open = |p: &str| tcp(p, "151.101.1.91:5222", 9, 2, &[]);
        let data = |p: &str| tcp(p, "151.101.1.91:5222", 10, 0x18, b"\x00chat");
        n.packet(&open(PHONE));
        assert_eq!(n.packet(&data(PHONE)), seen("151.101.1.91", 5222, "no name sent"));

        let answer = [
            &b"\x00\x01\x81\x80\x00\x01\x00\x02\x00\x00\x00\x00\x04chat\x07example\x00\x00\x01\x00\x01"[..],
            b"\xc0\x0c\x00\x05\x00\x01\x00\x00\x00\x3c\x00\x02\xc0\x0c",
            b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x97\x65\x01\x5b",
        ]
        .concat();
        assert_eq!(n.packet(&udp("192.168.137.1:53", PHONE, &answer)), None);
        let again = "192.168.137.20:40001";
        n.packet(&open(again));
        assert_eq!(n.packet(&data(again)), seen("chat.example", 5222, "name known from its lookup"));
        assert_eq!(
            n.packet(&udp(PHONE, "151.101.1.91:3478", b"call")),
            seen("chat.example", 3478, "UDP, name known from its lookup")
        );
        // A name that hides the real one.
        let hidden = tcp("192.168.137.20:40002", SITE, 1, 0x18, &record(&hello(HIDDEN)));
        assert_eq!(n.packet(&hidden), seen("chat.example", 443, "secure, name hidden, known from its lookup"));
    }

    #[test]
    fn names_that_do_not_exist() {
        let mut n = names();
        let answer = |flags: u8, kind: u8, name: &str| {
            let mut p = vec![0, 1, 0x81, 0x80 | flags, 0, 1, 0, 0, 0, 0, 0, 0];
            for label in name.split('.') {
                p.push(label.len() as u8);
                p.extend_from_slice(label.as_bytes());
            }
            p.extend_from_slice(&[0, 0, kind, 0, 1]);
            udp("192.168.137.1:53", PHONE, &p)
        };
        let missing = |name| seen(name, 0, "could not find this name");
        assert_eq!(n.packet(&answer(3, 1, "app.corp.example")), missing("app.corp.example"));
        assert_eq!(n.packet(&answer(3, 28, "app.corp.example")), None, "said already");
        assert_eq!(n.packet(&answer(3, 65, "other.corp.example")), None, "it can still have an address");
        assert_eq!(n.packet(&answer(3, 1, "other.corp.example")), missing("other.corp.example"));
        assert_eq!(n.packet(&answer(0, 1, "empty.example")), missing("empty.example"));
        assert_eq!(n.packet(&answer(0, 28, "no-ipv6.example")), None);
        assert_eq!(n.packet(&answer(2, 1, "trouble.example")), None, "that says nothing about the name");
        assert_eq!(n.packet(&answer(3, 12, "lb._dns-sd._udp.0.137.168.192.in-addr.arpa")), None);
    }

    #[test]
    fn a_name_with_early_data_behind_it() {
        let first = [&record(&hello("again.example"))[..], &[20, 3, 3, 0, 1, 1], &[23, 3, 3, 0, 2, 9, 9]].concat();
        assert_eq!(tls(&first), Found::Name("again.example".into()));
        assert_eq!(super::hello(&[22, 3, 1, 0]), Hello::More);
        assert_eq!(super::hello(&[]), Hello::More);
        assert_eq!(super::hello(&[22, 3, 1, 0, 1, 1, 23]), Hello::Other);
    }

    #[test]
    fn connections_that_go_nowhere() {
        let mut n = names();
        let late = |n: &mut Names| {
            for (state, _) in n.flows.values_mut() {
                if let State::Tcp { opened, .. } = state {
                    *opened = Instant::now().checked_sub(NO_ANSWER * 2).unwrap();
                }
            }
        };
        n.packet(&tcp(PHONE, SITE, 1, 2, &[]));
        assert!(n.overdue().is_empty(), "too soon");
        late(&mut n);
        // Trying again does not start the clock again.
        n.packet(&tcp(PHONE, SITE, 1, 2, &[]));
        assert_eq!(n.overdue(), [seen("151.101.1.91", 443, "could not connect, no name sent").unwrap()]);
        assert!(n.overdue().is_empty(), "only once");

        n.packet(&tcp(PHONE, SITE, 1, 2, &[]));
        assert_eq!(n.packet(&tcp(SITE, PHONE, 0, 0x14, &[])), seen("151.101.1.91", 443, "refused, no name sent"));

        // Answered, but quiet. Browsers do this in advance, and send the name later.
        n.packet(&tcp(PHONE, SITE, 1, 2, &[]));
        n.packet(&tcp(PHONE, SITE, 2, 0x10, &[]));
        assert_eq!(n.packet(&tcp(SITE, PHONE, 0, 0x14, &[])), None, "closing is not refusing");
        late(&mut n);
        assert!(n.overdue().is_empty());
        assert_eq!(n.packet(&tcp(PHONE, SITE, 2, 0x18, &record(&hello("late.example")))), seen("late.example", 443, "secure"));

        let mut ping = udp(PHONE, SITE, b"");
        (ping[9], ping[20]) = (1, 8);
        assert_eq!(n.packet(&ping), seen("151.101.1.91", 0, "ping, no name sent"));
        assert_eq!(n.packet(&ping), None);
    }

    #[test]
    fn other_traffic_is_left_out() {
        let mut n = names();
        let r = record(&hello("example.com"));
        // This PC's own traffic, the test page, another network and broadcasts.
        for (from, to) in [
            ("192.168.0.5:4", SITE),
            ("192.168.137.1:4", SITE),
            (PHONE, "192.168.137.1:443"),
            (PHONE, "192.168.137.255:443"),
            (PHONE, "224.0.0.251:443"),
        ] {
            assert_eq!(n.packet(&tcp(from, to, 1, 0x18, &r)), None, "{from} {to}");
        }
        assert_eq!(n.passing, 0);
    }

    #[test]
    fn nothing_a_device_sends_can_break_it() {
        // Names that would do something in a terminal.
        for bad in ["a\x1b[2Jb", "a b", "a\nb", ""] {
            assert_eq!(Found::from(client_hello(&hello(bad))), Found::Nothing, "{bad:?}");
        }
        let id = b"12345678";
        let answer = b"\x00\x01\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x01a\x00\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x01\x02\x03\x04";
        let samples = [
            tcp(PHONE, SITE, 1, 0x18, &record(&hello("example.com"))),
            udp(PHONE, SITE, &quic::seal(id, 0, &[&[6, 0, 0x44, 0][..], &hello("example.com")[..1024]].concat())),
            udp("192.168.137.1:53", PHONE, answer),
        ];
        let mut random = 1u32;
        for s in &samples {
            for cut in 0..s.len() {
                names().packet(&s[..cut]);
            }
            let mut n = names();
            for _ in 0..20_000 {
                let mut p = s.clone();
                for _ in 0..3 {
                    random = random.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    let at = (random >> 8) as usize % p.len().min(200);
                    p[at] = random as u8;
                }
                n.packet(&p);
                assert!(n.flows.len() <= MAX_FLOWS);
            }
        }
    }

    /// Real programs instead of packets made here. Neither reaches the internet.
    #[test]
    fn a_real_secure_connection() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let mut curl = std::process::Command::new("curl.exe")
            .args(["-s", "-m", "5", "--resolve", &format!("real.example:{port}:127.0.0.1"), &format!("https://real.example:{port}/")])
            .spawn()
            .unwrap();
        let (mut s, _) = l.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let (mut stream, mut b) = (Vec::new(), [0u8; 4096]);
        while tls(&stream) == Found::More {
            let got = std::io::Read::read(&mut s, &mut b).unwrap();
            assert!(got > 0);
            stream.extend_from_slice(&b[..got]);
        }
        drop(s);
        let _ = curl.wait();
        assert_eq!(tls(&stream), Found::Name("real.example".into()));
    }

    #[test]
    #[ignore = "starts Edge without a window"]
    fn a_real_quic_connection() {
        let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let port = s.local_addr().unwrap().port();
        let profile = std::env::temp_dir().join(format!("hotspot-probe-edge-{port}"));
        let mut edge = std::process::Command::new(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")
            .args(["--headless", "--no-first-run", "--disable-gpu", "--disable-background-networking"])
            .arg(format!("--user-data-dir={}", profile.display()))
            .arg(format!("--origin-to-force-quic-on=quic.example:{port}"))
            .arg("--host-resolver-rules=MAP quic.example 127.0.0.1, MAP * ~NOTFOUND")
            .arg(format!("https://quic.example:{port}/"))
            .spawn()
            .unwrap();
        let (mut n, mut b, mut packets, mut result) = (names(), [0u8; 2048], 0, None);
        while result.is_none() && packets < 16 {
            let Ok((got, _)) = s.recv_from(&mut b) else { break };
            packets += 1;
            result = n.packet(&udp(PHONE, SITE, &b[..got]));
        }
        let _ = edge.kill();
        let _ = edge.wait();
        std::thread::sleep(Duration::from_secs(1));
        let _ = std::fs::remove_dir_all(profile);
        println!("{packets} packets needed");
        assert_eq!(result, seen("quic.example", 443, "secure, QUIC"));
    }

    #[test]
    #[ignore = "speed measurement, run with --release"]
    fn speed() {
        let mut n = names();
        let (down, up) = (tcp(SITE, PHONE, 1, 0x10, &[7; 1448]), tcp(PHONE, SITE, 1, 0x10, &[0x17; 1448]));
        let started = Instant::now();
        for _ in 0..5_000_000 {
            n.packet(std::hint::black_box(&down));
            n.packet(std::hint::black_box(&up));
        }
        println!("{:.0} ns per packet", started.elapsed().as_nanos() as f64 / 1e7);
    }
}
