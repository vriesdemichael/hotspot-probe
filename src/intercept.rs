//! Optional: decrypts the secure connections of devices that asked for it, to show full web
//! addresses. A device asks by installing this PC's certificate and opening the page that
//! checks it. All other devices keep their own encryption from end to end.
//!
//! The PC checks each website's certificate the way Windows does. Whatever cannot be decrypted
//! without breaking it is passed on untouched.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddrV4, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime};

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType, SerialNumber,
};
use rustls::client::ResolvesClientCert;
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::{CertifiedKey, SigningKey};
use rustls::{AlertDescription, ClientConfig, ClientConnection, Connection, ServerConfig, ServerConnection, SignatureScheme};
use serde::{Deserialize, Serialize};

use crate::hotspot::Res;
use crate::http::Reporter;
use crate::names::{self, Event};
use crate::store::Store;

const FILE: &str = "certificate";
const DAY: Duration = Duration::from_secs(24 * 3600);
/// Short, because a device may keep trusting it long after it was needed.
const VALID: Duration = Duration::from_secs(90 * 24 * 3600);
const HANDSHAKE: Duration = Duration::from_secs(10);
/// Enough of these and a device's connections to a site are left alone.
const REFUSED: u8 = 3;

// ── This PC's certificate ─────────────────────────────────────────────────────────────────

#[derive(Serialize, Deserialize)]
struct Saved {
    name: String,
    expires: SystemTime,
    key: Vec<u8>,
    certificate: Vec<u8>,
}

pub struct Authority {
    issuer: Issuer<'static, KeyPair>,
    pub certificate: Vec<u8>,
    expires: SystemTime,
}

fn authority_params(name: &str) -> CertificateParams {
    let mut p = CertificateParams::default();
    p.distinguished_name = rcgen::DistinguishedName::new();
    p.distinguished_name.push(DnType::CommonName, name);
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
    p
}

impl Authority {
    /// The saved one, or a new one if there is none or it is about to expire.
    pub fn load_or_create(store: &Store) -> Res<Self> {
        if let Some(s) = store.load::<Saved>(FILE)
            && s.expires > SystemTime::now() + 14 * DAY
            && let Ok(key) = KeyPair::try_from(s.key)
        {
            let issuer = Issuer::new(authority_params(&s.name), key);
            return Ok(Self { issuer, certificate: s.certificate, expires: s.expires });
        }
        let key = KeyPair::generate()?;
        // The name shows up in the phone's settings, where it has to be recognisable.
        let id: String = key.public_key_raw()[1..5].iter().map(|b| format!("{b:02X}")).collect();
        let name = format!("hotspot-probe {id}");
        let expires = SystemTime::now() + VALID;
        let mut params = authority_params(&name);
        params.not_before = (SystemTime::now() - DAY).into();
        params.not_after = expires.into();
        let certificate = params.self_signed(&key)?.der().to_vec();
        store.save(FILE, &Saved { name, expires, key: key.serialize_der(), certificate: certificate.clone() })?;
        Ok(Self { issuer: Issuer::new(params, key), certificate, expires })
    }

    pub fn forget(store: &Store) -> Res<bool> {
        store.remove(FILE)
    }

    fn sign(&self, name: SanType, key: &KeyPair) -> Res<Vec<u8>> {
        let mut p = CertificateParams::default();
        p.distinguished_name = rcgen::DistinguishedName::new();
        p.distinguished_name.push(DnType::CommonName, "hotspot-probe");
        p.subject_alt_names = vec![name];
        // Browsers refuse two certificates with the same number.
        let mut number = [0u8; 16];
        aws_lc_rs::default_provider().secure_random.fill(&mut number).map_err(|_| "Windows gave no random numbers")?;
        number[0] = number[0] & 0x7f | 0x40;
        p.serial_number = Some(SerialNumber::from_slice(&number));
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        p.use_authority_key_identifier_extension = true;
        p.not_before = (SystemTime::now() - DAY).into();
        p.not_after = (SystemTime::now() + 30 * DAY).min(self.expires).into();
        Ok(p.signed_by(key, &self.issuer)?.der().to_vec())
    }
}

/// Makes a certificate for each website when it is first needed.
struct Certificates {
    authority: Authority,
    own: Ipv4Addr,
    key: KeyPair,
    signer: Arc<dyn SigningKey>,
    made: Mutex<HashMap<String, Arc<CertifiedKey>>>,
}

impl std::fmt::Debug for Certificates {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("Certificates")
    }
}

impl Certificates {
    fn get(&self, site: Option<&str>) -> Res<Arc<CertifiedKey>> {
        let name = site.unwrap_or_default().to_ascii_lowercase();
        let mut made = self.made.lock().unwrap();
        if let Some(c) = made.get(&name) {
            return Ok(c.clone());
        }
        let subject = match site {
            Some(_) => SanType::DnsName(name.as_str().try_into()?),
            None => SanType::IpAddress(self.own.into()),
        };
        let der = self.authority.sign(subject, &self.key)?;
        let c = Arc::new(CertifiedKey::new(vec![CertificateDer::from(der)], self.signer.clone()));
        if made.len() >= 2000 {
            made.clear();
        }
        made.insert(name, c.clone());
        Ok(c)
    }
}

impl ResolvesServerCert for Certificates {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.get(hello.server_name()).ok()
    }
}

#[derive(Debug)]
struct Only(Arc<CertifiedKey>);

impl ResolvesServerCert for Only {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

/// Notices that a website wants a certificate from the visitor, which this PC does not have.
#[derive(Debug, Default)]
struct Asked(AtomicBool);

impl ResolvesClientCert for Asked {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        self.0.store(true, Relaxed);
        None
    }

    fn has_certs(&self) -> bool {
        true
    }
}

// ── Connections ───────────────────────────────────────────────────────────────────────────

/// A connection of which the start was already read.
pub struct Started {
    pub first: Vec<u8>,
    pub tcp: TcpStream,
}

impl Read for Started {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.first.is_empty() {
            return self.tcp.read(buf);
        }
        let n = self.first.len().min(buf.len());
        buf[..n].copy_from_slice(&self.first[..n]);
        self.first.drain(..n);
        Ok(n)
    }
}

impl Write for Started {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.tcp.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

fn handshake(c: &mut Connection, io: &mut (impl Read + Write)) -> io::Result<()> {
    let started = Instant::now();
    while c.is_handshaking() {
        c.complete_io(io)?;
        if started.elapsed() > HANDSHAKE {
            return Err(io::ErrorKind::TimedOut.into());
        }
    }
    Ok(())
}

/// One side of a connection that this program reads. One thread may receive while another sends.
pub trait Side: Sync {
    /// Replaces the contents of `out`.
    fn receive(&self, raw: &mut [u8], out: &mut Vec<u8>) -> io::Result<Received>;
    fn send(&self, data: &[u8]) -> io::Result<()>;
    /// Says that nothing more will be sent.
    fn finish(&self);
    fn abort(&self);
    fn tcp(&self) -> &TcpStream;
}

/// A side that is not encrypted, of which the start may already have been read.
pub struct Plain {
    first: Mutex<Vec<u8>>,
    tcp: TcpStream,
}

impl Plain {
    pub fn new(first: Vec<u8>, tcp: TcpStream) -> Self {
        Self { first: Mutex::new(first), tcp }
    }
}

impl Side for Plain {
    fn receive(&self, raw: &mut [u8], out: &mut Vec<u8>) -> io::Result<Received> {
        *out = std::mem::take(&mut *self.first.lock().unwrap());
        if out.is_empty() {
            let n = (&self.tcp).read(raw)?;
            out.extend_from_slice(&raw[..n]);
        }
        Ok(if out.is_empty() { Received::Closed } else { Received::Data })
    }

    fn send(&self, data: &[u8]) -> io::Result<()> {
        (&self.tcp).write_all(data)
    }

    fn finish(&self) {
        let _ = self.tcp.shutdown(Shutdown::Write);
    }

    fn abort(&self) {
        crate::proxy::end_now(&self.tcp);
    }

    fn tcp(&self) -> &TcpStream {
        &self.tcp
    }
}

/// An encrypted side.
pub struct End {
    /// What went wrong, if there was still data to deliver first.
    failed: Mutex<Option<io::Error>>,
    tls: Mutex<Connection>,
    tcp: TcpStream,
    /// Held from encrypting until sending, so that packets leave in order.
    sending: Mutex<()>,
}

pub enum Received {
    Data,
    /// Properly closed by the other side.
    Closed,
}

impl End {
    fn new(tls: Connection, tcp: TcpStream) -> Self {
        Self { failed: Mutex::default(), tls: Mutex::new(tls), tcp, sending: Mutex::new(()) }
    }

    /// The caller must hold `sending`.
    fn flush(&self) -> io::Result<()> {
        let mut out = Vec::new();
        {
            let mut tls = self.tls.lock().unwrap();
            while tls.wants_write() {
                tls.write_tls(&mut out)?;
            }
        }
        (&self.tcp).write_all(&out)
    }
}

impl Side for End {
    fn receive(&self, raw: &mut [u8], out: &mut Vec<u8>) -> io::Result<Received> {
        out.clear();
        if let Some(e) = self.failed.lock().unwrap().take() {
            return Err(e);
        }
        loop {
            // The end of the handshake can already contain data.
            let closed = drain(&mut self.tls.lock().unwrap(), out)?;
            if !out.is_empty() {
                return Ok(Received::Data);
            }
            if closed {
                return Ok(Received::Closed);
            }
            let n = (&self.tcp).read(raw)?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let mut left = &raw[..n];
            let mut failed = None;
            let answer = {
                let mut tls = self.tls.lock().unwrap();
                while !left.is_empty() && failed.is_none() {
                    // Takes nothing anymore once the other side has closed.
                    if tls.read_tls(&mut left)? == 0 {
                        break;
                    }
                    failed = tls.process_new_packets().err().map(io::Error::other);
                    drain(&mut tls, out)?;
                }
                tls.wants_write()
            };
            // If the other thread is sending, it takes this along.
            if answer && let Ok(_turn) = self.sending.try_lock() {
                let _ = self.flush();
            }
            if let Some(e) = failed {
                if out.is_empty() {
                    return Err(e);
                }
                *self.failed.lock().unwrap() = Some(e);
                return Ok(Received::Data);
            }
        }
    }

    fn send(&self, mut data: &[u8]) -> io::Result<()> {
        let _turn = self.sending.lock().unwrap();
        while !data.is_empty() {
            let n = self.tls.lock().unwrap().writer().write(data)?;
            data = &data[n..];
            self.flush()?;
        }
        Ok(())
    }

    fn finish(&self) {
        let _turn = self.sending.lock().unwrap();
        self.tls.lock().unwrap().send_close_notify();
        let _ = self.flush();
        let _ = self.tcp.shutdown(Shutdown::Write);
    }

    fn abort(&self) {
        crate::proxy::end_now(&self.tcp);
    }

    fn tcp(&self) -> &TcpStream {
        &self.tcp
    }
}

/// Moves decrypted data to `out`. Returns whether the other side closed the connection.
fn drain(tls: &mut Connection, out: &mut Vec<u8>) -> io::Result<bool> {
    let mut buf = [0u8; 16 * 1024];
    loop {
        match tls.reader().read(&mut buf) {
            Ok(0) => return Ok(true),
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(e) => return Err(e),
        }
    }
}

/// Both sides are ready to carry data.
pub struct Ready {
    device: End,
    website: End,
    key: (Ipv4Addr, String),
}

enum Reached {
    Ready(Box<End>),
    /// The website wants a certificate from the visitor.
    WantsVisitor,
    Failed,
}

pub enum Plan {
    Decrypt(Box<Ready>),
    /// Pass everything on unchanged, starting with these bytes.
    Pass(Vec<u8>),
    /// The device did not accept it. It will be left alone next time.
    Refused,
}

pub struct Intercept {
    certificates: Arc<Certificates>,
    towards_devices: Arc<ServerConfig>,
    towards_websites: ClientConfig,
    /// Devices that asked for this, with their hardware address: another device may get the same
    /// network address later.
    devices: Mutex<HashMap<Ipv4Addr, Option<[u8; 6]>>>,
    /// Connections being decrypted.
    active: Mutex<Vec<Weak<Ready>>>,
    refusals: Mutex<HashMap<(Ipv4Addr, String), u8>>,
    events: Sender<Event>,
    /// Where a device shows that it trusts the certificate.
    pub check: SocketAddrV4,
    secret: String,
    pub parts: bool,
    stop: Arc<AtomicBool>,
}

impl Intercept {
    pub fn start(authority: Authority, own: Ipv4Addr, secret: &str, parts: bool, events: Sender<Event>) -> Res<Arc<Self>> {
        Self::with(authority, own, secret, parts, events, towards_websites()?)
    }

    fn with(
        authority: Authority,
        own: Ipv4Addr,
        secret: &str,
        parts: bool,
        events: Sender<Event>,
        mut towards_websites: ClientConfig,
    ) -> Res<Arc<Self>> {
        towards_websites.alpn_protocols = vec![b"http/1.1".to_vec()];
        let (certificates, towards_devices) = towards_devices(authority, own)?;

        let listener = TcpListener::bind((own, 0))?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();
        let me = Arc::new(Self {
            certificates,
            towards_devices,
            towards_websites,
            devices: Mutex::default(),
            active: Mutex::default(),
            refusals: Mutex::default(),
            events,
            check: SocketAddrV4::new(own, port),
            secret: secret.into(),
            parts,
            stop: Arc::default(),
        });
        let (weak, stop) = (Arc::downgrade(&me), me.stop.clone());
        std::thread::spawn(move || {
            let (checks, mut looked) = (Arc::new(AtomicUsize::new(0)), Instant::now());
            while !stop.load(Relaxed) {
                if looked.elapsed() > Duration::from_secs(2) {
                    looked = Instant::now();
                    if let Some(me) = weak.upgrade() {
                        me.look_for_others();
                    }
                }
                let Ok((client, std::net::SocketAddr::V4(device))) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(20));
                    continue;
                };
                let Some(me) = weak.upgrade() else { return };
                if checks.load(Relaxed) >= 32 {
                    continue;
                }
                checks.fetch_add(1, Relaxed);
                let done = checks.clone();
                let started = std::thread::Builder::new().spawn(move || {
                    let _ = me.answer_check(client, *device.ip());
                    done.fetch_sub(1, Relaxed);
                });
                if started.is_err() {
                    checks.fetch_sub(1, Relaxed);
                }
            }
        });
        Ok(me)
    }

    pub fn certificate(&self) -> &[u8] {
        &self.certificates.authority.certificate
    }

    /// The page on the phone opens this. It only succeeds if the phone trusts the certificate.
    pub fn check_url(&self) -> String {
        format!("https://{}/{}/", self.check, self.secret)
    }

    pub fn wants(&self, device: Ipv4Addr) -> bool {
        self.devices.lock().unwrap().contains_key(&device)
    }

    /// Is this the page's request to stop?
    pub fn is_off(&self, path: &str) -> bool {
        path.strip_prefix('/').and_then(|p| p.strip_prefix(&self.secret)) == Some("/certificate/off")
    }

    /// Stops right away, so it also ends the connections that are being decrypted.
    pub fn off(&self, device: Ipv4Addr) {
        if self.devices.lock().unwrap().remove(&device).is_none() {
            return;
        }
        for ready in self.active.lock().unwrap().iter().filter_map(Weak::upgrade).filter(|r| r.key.0 == device) {
            ready.device.abort();
            ready.website.abort();
        }
        self.note(format!("{device} stopped taking part. Its connections are left alone again."));
    }

    fn look_for_others(&self) {
        let devices: Vec<_> = self.devices.lock().unwrap().iter().map(|(d, h)| (*d, *h)).collect();
        for (device, before) in devices {
            if let (Some(before), Some(now)) = (before, crate::sys::hardware_address(device))
                && before != now
            {
                self.off(device);
            }
        }
    }

    pub fn answer_check(&self, client: TcpStream, device: Ipv4Addr) -> io::Result<()> {
        client.set_nonblocking(false)?;
        client.set_read_timeout(Some(HANDSHAKE))?;
        client.set_write_timeout(Some(HANDSHAKE))?;
        let mut io = Started { first: Vec::new(), tcp: client.try_clone()? };
        let mut tls = Connection::from(ServerConnection::new(self.towards_devices.clone()).map_err(io::Error::other)?);
        handshake(&mut tls, &mut io)?;
        let end = End::new(tls, client);
        let (mut raw, mut out, mut head) = (vec![0u8; 16 * 1024], Vec::new(), Vec::new());
        while !head.ends_with(b"\r\n\r\n") && head.len() < 16 * 1024 {
            match end.receive(&mut raw, &mut out)? {
                Received::Data => head.extend_from_slice(&out),
                Received::Closed => return Ok(()),
            }
        }
        let path = head.split(|&b| b == b' ').nth(1).unwrap_or_default();
        let route = path.strip_prefix(format!("/{}/", self.secret).as_bytes());
        let status = match route {
            Some(b"on") => {
                if self.devices.lock().unwrap().insert(device, crate::sys::hardware_address(device)).is_none() {
                    self.note(format!("{device} trusts the certificate. Its web addresses are shown from now on."));
                }
                "204 No Content"
            }
            _ => "404 Not Found",
        };
        // Any page may read the answer, but only ours knows the secret.
        end.send(
            format!("HTTP/1.1 {status}\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )?;
        end.finish();
        Ok(())
    }

    fn note(&self, text: String) {
        let _ = self.events.send(Event::Note(text));
    }

    fn refused(&self, key: &(Ipv4Addr, String), weight: u8) {
        let mut all = self.refusals.lock().unwrap();
        if all.len() > 10_000 {
            all.clear();
        }
        let n = all.entry(key.clone()).or_default();
        let before = *n;
        *n = n.saturating_add(weight);
        if before < REFUSED && *n >= REFUSED {
            drop(all);
            self.note(format!("{} does not accept the certificate for {}. Only the name is shown for it.", key.0, key.1));
        }
    }

    /// Decides what to do with a connection to port 443 from a device that asked for this.
    /// `connect` opens a connection to the website.
    pub fn prepare(
        &self,
        device: Ipv4Addr,
        mut client: TcpStream,
        website: &str,
        connect: impl FnOnce() -> io::Result<TcpStream>,
    ) -> io::Result<Plan> {
        client.set_read_timeout(Some(HANDSHAKE))?;
        client.set_write_timeout(Some(HANDSHAKE))?;
        let mut first = Vec::new();
        let hello = loop {
            if first.len() > 64 * 1024 {
                return Ok(Plan::Pass(first));
            }
            match names::hello(&first) {
                names::Hello::More => {}
                names::Hello::Other => return Ok(Plan::Pass(first)),
                names::Hello::Read { name: None, .. } => return Ok(Plan::Pass(first)),
                names::Hello::Read { name: Some(name), protocols } => break (name, protocols),
            }
            let mut buf = [0u8; 4096];
            match client.read(&mut buf) {
                Ok(0) => return Ok(Plan::Pass(first)),
                Ok(n) => first.extend_from_slice(&buf[..n]),
                // A device that waits for the website to speak first.
                Err(e) if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) => {
                    return Ok(Plan::Pass(first));
                }
                Err(e) => return Err(e),
            }
        };
        let (name, protocols) = hello;
        // The name of a site that hides its real one says nothing, so keep track of its address.
        let hidden = name == names::HIDDEN;
        let key = (device, if hidden { format!("{name} at {website}") } else { name.clone() });
        let only_others = !protocols.is_empty() && !protocols.iter().any(|p| p == b"http/1.1");
        if only_others || self.refusals.lock().unwrap().get(&key).is_some_and(|&n| n >= REFUSED) {
            return Ok(Plan::Pass(first));
        }
        let website = if hidden {
            // Answering in the name of the cover site makes a browser try again without hiding.
            None
        } else {
            match self.reach(&name, connect) {
                Reached::Ready(end) => Some(*end),
                // Let the device talk to the site itself, so it can judge the certificate.
                Reached::Failed => return Ok(Plan::Pass(first)),
                Reached::WantsVisitor => {
                    // Remember it, because a site does not ask again when a connection is resumed.
                    self.refusals.lock().unwrap().insert(key, REFUSED);
                    self.note(format!("{name} asks {device} for a certificate of its own. Only the name is shown for it."));
                    return Ok(Plan::Pass(first));
                }
            }
        };

        let mut tls = Connection::from(ServerConnection::new(self.towards_devices.clone()).map_err(io::Error::other)?);
        let tcp = client.try_clone()?;
        let result = handshake(&mut tls, &mut Started { first, tcp: client });
        let Some(website) = website else {
            // A browser says that it wanted the hidden site, and tries again without hiding.
            // Anything else means that it does not trust us, so let it hide from now on.
            match result.err().map(|e| alert(&e)) {
                Some(Some(AlertDescription::EncryptedClientHelloRequired)) => {}
                // Hanging up can also mean that the page was closed.
                Some(None) => self.refused(&key, 1),
                _ => self.refused(&key, REFUSED),
            }
            return Ok(Plan::Refused);
        };
        if let Err(e) = result {
            // An alert is a clear no. Hanging up can also mean that the page was closed.
            self.refused(&key, if alert(&e).is_some() { REFUSED } else { REFUSED - 1 });
            return Ok(Plan::Refused);
        }
        Ok(Plan::Decrypt(Box::new(Ready { device: End::new(tls, tcp), website, key })))
    }

    fn reach(&self, name: &str, connect: impl FnOnce() -> io::Result<TcpStream>) -> Reached {
        let asked = Arc::new(Asked::default());
        let mut config = self.towards_websites.clone();
        config.client_auth_cert_resolver = asked.clone();
        let end = || {
            let mut tcp = connect()?;
            tcp.set_nodelay(true)?;
            tcp.set_read_timeout(Some(HANDSHAKE))?;
            tcp.set_write_timeout(Some(HANDSHAKE))?;
            let server = ServerName::try_from(name.to_string()).map_err(io::Error::other)?;
            let mut tls = Connection::from(ClientConnection::new(Arc::new(config), server).map_err(io::Error::other)?);
            handshake(&mut tls, &mut tcp)?;
            io::Result::Ok(End::new(tls, tcp))
        };
        match end() {
            _ if asked.0.load(Relaxed) => Reached::WantsVisitor,
            Ok(end) => Reached::Ready(Box::new(end)),
            Err(_) => Reached::Failed,
        }
    }

    /// Carries data both ways until both sides are done. `count` gets every amount received.
    pub fn carry(&self, ready: Ready, up: impl Fn(usize) + Sync, down: impl Fn(usize)) -> io::Result<()> {
        let ready = Arc::new(ready);
        {
            let mut active = self.active.lock().unwrap();
            active.retain(|r| r.strong_count() > 0);
            active.push(Arc::downgrade(&ready));
        }
        let Ready { device, website, key } = &*ready;
        // It may have asked to stop in the meantime.
        if !self.wants(key.0) {
            device.abort();
            website.abort();
            return Ok(());
        }
        let pair = crate::proxy::Pair::default();
        let end = || {
            device.abort();
            website.abort();
        };
        for end in [device, website] {
            crate::proxy::endure(&end.tcp)?;
        }
        let mut reporter = Reporter {
            device: key.0,
            scheme: "https",
            parts: self.parts,
            events: self.events.clone(),
            requests: Default::default(),
        };
        let started = Instant::now();
        std::thread::scope(|s| {
            s.spawn(|| {
                let mut any = false;
                one_way(device, website, |data| {
                    pair.progress();
                    any = true;
                    up(data.len());
                    reporter.feed(data);
                });
                if any {
                    // One app accepting it does not mean that another one, which refused, will.
                    let mut all = self.refusals.lock().unwrap();
                    if all.get(key).is_some_and(|&n| n < REFUSED) {
                        all.remove(key);
                    }
                } else if started.elapsed() < Duration::from_secs(5) {
                    // Some apps only check the certificate afterwards. Browsers do this too, for
                    // connections they turn out not to need, so it takes a few times.
                    self.refused(key, 1);
                }
                pair.finished(end);
            });
            one_way(website, device, |data| {
                pair.progress();
                down(data.len());
            });
            pair.finished(end);
        });
        Ok(())
    }
}

impl Drop for Intercept {
    fn drop(&mut self) {
        self.stop.store(true, Relaxed);
    }
}

fn alert(e: &io::Error) -> Option<AlertDescription> {
    match e.get_ref()?.downcast_ref::<rustls::Error>()? {
        rustls::Error::AlertReceived(a) => Some(*a),
        _ => None,
    }
}

/// Carries data both ways until both sides are done. `up` and `down` get every amount received.
pub fn both_ways(device: &dyn Side, website: &dyn Side, up: impl Fn(usize) + Sync, down: impl Fn(usize)) -> io::Result<()> {
    let pair = crate::proxy::Pair::default();
    let end = || {
        device.abort();
        website.abort();
    };
    for side in [device, website] {
        crate::proxy::endure(side.tcp())?;
    }
    std::thread::scope(|s| {
        s.spawn(|| {
            one_way(device, website, |data| {
                pair.progress();
                up(data.len());
            });
            pair.finished(end);
        });
        one_way(website, device, |data| {
            pair.progress();
            down(data.len());
        });
        pair.finished(end);
    });
    Ok(())
}

/// Speaks for sites that are answered elsewhere. A device has to accept this PC's certificate for
/// that, either because it was installed or because it accepts any.
pub struct Stand {
    certificates: Arc<Certificates>,
    towards_devices: Arc<ServerConfig>,
    towards_websites: Arc<ClientConfig>,
}

impl Stand {
    pub fn new(authority: Authority, own: Ipv4Addr) -> Res<Self> {
        let mut towards_websites = towards_websites()?;
        towards_websites.alpn_protocols = vec![b"http/1.1".to_vec()];
        let (certificates, towards_devices) = towards_devices(authority, own)?;
        Ok(Self { certificates, towards_devices, towards_websites: Arc::new(towards_websites) })
    }

    pub fn accept(&self, client: TcpStream, site: &str) -> io::Result<End> {
        // Simple devices do not always say which site they want.
        let mut config = (*self.towards_devices).clone();
        config.cert_resolver = Arc::new(Only(self.certificates.get(Some(site)).map_err(|e| io::Error::other(e.to_string()))?));
        client.set_read_timeout(Some(HANDSHAKE))?;
        client.set_write_timeout(Some(HANDSHAKE))?;
        let mut tls = Connection::from(ServerConnection::new(Arc::new(config)).map_err(io::Error::other)?);
        handshake(&mut tls, &mut &client)?;
        Ok(End::new(tls, client))
    }

    pub fn reach(&self, name: &str, tcp: TcpStream) -> io::Result<End> {
        tcp.set_read_timeout(Some(HANDSHAKE))?;
        tcp.set_write_timeout(Some(HANDSHAKE))?;
        let server = ServerName::try_from(name.to_string()).map_err(io::Error::other)?;
        let mut tls = Connection::from(ClientConnection::new(self.towards_websites.clone(), server).map_err(io::Error::other)?);
        handshake(&mut tls, &mut &tcp)?;
        Ok(End::new(tls, tcp))
    }
}

/// Judges websites' certificates like the rest of this PC does.
fn towards_websites() -> Res<ClientConfig> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let verifier = rustls_platform_verifier::Verifier::new(provider.clone())?;
    Ok(ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth())
}

fn towards_devices(authority: Authority, own: Ipv4Addr) -> Res<(Arc<Certificates>, Arc<ServerConfig>)> {
    let provider: Arc<CryptoProvider> = Arc::new(aws_lc_rs::default_provider());
    let key = KeyPair::generate()?;
    let signer = provider.key_provider.load_private_key(PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.serialize_der())))?;
    let certificates = Arc::new(Certificates { authority, own, key, signer, made: Mutex::default() });
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(certificates.clone());
    // HTTP/2 packs addresses in a way that needs far more code to read. Every site speaks 1.1.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok((certificates, Arc::new(config)))
}

fn one_way(from: &dyn Side, to: &dyn Side, mut each: impl FnMut(&[u8])) {
    let (mut raw, mut data) = (vec![0u8; 64 * 1024], Vec::new());
    loop {
        match from.receive(&mut raw, &mut data) {
            Ok(Received::Data) => {
                each(&data);
                if to.send(&data).is_err() {
                    break;
                }
            }
            Ok(Received::Closed) => return to.finish(),
            Err(_) => break,
        }
    }
    // Pass on that it broke off, instead of making it look complete.
    from.abort();
    to.abort();
}

#[cfg(test)]
impl Intercept {
    /// Pretends that a device asked for it.
    pub fn add(&self, device: Ipv4Addr) {
        self.devices.lock().unwrap().insert(device, None);
    }

    /// Identifies the key of every website certificate made here.
    pub fn key_info(&self) -> Vec<u8> {
        rcgen::PublicKeyData::subject_public_key_info(&self.certificates.key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::{Receiver, channel};

    use rustls::RootCertStore;
    use rustls::server::WebPkiClientVerifier;

    const PHONE: Ipv4Addr = Ipv4Addr::new(192, 168, 137, 20);
    const SITE: &str = "shop.example";

    fn provider() -> Arc<CryptoProvider> {
        Arc::new(aws_lc_rs::default_provider())
    }

    /// Stands in for the certificate authorities that the whole world trusts.
    struct World {
        authority: Arc<Certificates>,
        store: Store,
        folder: std::path::PathBuf,
    }

    fn certificates(authority: Authority) -> Arc<Certificates> {
        let key = KeyPair::generate().unwrap();
        let der = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let signer = aws_lc_rs::sign::any_supported_type(&der).unwrap();
        Arc::new(Certificates { authority, own: Ipv4Addr::LOCALHOST, key, signer, made: Mutex::default() })
    }

    impl World {
        fn new(test: &str) -> Self {
            let folder = std::env::temp_dir().join(format!("hotspot-probe-{test}-{}", std::process::id()));
            let store = Store::at(folder.clone());
            let authority = Authority::load_or_create(&store).unwrap();
            Authority::forget(&store).unwrap();
            Self { authority: certificates(authority), store, folder }
        }

        fn intercept(&self) -> (Arc<Intercept>, Receiver<Event>) {
            let (events, happened) = channel();
            let mine = Authority::load_or_create(&self.store).unwrap();
            let config = trusting(&[&self.authority.authority.certificate], &[]);
            (Intercept::with(mine, Ipv4Addr::LOCALHOST, "secret", false, events, config).unwrap(), happened)
        }

        /// A website that sends back what it gets, in capitals.
        fn website(&self, wants_certificate: bool, authority: &Arc<Certificates>) -> std::net::SocketAddr {
            let builder = ServerConfig::builder_with_provider(provider()).with_safe_default_protocol_versions().unwrap();
            let builder = if wants_certificate {
                let mut roots = RootCertStore::empty();
                roots.add(self.authority.authority.certificate.clone().into()).unwrap();
                let v = WebPkiClientVerifier::builder_with_provider(roots.into(), provider()).build().unwrap();
                builder.with_client_cert_verifier(v)
            } else {
                builder.with_no_client_auth()
            };
            let config = Arc::new(builder.with_cert_resolver(authority.clone()));
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let at = l.local_addr().unwrap();
            std::thread::spawn(move || {
                for mut tcp in l.incoming().flatten() {
                    let config = config.clone();
                    std::thread::spawn(move || {
                        let mut tls = Connection::from(ServerConnection::new(config).unwrap());
                        if handshake(&mut tls, &mut tcp).is_err() {
                            return;
                        }
                        let (end, mut raw, mut data) = (End::new(tls, tcp), vec![0; 65536], Vec::new());
                        while let Ok(Received::Data) = end.receive(&mut raw, &mut data) {
                            data.make_ascii_uppercase();
                            end.send(&data).unwrap();
                        }
                        end.finish();
                    });
                }
            });
            at
        }
    }

    impl Drop for World {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.folder);
        }
    }

    fn trusting(authorities: &[&Vec<u8>], protocols: &[&str]) -> ClientConfig {
        let mut roots = RootCertStore::empty();
        for a in authorities {
            roots.add(CertificateDer::from((*a).clone())).unwrap();
        }
        let mut c = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        c.alpn_protocols = protocols.iter().map(|p| p.as_bytes().to_vec()).collect();
        c
    }

    /// The device's side of a connection.
    fn open(tcp: TcpStream, config: ClientConfig, name: &str) -> io::Result<End> {
        tcp.set_read_timeout(Some(Duration::from_secs(10)))?;
        let server = ServerName::try_from(name.to_string()).unwrap();
        let mut tls = Connection::from(ClientConnection::new(Arc::new(config), server).unwrap());
        handshake(&mut tls, &mut tcp.try_clone()?)?;
        Ok(End::new(tls, tcp))
    }

    /// Connects a device to a website through the interception, like the proxy does.
    /// Returns the device's end and what was decided.
    fn visit(
        i: &Arc<Intercept>,
        website: std::net::SocketAddr,
        config: ClientConfig,
    ) -> (io::Result<End>, std::thread::JoinHandle<&'static str>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (client, _) = l.accept().unwrap();
        client.set_nodelay(true).unwrap();
        tcp.set_nodelay(true).unwrap();
        i.add(PHONE);
        let i = i.clone();
        let decision = std::thread::spawn(move || {
            match i.prepare(PHONE, client.try_clone().unwrap(), "192.0.2.1", || TcpStream::connect(website)).unwrap() {
                Plan::Decrypt(r) => {
                    i.carry(*r, |_| {}, |_| {}).unwrap();
                    "decrypted"
                }
                Plan::Refused => "refused",
                Plan::Pass(first) => {
                    let mut server = TcpStream::connect(website).unwrap();
                    server.write_all(&first).unwrap();
                    let (mut a, mut b) = (client.try_clone().unwrap(), server.try_clone().unwrap());
                    std::thread::spawn(move || {
                        let _ = io::copy(&mut a, &mut b);
                        let _ = b.shutdown(Shutdown::Write);
                    });
                    let _ = io::copy(&mut server, &mut &client);
                    let _ = client.shutdown(Shutdown::Both);
                    "passed"
                }
            }
        });
        (open(tcp, config, SITE), decision)
    }

    fn ask(end: &End, request: &[u8]) -> Vec<u8> {
        end.send(request).unwrap();
        let (mut raw, mut data, mut all) = (vec![0; 65536], Vec::new(), Vec::new());
        while all.len() < request.len() {
            assert!(matches!(end.receive(&mut raw, &mut data), Ok(Received::Data)), "ended after {}", all.len());
            all.extend_from_slice(&data);
        }
        all
    }

    #[test]
    fn shows_the_address_and_changes_nothing() {
        let w = World::new("shows");
        let site = w.website(false, &w.authority);
        let (i, happened) = w.intercept();
        let config = trusting(&[&i.certificate().to_vec()], &["h2", "http/1.1"]);
        let (end, decision) = visit(&i, site, config);
        let end = end.unwrap();
        assert_eq!(end.tls.lock().unwrap().alpn_protocol(), Some(&b"http/1.1"[..]));
        let request = b"GET /pricewatch?q=x HTTP/1.1\r\nHost: shop.example\r\n\r\n";
        assert_eq!(ask(&end, request), request.to_ascii_uppercase());
        let url = "https://shop.example/pricewatch?…".to_string();
        assert_eq!(happened.recv().unwrap(), Event::Page { device: PHONE, method: "GET".into(), url });

        // Much more than any buffer in between, both ways at once.
        let big: Vec<u8> = (0..8_000_000u32).map(|n| n.wrapping_mul(2_654_435_761).to_le_bytes()[3]).collect();
        let mut all = Vec::new();
        std::thread::scope(|s| {
            s.spawn(|| end.send(&big).unwrap());
            let (mut raw, mut data) = (vec![0; 65536], Vec::new());
            while all.len() < big.len() {
                assert!(matches!(end.receive(&mut raw, &mut data), Ok(Received::Data)));
                all.extend_from_slice(&data);
            }
        });
        assert!(all == big.to_ascii_uppercase());

        // A proper close arrives as a proper close.
        end.finish();
        assert!(matches!(end.receive(&mut [0; 1000], &mut Vec::new()), Ok(Received::Closed)));
        assert_eq!(decision.join().unwrap(), "decrypted");
    }

    #[test]
    fn stopping_ends_open_connections() {
        let w = World::new("stopping");
        let site = w.website(false, &w.authority);
        let (i, _happened) = w.intercept();
        let (end, decision) = visit(&i, site, trusting(&[&i.certificate().to_vec()], &[]));
        let end = end.unwrap();
        assert_eq!(ask(&end, b"hello"), b"HELLO");
        i.off(PHONE);
        assert!(end.receive(&mut [0; 1000], &mut Vec::new()).is_err());
        assert_eq!(decision.join().unwrap(), "decrypted");
    }

    #[test]
    fn bytes_after_the_close_are_ignored() {
        let w = World::new("after");
        let site = w.website(false, &w.authority);
        let (i, _happened) = w.intercept();
        let (end, decision) = visit(&i, site, trusting(&[&i.certificate().to_vec()], &[]));
        let end = end.unwrap();
        // In one go: data, the close, and much more behind it.
        let mut all = Vec::new();
        {
            let mut tls = end.tls.lock().unwrap();
            tls.writer().write_all(b"last words").unwrap();
            tls.send_close_notify();
            while tls.wants_write() {
                tls.write_tls(&mut all).unwrap();
            }
        }
        all.extend([0x17; 60_000]);
        (&end.tcp).write_all(&all).unwrap();
        let (mut data, mut got) = (Vec::new(), Vec::new());
        while let Ok(Received::Data) = end.receive(&mut [0; 1000], &mut data) {
            got.extend_from_slice(&data);
        }
        assert_eq!(got, b"LAST WORDS");
        drop(end);
        assert_eq!(decision.join().unwrap(), "decrypted");
    }

    #[test]
    fn data_before_an_error_still_arrives() {
        let w = World::new("before");
        let config = ServerConfig::builder_with_provider(provider()).with_safe_default_protocol_versions().unwrap();
        let config = Arc::new(config.with_no_client_auth().with_cert_resolver(w.authority.clone()));
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let receiver = std::thread::spawn(move || {
            let (mut tcp, _) = l.accept().unwrap();
            let mut tls = Connection::from(ServerConnection::new(config).unwrap());
            handshake(&mut tls, &mut tcp).unwrap();
            End::new(tls, tcp)
        });
        let end = open(tcp, trusting(&[&w.authority.authority.certificate], &[]), SITE).unwrap();
        let receiver = receiver.join().unwrap();
        let mut all = Vec::new();
        {
            let mut tls = end.tls.lock().unwrap();
            tls.writer().write_all(b"data").unwrap();
            tls.write_tls(&mut all).unwrap();
        }
        // A record that was damaged on the way.
        all.extend([23, 3, 3, 0, 32]);
        all.extend([9; 32]);
        (&end.tcp).write_all(&all).unwrap();
        let mut data = Vec::new();
        assert!(matches!(receiver.receive(&mut [0; 1000], &mut data), Ok(Received::Data)));
        assert_eq!(data, b"data");
        assert!(receiver.receive(&mut [0; 1000], &mut data).is_err());
        // The other side is told why.
        assert_eq!(end.receive(&mut [0; 1000], &mut data).err().and_then(|e| alert(&e)), Some(AlertDescription::BadRecordMac));
    }

    #[test]
    fn a_refusal_outlives_another_apps_success() {
        let w = World::new("outlives");
        let site = w.website(false, &w.authority);
        let (i, _happened) = w.intercept();
        let (browser, decision) = visit(&i, site, trusting(&[&i.certificate().to_vec()], &[]));
        let browser = browser.unwrap();
        ask(&browser, b"hello");
        let app = || trusting(&[&w.authority.authority.certificate], &[]);
        assert_eq!(visit(&i, site, app()).1.join().unwrap(), "refused");
        browser.finish();
        assert_eq!(decision.join().unwrap(), "decrypted");
        let (app, decision) = visit(&i, site, app());
        app.unwrap().finish();
        assert_eq!(decision.join().unwrap(), "passed");
    }

    #[test]
    fn a_device_that_refuses_is_left_alone() {
        let w = World::new("refuses");
        let site = w.website(false, &w.authority);
        let (i, happened) = w.intercept();
        // Trusts the world, like every app, but not this PC.
        let config = || trusting(&[&w.authority.authority.certificate], &[]);
        let (end, decision) = visit(&i, site, config());
        assert!(end.is_err());
        assert_eq!(decision.join().unwrap(), "refused");
        assert!(matches!(happened.recv().unwrap(), Event::Note(n) if n.contains(SITE)));
        let (end, decision) = visit(&i, site, config());
        let end = end.expect("untouched the second time");
        assert_eq!(ask(&end, b"hello"), b"HELLO");
        end.finish();
        assert_eq!(decision.join().unwrap(), "passed");
    }

    #[test]
    fn some_connections_are_never_decrypted() {
        let w = World::new("never");
        let (i, happened) = w.intercept();
        let mine = i.certificate().to_vec();
        // Another authority that nobody trusts: a website with a bad certificate.
        let stranger = World::new("stranger");
        let bad = w.website(false, &stranger.authority);
        let (end, decision) = visit(&i, bad, trusting(&[&mine], &[]));
        assert!(end.is_err(), "the device has to see the website's own bad certificate");
        assert_eq!(decision.join().unwrap(), "passed");

        // A website that wants a certificate from the visitor.
        let strict = w.website(true, &w.authority);
        let (_, decision) = visit(&i, strict, trusting(&[&w.authority.authority.certificate], &[]));
        assert_eq!(decision.join().unwrap(), "passed");
        assert!(matches!(happened.try_iter().last(), Some(Event::Note(n)) if n.contains("certificate of its own")));
        let (i, _happened) = w.intercept();

        // An app that only speaks HTTP/2.
        let site = w.website(false, &w.authority);
        let (end, decision) = visit(&i, site, trusting(&[&w.authority.authority.certificate], &["h2"]));
        drop(end.map(|e| e.abort()));
        assert_eq!(decision.join().unwrap(), "passed");
    }

    /// Browsers encrypt the name of a site if its owner published a key for that.
    #[test]
    fn a_browser_that_hides_the_name_tries_again_openly() {
        use rustls::client::{EchConfig, EchMode};
        use rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES;

        let w = World::new("hides");
        let site = w.website(false, &w.authority);
        let (i, _happened) = w.intercept();
        let hiding = |trusted: &Vec<u8>| {
            // The published key: version, id, X25519, the key itself, one cipher suite, cover name.
            let key = crate::redirect::sha256(b"any 32 bytes are a key").unwrap();
            let mut c = vec![7, 0, 32, 0, 32];
            c.extend((0..64).step_by(2).map(|n| u8::from_str_radix(&key[n..n + 2], 16).unwrap()));
            c.extend([0, 4, 0, 1, 0, 1, 0, names::HIDDEN.len() as u8]);
            c.extend(names::HIDDEN.bytes().chain([0, 0]));
            let mut list = vec![0, c.len() as u8 + 4, 0xfe, 0x0d, 0, c.len() as u8];
            list.extend(c);
            let ech = EchConfig::new(list.into(), ALL_SUPPORTED_SUITES).unwrap();
            let mut roots = RootCertStore::empty();
            roots.add(CertificateDer::from(trusted.clone())).unwrap();
            ClientConfig::builder_with_provider(provider())
                .with_ech(EchMode::Enable(ech))
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth()
        };
        let mine = i.certificate().to_vec();
        for _ in 0..2 {
            let (end, decision) = visit(&i, site, hiding(&mine));
            let Err(e) = end else { panic!("the hidden attempt has to fail") };
            assert!(e.to_string().contains("EncryptedClientHello"), "{e}");
            assert_eq!(decision.join().unwrap(), "refused");
            let (end, decision) = visit(&i, site, trusting(&[&mine], &[]));
            end.unwrap().finish();
            assert_eq!(decision.join().unwrap(), "decrypted");
        }
        // One that does not trust this PC may hide the second time.
        let other = &w.authority.authority.certificate;
        assert_eq!(visit(&i, site, hiding(other)).1.join().unwrap(), "refused");
        assert_eq!(visit(&i, site, hiding(other)).1.join().unwrap(), "passed");
    }

    #[test]
    fn only_after_the_device_asked() {
        let w = World::new("asked");
        let (i, happened) = w.intercept();
        let get = |path: &str, config: ClientConfig| -> io::Result<String> {
            let end = open(TcpStream::connect(i.check)?, config, "127.0.0.1")?;
            end.send(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())?;
            let mut data = Vec::new();
            end.receive(&mut [0; 4096], &mut data)?;
            Ok(String::from_utf8(data).unwrap())
        };
        let trusts = || trusting(&[&i.certificate().to_vec()], &[]);
        assert!(!i.wants(Ipv4Addr::LOCALHOST));
        assert!(get("/secret/on", trusting(&[&w.authority.authority.certificate], &[])).is_err());
        assert!(get("/guess/on", trusts()).unwrap().starts_with("HTTP/1.1 404"));
        assert!(!i.wants(Ipv4Addr::LOCALHOST));
        assert!(get("/secret/on", trusts()).unwrap().starts_with("HTTP/1.1 204"));
        assert!(i.wants(Ipv4Addr::LOCALHOST) && !i.wants(PHONE));
        assert!(matches!(happened.try_recv(), Ok(Event::Note(_))));
        assert!(i.is_off("/secret/certificate/off") && !i.is_off("/guess/certificate/off") && !i.is_off("/"));
        i.off(PHONE);
        assert!(i.wants(Ipv4Addr::LOCALHOST), "only the device itself");
        i.off(Ipv4Addr::LOCALHOST);
        assert!(!i.wants(Ipv4Addr::LOCALHOST));
    }

    #[test]
    fn the_certificate_is_kept_until_forgotten() {
        let w = World::new("kept");
        let one = Authority::load_or_create(&w.store).unwrap();
        let two = Authority::load_or_create(&w.store).unwrap();
        assert_eq!(one.certificate, two.certificate);
        let (key, name) = (KeyPair::generate().unwrap(), || SanType::DnsName(SITE.try_into().unwrap()));
        assert_ne!(one.sign(name(), &key).unwrap()[..40], two.sign(name(), &key).unwrap()[..40], "serial numbers");
        // The reloaded key still makes certificates that the first one vouches for.
        let site = World::website(&w, false, &certificates(two));
        assert!(open(TcpStream::connect(site).unwrap(), trusting(&[&one.certificate], &[]), SITE).is_ok());
        assert!(Authority::forget(&w.store).unwrap());
        assert_ne!(one.certificate, Authority::load_or_create(&w.store).unwrap().certificate);
    }

    #[test]
    #[ignore = "needs internet"]
    fn bad_websites_are_recognised_quickly() {
        let w = World::new("bad");
        let i = Intercept::start(Authority::load_or_create(&w.store).unwrap(), Ipv4Addr::LOCALHOST, "x", false, channel().0).unwrap();
        use std::net::ToSocketAddrs;
        let look = |name: &str| {
            let near = |a: &std::net::SocketAddr| a.is_ipv4();
            let connect = || {
                let to = (name, 443).to_socket_addrs()?.find(near).ok_or(io::ErrorKind::NotFound)?;
                TcpStream::connect_timeout(&to, Duration::from_secs(4))
            };
            match i.reach(name, connect) {
                Reached::Ready(_) => "ready",
                Reached::Failed => "failed",
                Reached::WantsVisitor => "wants a visitor certificate",
            }
        };
        std::thread::scope(|s| {
            for (name, expected) in [
                ("sha256.badssl.com", "ready"), ("expired.badssl.com", "failed"), ("wrong.host.badssl.com", "failed"),
                ("untrusted-root.badssl.com", "failed"), ("client.badssl.com", "wants a visitor certificate"),
            ] {
                s.spawn(move || {
                    // These sites often drop connections, which also counts as failed. So a good one gets more
                    // chances, and a bad one has to stay bad.
                    let got: Vec<_> = (0..5).map(|_| look(name)).collect();
                    println!("{name}: {got:?}");
                    assert!(got.contains(&expected), "{name}");
                    assert!(got.iter().all(|g| *g == expected || *g == "failed"), "{name}");
                });
            }
        });
    }

    #[test]
    #[ignore = "speed measurement, run with --release"]
    fn speed() {
        let w = World::new("speed");
        let site = w.website(false, &w.authority);
        let (i, _happened) = w.intercept();
        let (block, total) = (vec![7u8; 256 * 1024], 300_000_000usize);
        let measure = |name: &str, end: End| {
            let started = Instant::now();
            std::thread::scope(|s| {
                s.spawn(|| (0..total / block.len()).for_each(|_| end.send(&block).unwrap()));
                let (mut raw, mut data, mut got) = (vec![0; 65536], Vec::new(), 0);
                while got < total / block.len() * block.len() {
                    assert!(matches!(end.receive(&mut raw, &mut data), Ok(Received::Data)));
                    got += data.len();
                }
            });
            println!("{name}: {:.0} Mbit/s each way at once", total as f64 * 8.0 / 1e6 / started.elapsed().as_secs_f64());
        };
        let direct = trusting(&[&w.authority.authority.certificate], &[]);
        measure("direct", open(TcpStream::connect(site).unwrap(), direct, SITE).unwrap());
        measure("decrypted on the way", visit(&i, site, trusting(&[&i.certificate().to_vec()], &[])).0.unwrap());
    }
}
