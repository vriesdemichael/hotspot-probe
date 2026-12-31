//! Tiny HTTP server for the phone. Listens only on the hotspot's own address. Every path starts
//! with a random token, so nothing else on the network can use it, except for the page that asks
//! whether a device may be shown: that one is for everybody on the hotspot.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

use serde::Deserialize;

use crate::devices::{Choice, Gate};
use crate::report::Measurement;

const PAGE: &str = include_str!("page.html");
const CERTIFICATE_PAGE: &str = include_str!("certificate.html");
const WELCOME_PAGE: &str = include_str!("welcome.html");
/// Where the page that asks for permission is.
pub const WELCOME: &str = "welcome";
const MAX_CONNECTIONS: usize = 32;
const MAX_UPLOAD: u64 = 64 * 1024 * 1024;
const MAX_RESULT: u64 = 16 * 1024;
const MAX_HEADER: u64 = 16 * 1024;

/// For the page where a device can ask to have its web addresses shown.
pub struct Certificate {
    pub der: Vec<u8>,
    pub fingerprint: String,
    pub check_url: String,
    /// Called for a device that wants to stop.
    pub off: Box<dyn Fn(Ipv4Addr) + Send + Sync>,
}

/// For the page where a device chooses whether it may be shown.
pub struct Welcome {
    pub gate: Arc<Gate>,
    /// How many days things are kept. 0 if they are not.
    pub days: u64,
    /// Only the page itself knows this, so other websites cannot choose for a device.
    pub secret: String,
}

#[derive(Deserialize)]
struct Chosen {
    choice: Choice,
    #[serde(default)]
    user: String,
}

pub struct Server {
    pub addr: SocketAddr,
    shared: Arc<Shared>,
}

struct Shared {
    prefix: String,
    page: String,
    certificate: Option<(String, Certificate)>,
    welcome: Option<Welcome>,
    host: String,
    results: Sender<Measurement>,
    stop: AtomicBool,
    visited: AtomicBool,
    connections: AtomicUsize,
    uploaded: AtomicU64,
    payload: Vec<u8>,
}

impl Server {
    pub fn start(
        ip: Ipv4Addr,
        token: &str,
        internet: bool,
        certificate: Option<Certificate>,
        welcome: Option<Welcome>,
        results: Sender<Measurement>,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind((ip, 0))?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let shared = Arc::new(Shared {
            prefix: format!("/{token}/"),
            page: PAGE.replace("__INTERNET__", if internet { "true" } else { "false" }),
            certificate: certificate.map(|c| {
                let page = CERTIFICATE_PAGE.replace("__FINGERPRINT__", &c.fingerprint).replace("__CHECK__", &c.check_url);
                (page, c)
            }),
            welcome,
            host: addr.to_string(),
            results,
            stop: AtomicBool::new(false),
            visited: AtomicBool::new(false),
            connections: AtomicUsize::new(0),
            uploaded: AtomicU64::new(0),
            payload: noise(256 * 1024),
        });
        let s = shared.clone();
        std::thread::spawn(move || {
            while !s.stop.load(Relaxed) {
                let Ok((stream, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(20));
                    continue;
                };
                if s.connections.fetch_add(1, Relaxed) >= MAX_CONNECTIONS {
                    s.connections.fetch_sub(1, Relaxed);
                    continue;
                }
                let s = s.clone();
                std::thread::spawn(move || {
                    let _ = s.serve(stream);
                    s.connections.fetch_sub(1, Relaxed);
                });
            }
        });
        Ok(Self { addr, shared })
    }

    pub fn url(&self) -> String {
        format!("http://{}{}", self.addr, self.shared.prefix)
    }

    pub fn welcome_url(&self) -> String {
        format!("http://{}/{WELCOME}", self.addr)
    }

    pub fn certificate_url(&self) -> String {
        self.url() + "certificate"
    }

    /// Has any device opened the page yet?
    pub fn visited(&self) -> bool {
        self.shared.visited.load(Relaxed)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.shared.stop.store(true, Relaxed);
    }
}

impl Shared {
    fn serve(&self, stream: TcpStream) -> io::Result<()> {
        stream.set_nonblocking(false)?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(Duration::from_secs(20)))?;
        stream.set_write_timeout(Some(Duration::from_secs(20)))?;
        let mut out = stream.try_clone()?;
        let mut input = BufReader::with_capacity(64 * 1024, stream);

        while !self.stop.load(Relaxed) {
            let Some(Head { method, path, length, host }) = read_head(&mut input)? else { return Ok(()) };
            let peer = out.peer_addr()?;
            let behind = self.welcome.as_ref().and_then(|w| w.gate.behind(peer));
            let device = match (behind, peer) {
                (Some(device), _) => device,
                (None, SocketAddr::V4(peer)) => *peer.ip(),
                _ => return Ok(()),
            };
            if let Some(w) = &self.welcome
                && let Some(rest) = path.strip_prefix('/').and_then(|p| p.strip_prefix(WELCOME))
                // Another site could use its own name for our address, to read along.
                && host == self.host
            {
                self.welcome(w, device, &method, rest, length, &mut input, &mut out)?;
                continue;
            }
            let Some(route) = path.strip_prefix(&self.prefix) else {
                return respond(&mut out, "404 Not Found", "text/plain", b"not found", true);
            };
            if let (Some((page, c)), "GET") = (&self.certificate, method.as_str()) {
                // Agreeing comes first.
                if let (Some(w), "certificate") = (&self.welcome, route)
                    && !w.gate.shows(device)
                {
                    let to = format!("text/plain\r\nLocation: /{WELCOME}");
                    respond(&mut out, "302 Found", &to, b"", false)?;
                    continue;
                }
                if let ("certificate/off", SocketAddr::V4(device)) = (route, out.peer_addr()?) {
                    (c.off)(*device.ip());
                    respond(&mut out, "204 No Content", "text/plain", b"", false)?;
                    continue;
                }
                let answer = match route {
                    "certificate" => Some(("text/html; charset=utf-8", page.as_bytes())),
                    // Phones recognise it by this type.
                    "hotspot-probe.crt" => Some((CERTIFICATE, &c.der[..])),
                    // Firefox tries to import that type itself, which leads nowhere on Android.
                    "save/hotspot-probe.crt" => Some((SAVE_CERTIFICATE, &c.der[..])),
                    _ => None,
                };
                if let Some((kind, body)) = answer {
                    respond(&mut out, "200 OK", kind, body, false)?;
                    continue;
                }
            }
            match (method.as_str(), route) {
                ("GET", "") => {
                    self.visited.store(true, Relaxed);
                    respond(&mut out, "200 OK", "text/html; charset=utf-8", self.page.as_bytes(), false)?;
                }
                ("GET", "ping") => respond(&mut out, "200 OK", "text/plain", b"ok", false)?,
                ("GET", "uploaded") => {
                    let n = self.uploaded.load(Relaxed).to_string();
                    respond(&mut out, "200 OK", "text/plain", n.as_bytes(), false)?;
                }
                ("GET", "down") => return self.send_noise(&mut out),
                ("POST", "up") if length <= MAX_UPLOAD => {
                    let mut left = length;
                    let mut buf = [0u8; 64 * 1024];
                    while left > 0 {
                        let want = left.min(buf.len() as u64) as usize;
                        let n = input.read(&mut buf[..want])?;
                        if n == 0 {
                            return Ok(());
                        }
                        left -= n as u64;
                        self.uploaded.fetch_add(n as u64, Relaxed);
                    }
                    respond(&mut out, "200 OK", "text/plain", b"ok", false)?;
                }
                ("POST", "result") if length <= MAX_RESULT => {
                    let mut body = vec![0u8; length as usize];
                    input.read_exact(&mut body)?;
                    match serde_json::from_slice::<Measurement>(&body) {
                        Ok(m) if m.is_sane() => {
                            let _ = self.results.send(m);
                            respond(&mut out, "200 OK", "text/plain", b"ok", false)?;
                        }
                        _ => return respond(&mut out, "400 Bad Request", "text/plain", b"bad result", true),
                    }
                }
                _ => return respond(&mut out, "404 Not Found", "text/plain", b"not found", true),
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn welcome(
        &self,
        w: &Welcome,
        device: Ipv4Addr,
        method: &str,
        rest: &str,
        length: u64,
        input: &mut impl Read,
        out: &mut TcpStream,
    ) -> io::Result<()> {
        if method == "GET" && matches!(rest, "" | "/done") {
            w.gate.opened(device);
            let known = w.gate.device(device).map(|(_, d)| d).unwrap_or_default();
            let state = serde_json::json!({
                "choice": known.choice,
                "user": known.user,
                "holds": w.gate.holding,
                "done": rest == "/done" && known.choice.is_some(),
                "days": w.days,
                "page": format!("/{WELCOME}"),
                "post": format!("/{WELCOME}/{}", w.secret),
                "certificate": self.certificate.as_ref().map(|_| format!("{}certificate", self.prefix)),
            });
            // Nothing in it may end the script it is put in.
            let page = WELCOME_PAGE.replace("__STATE__", &state.to_string().replace('<', "\\u003c"));
            return respond(out, "200 OK", "text/html; charset=utf-8", page.as_bytes(), false);
        }
        if method == "POST" && length <= MAX_RESULT && rest.strip_prefix('/') == Some(&w.secret) {
            let mut body = vec![0u8; length as usize];
            input.read_exact(&mut body)?;
            let done = serde_json::from_slice(&body).is_ok_and(|c: Chosen| w.gate.choose(device, c.choice, &c.user).is_ok());
            if done && let (Some((_, c)), false) = (&self.certificate, w.gate.shows(device)) {
                (c.off)(device);
            }
            let status = if done { "204 No Content" } else { "500 Internal Server Error" };
            return respond(out, status, "text/plain", b"", false);
        }
        respond(out, "404 Not Found", "text/plain", b"not found", true)?;
        Err(io::ErrorKind::InvalidInput.into())
    }

    /// Sends data until the phone has seen enough and hangs up.
    fn send_noise(&self, out: &mut TcpStream) -> io::Result<()> {
        out.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\
              Cache-Control: no-store\r\nConnection: close\r\n\r\n",
        )?;
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(20) && !self.stop.load(Relaxed) {
            out.write_all(&self.payload)?;
        }
        Ok(())
    }
}

pub struct Head {
    pub method: String,
    /// Without what comes after `?`.
    pub path: String,
    pub host: String,
    /// Of the body.
    pub length: u64,
}

/// Reads a request line and headers.
pub fn read_head(input: &mut BufReader<TcpStream>) -> io::Result<Option<Head>> {
    let mut head = input.take(MAX_HEADER);
    let mut line = String::new();
    if head.read_line(&mut line)? == 0 {
        return Ok(None);
    }
    let mut parts = line.split_whitespace();
    let (Some(method), Some(target)) = (parts.next(), parts.next()) else { return Ok(None) };
    let method = method.to_string();
    let path = target.split('?').next().unwrap_or_default().to_string();
    let (mut length, mut host) = (0, String::new());
    loop {
        line.clear();
        if head.read_line(&mut line)? == 0 {
            return Ok(None);
        }
        let header = line.trim();
        if header.is_empty() {
            return Ok(Some(Head { method, path, host, length }));
        }
        let Some((name, value)) = header.split_once(':') else { continue };
        if name.eq_ignore_ascii_case("host") {
            host = value.trim().into();
        } else if name.eq_ignore_ascii_case("content-length") {
            match value.trim().parse() {
                Ok(n) => length = n,
                Err(_) => return Ok(None),
            }
        }
    }
}

const CERTIFICATE: &str = "application/x-x509-ca-cert";
const SAVE_CERTIFICATE: &str =
    "application/x-x509-ca-cert\r\nContent-Disposition: attachment; filename=\"hotspot-probe.crt\"";

pub fn respond(out: &mut TcpStream, status: &str, kind: &str, body: &[u8], close: bool) -> io::Result<()> {
    let connection = if close { "close" } else { "keep-alive" };
    let mut msg = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nConnection: {connection}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    msg.extend_from_slice(body);
    out.write_all(&msg)
}

/// Incompressible filler, so no layer in between can make the link look faster than it is.
fn noise(len: usize) -> Vec<u8> {
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    let mut v = Vec::with_capacity(len + 8);
    while v.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        v.extend_from_slice(&x.to_le_bytes());
    }
    v.truncate(len);
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::{Receiver, channel};

    fn server() -> (Server, Receiver<Measurement>) {
        let (tx, rx) = channel();
        let c = Certificate { der: b"der".to_vec(), fingerprint: "AB CD".into(), check_url: "https://x/".into(), off: Box::new(|_| {}) };
        (Server::start(Ipv4Addr::LOCALHOST, "tok", true, Some(c), None, tx).unwrap(), rx)
    }

    fn request(s: &Server, raw: &[u8]) -> String {
        let mut c = TcpStream::connect(s.addr).unwrap();
        c.write_all(raw).unwrap();
        c.shutdown(std::net::Shutdown::Write).unwrap();
        let mut out = Vec::new();
        let _ = c.read_to_end(&mut out);
        String::from_utf8_lossy(&out).into_owned()
    }

    #[test]
    fn serves_page_only_with_token() {
        let (s, _rx) = server();
        assert!(request(&s, b"GET / HTTP/1.1\r\n\r\n").starts_with("HTTP/1.1 404"));
        assert!(!s.visited());
        let page = request(&s, b"GET /tok/ HTTP/1.1\r\n\r\n");
        assert!(page.starts_with("HTTP/1.1 200") && !page.contains("__INTERNET__"));
        assert!(s.visited());
    }

    #[test]
    fn serves_the_certificate() {
        let (s, _rx) = server();
        let page = request(&s, b"GET /tok/certificate HTTP/1.1\r\n\r\n");
        assert!(page.contains("AB CD") && page.contains("'https://x/'") && !page.contains("__"), "{page}");
        let file = request(&s, b"GET /tok/hotspot-probe.crt HTTP/1.1\r\n\r\n");
        assert!(file.contains("application/x-x509-ca-cert") && file.ends_with("\r\n\r\nder"), "{file}");
        assert!(!file.contains("attachment"), "an iPhone has to open it");
        let file = request(&s, b"GET /tok/save/hotspot-probe.crt HTTP/1.1\r\n\r\n");
        assert!(file.contains("\r\nContent-Disposition: attachment; ") && file.ends_with("\r\n\r\nder"), "{file}");
        assert!(request(&s, b"GET /tok/certificate/off HTTP/1.1\r\n\r\n").starts_with("HTTP/1.1 204"));
        let (tx, _rx) = channel();
        let without = Server::start(Ipv4Addr::LOCALHOST, "tok", true, None, None, tx).unwrap();
        assert!(request(&without, b"GET /tok/hotspot-probe.crt HTTP/1.1\r\n\r\n").starts_with("HTTP/1.1 404"));
    }

    #[test]
    fn asks_before_showing() {
        let folder = std::env::temp_dir().join(format!("hotspot-probe-welcome-{}", std::process::id()));
        let gate = Gate::new(crate::store::Store::at(folder.clone()), true);
        gate.is_at(Ipv4Addr::LOCALHOST, "02000000aa01");
        let welcome = Welcome { gate: gate.clone(), days: 7, secret: "only-the-page".into() };
        let off = Arc::new(AtomicUsize::new(0));
        let counted = off.clone();
        let off_too = Box::new(move |_| _ = counted.fetch_add(1, Relaxed));
        let c = Certificate { der: vec![], fingerprint: "".into(), check_url: "".into(), off: off_too };
        let s = Server::start(Ipv4Addr::LOCALHOST, "tok", true, Some(c), Some(welcome), channel().0).unwrap();
        let get = |path: &str| request(&s, format!("GET {path} HTTP/1.1\r\nHost: {}\r\n\r\n", s.addr).as_bytes());
        let post = |path: &str, body: &str| {
            let head = format!("POST {path} HTTP/1.1\r\nHost: {}\r\nContent-Length: {}", s.addr, body.len());
            request(&s, format!("{head}\r\n\r\n{body}").as_bytes())
        };
        let page = get("/welcome");
        assert!(gate.can_answer("02000000aa01") && get("/welcome/done").contains("\"done\":false"));
        assert!(page.contains("\"choice\":null") && page.contains("/tok/certificate") && !page.contains("__STATE__"), "{page}");
        assert!(get("/tok/certificate").starts_with("HTTP/1.1 302"));
        assert!(post("/welcome/guess", r#"{"choice":"show"}"#).starts_with("HTTP/1.1 404") && gate.holds(Ipv4Addr::LOCALHOST));
        assert!(request(&s, b"GET /welcome HTTP/1.1\r\nHost: evil.example\r\n\r\n").starts_with("HTTP/1.1 404"));

        let answer = post("/welcome/only-the-page", r#"{"choice":"show","user":"</script><b>"}"#);
        assert!(answer.starts_with("HTTP/1.1 204") && gate.shows(Ipv4Addr::LOCALHOST), "{answer}");
        assert!(get("/welcome/done").contains("\"done\":true") && get("/welcome").contains("\"done\":false"));
        assert!(get("/tok/certificate").starts_with("HTTP/1.1 200") && !get("/welcome").contains("</script><b>"));
        assert_eq!(off.load(Relaxed), 0);
        post("/welcome/only-the-page", r#"{"choice":"private"}"#);
        assert!(!gate.shows(Ipv4Addr::LOCALHOST) && off.load(Relaxed) == 1);
        // Through the proxy, the choice is the phone's and not this PC's.
        let phone = Ipv4Addr::new(192, 168, 137, 20);
        gate.is_at(phone, "02000000aa02");
        let mut c = TcpStream::connect(s.addr).unwrap();
        let _for_phone = gate.speaks_for(c.local_addr().unwrap(), phone);
        let body = r#"{"choice":"show"}"#;
        let head = format!("POST /welcome/only-the-page HTTP/1.1\r\nHost: {}\r\nContent-Length: {}", s.addr, body.len());
        c.write_all(format!("{head}\r\n\r\n{body}").as_bytes()).unwrap();
        let mut answer = [0u8; 12];
        c.read_exact(&mut answer).unwrap();
        assert!(&answer == b"HTTP/1.1 204" && gate.shows(phone) && !gate.shows(Ipv4Addr::LOCALHOST));
        assert!(post("/welcome/only-the-page", "nonsense").starts_with("HTTP/1.1 500"));
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn counts_uploads_and_keeps_connection_open() {
        let (s, _rx) = server();
        let reply = request(
            &s,
            b"POST /tok/up HTTP/1.1\r\nContent-Length: 5\r\n\r\nhelloGET /tok/uploaded HTTP/1.1\r\n\r\n",
        );
        assert!(reply.ends_with("\r\n\r\n5"), "{reply}");
    }

    #[test]
    fn accepts_good_results_and_rejects_bad_ones() {
        let (s, rx) = server();
        let post = |body: &str| {
            request(&s, format!("POST /tok/result HTTP/1.1\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes())
        };
        assert!(post(r#"{"bluetooth":true,"ping_ms":3,"down":50,"up":40}"#).starts_with("HTTP/1.1 200"));
        assert_eq!(rx.try_recv().unwrap().down, 50.0);
        assert!(post(r#"{"bluetooth":true,"ping_ms":3,"down":-1,"up":40}"#).starts_with("HTTP/1.1 400"));
        assert!(post("nonsense").starts_with("HTTP/1.1 400"));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn refuses_oversized_bodies() {
        let (s, _rx) = server();
        let r = request(&s, b"POST /tok/result HTTP/1.1\r\nContent-Length: 999999999\r\n\r\n");
        assert!(r.starts_with("HTTP/1.1 404"));
    }

    /// Open the printed address in a browser to try the phone page without a hotspot.
    #[test]
    #[ignore = "waits up to 90 seconds for a browser"]
    fn page_in_browser() {
        use crate::intercept::{Authority, Intercept};
        let folder = std::env::temp_dir().join(format!("hotspot-probe-page-{}", std::process::id()));
        let authority = Authority::load_or_create(&crate::store::Store::at(folder.clone())).unwrap();
        let gate = Gate::new(crate::store::Store::at(folder.clone()), true);
        gate.is_at(Ipv4Addr::LOCALHOST, "02000000aa01");
        let welcome = Welcome { gate, days: 7, secret: "page".into() };
        let i = Intercept::start(authority, Ipv4Addr::LOCALHOST, "tok", false, channel().0).unwrap();
        let c = Certificate {
            der: i.certificate().to_vec(),
            fingerprint: crate::fingerprint(i.certificate()).unwrap(),
            check_url: i.check_url(),
            off: Box::new(|_| {}),
        };
        let (tx, rx) = channel();
        let s = Server::start(Ipv4Addr::LOCALHOST, "tok", true, Some(c), Some(welcome), tx).unwrap();
        println!("{}\n{}\n{}", s.url(), s.welcome_url(), s.certificate_url());
        let result = rx.recv_timeout(Duration::from_secs(90));
        std::fs::remove_dir_all(folder).unwrap();
        println!("{:?}", result.expect("a result from the browser"));
    }
}
