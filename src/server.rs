//! Tiny HTTP server for the phone. Listens only on the hotspot's own address, and every
//! path starts with a random token, so nothing else on the network can use it.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

use crate::report::Measurement;

const PAGE: &str = include_str!("page.html");
const CERTIFICATE_PAGE: &str = include_str!("certificate.html");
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

pub struct Server {
    pub addr: SocketAddr,
    shared: Arc<Shared>,
}

struct Shared {
    prefix: String,
    page: String,
    certificate: Option<(String, Certificate)>,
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
            let Some((method, path, length)) = read_head(&mut input)? else { return Ok(()) };
            let Some(route) = path.strip_prefix(&self.prefix) else {
                return respond(&mut out, "404 Not Found", "text/plain", b"not found", true);
            };
            if let (Some((page, c)), "GET") = (&self.certificate, method.as_str()) {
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

/// Reads a request line and headers. Returns method, path without query, and body length.
fn read_head(input: &mut BufReader<TcpStream>) -> io::Result<Option<(String, String, u64)>> {
    let mut head = input.take(MAX_HEADER);
    let mut line = String::new();
    if head.read_line(&mut line)? == 0 {
        return Ok(None);
    }
    let mut parts = line.split_whitespace();
    let (Some(method), Some(target)) = (parts.next(), parts.next()) else { return Ok(None) };
    let method = method.to_string();
    let path = target.split('?').next().unwrap_or_default().to_string();
    let mut length = 0;
    loop {
        line.clear();
        if head.read_line(&mut line)? == 0 {
            return Ok(None);
        }
        let header = line.trim();
        if header.is_empty() {
            return Ok(Some((method, path, length)));
        }
        if let Some((name, value)) = header.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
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

fn respond(out: &mut TcpStream, status: &str, kind: &str, body: &[u8], close: bool) -> io::Result<()> {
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
        (Server::start(Ipv4Addr::LOCALHOST, "tok", true, Some(c), tx).unwrap(), rx)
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
        let without = Server::start(Ipv4Addr::LOCALHOST, "tok", true, None, tx).unwrap();
        assert!(request(&without, b"GET /tok/hotspot-probe.crt HTTP/1.1\r\n\r\n").starts_with("HTTP/1.1 404"));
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
        std::fs::remove_dir_all(folder).unwrap();
        let i = Intercept::start(authority, Ipv4Addr::LOCALHOST, "tok", false, channel().0).unwrap();
        let c = Certificate {
            der: i.certificate().to_vec(),
            fingerprint: crate::fingerprint(i.certificate()).unwrap(),
            check_url: i.check_url(),
            off: Box::new(|_| {}),
        };
        let (tx, rx) = channel();
        let s = Server::start(Ipv4Addr::LOCALHOST, "tok", true, Some(c), tx).unwrap();
        println!("{}\n{}", s.url(), s.certificate_url());
        println!("{:?}", rx.recv_timeout(Duration::from_secs(90)).expect("a result from the browser"));
    }
}
