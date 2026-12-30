//! Handles connections to sites that the owner of this PC wants answered elsewhere.

use std::io;
use std::net::{Ipv4Addr, TcpStream};
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};

use crate::divert::{Rule, Target, find};
use crate::http::address;
use crate::intercept::{Plain, Received, Side, both_ways};
use crate::meter::Meter;
use crate::names::{Event, Seen};
use crate::proxy::Watch;

const PATIENCE: Duration = Duration::from_secs(10);
const MAX_HEAD: usize = 64 * 1024;

/// A connection that a device opened to a diverted site.
pub struct Diverted<'a> {
    pub device: Ipv4Addr,
    pub host: &'a str,
    pub port: u16,
    pub rules: Vec<Rule>,
    /// What was already read from it.
    pub first: Vec<u8>,
    pub meter: &'a Meter,
}

/// The start of a web request.
#[derive(Debug, PartialEq)]
struct Head {
    method: String,
    path: String,
    version: String,
    headers: Vec<(String, String)>,
}

impl Head {
    fn parse(text: &[u8]) -> Option<Self> {
        let text = String::from_utf8_lossy(text);
        let mut lines = text.split("\r\n");
        let mut first = lines.next()?.split(' ');
        let (method, path, version) = (first.next()?, first.next()?, first.next()?);
        if first.next().is_some() || !version.starts_with("HTTP/1.") || !crate::http::is_method(method) {
            return None;
        }
        let headers = lines.take_while(|l| !l.is_empty()).filter_map(|l| l.split_once(':'));
        let headers = headers.map(|(k, v)| (k.trim().into(), v.trim().into())).collect();
        Some(Self { method: method.into(), path: path.into(), version: version.into(), headers })
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    /// The same request for another server. One request per connection keeps this simple and always
    /// correct, and leaves room to send the next one somewhere else.
    fn rewritten(&self, base: &str, host: Option<&str>) -> Vec<u8> {
        let mut out = format!("{} {base}{} {}\r\n", self.method, self.path, self.version);
        let upgrade = self.get("upgrade").is_some();
        for (k, v) in &self.headers {
            let name = k.to_ascii_lowercase();
            let drop = matches!(name.as_str(), "keep-alive" | "proxy-connection")
                || (name == "connection" && !upgrade)
                || (name == "host" && host.is_some());
            if !drop {
                out += &format!("{k}: {v}\r\n");
            }
        }
        if !upgrade {
            out += "Connection: close\r\n";
        }
        if let Some(host) = host {
            out += &format!("Host: {host}\r\nX-Forwarded-Host: {}\r\n", self.get("host").unwrap_or_default());
        }
        (out + "\r\n").into_bytes()
    }
}

/// `real` opens a connection to the site itself, for whatever no rule is about.
pub fn answer(
    client: TcpStream,
    d: Diverted,
    watch: &Watch,
    real: impl Fn() -> io::Result<TcpStream>,
) -> io::Result<()> {
    let seen = |how: String| {
        let (device, name) = (d.device, d.host.to_string());
        let _ = watch.events.send(Event::Connection(Seen { device, name, port: d.port, how }));
    };
    let join = |device: &dyn Side, website: &dyn Side| {
        let (up, down) = (&d.meter.sent, &d.meter.received);
        both_ways(device, website, |n| _ = up.fetch_add(n as u64, Relaxed), |n| _ = down.fetch_add(n as u64, Relaxed))
    };
    let failed = |e: &io::Error, to: &str| seen(format!("could not be sent to {to}: {}", reason(e)));

    // Without a web address there is nothing to look at.
    if let [Rule { to: to @ Target::Server { host, port }, .. }, ..] = &d.rules[..] {
        let server = connect(host, *port).inspect_err(|e| failed(e, &to.to_string()))?;
        seen(format!("sent to {to}"));
        return join(&Plain::new(d.first.clone(), client), &Plain::new(Vec::new(), server));
    }

    client.set_read_timeout(Some(PATIENCE))?;
    client.set_write_timeout(Some(PATIENCE))?;
    let mut start = [0u8];
    let start = match d.first.first() {
        Some(b) => Some(*b),
        None => client.peek(&mut start).ok().filter(|n| *n > 0).map(|_| start[0]),
    };
    let secure = start == Some(22);
    let device: Box<dyn Side> = if secure {
        match watch.stand().and_then(|s| s.accept(client, d.host)) {
            Ok(end) => Box::new(end),
            Err(e) => {
                seen("refused: it does not accept this PC's certificate, so it cannot be sent elsewhere".into());
                return Err(e);
            }
        }
    } else if start.is_some_and(|b| b.is_ascii_uppercase()) {
        Box::new(Plain::new(d.first.clone(), client))
    } else {
        seen("passed on: not a web request, so the rule does not apply".into());
        return join(&Plain::new(d.first.clone(), client), &Plain::new(Vec::new(), real()?));
    };

    let (mut raw, mut part, mut text) = (vec![0u8; 16 * 1024], Vec::new(), Vec::new());
    let end = loop {
        if let Some(i) = text.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        match device.receive(&mut raw, &mut part)? {
            Received::Data if text.len() < MAX_HEAD => text.extend_from_slice(&part),
            _ => return Ok(()),
        }
    };
    d.meter.sent.fetch_add(text.len() as u64, Relaxed);
    let Some(head) = Head::parse(&text[..end]) else { return Ok(()) };
    let url = address(if secure { "https" } else { "http" }, d.host, &head.path);
    let _ = watch.events.send(Event::Page { device: d.device, method: head.method.clone(), url });

    let rule = d.rules.iter().find(|r| r.fits_path(&head.path)).map(|r| &r.to);
    let body = &text[end..];
    if let Some(Target::Reply { status, body: answer }) = rule {
        seen(format!("answered here with status {status}"));
        return reply(&*device, *status, answer, &head, body.len());
    }
    let reach = || -> io::Result<(Box<dyn Side>, Vec<u8>)> {
        let (tcp, secure, host, head) = match rule {
            Some(Target::Web { secure, host, port, base }) => {
                let usual = if *secure { 443 } else { 80 };
                let shown = if *port == usual { host.clone() } else { format!("{host}:{port}") };
                (connect(host, *port)?, *secure, host.as_str(), head.rewritten(base, Some(&shown)))
            }
            // Spoken the way the device started.
            Some(Target::Server { host, port }) => (connect(host, *port)?, secure, d.host, head.rewritten("", None)),
            _ => (real()?, secure, d.host, head.rewritten("", None)),
        };
        tcp.set_nodelay(true)?;
        Ok((if secure { Box::new(watch.stand()?.reach(host, tcp)?) } else { Box::new(Plain::new(Vec::new(), tcp)) }, head))
    };
    let to = rule.map_or("the site itself".into(), Target::to_string);
    let (website, head) = match reach() {
        Ok(r) => r,
        Err(e) => {
            failed(&e, &to);
            return reply(&*device, 502, "The server this was sent to cannot be reached.\n", &head, body.len());
        }
    };
    seen(if rule.is_some() { format!("sent to {to}") } else { "passed on: no rule for this path".into() });
    website.send(&[&head[..], body].concat())?;
    join(&*device, &*website)
}

fn reply(device: &dyn Side, status: u16, body: &str, head: &Head, already: usize) -> io::Result<()> {
    // An answer before everything is sent looks like a failure to some devices.
    let mut left = head.get("content-length").and_then(|l| l.parse::<u64>().ok()).unwrap_or(0).saturating_sub(already as u64);
    let (mut raw, mut part, started) = (vec![0u8; 16 * 1024], Vec::new(), Instant::now());
    while left > 0 && started.elapsed() < PATIENCE {
        match device.receive(&mut raw, &mut part)? {
            Received::Data => left = left.saturating_sub(part.len() as u64),
            Received::Closed => break,
        }
    }
    let kind = if body.trim_start().starts_with(['{', '[']) { "application/json" } else { "text/plain; charset=utf-8" };
    let reason = match status {
        200 => "OK",
        204 => "No Content",
        404 => "Not Found",
        502 => "Bad Gateway",
        _ => "Status",
    };
    let mut text = format!("HTTP/1.1 {status} {reason}\r\nConnection: close\r\n");
    if status != 204 && status != 304 {
        text += &format!("Content-Type: {kind}\r\nContent-Length: {}\r\n", body.len());
    }
    text += "\r\n";
    if head.method != "HEAD" && status != 204 && status != 304 {
        text += body;
    }
    device.send(text.as_bytes())?;
    device.finish();
    // Closing with something unread would make Windows throw the answer away.
    device.tcp().set_read_timeout(Some(Duration::from_secs(2)))?;
    while started.elapsed() < PATIENCE && matches!(device.receive(&mut raw, &mut part), Ok(Received::Data)) {}
    Ok(())
}

fn connect(host: &str, port: u16) -> io::Result<TcpStream> {
    let mut last = io::Error::from(io::ErrorKind::NotFound);
    for addr in find(host, port)? {
        match TcpStream::connect_timeout(&addr, Duration::from_secs(8)) {
            Ok(s) => return crate::proxy::settled(s),
            Err(e) => last = e,
        }
    }
    Err(last)
}

fn reason(e: &io::Error) -> &'static str {
    match e.kind() {
        io::ErrorKind::ConnectionRefused => "nothing answers there",
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => "no answer",
        io::ErrorKind::InvalidData | io::ErrorKind::Other => "no secure connection possible",
        _ => "it cannot be reached",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::mpsc::channel;

    use crate::intercept::Stand;

    /// Answers once with everything it got up to the end of the head, plus five more bytes.
    fn echo() -> String {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            for c in l.incoming() {
                let (mut c, mut got) = (c.unwrap(), Vec::new());
                let mut buf = [0u8; 1024];
                while !got.windows(4).any(|w| w == b"\r\n\r\n") || !got.ends_with(b"hello") {
                    let n = c.read(&mut buf).unwrap();
                    got.extend_from_slice(&buf[..n]);
                }
                c.write_all(&[b"HTTP/1.1 200 OK\r\n\r\n", &got[..]].concat()).unwrap();
            }
        });
        addr
    }

    fn ask(rules: &[(&str, &str)], real: &str, request: &str) -> (String, Vec<Event>) {
        let rules = rules.iter().map(|(f, t)| Rule::parse(f, t).unwrap()).collect::<Vec<_>>();
        let (tx, rx) = channel();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let real = real.to_string();
        let served = std::thread::spawn(move || {
            let (client, _) = l.accept().unwrap();
            let watch = Watch::new(tx, None);
            let meter = Arc::new(Meter::default());
            let d = Diverted {
                device: Ipv4Addr::LOCALHOST, host: "api.vendor.example", port: 80, rules, first: Vec::new(), meter: &meter,
            };
            let _ = answer(client, d, &watch, || TcpStream::connect(&real));
            assert!(meter.sent.load(Relaxed) > 0);
        });
        let mut c = TcpStream::connect(addr).unwrap();
        c.write_all(request.as_bytes()).unwrap();
        let mut out = String::new();
        c.read_to_string(&mut out).unwrap();
        // The other side waits until this one has closed too.
        drop(c);
        served.join().unwrap();
        (out, rx.try_iter().collect())
    }

    const POST: &str = "POST /v1/status?key=1 HTTP/1.1\r\nHost: api.vendor.example\r\nConnection: keep-alive\r\n\
                        Content-Length: 5\r\n\r\nhello";

    #[test]
    fn to_another_server() {
        let (own, real) = (echo(), echo());
        let (out, events) = ask(&[("api.vendor.example/v1", &format!("http://{own}/fake"))], &real, POST);
        assert!(out.contains("POST /fake/v1/status?key=1 HTTP/1.1\r\n") && out.ends_with("\r\n\r\nhello"), "{out}");
        assert!(out.contains(&format!("\r\nHost: {own}\r\nX-Forwarded-Host: api.vendor.example\r\n")), "{out}");
        assert!(out.contains("Connection: close") && !out.contains("keep-alive"));
        let page = Event::Page {
            device: Ipv4Addr::LOCALHOST, method: "POST".into(), url: "http://api.vendor.example/v1/status?…".into(),
        };
        assert!(events.contains(&page), "{events:?}");
        // No rule for this path, and a rule that is not about web requests.
        let (out, _) = ask(&[("api.vendor.example/v2", "reply:200")], &real, POST);
        assert!(out.contains("POST /v1/status?key=1") && out.contains("\r\nHost: api.vendor.example\r\n"), "{out}");
        let (out, _) = ask(&[("api.vendor.example", &own)], "127.0.0.1:9", POST);
        assert!(out.ends_with(POST), "{out}");
    }

    #[test]
    fn answers_itself() {
        let (out, events) = ask(&[("api.vendor.example", "reply:200:{\"ok\":true}")], "127.0.0.1:9", POST);
        assert!(out.starts_with("HTTP/1.1 200 OK\r\n") && out.contains("application/json") && out.ends_with("{\"ok\":true}"), "{out}");
        assert!(events.iter().any(|e| matches!(e, Event::Connection(s) if s.how == "answered here with status 200")));
        let (out, events) = ask(&[("api.vendor.example", "http://127.0.0.1:9")], "127.0.0.1:9", POST);
        assert!(out.starts_with("HTTP/1.1 502"), "{out}");
        assert!(events.iter().any(|e| matches!(e, Event::Connection(s) if crate::view::failed(&s.how))), "{events:?}");
    }

    /// Through the whole proxy, like a device would. `trusts` is whether it accepts our certificate.
    fn secure(trusts: bool) -> (io::Result<String>, Vec<Event>) {
        use crate::divert::Diverts;
        use crate::intercept::Authority;
        use rustls::pki_types::CertificateDer;
        let folder = std::env::temp_dir().join(format!("hotspot-probe-secure-{trusts}-{}", std::process::id()));
        let authority = Authority::load_or_create(&crate::store::Store::at(folder.clone())).unwrap();
        std::fs::remove_dir_all(folder).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        if trusts {
            roots.add(CertificateDer::from(authority.certificate.clone())).unwrap();
        }
        let (tx, rx) = channel();
        let mut watch = Watch::new(tx, None).with_stand(Stand::new(authority, Ipv4Addr::LOCALHOST).unwrap());
        let to = format!("http://{}", echo());
        watch.diverts = Diverts::of(vec![Rule::parse("api.vendor.example", &to).unwrap()]);
        let proxy = crate::proxy::Proxy::start(Ipv4Addr::LOCALHOST, "127.0.0.1:9".parse().unwrap(), watch).unwrap();

        let mut tcp = TcpStream::connect(proxy.addr).unwrap();
        tcp.write_all(b"CONNECT api.vendor.example:443 HTTP/1.1\r\n\r\n").unwrap();
        let mut answer = [0u8; 39];
        tcp.read_exact(&mut answer).unwrap();
        assert!(answer.starts_with(b"HTTP/1.1 200"), "a site that no longer exists can still be reached");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions().unwrap();
        let config = config.with_root_certificates(roots).with_no_client_auth();
        let mut tls = rustls::ClientConnection::new(Arc::new(config), "api.vendor.example".try_into().unwrap()).unwrap();
        let mut both = rustls::Stream::new(&mut tls, &mut tcp);
        let mut out = String::new();
        let result = both.write_all(POST.as_bytes()).and_then(|()| both.read_to_string(&mut out)).map(|_| out);
        drop(tcp);
        std::thread::sleep(Duration::from_millis(300));
        (result, rx.try_iter().collect())
    }

    #[test]
    fn secure_requests() {
        let (out, events) = secure(true);
        assert!(out.unwrap().contains("POST /v1/status?key=1 HTTP/1.1"));
        assert!(events.iter().any(|e| matches!(e, Event::Page { url, .. } if url == "https://api.vendor.example/v1/status?…")));
        let (out, events) = secure(false);
        assert!(out.is_err());
        assert!(events.iter().any(|e| matches!(e, Event::Connection(s) if s.how.starts_with("refused: it does not accept"))), "{events:?}");
    }

    #[test]
    fn requests_that_change_protocol() {
        let h = Head::parse(b"GET /ws HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n").unwrap();
        let out = String::from_utf8(h.rewritten("", None)).unwrap();
        assert_eq!(out, "GET /ws HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n");
        assert!(Head::parse(b"nonsense\r\n\r\n").is_none());
    }
}
