//! Picks the web addresses out of an HTTP/1.1 connection. Only reads along: nothing is changed,
//! and everything except the address is skipped.

use std::net::Ipv4Addr;
use std::sync::mpsc::Sender;

use crate::names::Event;

const MAX_HEAD: usize = 64 * 1024;
const MAX_SHOWN: usize = 300;

#[derive(Debug, PartialEq)]
pub struct Request {
    pub method: String,
    pub host: String,
    pub target: String,
    /// An image, script or other part of a page, according to the browser.
    pub part: bool,
}

#[derive(Debug, PartialEq)]
enum State {
    Head,
    Body(u64),
    ChunkSize,
    /// Includes the line end after it.
    Chunk(u64),
    Trailer,
    /// No longer HTTP, or not understood.
    Other,
}

pub struct Requests {
    state: State,
    line: Vec<u8>,
}

impl Default for Requests {
    fn default() -> Self {
        Self { state: State::Head, line: Vec::new() }
    }
}

impl Requests {
    pub fn feed(&mut self, mut data: &[u8]) -> Vec<Request> {
        let mut found = Vec::new();
        while !data.is_empty() {
            match &mut self.state {
                State::Other => break,
                State::Body(left) | State::Chunk(left) => {
                    let n = (*left).min(data.len() as u64);
                    *left -= n;
                    data = &data[n as usize..];
                    if *left == 0 {
                        self.state = if matches!(self.state, State::Body(_)) { State::Head } else { State::ChunkSize };
                    }
                }
                State::Head | State::ChunkSize | State::Trailer => {
                    let n = data.iter().position(|&b| b == b'\n').map_or(data.len(), |i| i + 1);
                    let (now, rest) = data.split_at(n);
                    self.line.extend_from_slice(now);
                    data = rest;
                    if self.line.len() > MAX_HEAD {
                        self.state = State::Other;
                    } else if now.ends_with(b"\n") {
                        self.line_done(&mut found);
                    }
                    if self.state == State::Other {
                        self.line = Vec::new();
                    }
                }
            }
        }
        found
    }

    /// `line` now ends with a line end. For a head it holds all lines so far.
    fn line_done(&mut self, found: &mut Vec<Request>) {
        match self.state {
            State::Head => {
                if matches!(&self.line[..], b"\r\n" | b"\n") {
                    // Some clients send an empty line after a body.
                    self.line.clear();
                } else if self.line.ends_with(b"\n\r\n") || self.line.ends_with(b"\n\n") {
                    let head = std::mem::take(&mut self.line);
                    self.state = State::Other;
                    if let Some((request, next)) = parse(&head) {
                        self.state = next;
                        found.push(request);
                    }
                }
            }
            State::ChunkSize => {
                let line = std::mem::take(&mut self.line);
                let size = line.split(|&b| b == b';').next().unwrap_or_default().trim_ascii();
                let size = std::str::from_utf8(size).ok().and_then(|s| u64::from_str_radix(s, 16).ok());
                self.state = match size {
                    Some(0) => State::Trailer,
                    Some(n) => n.checked_add(2).map_or(State::Other, State::Chunk),
                    None => State::Other,
                };
            }
            State::Trailer => {
                if std::mem::take(&mut self.line).trim_ascii().is_empty() {
                    self.state = State::Head;
                }
            }
            _ => {}
        }
    }
}

pub fn is_method(s: &str) -> bool {
    (1..=20).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_uppercase())
}

fn parse(head: &[u8]) -> Option<(Request, State)> {
    let mut lines = head.split(|&b| b == b'\n').map(|l| l.trim_ascii_end());
    let first = std::str::from_utf8(lines.next()?).ok()?;
    let mut words = first.split(' ');
    let (method, target, version) = (words.next()?, words.next()?, words.next()?);
    if words.next().is_some() || !version.starts_with("HTTP/1.") || !is_method(method) {
        return None;
    }
    let (mut host, mut part, mut length, mut chunked, mut upgrade) = (String::new(), false, 0, false, false);
    for line in lines {
        let Some(colon) = line.iter().position(|&b| b == b':') else { continue };
        let value = String::from_utf8_lossy(line[colon + 1..].trim_ascii()).to_ascii_lowercase();
        match line[..colon].to_ascii_lowercase().as_slice() {
            b"host" => host = value,
            b"content-length" => length = value.parse().ok()?,
            b"transfer-encoding" => chunked = value.split(',').any(|v| v.trim() == "chunked"),
            b"upgrade" => upgrade = true,
            b"sec-fetch-dest" => part = !matches!(value.as_str(), "document" | "iframe" | "frame"),
            _ => {}
        }
    }
    let next = match () {
        _ if upgrade || method == "CONNECT" => State::Other,
        _ if chunked => State::ChunkSize,
        _ if length > 0 => State::Body(length),
        _ => State::Head,
    };
    Some((Request { method: method.into(), host, target: target.into(), part }, next))
}

/// What to show. Leaves out what comes after `?`, which can hold searches and secrets, and
/// anything that could upset a terminal.
pub fn address(scheme: &str, host: &str, target: &str) -> String {
    let (path, query) = target.split_once('?').map_or((target, ""), |(p, _)| (p, "?…"));
    let path = path.split('#').next().unwrap_or_default();
    let full = match path.starts_with('/') || path == "*" {
        true => format!("{scheme}://{host}{path}"),
        false => path.to_string(),
    };
    let mut shown: String = full.chars().map(|c| if c.is_ascii_graphic() { c } else { '·' }).take(MAX_SHOWN).collect();
    if full.chars().count() > MAX_SHOWN {
        shown.push('…');
    }
    shown + query
}

/// Reports the addresses in one connection.
pub struct Reporter {
    pub device: Ipv4Addr,
    pub scheme: &'static str,
    /// Also images, scripts and other parts of pages.
    pub parts: bool,
    pub events: Sender<Event>,
    pub requests: Requests,
}

impl Reporter {
    pub fn feed(&mut self, data: &[u8]) {
        for r in self.requests.feed(data) {
            if self.parts || !r.part {
                let url = address(self.scheme, &r.host, &r.target);
                let _ = self.events.send(Event::Page { device: self.device, method: r.method, url });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STREAM: &[u8] = b"GET /pricewatch HTTP/1.1\r\nHost: Tweakers.net\r\nSec-Fetch-Dest: document\r\n\r\n\
        POST /form HTTP/1.1\r\nhost: a.example\r\nContent-Length: 31\r\n\r\nGET /fake HTTP/1.1\r\nHost: b\r\n\r\n\
        \r\nPUT /chunks HTTP/1.1\r\nHost: a.example\r\nTransfer-Encoding: gzip, chunked\r\n\r\n\
        5;x=1\r\nab\r\nc\r\n0\r\nTrailer: 1\r\n\r\n\
        GET /i.png HTTP/1.1\r\nHost: a.example\r\nSec-Fetch-Dest: image\r\n\r\n\
        GET /socket HTTP/1.1\r\nHost: a.example\r\nUpgrade: websocket\r\n\r\nGET /not-http HTTP/1.1\r\n\r\n";

    #[test]
    fn finds_every_request_however_it_is_cut_up() {
        for size in [1, 2, 7, 64, STREAM.len()] {
            let mut r = Requests::default();
            let found: Vec<_> = STREAM.chunks(size).flat_map(|c| r.feed(c)).collect();
            let short: Vec<_> = found.iter().map(|f| (f.method.as_str(), f.host.as_str(), f.target.as_str(), f.part)).collect();
            assert_eq!(
                short,
                [
                    ("GET", "tweakers.net", "/pricewatch", false),
                    ("POST", "a.example", "/form", false),
                    ("PUT", "a.example", "/chunks", false),
                    ("GET", "a.example", "/i.png", true),
                    ("GET", "a.example", "/socket", false),
                ],
                "pieces of {size}"
            );
        }
    }

    #[test]
    fn gives_up_on_anything_else() {
        for bad in [&b"\x16\x03\x01\n\n"[..], b"PRI * HTTP/2.0\r\n\r\n", b"GET / HTTP/1.1\r\nContent-Length: -1\r\n\r\n"] {
            let mut r = Requests::default();
            assert!(r.feed(bad).is_empty());
            assert_eq!(r.state, State::Other);
        }
        let mut r = Requests::default();
        assert!(r.feed(&vec![b'a'; MAX_HEAD + 1]).is_empty() && r.line.is_empty());
    }

    #[test]
    fn shown_addresses() {
        assert_eq!(address("https", "tweakers.net", "/pricewatch"), "https://tweakers.net/pricewatch");
        assert_eq!(address("https", "a.b", "/find?q=private#x"), "https://a.b/find?…");
        assert_eq!(address("http", "a.b", "http://a.b/x"), "http://a.b/x");
        assert_eq!(address("https", "a\x1b[2J", "/é"), "https://a·[2J/·");
        assert!(address("https", "a.b", &format!("/{}", "x".repeat(900))).chars().count() <= MAX_SHOWN + 1);
    }
}
