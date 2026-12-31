//! Turns the log into something to read: per device, then per company or domain, then per site.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::devices::{All, Choice};
use crate::log::{Entry, Log, What};

#[derive(Debug, Clone, Default)]
pub struct Filter {
    /// Hardware address.
    pub device: Option<String>,
    pub user: Option<String>,
    /// Part of a site's name.
    pub site: Option<String>,
    pub since: u64,
    pub failed: bool,
}

#[derive(Debug, Default, Serialize)]
pub struct DeviceView {
    pub id: String,
    pub name: String,
    pub user: String,
    pub choice: Option<Choice>,
    pub by_owner: bool,
    pub last_seen: Option<String>,
    pub sent: u64,
    pub received: u64,
    pub groups: Vec<Group>,
}

/// Sites that belong together.
#[derive(Debug, Default, Serialize)]
pub struct Group {
    pub name: String,
    pub connections: u64,
    pub failed: u64,
    pub sent: u64,
    pub received: u64,
    pub sites: Vec<Site>,
}

#[derive(Debug, Default, Serialize)]
pub struct Site {
    pub name: String,
    pub ports: Vec<u16>,
    /// How it connected, such as "secure" or "refused".
    pub how: Vec<String>,
    pub connections: u64,
    pub failed: u64,
    pub sent: u64,
    pub received: u64,
    pub first: String,
    pub last: String,
    /// Full addresses, if those were asked for.
    pub pages: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct Line {
    pub time: String,
    pub device: String,
    #[serde(flatten)]
    pub what: What,
}

/// Did the connection come to nothing? Every way that can go is described by one of these.
pub fn failed(how: &str) -> bool {
    ["refused", "could not", "no answer", "blocked"].iter().any(|f| how.starts_with(f))
}

/// Names that say little about whom they belong to.
const OWNERS: [(&str, &str); 38] = [
    ("google.com", "Google"), ("googleapis.com", "Google"), ("gstatic.com", "Google"), ("gvt1.com", "Google"),
    ("gvt2.com", "Google"), ("googlezip.net", "Google"), ("app-measurement.com", "Google"),
    ("googletagmanager.com", "Google"), ("googleadservices.com", "Google"), ("google-analytics.com", "Google"),
    ("googleusercontent.com", "Google"), ("doubleclick.net", "Google"), ("adtrafficquality.google", "Google"),
    ("youtube.com", "Google"), ("ytimg.com", "Google"), ("googlevideo.com", "Google"),
    ("microsoft.com", "Microsoft"), ("microsoftonline.com", "Microsoft"), ("skype.com", "Microsoft"),
    ("microsoftpersonalcontent.com", "Microsoft"), ("bingapis.com", "Microsoft"), ("bing.com", "Microsoft"),
    ("office.com", "Microsoft"), ("live.com", "Microsoft"), ("windowsupdate.com", "Microsoft"),
    ("apple.com", "Apple"), ("icloud.com", "Apple"), ("mzstatic.com", "Apple"), ("aaplimg.com", "Apple"),
    ("mozilla.org", "Mozilla"), ("mozilla.com", "Mozilla"), ("mozilla.net", "Mozilla"), ("firefox.com", "Mozilla"),
    ("whatsapp.net", "WhatsApp"), ("fbcdn.net", "Facebook"), ("amazonaws.com", "Amazon's cloud"),
    ("cloudfront.net", "Amazon's cloud"), ("githubusercontent.com", "GitHub"),
];

/// The part of a name that someone registered. A rule of thumb, not the full list of exceptions.
fn domain(name: &str) -> &str {
    if name.parse::<std::net::IpAddr>().is_ok() {
        return name;
    }
    let dots: Vec<_> = name.rmatch_indices('.').map(|(i, _)| i).collect();
    let Some(&second) = dots.get(1) else { return name };
    let labels = &name[second + 1..];
    let (middle, last) = labels.split_once('.').unwrap_or_default();
    // Names like example.co.uk.
    let shared = last.len() == 2 && ["co", "com", "net", "org", "gov", "ac", "edu"].contains(&middle);
    match (shared, dots.get(2)) {
        (true, Some(&third)) => &name[third + 1..],
        (true, None) => name,
        _ => labels,
    }
}

fn owner(name: &str) -> &str {
    let domain = domain(name);
    OWNERS.iter().find(|(d, _)| *d == domain).map_or(domain, |(_, owner)| owner)
}

/// The site's name in a full address.
fn site_of(url: &str) -> &str {
    let host = url.split_once("://").map_or(url, |(_, rest)| rest).split(['/', '?']).next().unwrap_or_default();
    host.split(':').next().unwrap_or(host)
}

fn site(what: &What) -> &str {
    match what {
        What::Connection { site, .. } | What::Usage { site, .. } => site,
        What::Page { url, .. } => site_of(url),
    }
}

fn selected<'a>(devices: &'a All, f: &'a Filter) -> impl Iterator<Item = (&'a String, &'a crate::devices::Device)> {
    devices.iter().filter(move |(k, d)| {
        f.device.as_ref().is_none_or(|w| w == *k)
            && f.user.as_ref().is_none_or(|u| d.user.to_lowercase() == u.to_lowercase())
    })
}

fn entries(log: &Log, device: &str, f: &Filter) -> Vec<Entry> {
    let wanted = f.site.as_ref().map(|s| s.to_lowercase());
    let mut all = log.read(device, f.since);
    all.retain(|e| {
        wanted.as_ref().is_none_or(|w| site(&e.what).to_lowercase().contains(w))
            && (!f.failed || matches!(&e.what, What::Connection { how, .. } if failed(how)))
    });
    all
}

pub fn summary(devices: &All, log: &Log, f: &Filter) -> Vec<DeviceView> {
    const MAX_PAGES: usize = 200;
    let mut out = Vec::new();
    for (key, d) in selected(devices, f) {
        let mut sites: BTreeMap<String, (Site, u64)> = BTreeMap::new();
        let mut last = None;
        for e in entries(log, key, f) {
            let (s, latest) = sites.entry(site(&e.what).to_string()).or_insert_with(|| {
                (Site { name: site(&e.what).into(), first: time(e.t), ..Default::default() }, e.t)
            });
            *latest = e.t;
            last = last.max(Some(e.t));
            match e.what {
                What::Connection { port, how, .. } => {
                    s.connections += 1;
                    s.failed += failed(&how) as u64;
                    if port != 0 && !s.ports.contains(&port) {
                        s.ports.push(port);
                    }
                    if !s.how.contains(&how) {
                        s.how.push(how);
                    }
                }
                What::Page { method, url } => {
                    let page = if method == "GET" { url } else { format!("{method} {url}") };
                    if s.pages.len() < MAX_PAGES && !s.pages.contains(&page) {
                        s.pages.push(page);
                    }
                }
                What::Usage { sent, received, .. } => {
                    s.sent += sent;
                    s.received += received;
                }
            }
        }
        let mut groups: BTreeMap<String, Group> = BTreeMap::new();
        for (_, (mut s, latest)) in sites {
            s.last = time(latest);
            let name = owner(&s.name).to_string();
            let g = groups.entry(name.clone()).or_insert_with(|| Group { name, ..Default::default() });
            g.connections += s.connections;
            g.failed += s.failed;
            g.sent += s.sent;
            g.received += s.received;
            g.sites.push(s);
        }
        let mut groups: Vec<_> = groups.into_values().collect();
        groups.sort_by_key(|g| std::cmp::Reverse((g.sent + g.received, g.connections)));
        for g in &mut groups {
            g.sites.sort_by_key(|s| std::cmp::Reverse((s.sent + s.received, s.connections)));
        }
        out.push(DeviceView {
            id: key.clone(),
            name: d.label(key),
            user: d.user.clone(),
            choice: d.choice,
            by_owner: d.by_owner,
            last_seen: last.map(time),
            sent: groups.iter().map(|g| g.sent).sum(),
            received: groups.iter().map(|g| g.received).sum(),
            groups,
        });
    }
    out
}

/// Every single thing, oldest first. Data use is left out.
pub fn lines(devices: &All, log: &Log, f: &Filter) -> Vec<Line> {
    let mut all: Vec<_> = selected(devices, f)
        .flat_map(|(key, d)| entries(log, key, f).into_iter().map(|e| (e, d.label(key))))
        .filter(|(e, _)| !matches!(e.what, What::Usage { .. }))
        .collect();
    all.sort_by_key(|(e, _)| e.t);
    all.into_iter().map(|(e, device)| Line { time: time(e.t), device, what: e.what }).collect()
}

pub fn bytes(n: u64) -> String {
    match n as f64 {
        n if n >= 1e9 => format!("{:.1} GB", n / 1e9),
        n if n >= 1e6 => format!("{:.1} MB", n / 1e6),
        n if n >= 1e3 => format!("{:.0} kB", n / 1e3),
        _ => format!("{n} B"),
    }
}

/// The summary for a terminal.
pub fn text(all: &[DeviceView]) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for d in all {
        let user = if d.user.is_empty() { String::new() } else { format!(", {}", d.user) };
        let state = match d.choice {
            Some(Choice::Show) => format!("{} received, {} sent", bytes(d.received), bytes(d.sent)),
            Some(Choice::Private) => "chose not to be shown".into(),
            None => "has not chosen yet, so nothing is shown".into(),
        };
        let _ = writeln!(out, "{}{user}  ({state})", d.name);
        for g in &d.groups {
            let failed = if g.failed > 0 { format!(", {} failed", g.failed) } else { String::new() };
            let connections = match g.connections {
                0 => "opened earlier".into(),
                n => format!("{n} connections"),
            };
            let _ = writeln!(out, "  {}: {connections}{failed}, {}", g.name, bytes(g.sent + g.received));
            for s in &g.sites {
                let ports = s.ports.iter().map(u16::to_string).collect::<Vec<_>>().join(",");
                let ports = if ports.is_empty() { ports } else { format!(":{ports}") };
                let _ = writeln!(out, "    {}{ports}  {}x  ({})", s.name, s.connections, s.how.join("; "));
                for p in &s.pages {
                    let _ = writeln!(out, "      {p}");
                }
            }
        }
        out.push('\n');
    }
    out
}

/// This PC's local time, with its distance to UTC: 2026-12-30T14:05:09+01:00.
pub fn time(ms: u64) -> String {
    use windows::Win32::Foundation::{FILETIME, SYSTEMTIME};
    use windows::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToFileTime, SystemTimeToTzSpecificLocalTime};
    // Windows counts tenths of microseconds since 1601.
    let ticks = ms.saturating_add(11_644_473_600_000).saturating_mul(10_000);
    let (mut utc, mut local, mut back) = (SYSTEMTIME::default(), SYSTEMTIME::default(), FILETIME::default());
    let ft = FILETIME { dwLowDateTime: ticks as u32, dwHighDateTime: (ticks >> 32) as u32 };
    let done = unsafe {
        FileTimeToSystemTime(&ft, &mut utc)
            .and_then(|()| SystemTimeToTzSpecificLocalTime(None, &utc, &mut local))
            .and_then(|()| SystemTimeToFileTime(&local, &mut back))
    };
    if done.is_err() {
        return ms.to_string();
    }
    let shifted = (back.dwHighDateTime as i64) << 32 | back.dwLowDateTime as i64;
    let minutes = (shifted - ticks as i64) / 600_000_000;
    let l = local;
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{}{:02}:{:02}",
        l.wYear, l.wMonth, l.wDay, l.wHour, l.wMinute, l.wSecond,
        if minutes < 0 { '-' } else { '+' }, minutes.abs() / 60, minutes.abs() % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::devices::Device;
    use crate::log;

    #[test]
    fn who_a_site_belongs_to() {
        for (name, expected) in [
            ("play.googleapis.com", "Google"), ("nos.nl", "nos.nl"), ("images.cdn.nos.nl", "nos.nl"),
            ("www.bbc.co.uk", "bbc.co.uk"), ("co.uk", "co.uk"), ("t.co", "t.co"), ("a.t.co", "t.co"),
            ("192.0.2.17", "192.0.2.17"), ("localhost", "localhost"), ("", ""), ("..", "."),
        ] {
            assert_eq!(owner(name), expected, "{name}");
        }
        assert_eq!(site_of("http://a.example:8080/x?y"), "a.example");
    }

    #[test]
    fn summaries() {
        let folder = std::env::temp_dir().join(format!("hotspot-probe-view-{}", std::process::id()));
        let mut l = Log::new(folder.clone());
        let device = |name: &str, user: &str| Device {
            name: name.into(), user: user.into(), choice: Some(Choice::Show), ..Default::default()
        };
        let all: All = [("aa".to_string(), device("TV", "")), ("bb".into(), device("Phone", "Ann"))].into();
        let seen = |site: &str, how: &str| What::Connection { site: site.into(), port: 443, how: how.into() };
        l.add("aa", seen("api.vendor.example", "could not connect, no name sent"));
        l.add("aa", seen("play.googleapis.com", "secure"));
        l.add("aa", seen("www.google.com", "secure"));
        l.add("aa", seen("www.google.com", "secure"));
        l.add("aa", What::Usage { site: "www.google.com".into(), sent: 1500, received: 2_000_000 });
        l.add("bb", What::Page { method: "POST".into(), url: "https://nos.nl/x".into() });
        l.flush(&all).unwrap();

        let s = summary(&all, &l, &Filter::default());
        assert_eq!((s.len(), s[0].groups.len(), s[0].received), (2, 2, 2_000_000));
        let google = &s[0].groups[0];
        assert_eq!((google.name.as_str(), google.connections, google.sites.len()), ("Google", 3, 2));
        assert_eq!(s[1].groups[0].sites[0].pages, ["POST https://nos.nl/x"]);
        let shown = text(&s);
        assert!(shown.contains("Google: 3 connections, 2.0 MB") && shown.contains("1 failed"), "{shown}");

        let count = |f: Filter| lines(&all, &l, &f).len();
        assert_eq!(count(Filter::default()), 5);
        assert_eq!(count(Filter { failed: true, ..Default::default() }), 1);
        assert_eq!(count(Filter { user: Some("ann".into()), ..Default::default() }), 1);
        assert_eq!(count(Filter { site: Some("GOOGLE".into()), device: Some("aa".into()), ..Default::default() }), 3);
        assert_eq!(count(Filter { since: log::now() + 5000, ..Default::default() }), 0);
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn local_time() {
        let t = time(1_798_636_800_000);
        assert!(t.starts_with("2026-12-3") && t.len() == 25 && t[13..].starts_with(':'), "{t}");
    }
}
