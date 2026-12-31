//! Sites, or some of the requests to them, that the owner of this PC wants answered elsewhere.
//! For example to keep a device going whose maker switched off the service it depends on.

use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use serde::{Deserialize, Serialize};

use crate::hotspot::Res;
use crate::store::Store;

/// What the rules are kept under.
pub const DIVERTS: &str = "diverts";
/// Addresses for diverted names: 198.18.x.x, which is meant for tests and never on the internet.
const STAND_IN: [u8; 2] = [198, 18];
const MAX_NAMES: usize = 5000;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rule {
    /// `*.` at the start stands for anything before it.
    pub host: String,
    pub port: Option<u16>,
    /// Only requests whose path starts with this.
    pub path: Option<String>,
    pub to: Target,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Target {
    /// Passes on every byte as it is, whatever the protocol.
    Server { host: String, port: u16 },
    /// Passes on web requests, whose own path is added to `base`.
    Web { secure: bool, host: String, port: u16, base: String },
    /// Answers web requests right here.
    Reply { status: u16, body: String },
}

impl std::fmt::Display for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Target::Server { host, port } => write!(f, "{host}:{port}"),
            Target::Web { secure, host, port, base } => {
                write!(f, "http{}://{host}:{port}{base}", if *secure { "s" } else { "" })
            }
            Target::Reply { status, body } if body.is_empty() => write!(f, "reply:{status}"),
            Target::Reply { status, body } => write!(f, "reply:{status}:{body}"),
        }
    }
}

impl std::fmt::Display for Rule {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}", self.host)?;
        if let Some(port) = self.port {
            write!(f, ":{port}")?;
        }
        write!(f, "{}", self.path.as_deref().unwrap_or_default())
    }
}

/// Splits `host:port/path`.
fn split(text: &str) -> Result<(String, Option<u16>, &str), String> {
    let (host, path) = text.split_at(text.find('/').unwrap_or(text.len()));
    let (host, port) = match host.split_once(':') {
        Some((h, p)) => (h, Some(p.parse().ok().filter(|p| *p != 0).ok_or(format!("{p:?} is not a port"))?)),
        None => (host, None),
    };
    let name = host.strip_prefix("*.").unwrap_or(host);
    let fits = |c: char| c.is_ascii_alphanumeric() || "-_.".contains(c);
    if name.is_empty() || name.len() > 253 || !name.chars().all(fits) || name.starts_with('.') {
        return Err(format!("{host:?} is not a name or IPv4 address"));
    }
    if !path.chars().all(|c| c.is_ascii_graphic()) {
        return Err("a path cannot contain spaces or special characters; write them as %20 and so on".into());
    }
    Ok((host.to_ascii_lowercase(), port, path))
}

impl Rule {
    pub fn parse(from: &str, to: &str) -> Result<Self, String> {
        let (scheme_port, rest) = match from.split_once("://") {
            Some(("http", rest)) => (Some(80), rest),
            Some(("https", rest)) => (Some(443), rest),
            Some((other, _)) => return Err(format!("{other}:// is not supported here; leave it out to match any port")),
            None => (None, from),
        };
        let (host, port, path) = split(rest)?;
        let path = Some(path).filter(|p| !matches!(*p, "" | "/")).map(String::from);
        let to = Target::parse(to)?;
        if path.is_some() && matches!(to, Target::Server { .. }) {
            return Err("a rule with a path only works for web requests, so write the target as http://…".into());
        }
        Ok(Self { host, port: port.or(scheme_port), path, to })
    }

    fn fits(&self, host: &str, port: u16) -> bool {
        let name = match self.host.strip_prefix("*.") {
            Some(end) => host.strip_suffix(end).is_some_and(|start| start.ends_with('.')),
            None => host == self.host,
        };
        name && self.port.is_none_or(|p| p == port)
    }

    pub fn fits_path(&self, path: &str) -> bool {
        self.path.as_ref().is_none_or(|p| path.starts_with(p.as_str()))
    }

    fn same_place(&self, other: &Self) -> bool {
        (&self.host, self.port, &self.path) == (&other.host, other.port, &other.path)
    }
}

impl Target {
    fn parse(text: &str) -> Result<Self, String> {
        if let Some(reply) = text.strip_prefix("reply:") {
            let (status, body) = reply.split_once(':').unwrap_or((reply, ""));
            let status = status.parse().ok().filter(|s| (200..600).contains(s)).ok_or("reply: needs a status such as 200")?;
            return Ok(Target::Reply { status, body: body.into() });
        }
        let secure = match text.split_once("://") {
            Some(("http", _)) => Some(false),
            Some(("https", _)) => Some(true),
            Some((other, _)) => return Err(format!("{other}:// is not supported as a target")),
            None => None,
        };
        let (host, port, path) = split(text.split_once("://").map_or(text, |(_, rest)| rest))?;
        if host.starts_with('*') {
            return Err("a target needs a full name".into());
        }
        match (secure, port) {
            (Some(secure), port) => {
                let port = port.unwrap_or(if secure { 443 } else { 80 });
                Ok(Target::Web { secure, host, port, base: path.trim_end_matches('/').into() })
            }
            (None, Some(port)) if path.is_empty() => Ok(Target::Server { host, port }),
            _ => Err("a target is host:port, http://…, https://… or reply:status:text".into()),
        }
    }
}

/// Adds a rule, or replaces the one for the same place.
pub fn add(store: &Store, rule: Rule) -> Res<()> {
    store.update(DIVERTS, |all: &mut Vec<Rule>| {
        all.retain(|r| !r.same_place(&rule));
        all.push(rule);
    })
}

/// Returns whether there was such a rule.
pub fn remove(store: &Store, from: &str) -> Res<bool> {
    let wanted = Rule::parse(from, "reply:200")?;
    store.update(DIVERTS, |all: &mut Vec<Rule>| {
        let before = all.len();
        all.retain(|r| !r.same_place(&wanted));
        all.len() < before
    })
}

/// The rules as they are now, while the hotspot runs.
#[derive(Default)]
pub struct Diverts {
    store: Option<Store>,
    rules: Mutex<(Vec<Rule>, Option<SystemTime>, Option<Instant>)>,
    /// Names that got an address of our own.
    names: Mutex<Vec<String>>,
}

impl Diverts {
    pub fn new(store: Store) -> Arc<Self> {
        Arc::new(Self { store: Some(store), ..Default::default() })
    }

    #[cfg(test)]
    pub fn of(rules: Vec<Rule>) -> Arc<Self> {
        Arc::new(Self { rules: Mutex::new((rules, None, None)), ..Default::default() })
    }

    fn rules<T>(&self, use_them: impl FnOnce(&[Rule]) -> T) -> T {
        let mut r = self.rules.lock().unwrap();
        if let Some(store) = &self.store
            && r.2.is_none_or(|t| t.elapsed() > Duration::from_millis(500))
        {
            r.2 = Some(Instant::now());
            let version = store.changed(DIVERTS);
            if version != r.1 {
                (r.0, r.1) = (store.load(DIVERTS).unwrap_or_default(), version);
            }
        }
        use_them(&r.0)
    }

    /// The rules for a site. Those for a more specific path come first.
    pub fn matching(&self, host: &str, port: u16) -> Vec<Rule> {
        let host = host.to_ascii_lowercase();
        let mut found: Vec<_> = self.rules(|all| all.iter().filter(|r| r.fits(&host, port)).cloned().collect());
        found.sort_by_key(|r| std::cmp::Reverse(r.path.as_ref().map_or(0, String::len)));
        found
    }

    /// The address to give for a name, if there is a rule for it.
    pub fn address(&self, name: &str) -> Option<Ipv4Addr> {
        let wanted = self.rules(|all| all.iter().any(|r| r.fits(name, r.port.unwrap_or(0))));
        if !wanted {
            return None;
        }
        let mut names = self.names.lock().unwrap();
        let i = match names.iter().position(|n| n == name) {
            Some(i) => i,
            None if names.len() < MAX_NAMES => {
                names.push(name.into());
                names.len() - 1
            }
            None => return None,
        };
        let [a, b] = STAND_IN;
        Some(Ipv4Addr::new(a, b, ((i + 1) >> 8) as u8, (i + 1) as u8))
    }

    /// The name that one of our own addresses stands for.
    pub fn name(&self, ip: Ipv4Addr) -> Option<String> {
        let [a, b, c, d] = ip.octets();
        let i = ([a, b] == STAND_IN).then_some((c as usize) << 8 | d as usize)?;
        self.names.lock().unwrap().get(i.checked_sub(1)?).cloned()
    }
}

pub fn is_stand_in(ip: Ipv4Addr) -> bool {
    ip.octets()[..2] == STAND_IN
}

/// Where a target is. Unlike a device, the owner of this PC may point to the local network.
pub fn find(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    Ok((host, port).to_socket_addrs()?.collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules() {
        let r = |from, to| Rule::parse(from, to);
        let a = r("https://API.vendor.example/v1/", "http://192.168.1.5:9000/fake/").unwrap();
        assert_eq!((a.to_string().as_str(), a.to.to_string().as_str()), ("api.vendor.example:443/v1/", "http://192.168.1.5:9000/fake"));
        assert!(a.fits("api.vendor.example", 443) && !a.fits("api.vendor.example", 80) && !a.fits("x.api.vendor.example", 443));
        assert!(a.fits_path("/v1/x") && !a.fits_path("/v2"));
        let wild = r("*.vendor.example", "10.0.0.2:8883").unwrap();
        assert!(wild.fits("mqtt.vendor.example", 8883) && !wild.fits("vendor.example", 1) && !wild.fits("myvendor.example", 1));
        assert_eq!(r("a.example", "reply:200:{\"ok\":true}").unwrap().to, Target::Reply { status: 200, body: "{\"ok\":true}".into() });
        assert_eq!(r("a.example", "https://b.example").unwrap().to.to_string(), "https://b.example:443");
        for (from, to) in [
            ("", "b:1"), ("a b", "b:1"), ("ftp://a", "b:1"), ("a:99999", "b:1"), ("a:0", "b:1"), ("a", "b"), ("a", "b:1/x"),
            ("a/x", "b:1"), ("a", "*.b:1"), ("a", "reply:99"), ("a", "reply:"), ("*.", "b:1"), ("a/x y", "http://b"),
        ] {
            assert!(r(from, to).is_err(), "{from} {to}");
        }
    }

    #[test]
    fn most_specific_first_and_changes_are_noticed() {
        let folder = std::env::temp_dir().join(format!("hotspot-probe-divert-{}", std::process::id()));
        let store = || Store::at(folder.clone());
        let d = Diverts::new(store());
        assert!(d.matching("a.example", 443).is_empty() && d.address("a.example").is_none());
        for (from, to) in [("a.example", "reply:204"), ("a.example/v1", "reply:500"), ("a.example/v1", "reply:201")] {
            add(&store(), Rule::parse(from, to).unwrap()).unwrap();
        }
        d.rules.lock().unwrap().2 = None;
        let found = d.matching("A.example", 443);
        assert_eq!(found.iter().map(|r| r.to.to_string()).collect::<Vec<_>>(), ["reply:201", "reply:204"]);
        let ip = d.address("a.example").unwrap();
        assert!(is_stand_in(ip) && d.address("a.example") == Some(ip));
        assert_eq!(d.name(ip).as_deref(), Some("a.example"));
        assert!(d.name(Ipv4Addr::new(198, 18, 0, 0)).is_none() && d.name(Ipv4Addr::new(192, 0, 2, 1)).is_none());
        assert!(remove(&store(), "a.example").unwrap() && !remove(&store(), "a.example").unwrap());
        d.rules.lock().unwrap().2 = None;
        assert_eq!(d.matching("a.example", 443).len(), 1);
        std::fs::remove_dir_all(folder).unwrap();
    }
}
