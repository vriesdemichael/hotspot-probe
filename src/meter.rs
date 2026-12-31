//! Adds up how much data went to and came from each site.

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};

use crate::names::Connection;

const MAX_METERS: usize = 20_000;

/// For one connection.
#[derive(Debug, Default)]
pub struct Meter {
    pub sent: AtomicU64,
    pub received: AtomicU64,
}

struct Metered {
    device: Ipv4Addr,
    /// What it is called may only show after it started.
    site: Result<String, Connection>,
    meter: Arc<Meter>,
}

#[derive(Debug, PartialEq)]
pub struct Used {
    pub device: Ipv4Addr,
    pub site: String,
    pub sent: u64,
    pub received: u64,
}

#[derive(Default)]
pub struct Meters(Mutex<Vec<Metered>>);

impl Meters {
    pub fn named(&self, device: Ipv4Addr, site: &str) -> Arc<Meter> {
        self.add(device, Ok(site.into()))
    }

    pub fn following(&self, id: Connection) -> Arc<Meter> {
        self.add(*id.1.ip(), Err(id))
    }

    fn add(&self, device: Ipv4Addr, site: Result<String, Connection>) -> Arc<Meter> {
        let meter = Arc::new(Meter::default());
        let mut all = self.0.lock().unwrap();
        if all.len() < MAX_METERS {
            all.push(Metered { device, site, meter: meter.clone() });
        }
        meter
    }

    /// What was used since the previous time. `known` looks up the name of a connection.
    pub fn collect(&self, known: impl Fn(&Connection) -> Option<String>) -> Vec<Used> {
        let mut out: Vec<Used> = Vec::new();
        self.0.lock().unwrap().retain_mut(|m| {
            // Nobody else holds it anymore, so the connection is over.
            let over = Arc::strong_count(&m.meter) == 1;
            if let Err(id) = &m.site {
                match known(id) {
                    Some(name) => m.site = Ok(name),
                    None if over => m.site = Ok(id.2.ip().to_string()),
                    None => return true,
                }
            }
            let (sent, received) = (m.meter.sent.swap(0, Relaxed), m.meter.received.swap(0, Relaxed));
            if let (Ok(site), true) = (&m.site, sent + received > 0) {
                match out.iter_mut().find(|u| u.device == m.device && u.site == *site) {
                    Some(u) => (u.sent, u.received) = (u.sent + sent, u.received + received),
                    None => out.push(Used { device: m.device, site: site.clone(), sent, received }),
                }
            }
            !over
        });
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adds_up_per_site() {
        let all = Meters::default();
        let phone = Ipv4Addr::new(192, 168, 137, 20);
        let id = |port| (6, std::net::SocketAddrV4::new(phone, port), "192.0.2.1:443".parse().unwrap());
        let (a, b, c) = (all.named(phone, "a.example"), all.following(id(1)), all.following(id(2)));
        for m in [&a, &b, &c] {
            m.sent.store(1, Relaxed);
            m.received.store(10, Relaxed);
        }
        let used = |site: &str, sent, received| Used { device: phone, site: site.into(), sent, received };
        let known = |i: &Connection| (*i == id(1)).then(|| "a.example".to_string());
        // The name of the last one is not known yet.
        assert_eq!(all.collect(known), [used("a.example", 2, 20)]);
        assert_eq!(all.collect(known), []);
        drop((a, b, c));
        assert_eq!(all.collect(known), [used("192.0.2.1", 1, 10)]);
        assert!(all.0.lock().unwrap().is_empty());
    }
}
