//! Who is on the hotspot, what they are called, and whether they agreed to be shown.
//! Nothing about a device is shown or saved until its user, or the owner of this PC, says so.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use serde::{Deserialize, Serialize};

use crate::hotspot::Res;
use crate::store::Store;

/// What the devices are kept under.
pub const DEVICES: &str = "devices";
const MAX_NAME: usize = 40;
/// How long to trust that an address still belongs to the same device.
const SAME: Duration = Duration::from_secs(2);
/// Windows can lose sight of a quiet device for a moment.
const LOST: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Choice {
    /// What it connects to may be shown and saved.
    Show,
    /// It uses the internet, and nothing about that is shown or saved.
    Private,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Device {
    /// What it calls itself.
    pub host: String,
    /// What the owner of this PC calls it.
    pub name: String,
    pub user: String,
    pub choice: Option<Choice>,
    /// The owner of this PC chose, for a device that cannot show a page.
    pub by_owner: bool,
    pub ip: Option<Ipv4Addr>,
}

/// By hardware address, written as 12 hexadecimal digits.
pub type All = BTreeMap<String, Device>;

impl Device {
    pub fn label(&self, key: &str) -> String {
        match (self.name.as_str(), self.host.as_str()) {
            // Windows says "Unknown" about a device that keeps its name to itself.
            ("", "" | "Unknown") if !self.user.is_empty() => format!("{}'s device", self.user),
            ("", "" | "Unknown") => format!("device-{}", key.get(8..).unwrap_or(key)),
            ("", host) => host.into(),
            (name, _) => name.into(),
        }
    }
}

/// What to tell the owner of this PC when a device arrives or chooses. `before` is `None` for one
/// that was not here yet.
pub fn news(label: &str, before: Option<Option<Choice>>, d: &Device) -> Option<String> {
    let user = match d.user.is_empty() || label.starts_with(&d.user) {
        true => String::new(),
        false => format!(" ({})", d.user),
    };
    let who = format!("{label}{user}");
    if before == Some(d.choice) {
        return None;
    }
    Some(match (before, d.choice) {
        (None, None) => format!("· {who} joined, and has not chosen yet."),
        (None, Some(Choice::Show)) => format!("· {who} joined. It is shown, as agreed before."),
        (None, Some(Choice::Private)) => format!("· {who} joined. It chose before not to be shown."),
        (Some(_), None) => format!("· {who} has to choose again."),
        (Some(_), Some(Choice::Show)) if d.by_owner => format!("✓ You allowed {who}. What it connects to is shown from now on."),
        (Some(_), Some(Choice::Show)) => format!("✓ {who} agreed. What it connects to is shown from now on."),
        (Some(_), Some(Choice::Private)) => format!("✓ {who} chose not to be shown. It can use the internet."),
    })
}

/// Names come from devices and forms, and end up on screens.
pub fn tidy(name: &str) -> String {
    let name: String = name.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    name.trim().chars().take(MAX_NAME).collect::<String>().trim_end().into()
}

pub fn key(address: [u8; 6]) -> String {
    address.iter().map(|b| format!("{b:02x}")).collect()
}

/// Finds a device by its name, address or hardware address, or the start of one of those.
pub fn find(all: &All, which: &str) -> Result<String, String> {
    let which = which.trim().to_lowercase();
    let plain = which.replace([':', '-'], "");
    let words = |k: &str, d: &Device| {
        [d.label(k), d.host.clone(), d.ip.map(|ip| ip.to_string()).unwrap_or_default()].map(|w| w.to_lowercase())
    };
    let exact: Vec<_> = all.iter().filter(|(k, d)| **k == plain || words(k, d).contains(&which)).collect();
    let start = |w: &String| !which.is_empty() && w.starts_with(&which);
    let found = match exact.is_empty() {
        true => all.iter().filter(|(k, d)| words(k, d).iter().any(start)).collect(),
        false => exact,
    };
    match found[..] {
        [(k, _)] => Ok(k.clone()),
        [] => Err(format!("no device is called {which:?}. `hotspot-probe devices` lists them")),
        _ => Err(format!("{which:?} fits more than one device. Use the hardware address from `hotspot-probe devices`")),
    }
}

/// Knows for each address on the hotspot what its device agreed to.
pub struct Gate {
    /// `None` when nobody is asked, which is only for measuring with a phone in your hand.
    store: Option<Store>,
    /// Devices have no internet until they choose.
    pub holding: bool,
    cache: Mutex<Cache>,
    /// Our own connections to the page that asks, made by the proxy for a device.
    behind: Mutex<HashMap<SocketAddr, Ipv4Addr>>,
    /// Devices that opened the page, so they can answer for themselves.
    reading: Mutex<HashSet<String>>,
}

struct Cache {
    all: All,
    version: Option<SystemTime>,
    checked: Option<Instant>,
    addresses: HashMap<Ipv4Addr, (Option<String>, Instant, Instant)>,
}

impl Gate {
    fn with(store: Option<Store>, holding: bool) -> Arc<Self> {
        let cache = Cache { all: All::new(), version: None, checked: None, addresses: HashMap::new() };
        Arc::new(Self { store, holding, cache: Mutex::new(cache), behind: Mutex::default(), reading: Mutex::default() })
    }

    pub fn everyone() -> Arc<Self> {
        Self::with(None, false)
    }

    pub fn new(store: Store, holding: bool) -> Arc<Self> {
        Self::with(Some(store), holding)
    }

    fn cache<T>(&self, use_it: impl FnOnce(&mut Cache) -> T) -> T {
        let mut c = self.cache.lock().unwrap();
        if let Some(store) = &self.store
            && c.checked.is_none_or(|t| t.elapsed() > Duration::from_millis(500))
        {
            c.checked = Some(Instant::now());
            // Another window may have changed something.
            let version = store.changed(DEVICES);
            if version != c.version || version.is_none() {
                c.all = store.load(DEVICES).unwrap_or_default();
                c.version = version;
            }
        }
        use_it(&mut c)
    }

    /// The proxy opens this connection for a device. Ends when the result is dropped.
    pub fn speaks_for(self: &Arc<Self>, connection: SocketAddr, device: Ipv4Addr) -> SpeaksFor {
        self.behind.lock().unwrap().insert(connection, device);
        SpeaksFor { gate: self.clone(), connection }
    }

    /// The device that is really asking.
    pub fn behind(&self, connection: SocketAddr) -> Option<Ipv4Addr> {
        self.behind.lock().unwrap().get(&connection).copied()
    }

    /// This device opened the page that asks.
    pub fn opened(&self, ip: Ipv4Addr) {
        if let Some(key) = self.key(ip) {
            self.reading.lock().unwrap().insert(key);
        }
    }

    pub fn can_answer(&self, key: &str) -> bool {
        self.reading.lock().unwrap().contains(key)
    }

    pub fn key(&self, ip: Ipv4Addr) -> Option<String> {
        self.cache(|c| c.key(ip))
    }

    pub fn choice(&self, ip: Ipv4Addr) -> Option<Choice> {
        if self.store.is_none() {
            return Some(Choice::Show);
        }
        self.cache(|c| c.key(ip).and_then(|k| c.all.get(&k)?.choice))
    }

    pub fn shows(&self, ip: Ipv4Addr) -> bool {
        self.choice(ip) == Some(Choice::Show)
    }

    /// Has to choose before it may use the internet.
    pub fn holds(&self, ip: Ipv4Addr) -> bool {
        self.holding && self.choice(ip).is_none()
    }

    pub fn device(&self, ip: Ipv4Addr) -> Option<(String, Device)> {
        self.cache(|c| {
            let key = c.key(ip)?;
            let device = c.all.get(&key).cloned().unwrap_or_default();
            Some((key, device))
        })
    }

    pub fn label(&self, ip: Ipv4Addr) -> String {
        match self.device(ip) {
            Some((key, d)) if self.store.is_some() => d.label(&key),
            _ => ip.to_string(),
        }
    }

    pub fn all(&self) -> All {
        self.cache(|c| c.all.clone())
    }

    fn update<T>(&self, change: impl FnOnce(&mut All) -> T) -> Res<T> {
        let store = self.store.as_ref().ok_or("nobody is asked in this mode")?;
        let out = store.update(DEVICES, change)?;
        self.cache.lock().unwrap().checked = None;
        Ok(out)
    }

    /// A device chose for itself. An empty name leaves the earlier one.
    pub fn choose(&self, ip: Ipv4Addr, choice: Choice, user: &str) -> Res<()> {
        let key = self.key(ip).ok_or("Windows does not know this device")?;
        self.update(|all| {
            let d = all.entry(key).or_default();
            (d.choice, d.by_owner, d.ip) = (Some(choice), false, Some(ip));
            if !tidy(user).is_empty() {
                d.user = tidy(user);
            }
        })
    }

    /// Remembers which devices are here. Takes the hardware address, name and address of each.
    /// Returns those that are new or still have to choose.
    pub fn present(&self, here: &[(String, String, Option<Ipv4Addr>)]) -> Res<Vec<String>> {
        let known = self.all();
        // Not every device says what it is called, or right away.
        let same = |(key, host, ip): &(String, String, Option<Ipv4Addr>)| {
            known.get(key).is_some_and(|d| (host.is_empty() || d.host == *host) && (ip.is_none() || d.ip == *ip))
        };
        if !here.iter().all(same) {
            self.update(|all| {
                for (key, host, ip) in here {
                    let d = all.entry(key.clone()).or_default();
                    if !host.is_empty() {
                        d.host = host.clone();
                    }
                    d.ip = ip.or(d.ip);
                }
            })?;
        }
        let waits = |key: &&String| known.get(*key).is_none_or(|d| d.choice.is_none());
        Ok(here.iter().map(|(key, ..)| key).filter(waits).cloned().collect())
    }

    /// The owner of this PC vouches for these.
    pub fn allow(&self, keys: &[String]) -> Res<()> {
        self.update(|all| {
            // Someone may have answered on the device itself in the meantime.
            for (_, d) in all.iter_mut().filter(|(k, d)| keys.contains(k) && d.choice.is_none()) {
                (d.choice, d.by_owner) = (Some(Choice::Show), true);
            }
        })
    }

    /// Pretends that a device has this hardware address.
    #[cfg(test)]
    pub fn is_at(&self, ip: Ipv4Addr, key: &str) {
        let later = Instant::now() + Duration::from_secs(3600);
        self.cache.lock().unwrap().addresses.insert(ip, (Some(key.into()), later, later));
    }
}

pub struct SpeaksFor {
    gate: Arc<Gate>,
    connection: SocketAddr,
}

impl Drop for SpeaksFor {
    fn drop(&mut self) {
        self.gate.behind.lock().unwrap().remove(&self.connection);
    }
}

impl Cache {
    fn key(&mut self, ip: Ipv4Addr) -> Option<String> {
        let now = Instant::now();
        if let Some((key, checked, _)) = self.addresses.get(&ip)
            && now.saturating_duration_since(*checked) < SAME
        {
            return key.clone();
        }
        let found = crate::sys::hardware_address(ip).map(key);
        let (known, seen) = match (found, self.addresses.remove(&ip)) {
            (None, Some((Some(before), _, seen))) if now.saturating_duration_since(seen) < LOST => (Some(before), seen),
            (found, _) => (found, now),
        };
        if self.addresses.len() > 1000 {
            self.addresses.clear();
        }
        self.addresses.insert(ip, (known.clone(), now, seen));
        known
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PHONE: Ipv4Addr = Ipv4Addr::new(192, 168, 137, 20);
    const TV: Ipv4Addr = Ipv4Addr::new(192, 168, 137, 21);

    #[test]
    fn says_what_changed() {
        let mut d = Device { host: "Unknown".into(), ..Default::default() };
        assert_eq!(d.label("02000000aa01"), "device-aa01");
        let say = |before, d: &Device| news(&d.label("02000000aa01"), before, d).unwrap_or_default();
        assert!(say(None, &d).contains("device-aa01 joined, and has not chosen"));
        assert_eq!(say(Some(None), &d), "");
        (d.user, d.choice) = ("Ann".into(), Some(Choice::Show));
        assert!(say(Some(None), &d).starts_with("✓ Ann's device agreed."));
        assert!(say(None, &d).contains("as agreed before"));
        d.host = "Pixel".into();
        d.by_owner = true;
        assert!(say(Some(None), &d).starts_with("✓ You allowed Pixel (Ann)."));
        d.choice = Some(Choice::Private);
        assert!(say(Some(Some(Choice::Show)), &d).contains("chose not to be shown"));
    }

    #[test]
    fn nothing_without_a_choice() {
        let folder = std::env::temp_dir().join(format!("hotspot-probe-devices-{}", std::process::id()));
        let g = Gate::new(Store::at(folder.clone()), true);
        g.is_at(PHONE, "02000000aa01");
        g.is_at(TV, "02000000aa02");
        let here = [("02000000aa01".to_string(), "Pixel".to_string(), Some(PHONE)), ("02000000aa02".into(), "".into(), None)];
        assert_eq!(g.present(&here).unwrap().len(), 2);
        assert!(g.holds(PHONE) && !g.shows(PHONE));

        g.choose(PHONE, Choice::Private, " Ann\u{1b} ").unwrap();
        assert!(!g.holds(PHONE) && !g.shows(PHONE) && g.holds(TV));
        g.choose(PHONE, Choice::Show, "").unwrap();
        let (_, d) = g.device(PHONE).unwrap();
        assert!(g.shows(PHONE) && d.user == "Ann" && !d.by_owner);
        assert_eq!((g.label(PHONE).as_str(), g.label(TV).as_str()), ("Pixel", "device-aa02"));

        assert_eq!(g.present(&here).unwrap(), ["02000000aa02"]);
        g.allow(&["02000000aa02".into()]).unwrap();
        assert!(g.shows(TV) && g.device(TV).unwrap().1.by_owner);

        // A choice made in another window, and a device nobody knows.
        Store::at(folder.clone()).update(DEVICES, |all: &mut All| all.remove("02000000aa02")).unwrap();
        g.cache.lock().unwrap().checked = None;
        assert!(g.holds(TV) && g.holds(Ipv4Addr::new(192, 0, 2, 1)));
        let all = g.all();
        for which in ["pixel", "PIX", "02:00:00:00:aa:01", "192.168.137.20"] {
            assert_eq!(find(&all, which).as_deref(), Ok("02000000aa01"), "{which}");
        }
        assert!(find(&all, "tv").is_err() && find(&all, "").is_err());
        assert!(Gate::everyone().shows(TV) && !Gate::everyone().holds(TV));
        std::fs::remove_dir_all(folder).unwrap();
    }
}
