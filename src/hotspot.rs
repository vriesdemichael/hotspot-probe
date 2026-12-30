//! Two ways to turn the Wi-Fi card into an access point.
//!
//! `Windows`: the built-in Mobile Hotspot, including Windows' connection sharing.
//! `Direct`:  Wi-Fi Direct in "legacy" mode. Only the radio part, no internet sharing.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;
use windows::Devices::WiFiDirect::*;
use windows::Foundation::TypedEventHandler;
use windows::Networking::Connectivity::NetworkInformation;
use windows::Networking::NetworkOperators::*;
use windows::Security::Credentials::PasswordCredential;
use windows::core::HSTRING;

pub type Res<T> = Result<T, Box<dyn std::error::Error>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Windows,
    Direct,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Band {
    #[serde(rename = "auto")]
    Auto,
    #[serde(rename = "2.4GHz")]
    Two,
    #[serde(rename = "5GHz")]
    Five,
    #[serde(rename = "6GHz")]
    Six,
}

impl Band {
    pub const ALL: [Band; 3] = [Band::Two, Band::Five, Band::Six];

    pub fn label(self) -> &'static str {
        match self {
            Band::Auto => "automatic",
            Band::Two => "2.4 GHz",
            Band::Five => "5 GHz",
            Band::Six => "6 GHz",
        }
    }

    fn winrt(self) -> TetheringWiFiBand {
        match self {
            Band::Auto => TetheringWiFiBand::Auto,
            Band::Two => TetheringWiFiBand::TwoPointFourGigahertz,
            Band::Five => TetheringWiFiBand::FiveGigahertz,
            Band::Six => TetheringWiFiBand::SixGigahertz,
        }
    }
}

#[derive(Clone)]
pub struct Credentials {
    pub ssid: String,
    pub passphrase: String,
}

pub enum Hotspot {
    Windows(NetworkOperatorTetheringManager),
    Direct(Direct),
}

pub struct Direct {
    publisher: WiFiDirectAdvertisementPublisher,
    listener: WiFiDirectConnectionListener,
    token: i64,
    clients: Clients,
}

/// Windows disconnects a device soon after it joins unless its session is held open.
type Clients = Arc<Mutex<Vec<(WiFiDirectConnectionRequest, WiFiDirectDevice)>>>;

pub struct Uplink {
    pub over_wifi: bool,
    pub capability: Result<(), &'static str>,
    pub bands: Vec<Band>,
    pub max_clients: Option<u32>,
}

/// What Windows says its own hotspot can do. `None` when there is no internet connection.
pub fn uplink() -> Option<Uplink> {
    let profile = NetworkInformation::GetInternetConnectionProfile().ok()?;
    let capability = match NetworkOperatorTetheringManager::GetTetheringCapabilityFromConnectionProfile(&profile) {
        Ok(c) => capability_text(c),
        Err(_) => Err("Windows could not say whether a hotspot is possible"),
    };
    let manager = NetworkOperatorTetheringManager::CreateFromConnectionProfile(&profile).ok();
    let bands = manager
        .as_ref()
        .and_then(|m| m.GetCurrentAccessPointConfiguration().ok())
        .map(|c| Band::ALL.into_iter().filter(|b| c.IsBandSupported(b.winrt()).unwrap_or(false)).collect())
        .unwrap_or_default();
    Some(Uplink {
        over_wifi: profile.IsWlanConnectionProfile().unwrap_or(false),
        capability,
        bands,
        max_clients: manager.and_then(|m| m.MaxClientCount().ok()),
    })
}

fn capability_text(c: TetheringCapability) -> Result<(), &'static str> {
    match c {
        TetheringCapability::Enabled => Ok(()),
        TetheringCapability::DisabledByGroupPolicy => Err("blocked by a policy on this PC"),
        TetheringCapability::DisabledByHardwareLimitation => {
            Err("no usable Wi-Fi card (missing, disabled, or it cannot act as an access point)")
        }
        TetheringCapability::DisabledByOperator => Err("blocked by the mobile operator"),
        TetheringCapability::DisabledBySku => Err("not available in this Windows edition"),
        TetheringCapability::DisabledBySystemCapability => Err("this system does not support it"),
        _ => Err("Windows reports it as unavailable without giving a reason"),
    }
}

impl Hotspot {
    /// Starts the hotspot. Returns the credentials that are really in use.
    pub fn start(mode: Mode, band: Band, creds: &Credentials) -> Res<(Self, Credentials)> {
        match mode {
            Mode::Windows => start_windows(band, creds),
            Mode::Direct => start_direct(creds).map(|d| (Hotspot::Direct(d), creds.clone())),
        }
    }

    pub fn client_count(&self) -> usize {
        match self {
            Hotspot::Windows(m) => m.ClientCount().unwrap_or(0) as usize,
            Hotspot::Direct(d) => d.clients.lock().map(|c| c.len()).unwrap_or(0),
        }
    }

    /// Hardware address and name of each device that is connected now, as far as Windows says.
    pub fn clients(&self) -> Option<Vec<(String, String)>> {
        let Hotspot::Windows(m) = self else { return None };
        let clients = m.GetTetheringClients().ok()?;
        let read = |c: NetworkOperatorTetheringClient| {
            let address: String = c.MacAddress().ok()?.to_string_lossy();
            let address: String = address.chars().filter(char::is_ascii_hexdigit).collect();
            let names = c.HostNames().ok()?.into_iter().filter_map(|n| Some(n.RawName().ok()?.to_string_lossy()));
            // The list also has the device's address, and names end in Windows' own made-up domain.
            let name = names.filter(|n| n.parse::<std::net::IpAddr>().is_err()).find(|n| !n.is_empty()).unwrap_or_default();
            let name = crate::devices::tidy(name.trim_end_matches('.').trim_end_matches(".mshome.net"));
            (address.len() == 12).then(|| (address.to_ascii_lowercase(), name))
        };
        Some(clients.into_iter().filter_map(read).collect())
    }

    /// Windows turns its own hotspot off when no device is connected for a while.
    pub fn turned_off(&self) -> bool {
        matches!(self, Hotspot::Windows(m) if m.TetheringOperationalState().is_ok_and(|s| s == TetheringOperationalState::Off))
    }

    pub fn stop(self) -> Res<()> {
        match self {
            Hotspot::Windows(m) => stop_windows(&m),
            Hotspot::Direct(d) => {
                let _ = d.listener.RemoveConnectionRequested(d.token);
                if let Ok(mut clients) = d.clients.lock() {
                    for (request, device) in clients.drain(..) {
                        let _ = device.Close();
                        let _ = request.Close();
                    }
                }
                Ok(d.publisher.Stop()?)
            }
        }
    }
}

fn stop_windows(m: &NetworkOperatorTetheringManager) -> Res<()> {
    if m.TetheringOperationalState()? == TetheringOperationalState::Off {
        let _ = std::fs::remove_file(marker());
        return Ok(());
    }
    match m.StopTetheringAsync()?.join()?.Status()? {
        TetheringOperationStatus::Success => {
            let _ = std::fs::remove_file(marker());
            Ok(())
        }
        s => Err(format!("Windows did not stop the hotspot (status {})", s.0).into()),
    }
}

/// Exists while a Windows hotspot started by this program is on.
fn marker() -> std::path::PathBuf {
    std::env::temp_dir().join("hotspot-probe.active")
}

fn running_hotspot() -> Option<NetworkOperatorTetheringManager> {
    let profile = NetworkInformation::GetInternetConnectionProfile().ok()?;
    let m = NetworkOperatorTetheringManager::CreateFromConnectionProfile(&profile).ok()?;
    (m.TetheringOperationalState().ok()? != TetheringOperationalState::Off).then_some(m)
}

pub fn windows_hotspot_on() -> bool {
    running_hotspot().is_some()
}

/// Turns off a hotspot an earlier run left on. Never touches one the user started.
pub fn stop_leftover() -> Res<bool> {
    if !marker().exists() {
        return Ok(false);
    }
    match running_hotspot() {
        Some(m) => stop_windows(&m).map(|()| true),
        None => {
            let _ = std::fs::remove_file(marker());
            Ok(false)
        }
    }
}

fn start_windows(band: Band, creds: &Credentials) -> Res<(Hotspot, Credentials)> {
    let profile = NetworkInformation::GetInternetConnectionProfile()
        .map_err(|_| "Windows' hotspot needs an internet connection to share, and there is none")?;
    capability_text(NetworkOperatorTetheringManager::GetTetheringCapabilityFromConnectionProfile(&profile)?)?;
    let manager = NetworkOperatorTetheringManager::CreateFromConnectionProfile(&profile)?;
    if manager.TetheringOperationalState()? != TetheringOperationalState::Off {
        return Err("Mobile Hotspot is already on".into());
    }

    // Settings passed for one session do not overwrite the hotspot name and password the user saved.
    let session = || -> windows::core::Result<_> {
        let config = NetworkOperatorTetheringSessionAccessPointConfiguration::new()?;
        config.SetSsid(&HSTRING::from(&creds.ssid))?;
        config.SetPassphrase(&HSTRING::from(&creds.passphrase))?;
        config.SetBand(band.winrt())?;
        manager.StartTetheringAsync2(&config)
    };
    let (operation, used) = match session() {
        Ok(op) => (op, creds.clone()),
        // Older Windows: start with the user's saved settings instead of changing them.
        Err(_) => {
            if band != Band::Auto {
                return Err("this Windows version cannot pick a band for a temporary hotspot; \
                            run again without --band"
                    .into());
            }
            let saved = manager.GetCurrentAccessPointConfiguration()?;
            let used = Credentials {
                ssid: saved.Ssid()?.to_string_lossy(),
                passphrase: saved.Passphrase()?.to_string_lossy(),
            };
            (manager.StartTetheringAsync()?, used)
        }
    };
    // Windows keeps its hotspot on when this program is killed, so leave a note for the next run.
    let _ = std::fs::write(marker(), &used.ssid);
    let result = operation.join()?;
    match result.Status()? {
        TetheringOperationStatus::Success => Ok((Hotspot::Windows(manager), used)),
        s => {
            let _ = std::fs::remove_file(marker());
            let detail = result.AdditionalErrorMessage().map(|m| m.to_string_lossy()).unwrap_or_default();
            Err(format!("Windows refused to start the hotspot: {}. {detail}", status_text(s)).trim().into())
        }
    }
}

fn status_text(s: TetheringOperationStatus) -> &'static str {
    match s {
        TetheringOperationStatus::WiFiDeviceOff => "Wi-Fi is switched off",
        TetheringOperationStatus::OperationInProgress => "another hotspot change is still running",
        TetheringOperationStatus::NetworkLimitedConnectivity => "the internet connection is limited",
        TetheringOperationStatus::RadioRestriction => "radio rules or the driver do not allow this band",
        TetheringOperationStatus::BandInterference => "this band clashes with the current Wi-Fi connection",
        _ => "no clear reason given",
    }
}

fn start_direct(creds: &Credentials) -> Res<Direct> {
    let clients: Clients = Arc::default();
    let listener = WiFiDirectConnectionListener::new()?;
    let held = clients.clone();
    let token = listener.ConnectionRequested(&TypedEventHandler::new(
        move |_, args: windows::core::Ref<WiFiDirectConnectionRequestedEventArgs>| {
            let request = args.ok()?.GetConnectionRequest()?;
            let held = held.clone();
            // Accepting takes a while, so keep it off the thread Windows calls us on.
            std::thread::spawn(move || {
                let accept = || -> windows::core::Result<WiFiDirectDevice> {
                    WiFiDirectDevice::FromIdAsync(&request.DeviceInformation()?.Id()?)?.join()
                };
                match accept() {
                    Ok(device) => {
                        if let Ok(mut c) = held.lock() {
                            c.push((request, device));
                        }
                    }
                    Err(e) => eprintln!("  A device tried to join but Windows rejected it: {}", e.message()),
                }
            });
            Ok(())
        },
    ))?;

    let publisher = WiFiDirectAdvertisementPublisher::new()?;
    let advert = publisher.Advertisement()?;
    advert.SetIsAutonomousGroupOwnerEnabled(true)?;
    let legacy = advert.LegacySettings()?;
    legacy.SetIsEnabled(true)?;
    legacy.SetSsid(&HSTRING::from(&creds.ssid))?;
    let secret = PasswordCredential::new()?;
    secret.SetPassword(&HSTRING::from(&creds.passphrase))?;
    legacy.SetPassphrase(&secret)?;

    let error = Arc::new(Mutex::new(None));
    let seen = error.clone();
    publisher.StatusChanged(&TypedEventHandler::new(
        move |_, args: windows::core::Ref<WiFiDirectAdvertisementPublisherStatusChangedEventArgs>| {
            let args = args.ok()?;
            if args.Status()? == WiFiDirectAdvertisementPublisherStatus::Aborted {
                *seen.lock().unwrap() = Some(args.Error()?);
            }
            Ok(())
        },
    ))?;
    publisher.Start()?;

    let started = Instant::now();
    loop {
        match publisher.Status()? {
            WiFiDirectAdvertisementPublisherStatus::Started => {
                return Ok(Direct { publisher, listener, token, clients });
            }
            WiFiDirectAdvertisementPublisherStatus::Aborted => {
                return Err(match *error.lock().unwrap() {
                    Some(WiFiDirectError::RadioNotAvailable) => {
                        "the Wi-Fi radio is not available (switched off, disabled, or no Wi-Fi Direct support)"
                    }
                    Some(WiFiDirectError::ResourceInUse) => "another hotspot is already using the Wi-Fi radio",
                    _ => "the Wi-Fi driver stopped the access point without giving a reason",
                }
                .into());
            }
            _ if started.elapsed() > Duration::from_secs(20) => {
                let _ = publisher.Stop();
                return Err("the access point did not start within 20 seconds".into());
            }
            _ => std::thread::sleep(Duration::from_millis(200)),
        }
    }
}
