mod commands;
mod devices;
mod divert;
mod dns;
mod elsewhere;
mod hotspot;
mod http;
mod intercept;
mod log;
mod meter;
mod names;
mod proxy;
mod quic;
mod redirect;
mod report;
mod server;
mod store;
mod sys;
mod udp;
mod view;

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use qrcode::QrCode;
use qrcode::render::unicode::Dense1x2;
use windows::Win32::System::Console::*;
use windows::Win32::System::Power::{ES_CONTINUOUS, ES_SYSTEM_REQUIRED, SetThreadExecutionState};
use windows::core::{BOOL, GUID, HSTRING};

use devices::Gate;
use divert::Diverts;
use hotspot::{Band, Credentials, Hotspot, Mode, Res};
use intercept::{Authority, Intercept};
use log::What;
use names::Event;
use proxy::{Proxy, Watch};
use redirect::{Divert, Nat};
use report::{Listened, Report, Run};
use server::{Server, Welcome};
use store::Store;
use sys::{Adapter, WifiState};

const USAGE: &str = "\
Use this PC as a Wi-Fi hotspot, see what the connected devices reach, and find out what limits the speed.

Usage:
  hotspot-probe share [options]    Start a hotspot with a fixed name and password.
  hotspot-probe test [options]     Start a temporary hotspot and measure it with a phone.
  hotspot-probe check              Look at the hardware and settings. Changes nothing.
  hotspot-probe stop               Turn off a hotspot that was left on.
  hotspot-probe forget             Delete everything that was saved: name, password, certificate, devices,
                                   log and diverted sites.

Look at what was seen, also while the hotspot is on in another window:
  hotspot-probe show               Open a page in the browser.
  hotspot-probe log [options]      Print it. --device, --user and --site pick, --since 2h (default 1d),
                                   --session, --failed, --each for every single connection, --json
  hotspot-probe session            Start a new session: log --session only shows what comes after it.
                                   With --delete-log, everything seen before is deleted too
  hotspot-probe devices [--json]   List the devices.
  hotspot-probe device <which> [--name X] [--user X] [--allow | --private | --ask-again]

Have a site answered by another server, for devices that are shown, with --redirect or --proxy:
  hotspot-probe divert                      List the rules.
  hotspot-probe divert add <from> <to>      From api.vendor.com, https://api.vendor.com/v1 or *.vendor.com:8883
                                            to 192.168.1.5:80, http://… or reply:200:text
  hotspot-probe divert remove <from>

See which sites and ports devices connect to (pick one):
  --names                          Listen along. Nothing to set up on the device, and its traffic is left
                                   alone. Needs administrator, and loads the WinDivert driver meanwhile
  --redirect                       Send the traffic through this program. Nothing to set up on the
                                   device. Needs administrator, and loads the WinDivert driver meanwhile
  --proxy                          Only for devices and apps that use this program as their proxy.
                                   Does not need administrator

Also see full web addresses, with --proxy or --redirect:
  --urls                           Pages. Only for devices that install a certificate and ask for it
  --all-urls                       Also images, scripts and other parts of pages

Other options:
  --no-log                         Only show it on screen, save nothing (share keeps it for 7 days)
  --mode windows|direct|both       Which kind of hotspot (share: windows, test: both)
  --band auto|2.4|5|6              Band for the Windows hotspot (default: auto)
  --no-internet                    Skip the internet speed test, which uses Cloudflare

Ctrl+C stops the hotspot and exits. Press it twice if Windows hangs.";

/// Address Windows' connection sharing gives the PC by default.
const SHARING_NET: (Ipv4Addr, u8) = (Ipv4Addr::new(192, 168, 137, 1), 24);
/// What the hotspot's saved name and password are kept under.
const NETWORK: &str = "network";
const REPORT_FILE: &str = "hotspot-probe-report.json";

static INTERRUPTED: AtomicBool = AtomicBool::new(false);
static FINISHED: AtomicBool = AtomicBool::new(false);
/// Windows answered the first questions about its network.
static ANSWERED: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone, Copy, PartialEq)]
enum See {
    Nothing,
    Names,
    Proxy,
    Redirect,
}

struct Options {
    /// A hotspot to use, not to measure.
    share: bool,
    modes: Vec<Mode>,
    band: Band,
    internet: bool,
    see: See,
    urls: bool,
    parts: bool,
    log: bool,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(10));
        if !ANSWERED.load(Relaxed) && !FINISHED.load(Relaxed) {
            eprintln!(
                "Windows does not answer questions about its network. Still waiting, but if this lasts, one of its\n\
                 services is probably stuck, and restarting the PC helps. Ctrl+C stops this program."
            );
        }
    });
    let result = match args.split_first() {
        Some((&"check", [])) => {
            check();
            Ok(())
        }
        Some((&"stop", [])) => stop(),
        Some((&"forget", [])) => forget(),
        Some((&"log", rest)) => Store::new().and_then(|s| commands::log(rest, &s)),
        Some((&"session", rest)) => Store::new().and_then(|s| commands::start_session(rest, &s)),
        Some((&"devices", rest)) => Store::new().and_then(|s| commands::devices(rest, &s)),
        Some((&"device", rest)) => Store::new().and_then(|s| commands::device(rest, &s)),
        Some((&"divert", rest)) => Store::new().and_then(|s| commands::divert(rest, &s)),
        Some((&"show", rest)) => {
            ANSWERED.store(true, Relaxed);
            Store::new().and_then(|s| commands::show(rest, s, &random_hex()))
        }
        Some((&"test", rest)) => parse(rest, false).map_err(Into::into).and_then(run),
        Some((&"share", rest)) => parse(rest, true).map_err(Into::into).and_then(run),
        None | Some((&("help" | "-h" | "--help"), _)) => {
            println!("{USAGE}");
            Ok(())
        }
        _ => Err(format!("I don't know that command.\n\n{USAGE}").into()),
    };
    FINISHED.store(true, Relaxed);
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("\nError: {e}");
            ExitCode::FAILURE
        }
    }
}

fn parse(args: &[&str], share: bool) -> Result<Options, String> {
    let mut o = Options {
        share,
        modes: Vec::new(),
        band: Band::Auto,
        internet: !share,
        see: See::Nothing,
        urls: false,
        parts: false,
        log: share,
    };
    let mut it = args.iter();
    while let Some(&arg) = it.next() {
        match arg {
            "--no-internet" if !share => o.internet = false,
            "--no-log" if share => o.log = false,
            "--urls" => o.urls = true,
            "--all-urls" => (o.urls, o.parts) = (true, true),
            "--names" | "--proxy" | "--redirect" => {
                let see = match arg {
                    "--names" => See::Names,
                    "--proxy" => See::Proxy,
                    _ => See::Redirect,
                };
                if o.see != See::Nothing && o.see != see {
                    return Err("--names, --proxy and --redirect each replace the others, so pick one".into());
                }
                o.see = see;
            }
            "--mode" => {
                o.modes = match it.next() {
                    Some(&"windows") => vec![Mode::Windows],
                    Some(&"direct") => vec![Mode::Direct],
                    Some(&"both") if !share => vec![Mode::Windows, Mode::Direct],
                    _ if share => return Err("--mode needs windows or direct".into()),
                    _ => return Err("--mode needs windows, direct or both".into()),
                }
            }
            "--band" => {
                o.band = match it.next() {
                    Some(&"auto") => Band::Auto,
                    Some(&"2.4") => Band::Two,
                    Some(&"5") => Band::Five,
                    Some(&"6") => Band::Six,
                    _ => return Err("--band needs auto, 2.4, 5 or 6".into()),
                }
            }
            other => return Err(format!("unknown option {other}")),
        }
    }
    let needs_windows = matches!(o.see, See::Names | See::Redirect);
    if o.modes.is_empty() {
        o.modes = if share || needs_windows { vec![Mode::Windows] } else { vec![Mode::Windows, Mode::Direct] };
    }
    if needs_windows && o.modes != [Mode::Windows] {
        return Err("--names and --redirect only work with --mode windows".into());
    }
    if share && o.modes == [Mode::Direct] && o.see != See::Proxy {
        return Err("a direct hotspot has no internet of its own, so add --proxy".into());
    }
    if o.urls && !matches!(o.see, See::Proxy | See::Redirect) {
        return Err("--urls needs --proxy or --redirect: listening along is not enough to read secure addresses".into());
    }
    Ok(o)
}

struct Check {
    cards: Vec<sys::WifiCard>,
    uplink: Option<hotspot::Uplink>,
}

fn check() -> Check {
    let cards = sys::wifi_cards();
    let adapters = sys::adapters();
    let uplink = hotspot::uplink();

    println!("Wi-Fi hardware");
    if cards.is_empty() {
        println!("  ✗ No Wi-Fi card found, so this PC cannot host a hotspot.");
    }
    for c in &cards {
        match c.state {
            WifiState::Working => println!("  ✓ {}", c.name),
            WifiState::Disabled => println!(
                "  ✗ {} is disabled.\n    To test, enable it: Device Manager > Network adapters > right-click > Enable device.",
                c.name
            ),
            WifiState::Problem(n) => println!("  ✗ {} is not working (Device Manager code {n}).", c.name),
        }
    }

    println!("\nWindows' own hotspot");
    let working = cards.iter().any(|c| c.state == WifiState::Working);
    match &uplink {
        _ if !working => println!("  ✗ Cannot run without a working Wi-Fi card."),
        None => println!("  ✗ No internet connection, which Windows needs before it starts its hotspot."),
        Some(u) => {
            match u.capability {
                Ok(()) => println!("  ✓ Available"),
                Err(why) => println!("  ✗ Unavailable: {why}"),
            }
            if u.capability.is_ok() {
                let bands: Vec<_> = u.bands.iter().map(|b| b.label()).collect();
                println!("  · Bands: {}", if bands.is_empty() { "unknown".into() } else { bands.join(", ") });
                if let Some(n) = u.max_clients {
                    println!("  · Up to {n} devices");
                }
            }
            if u.over_wifi {
                println!(
                    "  ! This PC gets its internet over Wi-Fi. If the hotspot uses the same radio, they share\n    \
                     its speed. A cable gives a fairer test."
                );
            }
        }
    }

    println!("\nNetwork");
    let mut clean = true;
    for a in adapters.iter().filter(|a| a.up) {
        for &net in &a.ipv4 {
            if net.0 == SHARING_NET.0 {
                println!("  ! {} already uses {}, the hotspot's usual address.", a.description, net.0);
                clean = false;
            } else if net.1 > 0 && net.1 < 32 && sys::overlaps(net, SHARING_NET) {
                println!(
                    "  ! {} is on a /{} network that contains the hotspot's usual range (192.168.137.x).\n    \
                     Devices there may be unreachable while the hotspot is on.",
                    a.description, net.1
                );
                clean = false;
            }
        }
    }
    if adapters.iter().any(|a| a.up && a.description.contains("Hyper-V Virtual Ethernet")) {
        println!("  · Hyper-V or WSL networking is active. It can depend on the same Windows sharing service.");
    }
    if sys::wsl_mirrored() {
        // Web, secure web, and the encrypted lookups of Android's Private DNS.
        let used: Vec<_> = sys::ports_in_use(&[80, 443, 853]).iter().map(u16::to_string).collect();
        if used.is_empty() {
            println!(
                "  · WSL uses mirrored networking. Hotspot devices then cannot reach any port that a container\n    \
                 publishes, not even at another address. The usual ones (80, 443, 853) are free."
            );
        } else {
            println!(
                "  ! WSL uses mirrored networking, and port {} is in use on this PC. If a container publishes it,\n    \
                 hotspot devices cannot open websites or look up names. What you can do:\n    \
                 - publish the container on another port, such as 18443 for 443, and adjust your router;\n    \
                 - or test with --proxy, which needs a proxy setting on the phone.",
                used.join(" and ")
            );
            clean = false;
        }
    }
    if clean {
        println!("  ✓ No address conflicts with the hotspot.");
    }
    Check { cards, uplink }
}

fn stop() -> Res<()> {
    if hotspot::stop_leftover()? {
        println!("The hotspot from an earlier test is off.");
    } else {
        println!("No hotspot from an earlier test is running.");
    }
    Ok(())
}

fn forget() -> Res<()> {
    let store = Store::new()?;
    let certificate = Authority::forget(&store)?;
    let network = store.remove(NETWORK)?;
    let devices = store.remove(devices::DEVICES)?;
    let diverts = store.remove(divert::DIVERTS)?;
    store.remove(commands::SESSION)?;
    let log = commands::open_log(&store).remove_all()?;
    if certificate {
        println!("The certificate's key is deleted. Also remove the certificate from each device that installed it.");
    }
    if network {
        println!("The hotspot's name and password are deleted. The next one gets new ones.");
    }
    if devices || log {
        println!("The devices, their choices and the log are deleted. Devices are asked again.");
    }
    if diverts {
        println!("The diverted sites are deleted.");
    }
    if !certificate && !network && !devices && !log && !diverts {
        println!("There was nothing to delete.");
    }
    Ok(())
}

/// The same name and password every time, so devices and their proxy settings keep working.
fn network() -> Res<Credentials> {
    let store = Store::new()?;
    if let Some((ssid, passphrase)) = store.load(NETWORK) {
        return Ok(Credentials { ssid, passphrase });
    }
    let c = Credentials { ssid: format!("hotspot-{}", &random_hex()[..4]), passphrase: random_hex()[..16].into() };
    store.save(NETWORK, &(&c.ssid, &c.passphrase))?;
    Ok(c)
}

fn run(o: Options) -> Res<()> {
    match o.see {
        See::Redirect => redirect::ready("--redirect")?,
        See::Names => redirect::ready("--names")?,
        _ => {}
    }
    if hotspot::stop_leftover()? {
        println!("Turned off a hotspot that an earlier run left on.\n");
    }
    let found = check();
    ANSWERED.store(true, Relaxed);
    println!();
    match found.cards.iter().find(|c| c.state == WifiState::Working) {
        Some(_) => {}
        None if found.cards.is_empty() => return Err("there is no Wi-Fi card".into()),
        None => return Err("the Wi-Fi card is not enabled; see above, then run this again".into()),
    }
    if hotspot::windows_hotspot_on() {
        return Err("Mobile Hotspot is already on. Turn it off in Settings first, so this does not \
                    disturb devices that are using it"
            .into());
    }
    unsafe {
        SetConsoleCtrlHandler(Some(on_ctrl), true)?;
        // A sleeping PC looks exactly like a broken hotspot.
        SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED);
    }
    enable_colours();
    let keys = watch_enter();

    let pc_internet = if o.internet && found.uplink.is_some() {
        println!("Measuring this PC's own internet speed (Cloudflare, about 100 MB)...");
        match pc_download() {
            Ok(v) => {
                println!("  {v:.0} Mbit/s\n");
                Some(v)
            }
            Err(e) => {
                println!("  Failed: {e}\n");
                None
            }
        }
    } else {
        None
    };

    // The same name and password for every round, so the phone rejoins by itself.
    let creds = if o.share {
        network()?
    } else {
        Credentials { ssid: format!("probe-{}", &random_hex()[..4]), passphrase: random_hex()[..16].into() }
    };
    let token = random_hex();
    let mut runs: Vec<Run> = Vec::new();
    let mut failed = Vec::new();
    let mut redirected = None;
    let mut listened = None;

    for (i, &mode) in o.modes.iter().enumerate() {
        if INTERRUPTED.load(Relaxed) {
            break;
        }
        let name = match mode {
            Mode::Windows if o.see == See::Redirect => "Windows' own hotspot, internet redirected through this program",
            Mode::Windows if o.see == See::Proxy => "Windows' own hotspot, with our proxy",
            Mode::Windows => "Windows' own hotspot, with internet",
            Mode::Direct if o.see == See::Proxy => "Wi-Fi Direct, internet through our proxy",
            Mode::Direct => "Wi-Fi Direct, radio only, without internet",
        };
        if o.share {
            println!("── {name}");
        } else {
            println!("── Round {} of {}: {name}", i + 1, o.modes.len());
        }
        let band = if mode == Mode::Windows { o.band } else { Band::Auto };
        let settings = Round {
            mode,
            band,
            creds: &creds,
            token: &token,
            options: &o,
            pc_internet,
        };
        if let Err(e) = round(&settings, &keys, &mut runs, &mut redirected, &mut listened) {
            if o.share {
                return Err(e);
            }
            println!("  ✗ {e}\n");
            failed.push(format!("{name}: {e}"));
        }
    }

    if o.share {
        return Ok(());
    }
    let findings = report::findings(&runs, pc_internet);
    println!("── Result");
    if findings.is_empty() {
        println!("  Nothing was measured.");
    }
    for f in &findings {
        println!("  • {f}");
    }
    let report = Report {
        tool_version: env!("CARGO_PKG_VERSION"),
        wifi_cards: found.cards,
        supported_bands: found.uplink.as_ref().map(|u| u.bands.clone()).unwrap_or_default(),
        uplink_over_wifi: found.uplink.is_some_and(|u| u.over_wifi),
        pc_internet_down: pc_internet,
        runs,
        failed_starts: failed,
        redirect: redirected,
        listened,
        findings,
    };
    std::fs::write(REPORT_FILE, serde_json::to_string_pretty(&report)?)?;
    println!("\nSaved to {REPORT_FILE}. It contains no network names, passwords or addresses.");
    Ok(())
}

/// Settings that stay the same for one round.
struct Round<'a> {
    mode: Mode,
    band: Band,
    creds: &'a Credentials,
    token: &'a str,
    options: &'a Options,
    pc_internet: Option<f64>,
}

type RedirectCounts = Option<Arc<redirect::Counts>>;

fn round(
    r: &Round,
    keys: &Receiver<String>,
    runs: &mut Vec<Run>,
    redirected: &mut RedirectCounts,
    listened: &mut Option<Listened>,
) -> Res<()> {
    let before = sys::adapters();
    println!("  Starting...");
    let (hotspot, used) = Hotspot::start(r.mode, r.band, r.creds)?;
    // From here on the hotspot must be stopped, whatever happens.
    let outcome = measure(r, &hotspot, &used, &before, keys, runs, redirected, listened);
    match hotspot.stop() {
        Ok(()) => println!("  Hotspot stopped.\n"),
        Err(e) => println!("  ! Could not stop the hotspot: {e}\n    Turn it off in Settings > Mobile hotspot.\n"),
    }
    outcome
}

#[allow(clippy::too_many_arguments)]
fn measure(
    r: &Round,
    hotspot: &Hotspot,
    creds: &Credentials,
    before: &[Adapter],
    keys: &Receiver<String>,
    runs: &mut Vec<Run>,
    redirected: &mut RedirectCounts,
    listened: &mut Option<Listened>,
) -> Res<()> {
    let (ip, prefix, if_index) = wait_for_address(before)?;
    let Options { share, see, urls, parts, .. } = *r.options;
    let (redirecting, proxying) = (see == See::Redirect, see == See::Proxy);
    let (tx, results) = channel();
    let (events, happened) = channel();
    let has_internet = r.mode == Mode::Windows || proxying;
    let intercept = urls
        .then(|| Intercept::start(Authority::load_or_create(&Store::new()?)?, ip, r.token, parts, events.clone()))
        .transpose()?;
    let certificate = match &intercept {
        Some(i) => Some(server::Certificate {
            der: i.certificate().to_vec(),
            fingerprint: fingerprint(i.certificate())?,
            check_url: i.check_url(),
            off: {
                let i = i.clone();
                Box::new(move |device| i.off(device))
            },
        }),
        None => None,
    };
    let shown_fingerprint = certificate.as_ref().map(|c| c.fingerprint.clone());
    // Measuring is done with one phone in your hand, and saves nothing about it.
    let asks = share && see != See::Nothing;
    let mut watch = Watch::new(events.clone(), intercept);
    let mut log = None;
    if asks {
        watch.gate = Gate::new(Store::new()?, redirecting);
        watch.diverts = Diverts::new(Store::new()?);
        if r.options.log {
            let l = commands::open_log(&Store::new()?);
            l.remove_old(log::KEEP_DAYS)?;
            log = Some(l);
        }
    }
    let (gate, meters) = (watch.gate.clone(), watch.meters.clone());
    let days = if log.is_some() { log::KEEP_DAYS } else { 0 };
    let welcome = asks.then(|| Welcome { gate: gate.clone(), days, secret: random_hex() });
    let server = Server::start(ip, r.token, r.options.internet && has_internet, certificate, welcome, tx)?;
    let nat = Arc::new(Nat::default());
    let counts = Arc::new(redirect::Counts::default());
    let proxy = match see {
        See::Redirect => Some(Proxy::start_redirected(ip, server.addr, watch.clone(), nat.clone(), counts.clone())?),
        See::Proxy => Some(Proxy::start(ip, server.addr, watch.clone())?),
        _ => None,
    };
    // Declared after the proxy, so it stops first and no connection is sent to a closed door.
    let redirect = match &proxy {
        Some(Proxy { addr: SocketAddr::V4(to), .. }) if redirecting => {
            Some(Divert::redirect(*to, prefix, if_index, nat, counts.clone(), watch)?)
        }
        _ => None,
    };
    let listener = (see == See::Names).then(|| Divert::listen(ip, prefix, events)).transpose()?;
    *redirected = redirect.is_some().then(|| counts.clone());

    let mut step = 0;
    let mut step = || {
        step += 1;
        step
    };
    println!("\n  {}. Join this Wi-Fi network:", step());
    println!("     Name: {}   Password: {}\n", creds.ssid, creds.passphrase);
    print_qr(&format!("WIFI:T:WPA;S:{};P:{};;", wifi_escape(&creds.ssid), wifi_escape(&creds.passphrase)));
    if !share {
        println!("\n     Then turn off mobile data on the phone, or it may look for the page over the mobile network.");
    }
    if !has_internet {
        println!("     This network has no internet. If the phone offers to leave it, choose to stay.");
    }
    if redirecting {
        println!("     If you set a proxy for this network before, set it back to None.");
    } else if let Some(p) = &proxy {
        println!("\n  {}. In the device's settings for this Wi-Fi network, set the proxy to Manual:", step());
        println!("     Server: {}   Port: {}", p.addr.ip(), p.addr.port());
        println!("     iPhone: tap (i) next to the network > Configure Proxy.");
        println!("     Android: edit the network > Advanced options > Proxy.");
        if r.mode == Mode::Windows {
            println!("     Devices and apps that skip this still have internet, but are not shown here.");
        }
    }
    if asks {
        println!("\n  {}. On each device, choose whether to show what it connects to. Until then, that stays hidden.", step());
        if redirecting {
            println!("     The page for that opens by itself on most phones and laptops. If not, open:");
        } else {
            println!("     Open this page on it:");
        }
        println!("     {}\n", server.welcome_url());
        print_qr(&server.welcome_url());
        println!("\n     A device without a browser, such as a smart plug, cannot answer. This window lets you allow it.");
    }
    if let Some(fingerprint) = &shown_fingerprint {
        println!("\n  {}. To see a device's full web addresses, open this page on it:\n     {}\n", step(), server.certificate_url());
        print_qr(&server.certificate_url());
        println!("\n     The page helps to install this PC's certificate. This PC can then read that device's secure");
        println!("     web traffic, so only do this with your own devices. Others are left alone.");
        println!("     Fingerprint: {fingerprint}");
    }
    if share {
        if proxy.is_some() {
            println!("\n     If Windows asks about the firewall, allow it, or devices cannot reach this program.");
        }
        println!("\n  The hotspot is on. Press Enter here to stop it.\n");
    } else {
        println!("\n  {}. Open this page on the phone:\n     {}\n", step(), server.url());
        print_qr(&server.url());
        println!("\n     If Windows asks about the firewall, allow it, or the phone cannot reach this PC.");
        println!("\n  {}. Run the test, ideally with and without Bluetooth audio playing on this PC.", step());
        println!("     Press Enter here when you are done with this round.\n");
    }
    if see != See::Nothing {
        let saved = match days {
            0 => "It is not saved.".into(),
            days => format!("It is saved on this PC for {days} days. To\n  look through it, run this in another window: hotspot-probe show"),
        };
        println!("  What devices connect to appears below, each combination once. {saved}\n");
    }
    let mut screen = Screen::default();

    // Bytes that went through this program: TCP through the proxy, plus redirected UDP.
    let internet_bytes =
        || proxy.as_ref().map_or(0, |p| p.internet_bytes()) + counts.udp_bytes_to_devices.load(Relaxed);

    while keys.try_recv().is_ok() {}
    let started = Instant::now();
    let mut joined: Option<Instant> = None;
    let mut hinted = false;
    let mut proxy_seen = false;
    let mut caught_seen = false;
    let mut accepted_seen = false;
    let mut proxied = 0;
    let mut logged_failures = 0;
    let mut checked = Instant::now();
    let (mut noted, mut cleaned) = (Instant::now(), Instant::now());
    // When each was first seen, and whether the question was put here already.
    let mut asked: HashMap<String, (Instant, bool)> = HashMap::new();
    let mut waiting: Vec<String> = Vec::new();
    // What each device that is here chose, as last said here.
    let mut said: HashMap<String, Option<devices::Choice>> = HashMap::new();
    let mut relayed: HashSet<String> = HashSet::new();
    let mut trouble = false;
    while !INTERRUPTED.load(Relaxed) {
        match keys.try_recv() {
            Ok(line) if matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes") => {
                // Only those that were named here, not one that joined a moment ago.
                let named: Vec<_> = asked.iter().filter(|(_, (_, done))| *done).map(|(key, _)| key.clone()).collect();
                if named.is_empty() {
                    println!("  No device is waiting for your answer.");
                } else if let Err(e) = gate.allow(&named) {
                    println!("  ! Could not save that: {e}");
                }
            }
            Ok(line) if line.trim().is_empty() => break,
            Ok(_) => println!("  Only Enter stops the hotspot, and y allows a waiting device."),
            Err(_) => {}
        }
        if asks && noted.elapsed() > Duration::from_secs(1) {
            noted = Instant::now();
            let present = here(hotspot, ip, prefix);
            let outcome = gate.present(&present).and_then(|w| {
                waiting = w;
                let Some(l) = &mut log else {
                    meters.collect(|_| None);
                    return Ok(());
                };
                note_usage(l, &gate, &meters, |id| redirect.as_ref().and_then(|d| d.known(id)));
                l.flush(&gate.all())?;
                // It may run for weeks.
                if cleaned.elapsed() > Duration::from_secs(3600) {
                    cleaned = Instant::now();
                    l.remove_old(log::KEEP_DAYS)?;
                }
                Ok(())
            });
            if let Err(e) = outcome
                && !std::mem::replace(&mut trouble, true)
            {
                println!("  ! Could not save to the log: {e}");
            }
            let all = gate.all();
            said.retain(|key, _| {
                let here = present.iter().any(|(k, ..)| k == key);
                if !here {
                    let name = all.get(key).map(|d| d.label(key)).unwrap_or_default();
                    println!("  {}", clean(&format!("· {name} left the hotspot.")));
                }
                here
            });
            for (key, ..) in &present {
                let Some(d) = all.get(key) else { continue };
                if let Some(news) = devices::news(&d.label(key), said.insert(key.clone(), d.choice), d) {
                    println!("  {}", clean(&news));
                }
            }
            // One that opened the page can answer for itself.
            asked.retain(|key, _| waiting.contains(key) && !gate.can_answer(key));
            for key in waiting.iter().filter(|key| !gate.can_answer(key)) {
                let (since, done) = asked.entry(key.clone()).or_insert((Instant::now(), false));
                // First give someone the time to read the page on it.
                if since.elapsed() > Duration::from_secs(30) && !std::mem::replace(done, true) {
                    let name = clean(&all.get(key).map(|d| d.label(key)).unwrap_or_default());
                    println!("  ? {name} has not opened the page yet. On a phone or computer, open it there:");
                    println!("    {}", server.welcome_url());
                    println!("    If it is yours and has no browser, such as a smart plug: type y and press Enter to allow it.");
                }
            }
        }
        if checked.elapsed() > Duration::from_secs(5) {
            checked = Instant::now();
            if hotspot.turned_off() {
                return Err("the hotspot was turned off, by someone or by Windows. Windows does that when no device is \
                            connected for a few minutes, unless power saving is off in Settings > Mobile hotspot"
                    .into());
            }
        }
        let through_proxy = internet_bytes();
        if !share && !caught_seen && counts.new_connections.load(Relaxed) > 0 {
            println!("  ✓ Caught the phone's first connection to the internet.");
            caught_seen = true;
        }
        if !share && !accepted_seen && counts.accepted.load(Relaxed) > 0 {
            println!("  ✓ Windows delivered it to this program.");
            accepted_seen = true;
        }
        if !share && through_proxy > 0 && !proxy_seen {
            println!("  ✓ The phone reaches the internet through this program.");
            proxy_seen = true;
        }
        if let Ok(m) = results.recv_timeout(Duration::from_millis(250)) {
            let total = sys::bluetooth_failures(started.elapsed().as_secs() + 1);
            let new = total.saturating_sub(logged_failures);
            logged_failures = total;
            // Only credit the proxy if the test's own traffic went through it.
            let now = internet_bytes();
            let via_proxy = now - proxied > 100_000;
            proxied = now;
            println!(
                "  ✓ Bluetooth audio {}: phone gets {:.1}, sends {:.1} Mbit/s, response {:.1} ms",
                if m.bluetooth { "on" } else { "off" },
                m.down,
                m.up,
                m.ping_ms
            );
            if let Some(d) = m.internet_down {
                println!("    From the internet: {d:.1} Mbit/s");
            }
            println!("    {}", report::verdict(&m, r.pc_internet, via_proxy));
            if redirecting && r.options.internet && !via_proxy {
                println!("    ! This test's internet traffic did not come through this program.");
            } else if proxying && r.options.internet && !via_proxy {
                println!("    ! This test did not use the proxy. Check the proxy setting on the phone.");
            }
            println!();
            if new > 0 {
                println!("  ! The Bluetooth adapter failed during this run.\n");
            }
            runs.push(Run { mode: r.mode, band: r.band, via_proxy, measurement: m, bluetooth_failures: new });
        }
        for e in happened.try_iter() {
            // The one place everything passes before it is shown or saved.
            if e.device().is_some_and(|d| !gate.shows(d)) {
                continue;
            }
            if let (Some(l), Some(key)) = (&mut log, e.device().and_then(|d| gate.key(d))) {
                match &e {
                    Event::Connection(s) => {
                        l.add(&key, What::Connection { site: s.name.clone(), port: s.port, how: s.how.clone() });
                    }
                    Event::Page { method, url, .. } => {
                        l.add(&key, What::Page { method: method.clone(), url: url.clone() });
                    }
                    Event::Note(_) => {}
                }
            }
            let label = e.device().map(|d| gate.label(d)).unwrap_or_default();
            if let Event::Connection(s) = &e
                && names::is_private_relay(&s.name)
                && relayed.insert(label.clone())
            {
                println!("  {}", clean(&format!("! {label} uses iCloud Private Relay, which hides the sites opened in Safari.")));
                println!("    To see them, turn off \"Limit IP Address Tracking\" on it: Settings > Wi-Fi > (i) next to this network.");
            }
            if let Some(line) = screen.line(e, &label) {
                println!("  {line}");
            }
        }
        if let Some(l) = &listener {
            *listened = Some(Listened { packets_from_devices: l.passing(), names: screen.known.len() });
        }
        if joined.is_none() && hotspot.client_count() > 0 {
            if !asks {
                println!("  A device joined.");
            }
            joined = Some(Instant::now());
        }
        if !share && !hinted && !server.visited() && joined.is_some_and(|t| t.elapsed() > Duration::from_secs(45)) {
            println!(
                "  ! A device joined but has not opened the page. Either it hasn't been opened yet, or Windows\n    \
                 Firewall is blocking hotspot-probe.exe. Mobile data on the phone can also get in the way."
            );
            hinted = true;
        }
    }
    if let Some(l) = &mut log {
        note_usage(l, &gate, &meters, |id| redirect.as_ref().and_then(|d| d.known(id)));
        l.flush(&gate.all())?;
    }
    Ok(())
}

fn note_usage(
    log: &mut log::Log,
    gate: &Gate,
    meters: &meter::Meters,
    known: impl Fn(&names::Connection) -> Option<String>,
) {
    for u in meters.collect(known) {
        if let (true, Some(key)) = (gate.shows(u.device), gate.key(u.device)) {
            log.add(&key, What::Usage { site: u.site, sent: u.sent, received: u.received });
        }
    }
}

/// The devices on the hotspot: hardware address, name and address.
fn here(hotspot: &Hotspot, ip: Ipv4Addr, prefix: u8) -> Vec<(String, String, Option<Ipv4Addr>)> {
    let near = |(other, _): &(Ipv4Addr, _)| *other != ip && sys::overlaps((*other, 32), (ip, prefix));
    let known: Vec<_> = sys::neighbours().into_iter().filter(near).map(|(ip, a)| (devices::key(a), ip)).collect();
    match hotspot.clients() {
        Some(clients) => clients
            .into_iter()
            .map(|(key, name)| {
                let ip = known.iter().find(|(k, _)| *k == key).map(|(_, ip)| *ip);
                (key, name, ip)
            })
            .collect(),
        None => known.into_iter().map(|(key, ip)| (key, String::new(), Some(ip))).collect(),
    }
}

/// Decides what is worth a line, so that each thing is shown once.
#[derive(Default)]
struct Screen {
    known: HashSet<String>,
}

impl Screen {
    /// `device` is what to call it.
    fn line(&mut self, e: Event, device: &str) -> Option<String> {
        let line = match e {
            Event::Note(text) => return Some(clean(&format!("· {text}"))),
            Event::Connection(s) if s.port == 0 => format!("{device:<15}  {}  ({})", s.name, s.how),
            Event::Connection(s) => format!("{device:<15}  {}:{}  ({})", s.name, s.port, s.how),
            Event::Page { method, url, .. } if method == "GET" => format!("{device:<15}  {url}"),
            Event::Page { method, url, .. } => format!("{device:<15}  {method} {url}"),
        };
        if self.known.len() >= 50_000 {
            self.known.clear();
        }
        let line = clean(&line);
        self.known.insert(line.clone()).then_some(line)
    }
}

/// Much of what is shown was chosen by a device, and terminals act on some characters.
fn clean(line: &str) -> String {
    line.chars().map(|c| if c.is_control() { '·' } else { c }).collect()
}

fn fingerprint(certificate: &[u8]) -> Res<String> {
    let hash = redirect::sha256(certificate)?;
    Ok(hash.as_bytes().chunks(4).map(|c| String::from_utf8_lossy(c).to_uppercase()).collect::<Vec<_>>().join(" "))
}

/// The hotspot's address is the one that shows up on a Wi-Fi adapter after starting.
/// Returns the address, its prefix length and the adapter's index.
fn wait_for_address(before: &[Adapter]) -> Res<(Ipv4Addr, u8, u32)> {
    let known: Vec<Ipv4Addr> = before.iter().filter(|a| a.up).flat_map(|a| a.ipv4.iter().map(|n| n.0)).collect();
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(20) && !INTERRUPTED.load(Relaxed) {
        let fresh = sys::adapters()
            .into_iter()
            .filter(|a| a.up && a.if_type == sys::IF_TYPE_WIFI)
            .flat_map(|a| a.ipv4.into_iter().map(move |(ip, prefix)| (ip, prefix, a.index)))
            .find(|(ip, ..)| !ip.is_link_local() && !known.contains(ip));
        if let Some(found) = fresh {
            return Ok(found);
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    Err("the hotspot started, but Windows gave it no network address".into())
}

/// Four downloads at once, after a small one to get the connection going. In Mbit/s.
fn pc_download() -> Res<f64> {
    use windows::Foundation::Uri;
    use windows::Web::Http::HttpClient;
    const BYTES: u32 = 25_000_000;
    let client = HttpClient::new()?;
    let get = |bytes: u32| -> windows::core::Result<u32> {
        let url = Uri::CreateUri(&HSTRING::from(format!("https://speed.cloudflare.com/__down?bytes={bytes}")))?;
        client.GetBufferAsync(&url)?.join()?.Length()
    };
    get(100_000)?;
    let started = Instant::now();
    let total = std::thread::scope(|s| {
        let lanes: Vec<_> = (0..4).map(|_| s.spawn(|| get(BYTES))).collect();
        lanes.into_iter().map(|l| l.join().expect("download thread")).sum::<windows::core::Result<u32>>()
    })?;
    Ok(total as f64 * 8.0 / 1e6 / started.elapsed().as_secs_f64())
}

fn random_hex() -> String {
    GUID::new().map(|g| format!("{:032x}", g.to_u128())).expect("Windows can always make a GUID")
}

fn wifi_escape(s: &str) -> String {
    s.chars().flat_map(|c| if r#"\;,:""#.contains(c) { vec!['\\', c] } else { vec![c] }).collect()
}

/// Black on white whatever the terminal's colours are, because not every phone reads inverted codes.
fn print_qr(text: &str) {
    let Ok(code) = QrCode::new(text) else { return };
    for line in code.render::<Dense1x2>().build().lines() {
        println!("     \x1b[30;107m{line}\x1b[0m");
    }
}

/// Older console windows print colour codes as text unless told not to.
fn enable_colours() {
    unsafe {
        let Ok(out) = GetStdHandle(STD_OUTPUT_HANDLE) else { return };
        let mut mode = CONSOLE_MODE::default();
        if GetConsoleMode(out, &mut mode).is_ok() {
            let _ = SetConsoleMode(out, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
        }
    }
}

fn watch_enter() -> Receiver<String> {
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        while matches!(std::io::stdin().read_line(&mut line), Ok(n) if n > 0) {
            if tx.send(std::mem::take(&mut line)).is_err() {
                break;
            }
        }
    });
    rx
}

unsafe extern "system" fn on_ctrl(event: u32) -> BOOL {
    let again = INTERRUPTED.swap(true, Relaxed);
    if event == CTRL_C_EVENT || event == CTRL_BREAK_EVENT {
        if again {
            // Windows itself may be hanging. Returning false ends the program right away.
            eprintln!("\nStopped. If the hotspot is still on, run: hotspot-probe stop");
            return false.into();
        }
        eprintln!("\nStopping the hotspot... press Ctrl+C again to quit immediately.");
        return true.into();
    }
    // The window is being closed. Windows ends the program as soon as this returns, so give the
    // main thread time to switch the hotspot off.
    for _ in 0..45 {
        if FINISHED.load(Relaxed) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    true.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options() {
        let test = |a: &[&str]| parse(a, false);
        let share = |a: &[&str]| parse(a, true);
        let o = test(&["--mode", "direct", "--band", "5", "--no-internet", "--proxy"]).unwrap();
        assert!(o.modes == [Mode::Direct] && o.band == Band::Five && !o.internet && o.see == See::Proxy);
        assert_eq!(test(&[]).unwrap().modes, [Mode::Windows, Mode::Direct]);
        let o = share(&["--redirect", "--all-urls"]).unwrap();
        assert!(o.see == See::Redirect && o.urls && o.parts && o.modes == [Mode::Windows]);
        assert!(share(&["--mode", "direct", "--proxy", "--urls"]).is_ok());
        for bad in [
            &["--band", "7"][..], &["--bnad"], &["--names", "--mode", "direct"], &["--names", "--proxy"], &["--urls"],
            &["--names", "--urls"], &["--mode"],
        ] {
            assert!(test(bad).is_err() && share(bad).is_err(), "{bad:?}");
        }
        assert!(share(&["--mode", "both"]).is_err() && share(&["--mode", "direct"]).is_err());
    }

    #[test]
    fn each_thing_is_shown_once() {
        let mut s = Screen::default();
        let device = Ipv4Addr::new(192, 168, 137, 20);
        let name = "192.168.137.20";
        let seen = |port| Event::Connection(names::Seen { device, name: "a.example".into(), port, how: "secure".into() });
        assert_eq!(s.line(seen(443), name).unwrap(), "192.168.137.20   a.example:443  (secure)");
        assert_eq!(s.line(seen(443), name), None);
        assert_eq!(s.line(seen(0), name).unwrap(), "192.168.137.20   a.example  (secure)");
        assert_eq!(s.line(Event::Note("a\x1b[2J\u{9b}b".into()), "").unwrap(), "· a·[2J·b");
        let page = |m: &str| Event::Page { device, method: m.into(), url: "https://a.example/x".into() };
        assert_eq!(s.line(page("GET"), name).unwrap(), "192.168.137.20   https://a.example/x");
        assert_eq!(s.line(page("POST"), name).unwrap(), "192.168.137.20   POST https://a.example/x");
    }

    #[test]
    fn qr_escaping() {
        assert_eq!(wifi_escape(r#"a;b:c"#), r"a\;b\:c");
    }
}
