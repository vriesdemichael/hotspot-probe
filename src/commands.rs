//! Reading the log and changing settings. Works without administrator, also while the hotspot is
//! on in another window, and everything it shows is available as JSON for other programs.

use std::io::{self, BufReader, Read};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::devices::{All, Choice, DEVICES, find, tidy};
use crate::divert::{self, DIVERTS, Rule};
use crate::hotspot::Res;
use crate::log::{KEEP_DAYS, Log, now, period};
use crate::server::{Head, read_head, respond};
use crate::store::Store;
use crate::view::{self, Filter};

pub const LOG: &str = "log";
/// When the owner of this PC last started a new session.
pub const SESSION: &str = "session";
const PAGE: &str = include_str!("show.html");
const MAX_BODY: u64 = 64 * 1024;

pub fn open_log(store: &Store) -> Log {
    Log::new(store.folder(LOG))
}

/// For looking at it. The hotspot may not have been on for a while, so this also deletes what is too old.
fn read_log(store: &Store) -> Log {
    let log = open_log(store);
    // Another window may be doing the same, and then a file is already gone.
    let _ = log.remove_old(KEEP_DAYS);
    log
}

/// From here on, `--session` and the page only show what is new. Older things stay in the log.
fn new_session(store: &Store) -> Res<()> {
    store.save(SESSION, &now())
}

fn session(store: &Store) -> Option<u64> {
    store.load(SESSION)
}

/// Deletes what was seen of every device. Their names and choices stay.
fn delete_log(store: &Store) -> Res<()> {
    let log = open_log(store);
    let mut tries = 0;
    // The hotspot may just be writing to it.
    while let Err(e) = log.remove_all() {
        tries += 1;
        if tries == 10 {
            return Err(e);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    new_session(store)
}

pub fn start_session(args: &[&str], store: &Store) -> Res<()> {
    match args {
        [] => {
            new_session(store)?;
            println!("Started. See only what is new with: hotspot-probe log --session");
        }
        ["--delete-log"] => {
            delete_log(store)?;
            println!("The log is deleted, and a new session started. Devices keep their names and choices.");
        }
        _ => return Err("session only takes --delete-log".into()),
    }
    Ok(())
}

fn all_devices(store: &Store) -> All {
    store.load(DEVICES).unwrap_or_default()
}

fn print(value: &impl serde::Serialize) -> Res<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

/// `log [--device X] [--user X] [--site X] [--since 1d | --session] [--failed] [--each] [--json]`
pub fn log(args: &[&str], store: &Store) -> Res<()> {
    let devices = all_devices(store);
    let (mut f, mut since) = (Filter::default(), Duration::from_secs(24 * 3600));
    let (mut json, mut each, mut in_session) = (false, false, false);
    let mut it = args.iter();
    while let Some(&arg) = it.next() {
        let mut value = || it.next().map(|v| v.to_string()).ok_or(format!("{arg} needs a value"));
        match arg {
            "--json" => json = true,
            "--each" => each = true,
            "--session" => in_session = true,
            "--failed" => f.failed = true,
            "--device" => f.device = Some(find(&devices, &value()?)?),
            "--user" => f.user = Some(value()?),
            "--site" => f.site = Some(value()?),
            "--since" => since = period(&value()?).ok_or("--since needs something like 30m, 2h or 3d")?,
            other => return Err(format!("unknown option {other}").into()),
        }
    }
    f.since = match in_session {
        true => session(store).ok_or("there is no session yet. Start one with: hotspot-probe session")?,
        false => now().saturating_sub(since.as_millis() as u64),
    };
    let log = read_log(store);
    if each {
        let lines = view::lines(&devices, &log, &f);
        if json {
            return print(&lines);
        }
        for l in lines {
            use crate::log::What;
            let what = match l.what {
                What::Connection { site, port, how } => format!("{site}:{port}  ({how})"),
                What::Page { method, url } => format!("{method} {url}"),
                What::Usage { .. } => continue,
            };
            println!("{}", crate::clean(&format!("{}  {:<16}  {what}", l.time, l.device)));
        }
        return Ok(());
    }
    let summary = view::summary(&devices, &log, &f);
    if json {
        return print(&json!({ "since": view::time(f.since), "devices": summary }));
    }
    if summary.is_empty() {
        println!("No devices yet. Start a hotspot with: hotspot-probe share --redirect");
    }
    for line in view::text(&summary).lines() {
        println!("{}", crate::clean(line));
    }
    Ok(())
}

pub fn devices(args: &[&str], store: &Store) -> Res<()> {
    let all = all_devices(store);
    match args {
        ["--json"] => {
            let list: Vec<_> = all
                .iter()
                .map(|(id, d)| json!({ "id": id, "name": d.label(id), "user": d.user, "choice": d.choice, "ip": d.ip }))
                .collect();
            return print(&list);
        }
        [] => {}
        _ => return Err("devices only takes --json".into()),
    }
    if all.is_empty() {
        println!("No devices yet.");
    }
    for (id, d) in &all {
        let state = match (d.choice, d.by_owner) {
            (Some(Choice::Show), false) => "agreed to be shown",
            (Some(Choice::Show), true) => "shown, allowed on this PC",
            (Some(Choice::Private), _) => "not shown",
            (None, _) => "has not chosen yet",
        };
        println!("{}", crate::clean(&format!("{id}  {:<20}  {:<14}  {state}", d.label(id), d.user)));
    }
    Ok(())
}

/// `device <which> [--name X] [--user X] [--allow | --private | --ask-again]`
pub fn device(args: &[&str], store: &Store) -> Res<()> {
    let Some((which, rest)) = args.split_first() else { return Err("which device? `hotspot-probe devices` lists them".into()) };
    let mut c = Change { id: find(&all_devices(store), which)?, ..Default::default() };
    let mut it = rest.iter();
    while let Some(&arg) = it.next() {
        let mut value = || it.next().map(|v| v.to_string()).ok_or(format!("{arg} needs a value"));
        match arg {
            "--name" => c.name = Some(value()?),
            "--user" => c.user = Some(value()?),
            "--allow" => c.choice = Some(Choice::Show),
            "--private" => c.choice = Some(Choice::Private),
            "--ask-again" => c.forget = true,
            other => return Err(format!("unknown option {other}").into()),
        }
    }
    if rest.is_empty() {
        return Err("what should change? Use --name, --user, --allow, --private or --ask-again".into());
    }
    c.apply(store)?;
    println!("Done.");
    Ok(())
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Change {
    id: String,
    name: Option<String>,
    user: Option<String>,
    choice: Option<Choice>,
    forget: bool,
}

impl Change {
    fn apply(self, store: &Store) -> Res<()> {
        let refused = "its user chose not to be shown, and only that person can change it: on the device, or after --ask-again";
        store.update(DEVICES, |all: &mut All| {
            if self.forget {
                return all.remove(&self.id).map(|_| ()).ok_or("that device is not known");
            }
            let d = all.get_mut(&self.id).ok_or("that device is not known")?;
            if (self.choice, d.choice, d.by_owner) == (Some(Choice::Show), Some(Choice::Private), false) {
                return Err(refused);
            }
            if let Some(name) = &self.name {
                d.name = tidy(name);
            }
            if let Some(user) = &self.user {
                d.user = tidy(user);
            }
            if let Some(choice) = self.choice {
                (d.choice, d.by_owner) = (Some(choice), true);
            }
            Ok(())
        })??;
        // Also removes what was saved about a device that may no longer be shown.
        open_log(store).tidy(&all_devices(store))
    }
}

/// `divert [--json]`, `divert add <from> <to>`, `divert remove <from>`
pub fn divert(args: &[&str], store: &Store) -> Res<()> {
    match *args {
        ["add", from, to] => {
            let rule = Rule::parse(from, to)?;
            println!("{rule} now goes to {}. A device may need up to a minute, or a restart, to notice.", rule.to);
            divert::add(store, rule)
        }
        ["remove", from] => {
            println!("{}", if divert::remove(store, from)? { "Removed." } else { "There was no such rule." });
            Ok(())
        }
        ["--json"] => print(&rules(store)),
        [] => {
            let all: Vec<Rule> = store.load(DIVERTS).unwrap_or_default();
            if all.is_empty() {
                println!("Nothing is diverted. Add a rule with: hotspot-probe divert add <from> <to>");
            }
            for r in all {
                println!("{r}  ->  {}", r.to);
            }
            Ok(())
        }
        _ => Err("use: divert, divert add <from> <to>, or divert remove <from>".into()),
    }
}

fn rules(store: &Store) -> Vec<Value> {
    let all: Vec<Rule> = store.load(DIVERTS).unwrap_or_default();
    all.iter().map(|r| json!({ "from": r.to_string(), "to": r.to.to_string() })).collect()
}

/// Opens a page in the browser that only this PC can reach.
pub fn show(args: &[&str], store: Store, token: &str) -> Res<()> {
    let open = match args {
        [] => true,
        ["--no-browser"] => false,
        _ => return Err("show only takes --no-browser".into()),
    };
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let addr = listener.local_addr()?;
    let url = format!("http://{addr}/{token}/");
    println!("The page is open for as long as this runs. Ctrl+C stops it. The hotspot does not depend on it.\n\n  {url}\n");
    if open {
        use windows::Win32::UI::Shell::ShellExecuteW;
        use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
        use windows::core::{HSTRING, w};
        unsafe { ShellExecuteW(None, w!("open"), &HSTRING::from(&url), None, None, SW_SHOWNORMAL) };
    }
    serve(listener, addr, store, token)
}

fn serve(listener: TcpListener, addr: SocketAddr, store: Store, token: &str) -> Res<()> {
    let page = Arc::new(Page { store, host: addr.to_string(), prefix: format!("/{token}/") });
    for client in listener.incoming().flatten() {
        let page = page.clone();
        std::thread::spawn(move || {
            let _ = page.serve(client);
        });
    }
    Ok(())
}

struct Page {
    store: Store,
    host: String,
    prefix: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Wanted {
    device: String,
    user: String,
    site: String,
    hours: u64,
    /// Since the latest session started, instead of `hours`.
    session: bool,
    failed: bool,
}

#[derive(Deserialize)]
struct Divert {
    from: String,
    /// Left out to remove the rule.
    to: Option<String>,
}

impl Page {
    fn serve(&self, client: TcpStream) -> io::Result<()> {
        client.set_read_timeout(Some(Duration::from_secs(30)))?;
        client.set_write_timeout(Some(Duration::from_secs(30)))?;
        let mut out = client.try_clone()?;
        let mut input = BufReader::new(client);
        while let Some(Head { method, path, host, length }) = read_head(&mut input)? {
            // The host is checked because another website could point its own name at this PC.
            let route = path.strip_prefix(&self.prefix).filter(|_| host == self.host && length <= MAX_BODY);
            let Some(route) = route else { return respond(&mut out, "404 Not Found", "text/plain", b"not found", true) };
            if (method.as_str(), route) == ("GET", "") {
                respond(&mut out, "200 OK", "text/html; charset=utf-8", PAGE.as_bytes(), false)?;
                continue;
            }
            let mut body = vec![0u8; length as usize];
            input.read_exact(&mut body)?;
            let answer = match (method.as_str(), route) {
                ("POST", "data") => self.data(&body),
                ("POST", "device") => self.change(&body),
                ("POST", "divert") => self.divert(&body),
                ("POST", "session") => new_session(&self.store).map(|()| json!({})),
                ("POST", "delete") => delete_log(&self.store).map(|()| json!({})),
                _ => return respond(&mut out, "404 Not Found", "text/plain", b"not found", true),
            };
            let (status, answer) = match answer {
                Ok(v) => ("200 OK", v),
                Err(e) => ("400 Bad Request", json!({ "error": e.to_string() })),
            };
            respond(&mut out, status, "application/json", answer.to_string().as_bytes(), false)?;
        }
        Ok(())
    }

    fn data(&self, body: &[u8]) -> Res<Value> {
        let w: Wanted = serde_json::from_slice(body)?;
        let session = session(&self.store);
        let given = |s: String| Some(s).filter(|s| !s.is_empty());
        let f = Filter {
            device: given(w.device),
            user: given(w.user),
            site: given(w.site),
            since: session.filter(|_| w.session).unwrap_or(now().saturating_sub(w.hours.min(24 * 365) * 3_600_000)),
            failed: w.failed,
        };
        let devices = all_devices(&self.store);
        let every: Vec<_> = devices.iter().map(|(id, d)| json!({ "id": id, "name": d.label(id), "user": d.user })).collect();
        let shown = view::summary(&devices, &read_log(&self.store), &f);
        Ok(json!({ "all": every, "devices": shown, "diverts": rules(&self.store), "session": session.map(view::time) }))
    }

    fn change(&self, body: &[u8]) -> Res<Value> {
        serde_json::from_slice::<Change>(body)?.apply(&self.store)?;
        Ok(json!({}))
    }

    fn divert(&self, body: &[u8]) -> Res<Value> {
        let d: Divert = serde_json::from_slice(body)?;
        match d.to {
            Some(to) => divert::add(&self.store, Rule::parse(d.from.trim(), to.trim())?)?,
            None => _ = divert::remove(&self.store, &d.from)?,
        }
        Ok(json!({}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::devices::Device;
    use crate::log::What;
    use std::io::Write;

    #[test]
    fn the_page_and_its_data() {
        let folder = std::env::temp_dir().join(format!("hotspot-probe-show-{}", std::process::id()));
        let store = || Store::at(folder.clone());
        example(&store());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let s = store();
        std::thread::spawn(move || drop(serve(listener, addr, s, "tok")));
        let ask = |path: &str, host: &str, body: &str| {
            let mut c = TcpStream::connect(addr).unwrap();
            let method = if body.is_empty() { "GET" } else { "POST" };
            write!(c, "{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
            c.shutdown(std::net::Shutdown::Write).unwrap();
            let mut out = String::new();
            c.read_to_string(&mut out).unwrap();
            out
        };
        let own = addr.to_string();
        assert!(ask("/tok/", &own, "").contains("<!doctype html>"));
        for (path, host) in [("/", own.as_str()), ("/guess/", &own), ("/tok/", "evil.example")] {
            assert!(ask(path, host, "").starts_with("HTTP/1.1 404"), "{path} {host}");
        }
        let data = ask("/tok/data", &own, r#"{"hours":24}"#);
        assert!(data.contains("play.googleapis.com") && data.contains("\"Google\"") && data.contains("api.vendor.example"));
        assert!(!ask("/tok/data", &own, r#"{"hours":24,"failed":true}"#).contains("play.googleapis.com"));

        assert!(ask("/tok/divert", &own, r#"{"from":"a.example","to":"nonsense"}"#).starts_with("HTTP/1.1 400"));
        assert!(ask("/tok/divert", &own, r#"{"from":"a.example","to":"reply:204"}"#).starts_with("HTTP/1.1 200"));
        assert!(ask("/tok/data", &own, r#"{"hours":1}"#).contains("reply:204"));
        ask("/tok/divert", &own, r#"{"from":"a.example"}"#);
        assert!(!ask("/tok/data", &own, r#"{"hours":1}"#).contains("reply:204"));

        // A new session hides what came before it, and keeps it.
        let site = "play.googleapis.com";
        assert!(data.contains("\"session\":null"));
        std::thread::sleep(Duration::from_millis(5));
        assert!(ask("/tok/session", &own, "{}").starts_with("HTTP/1.1 200"));
        let new = ask("/tok/data", &own, r#"{"session":true}"#);
        assert!(!new.contains(site) && new.contains("Pixel-9") && !new.contains("\"session\":null"));
        assert!(ask("/tok/data", &own, r#"{"hours":24}"#).contains(site));
        assert!(ask("/tok/delete", &own, "{}").starts_with("HTTP/1.1 200"));
        let gone = ask("/tok/data", &own, r#"{"hours":24}"#);
        assert!(!gone.contains(site) && gone.contains("Pixel-9"));
        example(&store());

        // Not showing a device anymore also deletes what was saved.
        assert!(ask("/tok/device", &own, r#"{"id":"02000000aa01","choice":"private"}"#).starts_with("HTTP/1.1 200"));
        assert!(!folder.join(LOG).join("02000000aa01").exists());
        assert!(ask("/tok/device", &own, r#"{"id":"nobody","name":"x"}"#).starts_with("HTTP/1.1 400"));
        // The owner cannot overrule someone else, but can change their own mind.
        assert!(ask("/tok/device", &own, r#"{"id":"02000000aa04","choice":"show"}"#).starts_with("HTTP/1.1 400"));
        assert!(ask("/tok/device", &own, r#"{"id":"02000000aa01","choice":"show"}"#).starts_with("HTTP/1.1 200"));
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn from_the_command_line() {
        let folder = std::env::temp_dir().join(format!("hotspot-probe-commands-{}", std::process::id()));
        let s = Store::at(folder.clone());
        example(&s);
        let old = folder.join(LOG).join("02000000aa01").join("20000.jsonl");
        std::fs::write(&old, "{}").unwrap();
        for good in [&[][..], &["--json"], &["--each", "--since", "2h"], &["--device", "pixel", "--failed", "--json"]] {
            log(good, &s).unwrap();
        }
        assert!(!old.exists(), "what is too old is deleted by looking");
        for bad in [&["--device", "nobody"][..], &["--since", "x"], &["--since"], &["--bad"]] {
            assert!(log(bad, &s).is_err(), "{bad:?}");
        }
        assert!(log(&["--session"], &s).is_err() && start_session(&["x"], &s).is_err());
        start_session(&[], &s).unwrap();
        log(&["--session", "--json"], &s).unwrap();
        assert!(!open_log(&s).read("02000000aa01", 0).is_empty());
        start_session(&["--delete-log"], &s).unwrap();
        assert!(open_log(&s).read("02000000aa01", 0).is_empty() && all_devices(&s).len() == 4);
        device(&["pixel", "--name", "Work phone", "--user", "Ann"], &s).unwrap();
        assert!(device(&["pixel"], &s).is_err() && device(&[], &s).is_err());
        assert_eq!(all_devices(&s)["02000000aa01"].name, "Work phone");
        device(&["work", "--ask-again"], &s).unwrap();
        assert!(!all_devices(&s).contains_key("02000000aa01") && open_log(&s).read("02000000aa01", 0).is_empty());
        divert(&["add", "a.example", "10.0.0.1:80"], &s).unwrap();
        assert_eq!(rules(&s).len(), 1);
        divert(&["remove", "a.example"], &s).unwrap();
        assert!(rules(&s).is_empty() && divert(&["add", "a.example"], &s).is_err());
        devices(&["--json"], &s).unwrap();
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// Made-up devices, to have something to look at.
    fn example(store: &Store) {
        let d = |host: &str, user: &str, choice| Device { host: host.into(), user: user.into(), choice, ..Default::default() };
        store
            .update(DEVICES, |all: &mut All| {
                all.insert("02000000aa01".into(), d("Pixel-9", "Ann", Some(Choice::Show)));
                all.insert("02000000aa02".into(), Device { by_owner: true, ..d("smart-plug", "", Some(Choice::Show)) });
                all.insert("02000000aa03".into(), d("Galaxy", "", None));
                all.insert("02000000aa04".into(), d("iPad", "Ben", Some(Choice::Private)));
            })
            .unwrap();
        let mut l = open_log(store);
        let seen = |site: &str, port, how: &str| What::Connection { site: site.into(), port, how: how.into() };
        let used = |site: &str, sent, received| What::Usage { site: site.into(), sent, received };
        for (site, how) in [("play.googleapis.com", "secure, QUIC"), ("www.google.com", "secure"), ("nos.nl", "secure"),
            ("images.cdn.nos.nl", "secure"), ("mtalk.google.com", "secure")] {
            l.add("02000000aa01", seen(site, 443, how));
        }
        l.add("02000000aa01", used("images.cdn.nos.nl", 21_000, 4_800_000));
        l.add("02000000aa01", used("www.google.com", 90_000, 310_000));
        l.add("02000000aa01", What::Page { method: "GET".into(), url: "https://nos.nl/artikel/1".into() });
        for _ in 0..14 {
            l.add("02000000aa02", seen("api.vendor.example", 443, "could not connect, no name sent"));
        }
        l.add("02000000aa02", seen("pool.ntp.example", 123, "UDP, name known from its lookup"));
        l.flush(&all_devices(store)).unwrap();
    }

    /// Prints an address to look at the page with made-up devices.
    #[test]
    #[ignore = "waits two minutes for a browser"]
    fn show_in_browser() {
        let folder = std::env::temp_dir().join(format!("hotspot-probe-look-{}", std::process::id()));
        example(&Store::at(folder.clone()));
        divert(&["add", "https://api.vendor.example/v1", "http://192.168.1.5:9000"], &Store::at(folder.clone())).unwrap();
        let store = Store::at(folder.clone());
        std::thread::spawn(move || drop(show(&["--no-browser"], store, "look")));
        std::thread::sleep(Duration::from_secs(120));
        std::fs::remove_dir_all(folder).unwrap();
    }
}
