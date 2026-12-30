//! What devices that agreed connected to: a folder per device, with a file per day. Kept on this
//! PC only, readable without administrator, and deleted after some days.

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::devices::{All, Choice};
use crate::hotspot::Res;

pub const KEEP_DAYS: u64 = 7;
const DAY: u64 = 24 * 3600 * 1000;
/// Enough for months of normal use, and it keeps a device from filling the disk.
const MAX_FILE: u64 = 50 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    /// Milliseconds since 1970.
    pub t: u64,
    #[serde(flatten)]
    pub what: What,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum What {
    Connection { site: String, port: u16, how: String },
    Page { method: String, url: String },
    /// Bytes since the previous one.
    Usage { site: String, sent: u64, received: u64 },
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64
}

pub struct Log {
    folder: PathBuf,
    waiting: HashMap<String, Vec<u8>>,
}

impl Log {
    pub fn new(folder: PathBuf) -> Self {
        Self { folder, waiting: HashMap::new() }
    }

    /// `device` is its hardware address.
    pub fn add(&mut self, device: &str, what: What) {
        self.add_at(device, Entry { t: now(), what });
    }

    fn add_at(&mut self, device: &str, entry: Entry) {
        let lines = self.waiting.entry(device.into()).or_default();
        if serde_json::to_writer(&mut *lines, &entry).is_ok() {
            lines.push(b'\n');
        }
    }

    /// Writes what is waiting, and removes what may not be kept.
    pub fn flush(&mut self, devices: &All) -> Res<()> {
        self.tidy(devices)?;
        for (device, lines) in self.waiting.drain() {
            if !agreed(devices, &device) {
                continue;
            }
            let folder = self.folder.join(&device);
            fs::create_dir_all(&folder)?;
            let file = folder.join(format!("{}.jsonl", now() / DAY));
            if fs::metadata(&file).is_ok_and(|m| m.len() > MAX_FILE) {
                continue;
            }
            fs::OpenOptions::new().create(true).append(true).open(file)?.write_all(&lines)?;
        }
        Ok(())
    }

    /// Removes everything about devices that did not agree, or no longer do.
    pub fn tidy(&self, devices: &All) -> Res<()> {
        for device in self.devices() {
            if !agreed(devices, &device) {
                fs::remove_dir_all(self.folder.join(device))?;
            }
        }
        Ok(())
    }

    pub fn remove_old(&self, days: u64) -> Res<()> {
        let oldest = (now() / DAY).saturating_sub(days);
        for device in self.devices() {
            for (day, file) in self.files(&device) {
                if day < oldest {
                    fs::remove_file(file)?;
                }
            }
        }
        Ok(())
    }

    /// Returns whether there was anything to remove.
    pub fn remove_all(&self) -> Res<bool> {
        if !self.folder.exists() {
            return Ok(false);
        }
        fs::remove_dir_all(&self.folder)?;
        Ok(true)
    }

    fn devices(&self) -> Vec<String> {
        let folders = fs::read_dir(&self.folder).into_iter().flatten().flatten();
        folders.filter(|f| f.path().is_dir()).filter_map(|f| f.file_name().into_string().ok()).collect()
    }

    fn files(&self, device: &str) -> Vec<(u64, PathBuf)> {
        let files = fs::read_dir(self.folder.join(device)).into_iter().flatten().flatten().map(|f| f.path());
        let mut files: Vec<_> = files.filter_map(|f| Some((f.file_stem()?.to_str()?.parse().ok()?, f))).collect();
        files.sort();
        files
    }

    /// Everything about a device from a moment on, oldest first.
    pub fn read(&self, device: &str, since: u64) -> Vec<Entry> {
        let files = self.files(device).into_iter().filter(|(day, _)| *day >= since / DAY);
        let text: Vec<_> = files.filter_map(|(_, f)| fs::read(f).ok()).collect();
        // The last line may still be on its way.
        let lines = text.iter().flat_map(|t| t.split(|&b| b == b'\n'));
        lines.filter_map(|l| serde_json::from_slice::<Entry>(l).ok()).filter(|e| e.t >= since).collect()
    }
}

fn agreed(devices: &All, device: &str) -> bool {
    devices.get(device).is_some_and(|d| d.choice == Some(Choice::Show))
}

/// Reads "30m", "2h" or "3d".
pub fn period(text: &str) -> Option<Duration> {
    let (number, unit) = text.split_at_checked(text.len().checked_sub(1)?)?;
    let seconds = match unit {
        "m" => 60,
        "h" => 3600,
        "d" => 24 * 3600,
        _ => return None,
    };
    Some(Duration::from_secs(number.parse::<u64>().ok()?.checked_mul(seconds)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::devices::Device;

    #[test]
    fn keeps_only_what_is_agreed() {
        let folder = std::env::temp_dir().join(format!("hotspot-probe-log-{}", std::process::id()));
        let mut l = Log::new(folder.clone());
        let seen = |site: &str| What::Connection { site: site.into(), port: 443, how: "secure".into() };
        let with = |choice| Device { choice, ..Default::default() };
        let mut all: All =
            [("aa", with(Some(Choice::Show))), ("bb", with(Some(Choice::Private))), ("cc", with(None))]
                .map(|(k, d)| (k.to_string(), d))
                .into();
        for device in ["aa", "bb", "cc", "dd"] {
            l.add(device, seen("a.example"));
        }
        l.flush(&all).unwrap();
        l.add("aa", What::Usage { site: "a.example".into(), sent: 1, received: 2 });
        l.flush(&all).unwrap();
        let read = l.read("aa", 0);
        assert_eq!(read.len(), 2);
        assert_eq!(read[0].what, seen("a.example"));
        assert!(l.read("aa", now() + 1000).is_empty() && l.devices() == ["aa"]);

        let old = folder.join("aa").join(format!("{}.jsonl", now() / DAY - 9));
        fs::write(&old, "half a line").unwrap();
        l.remove_old(7).unwrap();
        assert!(!old.exists() && l.read("aa", 0).len() == 2);

        // Changing your mind also removes what was saved, and what was about to be.
        all.get_mut("aa").unwrap().choice = Some(Choice::Private);
        l.add("aa", seen("b.example"));
        l.flush(&all).unwrap();
        assert!(l.devices().is_empty() && l.remove_all().unwrap() && !l.remove_all().unwrap());
    }

    #[test]
    fn periods() {
        assert_eq!(period("90m"), Some(Duration::from_secs(5400)));
        assert_eq!(period("2d"), Some(Duration::from_secs(172_800)));
        for bad in ["", "h", "2", "2w", "-1h", "é"] {
            assert_eq!(period(bad), None, "{bad}");
        }
    }
}
