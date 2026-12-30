//! Turns measurements into a plain-language verdict. No Windows code here.

use serde::{Deserialize, Serialize};

use crate::hotspot::{Band, Mode};
use crate::sys::WifiCard;

/// Below this, the link between phone and PC is too slow for normal use. In Mbit/s.
const SLOW_LINK: f64 = 20.0;

/// Sent by the phone. Speeds in Mbit/s.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Measurement {
    /// Was Bluetooth audio playing on the PC during this run?
    pub bluetooth: bool,
    pub ping_ms: f64,
    pub down: f64,
    pub up: f64,
    #[serde(default)]
    pub internet_down: Option<f64>,
    #[serde(default)]
    pub internet_up: Option<f64>,
}

impl Measurement {
    pub fn is_sane(&self) -> bool {
        [Some(self.ping_ms), Some(self.down), Some(self.up), self.internet_down, self.internet_up]
            .into_iter()
            .flatten()
            .all(|v| v.is_finite() && (0.0..1e6).contains(&v))
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Run {
    pub mode: Mode,
    pub band: Band,
    pub via_proxy: bool,
    pub measurement: Measurement,
    pub bluetooth_failures: usize,
}

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct Listened {
    pub packets_from_devices: u64,
    pub names: usize,
}

/// Leaves out network names, passwords and addresses, so it is safe to share.
#[derive(Debug, Serialize)]
pub struct Report {
    pub tool_version: &'static str,
    pub wifi_cards: Vec<WifiCard>,
    pub supported_bands: Vec<Band>,
    pub uplink_over_wifi: bool,
    pub pc_internet_down: Option<f64>,
    pub runs: Vec<Run>,
    pub failed_starts: Vec<String>,
    /// How far redirected packets got, when testing with --redirect.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect: Option<std::sync::Arc<crate::redirect::Counts>>,
    /// Totals only, when testing with --names.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listened: Option<Listened>,
    pub findings: Vec<String>,
}

/// What does a single measurement say about where the bottleneck is?
pub fn verdict(m: &Measurement, pc_internet: Option<f64>, via_proxy: bool) -> String {
    if m.down < SLOW_LINK {
        return format!(
            "The link between your phone and the PC is slow ({:.1} Mbit/s). That involves only the Wi-Fi \
             radio, its driver and the signal, so replacing Windows' connection sharing would not fix it.",
            m.down
        );
    }
    let Some(internet) = m.internet_down else {
        return format!("The link between your phone and the PC is fine ({:.0} Mbit/s).", m.down);
    };
    if via_proxy {
        let possible = m.down.min(pc_internet.unwrap_or(f64::MAX));
        let speed = if internet < possible / 2.0 {
            format!("That is well below the {possible:.0} Mbit/s that should be possible, so this program's part needs work.")
        } else {
            "That is close to what this setup can do.".to_string()
        };
        return format!("The phone gets {internet:.1} Mbit/s from the internet without Windows' connection sharing. {speed}");
    }
    if internet < 0.05 {
        return format!(
            "The Wi-Fi link is fine ({:.0} Mbit/s), but the phone gets no internet at all through this PC. \
             Windows' connection sharing is not passing the traffic on.",
            m.down
        );
    }
    let Some(pc) = pc_internet else {
        return format!(
            "Phone to PC is fine ({:.0} Mbit/s) and phone to internet is {internet:.0} Mbit/s, but the PC's own \
             internet speed is unknown, so I can't say what limits it.",
            m.down
        );
    };
    let expected = m.down.min(pc);
    if internet < expected / 2.0 {
        format!(
            "Windows' connection sharing is the likely bottleneck: phone to PC reaches {:.0} Mbit/s and the PC \
             gets {pc:.0} Mbit/s from the internet, but the phone gets only {internet:.1} Mbit/s through both. \
             Software could fix this.",
            m.down
        )
    } else {
        format!(
            "No real bottleneck: the phone gets {internet:.0} Mbit/s from the internet, close to the \
             {expected:.0} Mbit/s that is possible here."
        )
    }
}

/// Conclusions that need more than one run.
pub fn findings(runs: &[Run], pc_internet: Option<f64>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for r in runs {
        let v = verdict(&r.measurement, pc_internet, r.via_proxy);
        let bt = if r.measurement.bluetooth { ", Bluetooth audio on" } else { "" };
        out.push(format!("[{}{bt}] {v}", setup(r)));
    }

    let mut setups: Vec<(Mode, Band, bool)> = Vec::new();
    for r in runs {
        if !setups.contains(&(r.mode, r.band, r.via_proxy)) {
            setups.push((r.mode, r.band, r.via_proxy));
        }
    }
    for (mode, band, via_proxy) in setups {
        let best = |bt: bool| {
            runs.iter()
                .filter(|r| r.mode == mode && r.band == band && r.via_proxy == via_proxy && r.measurement.bluetooth == bt)
                .map(|r| r.measurement.down)
                .reduce(f64::max)
        };
        if let (Some(on), Some(off)) = (best(true), best(false))
            && on < off / 2.0
        {
            out.push(format!(
                "Bluetooth audio cuts the hotspot from {off:.0} to {on:.0} Mbit/s: they compete for the same radio."
            ));
        }
    }

    let failures: usize = runs.iter().map(|r| r.bluetooth_failures).sum();
    if failures > 0 {
        out.push(format!(
            "The Bluetooth adapter failed while the hotspot was running ({failures} errors in the Windows log). \
             That is a driver or hardware problem that a hotspot app cannot fix."
        ));
    }
    out
}

fn setup(r: &Run) -> String {
    let hotspot = match r.mode {
        Mode::Windows => format!("Windows hotspot, {}", r.band.label()),
        Mode::Direct => "Wi-Fi Direct".to_string(),
    };
    if r.via_proxy { format!("{hotspot}, internet through this program") } else { hotspot }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(down: f64, internet: Option<f64>) -> Measurement {
        Measurement { down, internet_down: internet, up: down, ping_ms: 3.0, ..Default::default() }
    }

    fn run(bluetooth: bool, down: f64, bluetooth_failures: usize) -> Run {
        let measurement = Measurement { bluetooth, ..m(down, None) };
        Run { mode: Mode::Windows, band: Band::Two, via_proxy: false, measurement, bluetooth_failures }
    }

    #[test]
    fn slow_radio_is_not_blamed_on_windows() {
        assert!(verdict(&m(2.4, Some(2.3)), Some(900.0), false).contains("would not fix it"));
    }

    #[test]
    fn proxy_result_is_not_credited_to_windows() {
        assert!(verdict(&m(800.0, Some(700.0)), Some(850.0), true).contains("without Windows' connection sharing"));
        assert!(verdict(&m(800.0, Some(90.0)), Some(850.0), true).contains("part needs work"));
    }

    #[test]
    fn slow_sharing_is_blamed_on_windows() {
        assert!(verdict(&m(200.0, Some(2.4)), Some(900.0), false).contains("connection sharing is the likely"));
    }

    #[test]
    fn dead_internet_is_not_called_slow() {
        assert!(verdict(&m(917.0, Some(0.0)), Some(874.0), false).contains("no internet at all"));
    }

    #[test]
    fn slow_internet_connection_is_not_blamed_on_windows() {
        assert!(verdict(&m(200.0, Some(18.0)), Some(20.0), false).contains("No real bottleneck"));
    }

    #[test]
    fn unknown_pc_speed_gives_no_blame() {
        assert!(verdict(&m(200.0, Some(18.0)), None, false).contains("can't say"));
    }

    #[test]
    fn bluetooth_effects_are_reported() {
        let has = |runs: &[Run], text: &str| findings(runs, None).iter().any(|f| f.contains(text));
        assert!(has(&[run(false, 100.0, 0), run(true, 10.0, 0)], "compete for the same radio"));
        assert!(!has(&[run(false, 100.0, 0), run(true, 90.0, 0)], "compete"));
        assert!(has(&[run(true, 90.0, 2)], "adapter failed"));
    }
}
