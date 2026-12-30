//! Read-only look at the machine: network adapters, Wi-Fi hardware, address conflicts.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::Serialize;
use windows::Win32::Devices::DeviceAndDriverInstallation::*;
use windows::Win32::NetworkManagement::IpHelper::*;
use windows::Win32::Networking::WinSock::*;
use windows::Win32::System::Registry::*;
use windows::core::{HSTRING, PCWSTR};

pub const IF_TYPE_WIFI: u32 = 71;
const NET_CLASS: &str = "{4d36e972-e325-11ce-bfc1-08002be10318}";
const PROBLEM_DISABLED: u32 = 22;

#[derive(Debug, Clone)]
pub struct Adapter {
    pub description: String,
    pub if_type: u32,
    pub index: u32,
    pub up: bool,
    pub ipv4: Vec<(Ipv4Addr, u8)>,
    pub ipv6: Vec<(Ipv6Addr, u8)>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum WifiState {
    Working,
    Disabled,
    Problem(u32),
}

#[derive(Debug, Clone, Serialize)]
pub struct WifiCard {
    pub name: String,
    pub state: WifiState,
}

pub fn adapters() -> Vec<Adapter> {
    list(AF_INET)
}

/// Every network this PC is directly connected to, with its own address in it.
pub fn networks() -> Vec<(IpAddr, u8)> {
    list(AF_UNSPEC)
        .into_iter()
        .flat_map(|a| {
            let v4 = a.ipv4.into_iter().map(|(ip, prefix)| (IpAddr::V4(ip), prefix));
            v4.chain(a.ipv6.into_iter().map(|(ip, prefix)| (IpAddr::V6(ip), prefix))).collect::<Vec<_>>()
        })
        .collect()
}

/// The hardware address of a device on a network of this PC, if Windows knows it.
pub fn hardware_address(device: Ipv4Addr) -> Option<[u8; 6]> {
    neighbours().into_iter().find(|(ip, _)| *ip == device).map(|(_, address)| address)
}

/// Every device on this PC's networks that Windows knows, also some that left a while ago.
pub fn neighbours() -> Vec<(Ipv4Addr, [u8; 6])> {
    let mut table = std::ptr::null_mut();
    unsafe {
        if GetIpNetTable2(AF_INET, &mut table).0 != 0 {
            return Vec::new();
        }
        let rows = std::slice::from_raw_parts((&raw const (*table).Table).cast::<MIB_IPNET_ROW2>(), (*table).NumEntries as usize);
        let found = rows.iter().filter_map(|r| {
            let ip = Ipv4Addr::from(r.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
            let address: [u8; 6] = r.PhysicalAddress[..6].try_into().ok()?;
            // Odd first bytes are for groups of devices.
            (r.PhysicalAddressLength == 6 && address != [0; 6] && address[0] & 1 == 0).then_some((ip, address))
        });
        let found = found.collect();
        FreeMibTable(table.cast());
        found
    }
}

fn list(family: ADDRESS_FAMILY) -> Vec<Adapter> {
    let mut size = 32 * 1024u32;
    let mut out = Vec::new();
    // u64 elements keep the buffer aligned for the structs Windows writes into it.
    let mut buf: Vec<u64> = Vec::new();
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut rc = 111;
    for _ in 0..4 {
        buf.resize(size as usize / 8 + 1, 0);
        rc = unsafe {
            GetAdaptersAddresses(family.0 as u32, flags, None, Some(buf.as_mut_ptr().cast()), &mut size)
        };
        if rc != 111 {
            break;
        }
    }
    if rc != 0 {
        return out;
    }
    let mut p = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    while let Some(a) = unsafe { p.as_ref() } {
        let (mut ipv4, mut ipv6) = (Vec::new(), Vec::new());
        let mut u = a.FirstUnicastAddress;
        while let Some(ua) = unsafe { u.as_ref() } {
            let sa = ua.Address.lpSockaddr;
            if !sa.is_null() && unsafe { (*sa).sa_family } == AF_INET {
                let sin = unsafe { &*sa.cast::<SOCKADDR_IN>() };
                let raw = unsafe { sin.sin_addr.S_un.S_addr };
                ipv4.push((Ipv4Addr::from(raw.to_ne_bytes()), ua.OnLinkPrefixLength));
            } else if !sa.is_null() && unsafe { (*sa).sa_family } == AF_INET6 {
                let raw = unsafe { (*sa.cast::<SOCKADDR_IN6>()).sin6_addr.u.Byte };
                ipv6.push((Ipv6Addr::from(raw), ua.OnLinkPrefixLength));
            }
            u = ua.Next;
        }
        out.push(Adapter {
            description: unsafe { a.Description.to_string() }.unwrap_or_default(),
            if_type: a.IfType,
            index: unsafe { a.Anonymous1.Anonymous.IfIndex },
            up: a.OperStatus.0 == 1,
            ipv4,
            ipv6,
        });
        p = a.Next;
    }
    out
}

/// Physical Wi-Fi cards, including ones that are switched off in Device Manager.
pub fn wifi_cards() -> Vec<WifiCard> {
    const FILTER_CLASS_PRESENT: u32 = 0x200 | 0x100;
    let class = HSTRING::from(NET_CLASS);
    let mut len = 0u32;
    if unsafe { CM_Get_Device_ID_List_SizeW(&mut len, &class, FILTER_CLASS_PRESENT) }.0 != 0 || len == 0 {
        return Vec::new();
    }
    let mut ids = vec![0u16; len as usize];
    if unsafe { CM_Get_Device_ID_ListW(&class, &mut ids, FILTER_CLASS_PRESENT) }.0 != 0 {
        return Vec::new();
    }
    ids.split(|&c| c == 0)
        .filter(|s| !s.is_empty())
        .filter_map(|id| wifi_card(&String::from_utf16_lossy(id)))
        .collect()
}

fn wifi_card(id: &str) -> Option<WifiCard> {
    const DRP_DEVICEDESC: u32 = 0x01;
    const DRP_DRIVER: u32 = 0x0A;
    const DRP_FRIENDLYNAME: u32 = 0x0D;

    // Windows' own virtual Wi-Fi adapters are not on a hardware bus.
    let bus = id.split('\\').next()?.to_ascii_uppercase();
    if !matches!(bus.as_str(), "PCI" | "USB" | "SD" | "PCMCIA") {
        return None;
    }
    let hid = HSTRING::from(id);
    let mut inst = 0u32;
    if unsafe { CM_Locate_DevNodeW(&mut inst, &hid, CM_LOCATE_DEVNODE_NORMAL) }.0 != 0 {
        return None;
    }
    let driver = dev_prop(inst, DRP_DRIVER)?;
    let key = format!(r"SYSTEM\CurrentControlSet\Control\Class\{driver}");
    if reg_u32(&key, "*IfType") != Some(IF_TYPE_WIFI) {
        return None;
    }
    let (mut status, mut problem) = (Default::default(), Default::default());
    unsafe { CM_Get_DevNode_Status(&mut status, &mut problem, inst, 0) };
    Some(WifiCard {
        name: dev_prop(inst, DRP_FRIENDLYNAME).or_else(|| dev_prop(inst, DRP_DEVICEDESC))?,
        state: match problem.0 {
            0 => WifiState::Working,
            PROBLEM_DISABLED => WifiState::Disabled,
            n => WifiState::Problem(n),
        },
    })
}

fn dev_prop(inst: u32, prop: u32) -> Option<String> {
    let mut buf = [0u16; 512];
    let mut len = size_of_val(&buf) as u32;
    let rc = unsafe {
        CM_Get_DevNode_Registry_PropertyW(inst, prop, None, Some(buf.as_mut_ptr().cast()), &mut len, 0)
    };
    let end = buf.iter().position(|&c| c == 0)?;
    (rc.0 == 0 && end > 0).then(|| String::from_utf16_lossy(&buf[..end]))
}

fn reg_u32(key: &str, value: &str) -> Option<u32> {
    let (key, value) = (HSTRING::from(key), HSTRING::from(value));
    let mut data = 0u32;
    let mut len = 4u32;
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(key.as_ptr()),
            PCWSTR(value.as_ptr()),
            RRF_RT_REG_DWORD,
            None,
            Some((&raw mut data).cast()),
            Some(&mut len),
        )
    };
    (rc.0 == 0).then_some(data)
}

/// Do two IPv4 networks share any address?
pub fn overlaps(a: (Ipv4Addr, u8), b: (Ipv4Addr, u8)) -> bool {
    let bits = a.1.min(b.1).min(32) as u32;
    let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
    u32::from(a.0) & mask == u32::from(b.0) & mask
}

/// Which of these TCP ports does a program on this PC, or a container, already use?
pub fn ports_in_use(ports: &[u16]) -> Vec<u16> {
    // Starts Windows' networking for this program.
    let _started = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0));
    // Only claims the port for a moment. Listening on it could bring up a firewall question.
    let taken = |port: u16| unsafe {
        let Ok(s) = WSASocketW(AF_INET.0 as i32, SOCK_STREAM.0, IPPROTO_TCP.0, None, 0, 0) else { return false };
        let address = SOCKADDR_IN { sin_family: AF_INET, sin_port: port.to_be(), ..Default::default() };
        let failed = bind(s, (&raw const address).cast(), size_of::<SOCKADDR_IN>() as i32) != 0;
        let taken = failed && matches!(WSAGetLastError(), WSAEADDRINUSE | WSAEACCES);
        closesocket(s);
        taken
    };
    ports.iter().copied().filter(|&p| taken(p)).collect()
}

/// Is WSL set to mirrored networking? Windows then drops the traffic of hotspot devices to every
/// port that a container publishes, also when it is meant for a website.
pub fn wsl_mirrored() -> bool {
    std::env::var_os("USERPROFILE")
        .and_then(|home| std::fs::read_to_string(std::path::Path::new(&home).join(".wslconfig")).ok())
        .is_some_and(|text| is_mirrored(&text))
}

fn is_mirrored(wslconfig: &str) -> bool {
    wslconfig.lines().filter_map(|l| l.split_once('=')).any(|(key, value)| {
        key.trim().eq_ignore_ascii_case("networkingMode") && value.trim().eq_ignore_ascii_case("mirrored")
    })
}

/// Errors the Bluetooth driver logged in the last `secs` seconds.
/// Wi-Fi and Bluetooth usually share one chip, so a hotspot can take Bluetooth down.
pub fn bluetooth_failures(secs: u64) -> usize {
    let query = format!(
        "*[System[Provider[@Name='BTHUSB'] and (EventID=7 or EventID=17) and \
         TimeCreated[timediff(@SystemTime) <= {}]]]",
        secs * 1000
    );
    std::process::Command::new("wevtutil")
        .args(["qe", "System", &format!("/q:{query}"), "/f:xml", "/c:50"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).matches("<Event ").count())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wsl_config() {
        assert!(is_mirrored("[wsl2]\nmemory=8GB\nnetworkingMode = Mirrored\n"));
        assert!(!is_mirrored("[wsl2]\nnetworkingMode=nat\n#networkingMode=mirrored\n"));
    }

    #[test]
    fn used_ports_are_found() {
        let l = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let port = l.local_addr().unwrap().port();
        assert_eq!(ports_in_use(&[port]), [port]);
        drop(l);
        assert!(ports_in_use(&[port]).is_empty());
    }

    #[test]
    fn overlap_detection() {
        let hotspot = (Ipv4Addr::new(192, 168, 137, 1), 24);
        assert!(overlaps((Ipv4Addr::new(192, 168, 0, 10), 16), hotspot));
        assert!(overlaps((Ipv4Addr::new(10, 0, 0, 1), 0), hotspot));
        assert!(!overlaps((Ipv4Addr::new(192, 168, 1, 10), 24), hotspot));
        assert!(!overlaps((Ipv4Addr::new(100, 64, 0, 1), 32), hotspot));
    }
}
