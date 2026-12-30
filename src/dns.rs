//! Answers name lookups for sites that are sent elsewhere. A service that no longer exists often
//! has no address anymore either, so without an answer a device would not even try.

use std::net::Ipv4Addr;

const IP_HEADER: usize = 20;
const UDP_HEADER: usize = 8;
/// Short, so that a device notices soon when the owner changes something.
const LIFETIME: u32 = 10;

pub struct Query<'a> {
    message: &'a [u8],
    /// Where the question ends.
    end: usize,
    pub name: String,
    kind: u16,
}

/// Reads an ordinary question.
pub fn query(message: &[u8]) -> Option<Query<'_>> {
    let u16_at = |i: usize| Some(u16::from_be_bytes([*message.get(i)?, *message.get(i + 1)?]));
    // A question, of the normal kind, and just one.
    if u16_at(2)? & 0xf800 != 0 || u16_at(4)? != 1 {
        return None;
    }
    let (mut at, mut name) = (12, String::new());
    loop {
        let n = *message.get(at)? as usize;
        at += 1;
        if n == 0 {
            break;
        }
        let label = message.get(at..at + n).filter(|l| n < 64 && l.iter().all(u8::is_ascii_graphic) && !l.contains(&b'.'))?;
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(std::str::from_utf8(label).ok()?);
        at += n;
    }
    let (kind, class) = (u16_at(at)?, u16_at(at + 2)?);
    (class == 1 && name.len() <= 253).then(|| Query { message, end: at + 4, name: name.to_ascii_lowercase(), kind })
}

/// Says that the name is at `ip`, and that nothing else is known about it.
pub fn answer(q: &Query, ip: Ipv4Addr) -> Vec<u8> {
    const ADDRESS: u16 = 1;
    let mut out = q.message[..q.end].to_vec();
    // An answer, from something that can look names up.
    out[2] = 0x80 | (out[2] & 1);
    out[3] = 0x80;
    out[6..12].fill(0);
    if q.kind == ADDRESS {
        out[7] = 1;
        // The name is the one at byte 12.
        out.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1]);
        out.extend_from_slice(&LIFETIME.to_be_bytes());
        out.extend_from_slice(&[0, 4]);
        out.extend_from_slice(&ip.octets());
    }
    out
}

/// The answer to a packet with a question, as a packet that goes back. The checksums stay zero.
pub fn reply(packet: &[u8], find: impl FnOnce(&str) -> Option<Ipv4Addr>) -> Option<Vec<u8>> {
    let (from, to, data) = crate::udp::parse(packet)?;
    if to.port() != 53 {
        return None;
    }
    let q = query(data)?;
    let answer = answer(&q, find(&q.name)?);
    let mut out = vec![0u8; IP_HEADER + UDP_HEADER];
    out.extend_from_slice(&answer);
    crate::udp::write_headers(&mut out, to, from, 0);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn question(name: &str, kind: u8) -> Vec<u8> {
        let mut q = vec![0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1];
        for label in name.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.extend_from_slice(&[0, 0, kind, 0, 1]);
        // Extra information, as Android sends.
        q.extend_from_slice(&[0, 0, 41, 4, 0, 0, 0, 0, 0, 0, 0]);
        q
    }

    #[test]
    fn answers() {
        let (phone, pc) = ("192.168.137.20:4000".parse().unwrap(), "192.168.137.1:53".parse().unwrap());
        let ip = Ipv4Addr::new(198, 18, 0, 1);
        let find = |n: &str| (n == "api.vendor.example").then_some(ip);
        let packet = crate::udp::test_packet(phone, pc, &question("API.vendor.example", 1));
        let back = reply(&packet, find).unwrap();
        let (from, to, data) = crate::udp::parse(&back).unwrap();
        assert_eq!((from, to), (pc, phone));
        assert_eq!((&data[..4], &data[4..8]), (&[0xab, 0xcd, 0x81, 0x80][..], &[0, 1, 0, 1][..]));
        assert_eq!(data[data.len() - 4..], ip.octets());
        // No IPv6 address, but also not "this name does not exist".
        let packet = crate::udp::test_packet(phone, pc, &question("api.vendor.example", 28));
        let back = reply(&packet, find).unwrap();
        assert_eq!(crate::udp::parse(&back).unwrap().2[3..8], [0x80, 0, 1, 0, 0]);
        let packet = crate::udp::test_packet(phone, pc, &question("other.example", 1));
        assert!(reply(&packet, find).is_none());
    }

    #[test]
    fn survives_nonsense() {
        let good = question("a.example", 1);
        for n in 0..good.len() {
            let _ = query(&good[..n]);
            let mut bad = good.clone();
            bad[n] ^= 0xff;
            if let Some(q) = query(&bad) {
                answer(&q, Ipv4Addr::LOCALHOST);
            }
        }
        assert!(query(&[0xff; 40]).is_none());
    }
}
