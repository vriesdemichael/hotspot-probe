//! Reads the start of a QUIC connection. Its first packets are encrypted with keys that anyone
//! can derive from the packet itself (RFC 9001, section 5.2), so the site's name is readable.

use windows::Win32::Foundation::NTSTATUS;
use windows::Win32::Security::Cryptography::*;

use crate::names::{Chunks, Reader};

struct Version {
    salt: [u8; 20],
    labels: [&'static str; 3],
    initial: u8,
}

fn version(v: u32) -> Option<Version> {
    match v {
        1 => Some(Version {
            salt: *b"\x38\x76\x2c\xf7\xf5\x59\x34\xb3\x4d\x17\x9a\xe6\xa4\xc8\x0c\xad\xcc\xbb\x7f\x0a",
            labels: ["quic key", "quic iv", "quic hp"],
            initial: 0,
        }),
        // QUIC version 2, RFC 9369.
        0x6b33_43cf => Some(Version {
            salt: *b"\x0d\xed\xe3\xde\xf7\x00\xa6\xdb\x81\x93\x81\xbe\x6e\x26\x9d\xcb\xf9\xbd\x2e\xd9",
            labels: ["quicv2 key", "quicv2 iv", "quicv2 hp"],
            initial: 1,
        }),
        _ => None,
    }
}

struct Key(BCRYPT_KEY_HANDLE);

impl Key {
    fn new(algorithm: BCRYPT_ALG_HANDLE, secret: &[u8]) -> Option<Self> {
        let mut h = BCRYPT_KEY_HANDLE::default();
        unsafe { BCryptGenerateSymmetricKey(algorithm, &mut h, None, secret, 0) }.is_ok().then_some(Self(h))
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        unsafe {
            let _ = BCryptDestroyKey(self.0);
        }
    }
}

// Only ever used by one thread at a time.
unsafe impl Send for Key {}

struct Keys {
    packet: Key,
    header: Key,
    iv: [u8; 12],
}

fn hmac(key: &[u8], data: &[u8]) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    unsafe { BCryptHash(BCRYPT_HMAC_SHA256_ALG_HANDLE, Some(key), data, &mut out) }.is_ok().then_some(out)
}

/// HKDF-Expand-Label for at most 32 bytes.
fn expand<const N: usize>(secret: &[u8], label: &str) -> Option<[u8; N]> {
    let mut info = vec![0, N as u8, 6 + label.len() as u8];
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label.as_bytes());
    info.extend_from_slice(&[0, 1]);
    hmac(secret, &info)?[..N].try_into().ok()
}

fn secrets(v: &Version, connection: &[u8]) -> Option<([u8; 16], [u8; 12], [u8; 16])> {
    let client: [u8; 32] = expand(&hmac(&v.salt, connection)?, "client in")?;
    Some((expand(&client, v.labels[0])?, expand(&client, v.labels[1])?, expand(&client, v.labels[2])?))
}

impl Keys {
    fn new(v: &Version, connection: &[u8]) -> Option<Self> {
        let (key, iv, hp) = secrets(v, connection)?;
        Some(Self { packet: Key::new(BCRYPT_AES_GCM_ALG_HANDLE, &key)?, header: Key::new(BCRYPT_AES_ECB_ALG_HANDLE, &hp)?, iv })
    }

    fn mask(&self, sample: &[u8]) -> Option<[u8; 16]> {
        let (mut out, mut n) = ([0u8; 16], 0);
        unsafe { BCryptEncrypt(self.header.0, Some(sample), None, None, Some(&mut out), &mut n, BCRYPT_FLAGS(0)) }
            .is_ok()
            .then_some(out)
    }

    fn nonce(&self, number: u32) -> [u8; 12] {
        let mut nonce = self.iv;
        nonce[8..].iter_mut().zip(number.to_be_bytes()).for_each(|(a, b)| *a ^= b);
        nonce
    }

    fn open(&self, number: u32, header: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
        let (data, tag) = sealed.split_at_checked(sealed.len().checked_sub(16)?)?;
        let (mut out, mut n, mut tag) = (vec![0u8; data.len()], 0, tag.to_vec());
        self.gcm(number, header, &mut tag, |key, info| unsafe {
            BCryptDecrypt(key, Some(data), Some(info), None, Some(&mut out), &mut n, BCRYPT_FLAGS(0))
        })
        .then_some(out)
    }

    fn gcm(
        &self,
        number: u32,
        header: &[u8],
        tag: &mut [u8],
        run: impl FnOnce(BCRYPT_KEY_HANDLE, *const core::ffi::c_void) -> NTSTATUS,
    ) -> bool {
        let mut nonce = self.nonce(number);
        let info = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO {
            cbSize: size_of::<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>() as u32,
            dwInfoVersion: BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION,
            pbNonce: nonce.as_mut_ptr(),
            cbNonce: nonce.len() as u32,
            // Windows only reads this.
            pbAuthData: header.as_ptr().cast_mut(),
            cbAuthData: header.len() as u32,
            pbTag: tag.as_mut_ptr(),
            cbTag: tag.len() as u32,
            ..Default::default()
        };
        run(self.packet.0, (&raw const info).cast()).is_ok()
    }
}

/// The first packets of one connection.
pub struct Start {
    keys: Option<Keys>,
    pub hello: Chunks,
}

impl Start {
    /// `None` if this is not the first packet of a QUIC connection we can read.
    pub fn new(datagram: &[u8]) -> Option<Self> {
        let mut me = Self { keys: None, hello: Chunks::default() };
        me.add(datagram).then_some(me)
    }

    /// Returns whether anything in it could be read.
    pub fn add(&mut self, mut datagram: &[u8]) -> bool {
        let mut any = false;
        // One datagram can hold several packets.
        while let Some(used) = self.packet(datagram) {
            any = true;
            datagram = &datagram[used..];
        }
        any
    }

    /// Reads one packet and returns its length.
    fn packet(&mut self, p: &[u8]) -> Option<usize> {
        let mut r = Reader::new(p);
        let first = r.u8()?;
        let v = version(u32::from_be_bytes(r.take(4)?.try_into().ok()?))?;
        if first & 0xc0 != 0xc0 || first >> 4 & 3 != v.initial {
            return None;
        }
        let connection = r.take8()?;
        let _sender = r.take8()?;
        let token = r.varint()?;
        r.take(token)?;
        let len = r.varint()?;
        let at = r.at();
        let end = at.checked_add(len).filter(|&e| e <= p.len() && len >= 20)?;

        // The keys stay the same after the server picks its own connection ID, but not after
        // it asks the client to start over.
        if let Some(plain) = self.keys.as_ref().and_then(|k| unseal(k, p, at, end)) {
            self.frames(&plain);
            return Some(end);
        }
        let keys = Keys::new(&v, connection)?;
        let plain = unseal(&keys, p, at, end)?;
        self.keys = Some(keys);
        self.frames(&plain);
        Some(end)
    }

    fn frames(&mut self, plain: &[u8]) -> Option<()> {
        let mut r = Reader::new(plain);
        loop {
            match r.u8()? {
                // Padding and ping.
                0 | 1 => {}
                kind @ (2 | 3) => {
                    let (_largest, _delay, ranges, _first) = (r.varint()?, r.varint()?, r.varint()?, r.varint()?);
                    for _ in 0..ranges {
                        r.varint()?;
                        r.varint()?;
                    }
                    if kind == 3 {
                        r.varint()?;
                        r.varint()?;
                        r.varint()?;
                    }
                }
                6 => {
                    let (offset, len) = (r.varint()?, r.varint()?);
                    self.hello.add(offset, r.take(len)?);
                }
                _ => return None,
            }
        }
    }
}

/// `at` is where the packet number starts.
fn unseal(keys: &Keys, p: &[u8], at: usize, end: usize) -> Option<Vec<u8>> {
    let mask = keys.mask(p.get(at + 4..at + 20)?)?;
    let first = p[0] ^ mask[0] & 0x0f;
    let digits = (first & 3) as usize + 1;
    let mut header = p[..at + digits].to_vec();
    header[0] = first;
    header[at..].iter_mut().zip(&mask[1..]).for_each(|(b, m)| *b ^= m);
    let number = header[at..].iter().fold(0u32, |n, &b| n << 8 | b as u32);
    keys.open(number, &header, &p[at + digits..end])
}

/// Makes a client's first packet, for tests.
#[cfg(test)]
pub fn seal(connection: &[u8], number: u8, frames: &[u8]) -> Vec<u8> {
    let keys = Keys::new(&version(1).unwrap(), connection).unwrap();
    let len = 1 + frames.len() + 16;
    let mut p = vec![0xc0, 0, 0, 0, 1, connection.len() as u8];
    p.extend_from_slice(connection);
    p.extend_from_slice(&[0, 0, 0x40 | (len >> 8) as u8, len as u8]);
    let at = p.len();
    p.push(number);
    let (mut out, mut tag, mut n) = (vec![0u8; frames.len()], [0u8; 16], 0);
    assert!(keys.gcm(number as u32, &p, &mut tag, |key, info| unsafe {
        BCryptEncrypt(key, Some(frames), Some(info), None, Some(&mut out), &mut n, BCRYPT_FLAGS(0))
    }));
    p.extend(out);
    p.extend(tag);
    let mask = keys.mask(&p[at + 4..at + 20]).unwrap();
    p[0] ^= mask[0] & 0x0f;
    p[at] ^= mask[1];
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The example from RFC 9001, appendix A.
    #[test]
    fn keys_match_the_standard() {
        let id = *b"\x83\x94\xc8\xf0\x3e\x51\x57\x08";
        let (key, iv, hp) = secrets(&version(1).unwrap(), &id).unwrap();
        assert_eq!(hex(&key), "1f369613dd76d5467730efcbe3b1a22d");
        assert_eq!(hex(&iv), "fa044b2f42a3fd3b46fb255c");
        assert_eq!(hex(&hp), "9f50449e04a0e810283a1e9933adedd2");
        let sample = *b"\xd1\xb1\xc9\x8d\xd7\x68\x9f\xb8\xec\x11\xd2\x42\xb1\x23\xdc\x9b";
        let mask = Keys::new(&version(1).unwrap(), &id).unwrap().mask(&sample).unwrap();
        assert_eq!(hex(&mask[..5]), "437b9aec36");
    }
}
