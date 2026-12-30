//! Small files that only this Windows user can read: the hotspot's fixed name and password,
//! and the private key of the certificate.

use std::path::PathBuf;

use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::Security::Cryptography::*;

use crate::hotspot::Res;

pub struct Store(PathBuf);

impl Store {
    pub fn new() -> Res<Self> {
        let base = std::env::var_os("LOCALAPPDATA").ok_or("Windows did not say where to keep settings")?;
        Ok(Self(PathBuf::from(base).join("hotspot-probe")))
    }

    #[cfg(test)]
    pub fn at(folder: PathBuf) -> Self {
        Self(folder)
    }

    pub fn save(&self, name: &str, value: &impl serde::Serialize) -> Res<()> {
        std::fs::create_dir_all(&self.0)?;
        let sealed = protect(&serde_json::to_vec(value)?, true)?;
        // Never leaves half a file behind.
        let (temporary, file) = (self.0.join(format!("{name}.new")), self.0.join(name));
        std::fs::write(&temporary, sealed)?;
        Ok(std::fs::rename(temporary, file)?)
    }

    /// `None` if it was never saved, or belongs to another Windows user.
    pub fn load<T: serde::de::DeserializeOwned>(&self, name: &str) -> Option<T> {
        let sealed = std::fs::read(self.0.join(name)).ok()?;
        serde_json::from_slice(&protect(&sealed, false).ok()?).ok()
    }

    /// Returns whether there was anything to remove.
    pub fn remove(&self, name: &str) -> Res<bool> {
        match std::fs::remove_file(self.0.join(name)) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }
}

/// Windows encrypts it with a key that belongs to the signed-in user.
fn protect(data: &[u8], seal: bool) -> Res<Vec<u8>> {
    let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr().cast_mut() };
    let mut out = CRYPT_INTEGER_BLOB::default();
    unsafe {
        if seal {
            CryptProtectData(&input, None, None, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out)?;
        } else {
            CryptUnprotectData(&input, None, None, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out)?;
        }
        let result = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        LocalFree(Some(HLOCAL(out.pbData.cast())));
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_secrets() {
        let folder = std::env::temp_dir().join(format!("hotspot-probe-store-{}", std::process::id()));
        let s = Store::at(folder.clone());
        assert_eq!(s.load::<String>("x"), None);
        s.save("x", &"a secret").unwrap();
        s.save("x", &"another secret").unwrap();
        let raw = std::fs::read(folder.join("x")).unwrap();
        assert!(!raw.windows(6).any(|w| w == b"secret"));
        assert_eq!(s.load::<String>("x").as_deref(), Some("another secret"));
        std::fs::write(folder.join("x"), b"damaged").unwrap();
        assert_eq!(s.load::<String>("x"), None);
        assert!(s.remove("x").unwrap() && !s.remove("x").unwrap());
        std::fs::remove_dir(folder).unwrap();
    }
}
