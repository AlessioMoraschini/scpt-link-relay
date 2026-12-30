//! Signatures of the apps, and the keys that make the disk of the server useless to who steals it.

use crate::util::unhex;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ring::{aead, digest, hmac, rand::SecureRandom, signature};
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

pub type Handle = [u8; 16];
pub type Tag = [u8; 16];

/// SubjectPublicKeyInfo header of an uncompressed P-256 key; the point (65 bytes) follows
const SPKI_P256: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

pub fn random<const N: usize>() -> Result<[u8; N], String> {
    let mut out = [0u8; N];
    ring::rand::SystemRandom::new()
        .fill(&mut out)
        .map_err(|_| "no random numbers from the system".to_string())?;
    Ok(out)
}

pub fn sha256_hex(data: &[u8]) -> String {
    crate::util::hex(digest::digest(&digest::SHA256, data).as_ref())
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest::digest(&digest::SHA256, data).as_ref());
    out
}

pub fn same(a: &[u8], b: &[u8]) -> bool {
    // hashes first: the time says nothing of the length or of the first different byte
    sha256(a)
        .iter()
        .zip(sha256(b).iter())
        .fold(0u8, |x, (p, q)| x | (p ^ q))
        == 0
}

/// The key of a person, as the app sends it
#[derive(Clone)]
pub struct PublicKey([u8; 91]);

impl PublicKey {
    pub fn parse(base64: &str) -> Option<PublicKey> {
        if base64.len() > 160 {
            return None;
        }
        let der: [u8; 91] = B64.decode(base64).ok()?.try_into().ok()?;
        (der[..26] == SPKI_P256 && der[26] == 4).then_some(PublicKey(der))
    }

    /// First 128 bits of the SHA-256: nobody can use a handle without its key
    pub fn handle(&self) -> Handle {
        let mut h = [0u8; 16];
        h.copy_from_slice(&sha256(&self.0)[..16]);
        h
    }

    pub fn verify(&self, message: &str, signature_base64: &str) -> bool {
        if signature_base64.len() > 200 {
            return false;
        }
        let Ok(sig) = B64.decode(signature_base64) else {
            return false;
        };
        signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, &self.0[26..])
            .verify(message.as_bytes(), &sig)
            .is_ok()
    }
}

/// Names and keys on the disk are made from the secret of the server and from something that is NOT on the disk: the handle of a
/// person, or the drop of a letter, which only come with the calls. Who has the database, or old blocks of it, reads nothing.
pub struct Vault {
    pepper: Zeroizing<[u8; 32]>,
}

impl Vault {
    pub fn new(pepper: [u8; 32]) -> Vault {
        Vault {
            pepper: Zeroizing::new(pepper),
        }
    }

    /// Reads the secret of this server, or makes it the first time
    pub fn open(file: &Path) -> Result<Vault, String> {
        match std::fs::read_to_string(file) {
            Ok(mut text) => {
                let key = unhex::<32>(text.trim());
                text.zeroize();
                key.map(Vault::new).ok_or_else(|| {
                    format!("{} is damaged: restore it from the backup", file.display())
                })
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let key = random::<32>()?;
                write_private(file, crate::util::hex(&key).as_bytes())
                    .map_err(|e| format!("cannot write {}: {e}", file.display()))?;
                Ok(Vault::new(key))
            }
            Err(e) => Err(format!("cannot read {}: {e}", file.display())),
        }
    }

    fn mac(&self, label: &str, data: &[u8]) -> [u8; 32] {
        let mut c = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, &self.pepper[..]));
        c.update(&[label.len() as u8]);
        c.update(label.as_bytes());
        c.update(data);
        let mut out = [0u8; 32];
        out.copy_from_slice(c.sign().as_ref());
        out
    }

    /// Name on the disk of something: the same thing gives the same name, the name does not give the thing
    pub fn tag(&self, kind: &str, id: &[u8]) -> Tag {
        let mut t = [0u8; 16];
        t.copy_from_slice(&self.mac(kind, id)[..16]);
        t
    }

    fn key(&self, kind: &str, id: &[u8]) -> Result<aead::LessSafeKey, String> {
        let label = format!("key:{kind}");
        let raw = Zeroizing::new(self.mac(&label, id));
        aead::UnboundKey::new(&aead::AES_256_GCM, &raw[..])
            .map(aead::LessSafeKey::new)
            .map_err(|_| "bad key".to_string())
    }

    /// nonce (12 bytes) + ciphertext + tag
    pub fn seal(&self, kind: &str, id: &[u8], plain: &[u8]) -> Result<Vec<u8>, String> {
        let nonce = random::<12>()?;
        let mut out = Vec::with_capacity(12 + plain.len() + 16);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(plain);
        let tag = self
            .key(kind, id)?
            .seal_in_place_separate_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::empty(),
                &mut out[12..],
            )
            .map_err(|_| "cannot seal".to_string())?;
        out.extend_from_slice(tag.as_ref());
        Ok(out)
    }

    pub fn open_sealed(&self, kind: &str, id: &[u8], sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let nonce: [u8; 12] = sealed.get(..12)?.try_into().ok()?;
        let mut data = Zeroizing::new(sealed.get(12..)?.to_vec());
        let n = self
            .key(kind, id)
            .ok()?
            .open_in_place(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::empty(),
                &mut data[..],
            )
            .ok()?
            .len();
        data.truncate(n);
        Some(data)
    }
}

/// Writes a file that only this user can read, in one step: either the old one or the new one, never half
pub fn write_private(file: &Path, content: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let tmp = file.with_extension("new");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut f = options.open(&tmp)?;
    f.write_all(content)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, file)?;
    #[cfg(unix)]
    if let Some(dir) = file.parent() {
        std::fs::File::open(dir)?.sync_all()?; // else a power cut may forget the new name
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_things_open_only_with_the_same_id() {
        let v = Vault::new([7; 32]);
        let s = v.seal("letter", b"drop", b"hello").unwrap();
        assert_eq!(&v.open_sealed("letter", b"drop", &s).unwrap()[..], b"hello");
        assert!(v.open_sealed("letter", b"drip", &s).is_none());
        assert!(v.open_sealed("user", b"drop", &s).is_none());
        assert!(Vault::new([8; 32])
            .open_sealed("letter", b"drop", &s)
            .is_none());
        assert!(v.open_sealed("letter", b"drop", &s[..10]).is_none());
        assert_ne!(v.tag("a", b"x"), v.tag("b", b"x"));
    }
}
