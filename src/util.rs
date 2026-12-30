//! Small things used everywhere.

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

/// Seconds since 1970
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A lock that goes on after a panic elsewhere: every critical section here leaves its data whole
pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 15) as usize] as char);
    }
    s
}

/// Exactly N bytes of lower case hex, as the protocol writes it
pub fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let t = text.as_bytes();
    if t.len() != N * 2 {
        return None;
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = digit(t[i * 2])? << 4 | digit(t[i * 2 + 1])?;
    }
    Some(out)
}

/// The characters of base64, with at most two `=` at the end
pub fn is_base64(s: &str) -> bool {
    let body = s
        .strip_suffix("==")
        .or_else(|| s.strip_suffix('='))
        .unwrap_or(s);
    !body.is_empty()
        && body
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
}

/// What people wrote, already encrypted by them: overwritten in memory as soon as nobody needs it
#[derive(Default)]
pub struct Secret(Vec<u8>);

impl Secret {
    pub fn new(bytes: Vec<u8>) -> Self {
        Secret(bytes)
    }
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
    /// The protocol carries base64 only, checked at the door
    pub fn text(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or("")
    }
}

impl AsRef<[u8]> for Secret {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Never shown, not even by mistake in a log
impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Secret({} bytes)", self.0.len())
    }
}

impl<'de> serde::Deserialize<'de> for Secret {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl serde::de::Visitor<'_> for V {
            type Value = Secret;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a string")
            }
            fn visit_str<E>(self, s: &str) -> Result<Secret, E> {
                Ok(Secret(s.as_bytes().to_vec()))
            }
            fn visit_string<E>(self, s: String) -> Result<Secret, E> {
                Ok(Secret(s.into_bytes()))
            }
        }
        d.deserialize_str(V)
    }
}

/// Memory of this machine; None where the system does not tell (not Linux)
pub fn machine_kb() -> Option<u64> {
    memory_kb(&std::fs::read_to_string("/proc/meminfo").ok()?)
}

fn memory_kb(meminfo: &str) -> Option<u64> {
    let line = meminfo.lines().find(|l| l.starts_with("MemTotal:"))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

/// Connections that fit in this memory, whatever the settings say: a small server says "no" to the next one instead of running out
/// of memory and dropping everybody. A connection with TLS takes about 24 KB, measured; the system keeps 300 MB, the chats what they are allowed
pub fn fit(memory_kb: u64, waiting_mb: u64) -> u64 {
    (memory_kb.saturating_sub((300 + waiting_mb) * 1024) / 32).max(1_000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_small_machine_takes_fewer_connections() {
        let kb = memory_kb("MemTotal:         979532 kB\nMemFree: 1 kB\n").unwrap();
        assert!((12_000..14_000).contains(&fit(kb, 256)));
        assert!(fit(12 << 20, 256) > 300_000);
        assert_eq!(fit(1024, 256), 1_000);
        assert_eq!(memory_kb("nothing"), None);
    }

    #[test]
    fn hex_goes_and_comes_back() {
        assert_eq!(unhex::<3>("00ffa1"), Some([0, 255, 0xa1]));
        assert_eq!(hex(&[0, 255, 0xa1]), "00ffa1");
        assert_eq!(unhex::<3>("00FFA1"), None);
        assert_eq!(unhex::<3>("00ff"), None);
    }

    #[test]
    fn base64_is_recognised() {
        assert!(is_base64("QUJD") && is_base64("QQ==") && is_base64("+/a="));
        assert!(!is_base64("") && !is_base64("==") && !is_base64("a\"b") && !is_base64("a==="));
    }

    #[test]
    fn a_secret_is_never_printed() {
        assert_eq!(
            format!("{:?}", Secret::new(b"hello".to_vec())),
            "Secret(5 bytes)"
        );
    }
}
