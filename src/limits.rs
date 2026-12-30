//! Who asks too much. Addresses are never kept: only a keyed hash, with a key made at random every day and never written anywhere.

use crate::crypto::random;
use crate::util::lock;
use ring::hmac;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;

type Key = [u8; 12];
/// Above this many keys in a minute somebody is making them up: the new ones share one place
const KEYS_MAX: usize = 400_000;

struct Day {
    day: u64,
    salt: hmac::Key,
    used: HashMap<Key, u64>,
}

pub struct Limits {
    minute: Mutex<(u64, HashMap<Key, u32>)>,
    day: Mutex<Day>,
}

fn new_salt() -> hmac::Key {
    // if the system has no random numbers TLS does not work either
    hmac::Key::new(hmac::HMAC_SHA256, &random::<32>().unwrap_or_default())
}

/// One person has a whole /64 of IPv6, so that is what counts
fn network(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => {
            let mut o = v6.octets();
            o[8..].fill(0);
            o
        }
    }
}

impl Limits {
    pub fn new() -> Limits {
        Limits {
            minute: Default::default(),
            day: Mutex::new(Day {
                day: 0,
                salt: new_salt(),
                used: HashMap::new(),
            }),
        }
    }

    fn key(d: &Day, kind: &str, id: &[u8]) -> Key {
        let mut c = hmac::Context::with_key(&d.salt);
        c.update(kind.as_bytes());
        c.update(&[0]);
        c.update(id);
        let mut k = [0u8; 12];
        k.copy_from_slice(&c.sign().as_ref()[..12]);
        k
    }

    fn today(&self, now: u64) -> std::sync::MutexGuard<'_, Day> {
        let mut d = lock(&self.day);
        if d.day != now / 86_400 {
            *d = Day {
                day: now / 86_400,
                salt: new_salt(),
                used: HashMap::new(),
            };
        }
        d
    }

    pub fn ip_id(ip: IpAddr) -> [u8; 16] {
        network(ip)
    }

    /// One more in this minute; true while it stays within the limit
    pub fn hit(&self, kind: &str, id: &[u8], now: u64, limit: u64) -> bool {
        let mut key = Self::key(&self.today(now), kind, id);
        let mut m = lock(&self.minute);
        if m.0 != now / 60 {
            m.0 = now / 60;
            m.1.clear();
            m.1.shrink_to(10_000);
        }
        if m.1.len() >= KEYS_MAX && !m.1.contains_key(&key) {
            key = [0; 12];
        }
        let n = m.1.entry(key).or_insert(0);
        *n = n.saturating_add(1);
        u64::from(*n) <= limit
    }

    /// Adds to what was used today and tells the sum
    pub fn use_today(&self, kind: &str, id: &[u8], now: u64, amount: u64) -> u64 {
        let mut d = self.today(now);
        let mut key = Self::key(&d, kind, id);
        if amount > 0 && d.used.len() >= KEYS_MAX && !d.used.contains_key(&key) {
            key = [0; 12];
        }
        if amount == 0 {
            return d.used.get(&key).copied().unwrap_or(0);
        }
        let n = d.used.entry(key).or_insert(0);
        *n = n.saturating_add(amount);
        *n
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_count_by_minute_and_by_day() {
        let l = Limits::new();
        assert!(l.hit("a", b"x", 600, 2) && l.hit("a", b"x", 601, 2) && !l.hit("a", b"x", 602, 2));
        assert!(l.hit("b", b"x", 602, 2) && l.hit("a", b"y", 602, 2) && l.hit("a", b"x", 660, 2));
        assert_eq!(l.use_today("t", b"x", 700, 5), 5);
        assert_eq!(l.use_today("t", b"x", 800, 5), 10);
        assert_eq!(l.use_today("t", b"x", 800, 0), 10);
        assert_eq!(l.use_today("t", b"x", 86_400, 0), 0);
    }

    #[test]
    fn a_network_of_ipv6_is_one() {
        let id = |s: &str| Limits::ip_id(s.parse().unwrap());
        assert_eq!(id("2001:db8::1"), id("2001:db8::2"));
        assert_ne!(id("2001:db8:0:1::1"), id("2001:db8::1"));
        assert_ne!(id("1.2.3.4"), id("1.2.3.5"));
    }
}
