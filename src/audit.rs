//! Addresses and times of the connections, for the operator only and off by default. The server closes them with a public key and
//! cannot open them again: that takes the password of the operator, which never comes here. In memory only, linked to nothing else.
//!
//! Each minute has its own key: P-256 ECDH with a one-time key, HKDF-SHA256, AES-256-GCM. When the minute ends the key is dropped.

use crate::settings::Settings;
use crate::util::lock;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ring::{aead, agreement, hkdf};
use serde::Serialize;
use std::collections::{HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;
use zeroize::Zeroize;

/// address (16) + seconds (4) + tag (16)
const ENTRY: usize = 36;
const ENTRIES_MAX: usize = 200_000;
pub const INFO: &[u8] = b"scpt-relay-addresses-1";

struct Minute {
    minute: u64,
    once: Vec<u8>,
    data: Vec<u8>,
}

impl Drop for Minute {
    fn drop(&mut self) {
        self.data.zeroize();
        self.once.zeroize();
    }
}

#[derive(Default)]
struct State {
    keep: u64,
    to: Option<Vec<u8>>,
    list: VecDeque<Minute>,
    entries: usize,
    /// Of the current minute: its key and who is already in it
    open: Option<(aead::LessSafeKey, HashSet<IpAddr>)>,
}

#[derive(Default)]
pub struct Audit(Mutex<State>);

#[derive(Serialize)]
pub struct Sealed {
    minute: u64,
    once: String,
    data: String,
}

pub fn parse_key(base64: &str) -> Option<Vec<u8>> {
    B64.decode(base64)
        .ok()
        .filter(|k| k.len() == 65 && k[0] == 4)
}

/// A key for one minute, and the public half that lets the operator make it again
fn new_key(to: &[u8]) -> Option<(aead::LessSafeKey, Vec<u8>)> {
    let rng = ring::rand::SystemRandom::new();
    let mine = agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &rng).ok()?;
    let once = mine.compute_public_key().ok()?.as_ref().to_vec();
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &once);
    let key = agreement::agree_ephemeral(
        mine,
        &agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, to),
        |shared| {
            salt.extract(shared)
                .expand(&[INFO], &aead::AES_256_GCM)
                .map(aead::UnboundKey::from)
        },
    );
    Some((aead::LessSafeKey::new(key.ok()?.ok()?), once))
}

impl State {
    fn purge(&mut self, before: u64) {
        while self
            .list
            .front()
            .is_some_and(|m| (m.minute + 1) * 60 <= before)
        {
            if let Some(m) = self.list.pop_front() {
                self.entries -= m.data.len() / ENTRY;
            }
        }
        if self.list.is_empty() {
            self.open = None;
            self.list = VecDeque::new();
        }
    }
}

impl Audit {
    pub fn new() -> Audit {
        Audit::default()
    }

    /// Takes the settings; a shorter time counts at once, zero empties the list
    pub fn configure(&self, s: &Settings, now: u64) {
        let mut a = lock(&self.0);
        let to = parse_key(&s.audit_key);
        if a.to != to {
            a.purge(u64::MAX); // closed for another password: nobody could read them
            a.to = to;
        }
        a.keep = if a.to.is_some() { s.retention } else { 0 };
        let before = if a.keep == 0 {
            u64::MAX
        } else {
            now.saturating_sub(a.keep)
        };
        a.purge(before);
    }

    /// Somebody connected. Once a minute for each address is enough.
    pub fn record(&self, ip: IpAddr, now: u64) {
        let mut guard = lock(&self.0);
        let a = &mut *guard;
        if a.keep == 0 {
            return;
        }
        let Some(to) = &a.to else { return };
        let minute = now / 60;
        if a.open.is_none() || a.list.back().is_none_or(|m| m.minute != minute) {
            let Some((key, once)) = new_key(to) else {
                return;
            };
            a.open = Some((key, HashSet::new()));
            a.list.push_back(Minute {
                minute,
                once,
                data: Vec::new(),
            });
        }
        let (Some((key, seen)), Some(m)) = (&mut a.open, a.list.back_mut()) else {
            return;
        };
        if !seen.insert(ip) {
            return;
        }
        let v6 = match ip {
            IpAddr::V4(v4) => v4.to_ipv6_mapped(),
            IpAddr::V6(v6) => v6,
        };
        let mut entry = [0u8; ENTRY];
        entry[..16].copy_from_slice(&v6.octets());
        entry[16..20].copy_from_slice(&(now as u32).to_be_bytes());
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&((m.data.len() / ENTRY) as u64).to_be_bytes());
        let Ok(tag) = key.seal_in_place_separate_tag(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::empty(),
            &mut entry[..20],
        ) else {
            return;
        };
        entry[20..].copy_from_slice(tag.as_ref());
        if m.data.len() == m.data.capacity() {
            // grown by hand: a Vec that moves by itself leaves the old copy in memory
            let mut bigger = Vec::with_capacity((m.data.len() * 2).max(ENTRY * 8));
            bigger.extend_from_slice(&m.data);
            m.data.zeroize();
            m.data = bigger;
        }
        m.data.extend_from_slice(&entry);
        a.entries += 1;
        while a.entries > ENTRIES_MAX && a.list.len() > 1 {
            if let Some(old) = a.list.pop_front() {
                a.entries -= old.data.len() / ENTRY;
            }
        }
    }

    pub fn sweep(&self, now: u64) {
        let mut a = lock(&self.0);
        if a.list.back().is_some_and(|m| m.minute != now / 60) {
            a.open = None;
        }
        let before = now.saturating_sub(a.keep);
        a.purge(before);
    }

    pub fn purge_now(&self) {
        lock(&self.0).purge(u64::MAX);
    }

    pub fn entries(&self) -> usize {
        lock(&self.0).entries
    }

    pub fn sealed(&self) -> Vec<Sealed> {
        lock(&self.0)
            .list
            .iter()
            .map(|m| Sealed {
                minute: m.minute,
                once: B64.encode(&m.once),
                data: B64.encode(&m.data),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(keep: u64) -> (Audit, Settings) {
        let rng = ring::rand::SystemRandom::new();
        let k = agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &rng).unwrap();
        let s = Settings {
            audit_key: B64.encode(k.compute_public_key().unwrap()),
            retention: keep,
            ..Default::default()
        };
        assert_eq!(s.problem(), None);
        let a = Audit::new();
        a.configure(&s, 6_000);
        (a, s)
    }
    fn ip(n: u8) -> IpAddr {
        IpAddr::from([203, 0, 113, n])
    }

    #[test]
    fn off_means_that_nothing_is_kept() {
        let a = Audit::new();
        a.configure(&Settings::default(), 0);
        a.record(ip(1), 100);
        assert_eq!(a.entries(), 0);
        assert!(Settings {
            retention: 60,
            ..Default::default()
        }
        .problem()
        .is_some());
    }

    #[test]
    fn the_window_empties_the_list_and_a_shorter_one_counts_at_once() {
        let (a, mut s) = with(600);
        a.record(ip(1), 6_000);
        a.record(ip(1), 6_010);
        a.record(ip(2), 6_020);
        a.record(ip(1), 6_300);
        assert_eq!(a.entries(), 3);
        a.sweep(6_640);
        assert_eq!(a.entries(), 3);
        a.sweep(6_661);
        assert_eq!(a.entries(), 1);
        s.retention = 60;
        a.configure(&s, 6_661);
        assert_eq!(a.entries(), 0);
        a.record(ip(3), 6_661);
        assert_eq!(a.entries(), 1);
        s.retention = 0;
        a.configure(&s, 6_661);
        assert_eq!(a.entries(), 0);
        a.record(ip(3), 6_662);
        assert_eq!(a.entries(), 0);
    }

    #[test]
    fn purge_now_and_another_password_leave_nothing() {
        let (a, _) = with(600);
        a.record(ip(1), 6_000);
        a.purge_now();
        assert_eq!((a.entries(), a.sealed().len()), (0, 0));
        a.record(ip(1), 6_001);
        assert_eq!(a.entries(), 1);
        a.configure(&with(600).1, 6_001);
        assert_eq!(a.entries(), 0);
    }

    #[test]
    fn what_is_kept_does_not_show_the_address() {
        let (a, _) = with(600);
        a.record(ip(7), 6_000);
        let g = lock(&a.0);
        assert!(!g.list[0].data.windows(4).any(|w| w == [203, 0, 113, 7]));
    }
}
