//! Who is here now: only in memory. Whom a person allows, their sealed address and when they were last here are told again by their
//! app at every update, so nothing of this is ever written.

use crate::crypto::{Handle, PublicKey};
use crate::store::UserRec;
use crate::util::lock;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};

/// Somebody is online when the last update is younger than this
pub const ONLINE: u64 = 150;
/// The sealed address is forgotten this long after the last update
const ADDRESS_TTL: u64 = 600;
/// And the rest after this
const REMEMBER: u64 = 7 * 86_400;
const SHARDS: usize = 64;

pub struct Here {
    pub rec: Arc<UserRec>,
    pub key: PublicKey,
    pub stamp: i64,
    pub seen: u64,
    pub allow: Vec<Handle>,
    pub sealed: Vec<(Handle, String)>,
    pub calling: Vec<Handle>,
}

impl Here {
    pub fn online(&self, now: u64) -> bool {
        self.seen + ONLINE >= now
    }
}

/// What one contact may know of another
pub struct Contact {
    pub handle: Handle,
    pub online: bool,
    pub seen: u64,
    pub sealed: Option<String>,
    pub called: Option<u64>,
}

pub struct Directory {
    shards: Vec<Mutex<HashMap<Handle, Here>>>,
    online: AtomicU64,
}

impl Default for Directory {
    fn default() -> Self {
        Self::new()
    }
}

impl Directory {
    pub fn new() -> Directory {
        Directory {
            shards: (0..SHARDS).map(|_| Mutex::default()).collect(),
            online: AtomicU64::new(0),
        }
    }

    fn shard(&self, h: &Handle) -> &Mutex<HashMap<Handle, Here>> {
        &self.shards[h[0] as usize % SHARDS]
    }

    pub fn online(&self) -> u64 {
        self.online.load(Relaxed)
    }

    pub fn with<R>(&self, h: &Handle, f: impl FnOnce(&Here) -> R) -> Option<R> {
        lock(self.shard(h)).get(h).map(f)
    }

    /// false when a newer update came meanwhile
    pub fn arrive(&self, h: Handle, here: Here) -> bool {
        let mut map = lock(self.shard(&h));
        if map.get(&h).is_some_and(|old| old.stamp >= here.stamp) {
            return false;
        }
        if map.insert(h, here).is_none() {
            self.online.fetch_add(1, Relaxed); // the sweep counts again
        }
        true
    }

    pub fn forget(&self, h: &Handle) {
        lock(self.shard(h)).remove(h);
    }

    fn view(p: &Here, handle: Handle, me: &Handle, now: u64) -> Contact {
        Contact {
            handle,
            online: p.online(now),
            seen: p.seen,
            sealed: p
                .sealed
                .iter()
                .find(|s| s.0 == *me && p.seen + ADDRESS_TTL >= now)
                .map(|s| s.1.clone()),
            called: (p.online(now) && p.calling.contains(me)).then(|| now.saturating_sub(p.seen)),
        }
    }

    /// What `me` may know of `h`: nothing unless `h` lists `me`
    pub fn contact(&self, me: &Handle, h: &Handle, now: u64) -> Option<Contact> {
        lock(self.shard(h))
            .get(h)
            .filter(|p| h == me || p.allow.contains(me))
            .map(|p| Self::view(p, *h, me, now))
    }

    pub fn sweep(&self, now: u64) {
        let mut online = 0;
        for shard in &self.shards {
            let mut map = lock(shard);
            map.retain(|_, p| p.seen + REMEMBER >= now);
            for p in map.values_mut() {
                if p.online(now) {
                    online += 1;
                } else if p.seen + ADDRESS_TTL < now && !p.sealed.is_empty() {
                    p.sealed = Vec::new();
                }
            }
        }
        self.online.store(online, Relaxed);
    }
}
