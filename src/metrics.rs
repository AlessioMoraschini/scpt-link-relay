//! Counters in memory, with no identifiers. Every minute what was counted is added to the hour in the database, for the charts.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

macro_rules! counters {
    ($($name:ident),*) => {
        #[derive(Default)]
        pub struct Counters { $(pub $name: AtomicU64),* }
        impl Counters {
            pub fn list(&self) -> Vec<(&'static str, u64)> { vec![$((stringify!($name), self.$name.load(Relaxed))),*] }
        }
    };
}

counters!(
    requests,
    messages,
    message_bytes,
    letters_in,
    letters_out,
    invites,
    new_users,
    denied,
    limited,
    busy,
    slowed,
    errors,
    connections,
    bytes_in,
    bytes_out
);

pub struct Metrics {
    pub total: Counters,
    pub open: AtomicU64,
    pub month_out: AtomicU64,
    flushed: std::sync::Mutex<Vec<(&'static str, u64)>>,
    rate: std::sync::Mutex<(std::time::Instant, u64, u64, f64, f64)>,
}

pub fn add(c: &AtomicU64, n: u64) {
    c.fetch_add(n, Relaxed);
}

pub fn get(c: &AtomicU64) -> u64 {
    c.load(Relaxed)
}

impl Metrics {
    pub fn new(month_out: u64) -> Metrics {
        Metrics {
            total: Counters::default(),
            open: AtomicU64::new(0),
            month_out: AtomicU64::new(month_out),
            flushed: Default::default(),
            rate: std::sync::Mutex::new((std::time::Instant::now(), 0, 0, 0.0, 0.0)),
        }
    }

    /// What was counted since the last time this was called
    pub fn fresh(&self) -> Vec<(&'static str, u64)> {
        let now = self.total.list();
        let mut before = crate::util::lock(&self.flushed);
        let out = now
            .iter()
            .enumerate()
            .map(|(i, (k, v))| (*k, v - before.get(i).map_or(0, |b| b.1)))
            .filter(|(_, v)| *v > 0)
            .collect();
        *before = now;
        out
    }

    /// Called every few seconds: requests and messages in a second
    pub fn tick(&self) {
        let (req, msg) = (get(&self.total.requests), get(&self.total.messages));
        let mut r = crate::util::lock(&self.rate);
        let secs = r.0.elapsed().as_secs_f64().max(0.001);
        *r = (
            std::time::Instant::now(),
            req,
            msg,
            (req - r.1) as f64 / secs,
            (msg - r.2) as f64 / secs,
        );
    }

    pub fn per_second(&self) -> (f64, f64) {
        let r = crate::util::lock(&self.rate);
        (r.3, r.4)
    }
}

/// What the machine says of itself; zero where it does not tell (only Linux does)
#[derive(serde::Serialize, Default)]
pub struct Machine {
    pub rss: u64,
    pub ram: u64,
    pub ram_free: u64,
    pub load: f64,
    pub cpus: u64,
    pub disk: u64,
    pub disk_free: u64,
}

pub fn machine(data: &std::path::Path) -> Machine {
    let mut m = Machine {
        cpus: std::thread::available_parallelism().map_or(1, |n| n.get() as u64),
        ..Default::default()
    };
    let kb = |text: &str, key: &str| -> u64 {
        text.lines()
            .find(|l| l.starts_with(key))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|n| n.parse::<u64>().ok())
            .unwrap_or(0)
            * 1024
    };
    if let Ok(t) = std::fs::read_to_string("/proc/self/status") {
        m.rss = kb(&t, "VmRSS:");
    }
    if let Ok(t) = std::fs::read_to_string("/proc/meminfo") {
        m.ram = kb(&t, "MemTotal:");
        m.ram_free = kb(&t, "MemAvailable:");
    }
    if let Ok(t) = std::fs::read_to_string("/proc/loadavg") {
        m.load = t
            .split_whitespace()
            .next()
            .and_then(|n| n.parse().ok())
            .unwrap_or(0.0);
    }
    disk(data, &mut m);
    m
}

#[cfg(target_os = "linux")]
fn disk(data: &std::path::Path, m: &mut Machine) {
    use std::os::unix::ffi::OsStrExt;
    let Ok(path) = std::ffi::CString::new(data.as_os_str().as_bytes()) else {
        return;
    };
    // SAFETY: the path ends with a zero and the structure is ours; statvfs only writes in it
    unsafe {
        let mut s: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(path.as_ptr(), &mut s) == 0 {
            m.disk = s.f_blocks as u64 * s.f_frsize as u64;
            m.disk_free = s.f_bavail as u64 * s.f_frsize as u64;
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn disk(_: &std::path::Path, _: &mut Machine) {}
