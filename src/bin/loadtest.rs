//! Many devices at once, as the apps behave: each registers, keeps one connection open and asks for news; some of them chat, and
//! letters are left and then collected and counted.
//!
//! loadtest --to 127.0.0.1:8443 [--clients 10000] [--chats 500] [--letters 2000] [--seconds 40] [--every 5] [--ca cert.pem --name localhost]

use scpt_link_relay::client::{drop_of, Identity};
use scpt_link_relay::util::hex;
use scpt_link_relay::{crypto, util};
use serde_json::{json, Value};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio_rustls::rustls::{
    self, pki_types::pem::PemObject, pki_types::CertificateDer, pki_types::ServerName,
    ClientConfig, RootCertStore,
};
use tokio_rustls::TlsConnector;

trait Line: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Line for T {}

struct Target {
    to: String,
    tls: Option<(TlsConnector, ServerName<'static>)>,
}

struct Client {
    line: Box<dyn Line>,
    buf: Vec<u8>,
}

fn text(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

impl Client {
    async fn open(t: &Target) -> Result<Client, String> {
        let io = TcpStream::connect(&t.to).await.map_err(text)?;
        io.set_nodelay(true).map_err(text)?;
        let line: Box<dyn Line> = match &t.tls {
            None => Box::new(io),
            Some((c, name)) => Box::new(c.connect(name.clone(), io).await.map_err(text)?),
        };
        Ok(Client {
            line,
            buf: Vec::new(),
        })
    }

    async fn call(&mut self, method: &str, path: &str, body: &str) -> Result<(u16, Value), String> {
        let ask = format!("{method} /v1{path} HTTP/1.1\r\nHost: relay\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        self.line.write_all(ask.as_bytes()).await.map_err(text)?;
        self.line.flush().await.map_err(text)?;
        self.buf.clear();
        loop {
            if let Some(end) = self.buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&self.buf[..end]).to_ascii_lowercase();
                let size: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|n| n.trim().parse().ok())
                    .ok_or("no length")?;
                if self.buf.len() >= end + 4 + size {
                    let status = head
                        .split_whitespace()
                        .nth(1)
                        .and_then(|s| s.parse().ok())
                        .ok_or("no status")?;
                    return Ok((
                        status,
                        serde_json::from_slice(&self.buf[end + 4..end + 4 + size]).map_err(text)?,
                    ));
                }
            }
            if self.line.read_buf(&mut self.buf).await.map_err(text)? == 0 {
                return Err("closed".into());
            }
        }
    }
}

#[derive(Default)]
struct Seen {
    failed: AtomicU64,
    calls: AtomicU64,
    messages: AtomicU64,
    answers: Mutex<Vec<u32>>,
    delivery: Mutex<Vec<u32>>,
    why: Mutex<std::collections::BTreeMap<String, u64>>,
}

impl Seen {
    fn fail(&self, why: String) {
        self.failed.fetch_add(1, Relaxed);
        *util::lock(&self.why)
            .entry(why.chars().take(90).collect())
            .or_insert(0) += 1;
    }
    /// One call, measured; an answer that is not the expected one is a failure
    async fn call(&self, c: &mut Client, method: &str, path: &str, body: &str) -> Option<Value> {
        let t = Instant::now();
        match c.call(method, path, body).await {
            Ok((200 | 201, v)) => {
                self.calls.fetch_add(1, Relaxed);
                util::lock(&self.answers).push(t.elapsed().as_micros() as u32);
                Some(v)
            }
            Ok((s, v)) => {
                self.fail(format!("{path:.12} {s} {}", v["error"]));
                None
            }
            Err(e) => {
                self.fail(format!("{path:.12} {e}"));
                None
            }
        }
    }
}

fn show(name: &str, list: &Mutex<Vec<u32>>) {
    let mut l = std::mem::take(&mut *util::lock(list));
    l.sort_unstable();
    let at = |p: f64| {
        l.get(((l.len() as f64 * p) as usize).min(l.len().saturating_sub(1)))
            .map_or(0.0, |n| f64::from(*n) / 1000.0)
    };
    println!(
        "{name}: {} measured, p50 {:.1} ms, p95 {:.1} ms, p99 {:.1} ms, worst {:.1} ms",
        l.len(),
        at(0.5),
        at(0.95),
        at(0.99),
        at(1.0)
    );
}

struct Args {
    clients: usize,
    chats: usize,
    letters: usize,
    seconds: u64,
    every: u64,
}

async fn run(target: Arc<Target>, a: Args) -> Result<bool, String> {
    let seen = Arc::new(Seen::default());
    let few = Arc::new(Semaphore::new(200)); // handshakes at the same time
    let start = Instant::now();
    let mut coming = tokio::task::JoinSet::new();
    for _ in 0..a.clients {
        let (target, seen, few) = (target.clone(), seen.clone(), few.clone());
        coming.spawn(async move {
            let _one = few.acquire().await.ok()?;
            let me = Identity::new().ok()?;
            let mut c = match Client::open(&target).await {
                Ok(c) => c,
                Err(e) => {
                    seen.fail(format!("connect: {e}"));
                    return None;
                }
            };
            seen.call(
                &mut c,
                "POST",
                "/presence",
                &me.presence(ms(), "", &[], "", "").to_string(),
            )
            .await?;
            Some((me, c))
        });
    }
    let mut all = Vec::new();
    while let Some(r) = coming.join_next().await {
        all.extend(r.map_err(text)?);
    }
    println!(
        "connected and registered: {} of {} in {:.1} s",
        all.len(),
        a.clients,
        start.elapsed().as_secs_f64()
    );
    show("  first call", &seen.answers);

    let end = Instant::now() + Duration::from_secs(a.seconds);
    let started = (Instant::now(), seen.calls.load(Relaxed));
    let mut work = tokio::task::JoinSet::new();
    // letters: left by some, collected at the end by others
    let writers = 50.min(all.len());
    let per_writer = a.letters.checked_div(writers).unwrap_or(0);
    let mut boxes: Vec<([u8; 32], Vec<String>)> = Vec::new();
    for w in 0..writers {
        let Some((me, mut c)) = all.pop() else { break };
        let name = crypto::random::<32>()?;
        let mut sent = Vec::new();
        for n in 0..per_writer.min(40) {
            let blob = format!("{:08}{}", w * 1000 + n, "QUJD".repeat(500));
            if seen
                .call(
                    &mut c,
                    "POST",
                    "/mail/put",
                    &me.letter(ms(), &drop_of(&name), &blob).to_string(),
                )
                .await
                .is_some()
            {
                sent.push(blob);
            }
        }
        boxes.push((name, sent));
    }
    for _ in 0..a.chats.min(all.len() / 2) {
        let (Some((_, one)), Some((_, two))) = (all.pop(), all.pop()) else {
            break;
        };
        let token = hex(&crypto::random::<32>()?);
        for (side, mut c) in [(0, one), (1, two)] {
            let (seen, token) = (seen.clone(), token.clone());
            work.spawn(async move {
                let path = format!("/pipe/{token}/{side}");
                let (mut mine, mut read, mut last) = (0u32, 0u64, Instant::now());
                while Instant::now() < end {
                    // a text every two seconds: the time it leaves, and padding
                    if last.elapsed() > Duration::from_secs(2) || mine == 0 {
                        mine += 1;
                        last = Instant::now();
                        let data = format!("{:016}{}", ms(), "QUJD".repeat(250));
                        if seen
                            .call(
                                &mut c,
                                "POST",
                                &path,
                                &json!({ "seq": mine, "data": data }).to_string(),
                            )
                            .await
                            .is_none()
                        {
                            return;
                        }
                    }
                    let Some(v) = seen
                        .call(
                            &mut c,
                            "GET",
                            &format!("{path}?after={read}&soft=1&wait=0"),
                            "",
                        )
                        .await
                    else {
                        return;
                    };
                    for chunk in v["chunks"].as_array().into_iter().flatten() {
                        let n = chunk["seq"].as_u64().unwrap_or(0);
                        if n != read + 1 {
                            seen.fail("a piece of a chat is missing".into());
                        }
                        read = n;
                        let left: u64 = chunk["data"]
                            .as_str()
                            .and_then(|d| d.get(..16))
                            .and_then(|d| d.parse().ok())
                            .unwrap_or(0);
                        util::lock(&seen.delivery).push((ms().saturating_sub(left) * 1000) as u32);
                        seen.messages.fetch_add(1, Relaxed);
                    }
                    tokio::time::sleep(Duration::from_millis(v["next"].as_u64().unwrap_or(500)))
                        .await;
                }
            });
        }
    }
    let quiet = all.len() as u64;
    for (i, (_, mut c)) in all.into_iter().enumerate() {
        let (seen, every) = (seen.clone(), a.every * 1000);
        work.spawn(async move {
            let body = json!({ "pipes": "", "mail": (0..5).map(|n| hex(&crypto::sha256(&[n, i as u8]))).collect::<Vec<_>>().join(",") }).to_string();
            tokio::time::sleep(Duration::from_millis(i as u64 * every / quiet)).await;
            while Instant::now() < end {
                if seen.call(&mut c, "POST", "/news", &body).await.is_none() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(every)).await;
            }
        });
    }
    while work.join_next().await.is_some() {}
    let calls = seen.calls.load(Relaxed) - started.1;
    println!(
        "{quiet} quiet devices and {} chats for {} s: {:.0} calls a second",
        a.chats,
        a.seconds,
        calls as f64 / started.0.elapsed().as_secs_f64()
    );
    show("  answers", &seen.answers);
    println!("  messages delivered: {}", seen.messages.load(Relaxed));
    show(
        "  from a side to the other (polls every 500 ms)",
        &seen.delivery,
    );

    let (mut left, mut lost) = (0, 0);
    let mut c = Client::open(&target).await?;
    for (name, sent) in &boxes {
        let (mut after, mut got) = (0, Vec::new());
        loop {
            let v = seen
                .call(
                    &mut c,
                    "POST",
                    "/mail",
                    &json!({ "boxes": format!("{}:{after}", hex(name)) }).to_string(),
                )
                .await
                .ok_or("no letters")?;
            let items = v["items"].as_array().cloned().unwrap_or_default();
            if items.is_empty() {
                break;
            }
            for i in items {
                after = i["id"].as_i64().unwrap_or(after);
                got.push(i["blob"].as_str().unwrap_or("").to_string());
            }
        }
        left += sent.len();
        lost += usize::from(got != *sent) * sent.len().abs_diff(got.len()).max(1);
    }
    println!("letters accepted: {left}, lost or changed: {lost}");
    let failed = seen.failed.load(Relaxed);
    println!("failed calls: {failed} {:?}", util::lock(&seen.why));
    Ok(failed == 0 && lost == 0)
}

fn main() -> ExitCode {
    let mut opts = std::collections::HashMap::new();
    let mut it = std::env::args().skip(1);
    while let (Some(k), Some(v)) = (it.next(), it.next()) {
        opts.insert(k, v);
    }
    let num = |k: &str, d: u64| opts.get(k).and_then(|v| v.parse().ok()).unwrap_or(d);
    let args = Args {
        clients: num("--clients", 10_000) as usize,
        chats: num("--chats", 500) as usize,
        letters: num("--letters", 2_000) as usize,
        seconds: num("--seconds", 40),
        every: num("--every", 5).max(1),
    };
    let done = (|| {
        let tls = match opts.get("--ca") {
            None => None,
            Some(ca) => {
                let mut roots = RootCertStore::empty();
                roots
                    .add(CertificateDer::from_pem_file(ca).map_err(text)?)
                    .map_err(text)?;
                #[allow(deprecated)]
                let provider = rustls::crypto::ring::default_provider();
                let c = ClientConfig::builder_with_provider(Arc::new(provider))
                    .with_safe_default_protocol_versions()
                    .map_err(text)?
                    .with_root_certificates(roots)
                    .with_no_client_auth();
                let name =
                    ServerName::try_from(opts.get("--name").cloned().unwrap_or("localhost".into()))
                        .map_err(text)?;
                Some((TlsConnector::from(Arc::new(c)), name))
            }
        };
        let to = opts.get("--to").cloned().unwrap_or("127.0.0.1:8443".into());
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(text)?;
        rt.block_on(run(Arc::new(Target { to, tls }), args))
    })();
    match done {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            println!("{e}");
            ExitCode::FAILURE
        }
    }
}
