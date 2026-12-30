//! Sockets, TLS and HTTP. Nothing of what is asked or answered is ever written in a log.

use crate::api::{self, Call, Reply};
use crate::metrics::{add, get};
use crate::util::{lock, now, Secret};
use crate::{dash, Ctx};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Incoming};
use hyper::header::{HeaderValue, CACHE_CONTROL, CONNECTION, CONTENT_TYPE, RETRY_AFTER};
use hyper::{Method, Request, Response};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio_rustls::rustls::{
    self, pki_types::pem::PemObject, pki_types::CertificateDer, pki_types::PrivateKeyDer,
    ServerConfig,
};
use tokio_rustls::TlsAcceptor;

const BODY_MAX: usize = 163_840;
const BODY_TIME: Duration = Duration::from_secs(20);
const TLS_TIME: Duration = Duration::from_secs(15);
/// The apps are told a little less, so that they never write on a connection that is being closed
const IDLE: Duration = Duration::from_secs(75);
const IDLE_TOLD: &str = "timeout=60";

type Out = Response<Full<Bytes>>;

/// Counts the bytes that really pass, TLS included: the provider counts those
struct Counted {
    io: TcpStream,
    ctx: Arc<Ctx>,
}

impl AsyncRead for Counted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.io).poll_read(cx, buf);
        add(
            &self.ctx.metrics.total.bytes_in,
            (buf.filled().len() - before) as u64,
        );
        r
    }
}

impl AsyncWrite for Counted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.io).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = r {
            add(&self.ctx.metrics.total.bytes_out, n as u64);
        }
        r
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// How many connections each address has. The addresses are those of the sockets that are open now, and go away with them.
#[derive(Default)]
struct Guests(Mutex<HashMap<[u8; 16], u32>>);

struct Guest {
    guests: Arc<Guests>,
    ctx: Arc<Ctx>,
    id: [u8; 16],
}

impl Guest {
    fn enter(guests: &Arc<Guests>, ctx: &Arc<Ctx>, ip: IpAddr) -> Option<Guest> {
        let s = ctx.settings.get();
        let id = crate::limits::Limits::ip_id(ip);
        let mut map = lock(&guests.0);
        let n = map.entry(id).or_insert(0);
        if u64::from(*n) >= s.max_connections_ip || get(&ctx.metrics.open) >= ctx.connections_max()
        {
            if *n == 0 {
                map.remove(&id);
            }
            return None;
        }
        *n += 1;
        add(&ctx.metrics.open, 1);
        add(&ctx.metrics.total.connections, 1);
        Some(Guest {
            guests: guests.clone(),
            ctx: ctx.clone(),
            id,
        })
    }
}

impl Drop for Guest {
    fn drop(&mut self) {
        self.ctx.metrics.open.fetch_sub(1, Relaxed);
        let mut map = lock(&self.guests.0);
        if let Some(n) = map.get_mut(&self.id) {
            *n -= 1;
            if *n == 0 {
                map.remove(&self.id);
            }
        }
    }
}

// ------------------------------------------------------------------------------------------------------- TLS

pub struct Tls {
    cert: PathBuf,
    key: PathBuf,
    now: Mutex<(Option<SystemTime>, TlsAcceptor)>,
}

impl Tls {
    pub fn open(cert: PathBuf, key: PathBuf) -> Result<Tls, String> {
        let acceptor = Self::load(&cert, &key)?;
        let at = Self::age(&cert);
        Ok(Tls {
            cert,
            key,
            now: Mutex::new((at, acceptor)),
        })
    }

    fn age(p: &Path) -> Option<SystemTime> {
        std::fs::metadata(p).and_then(|m| m.modified()).ok()
    }

    fn load(cert: &Path, key: &Path) -> Result<TlsAcceptor, String> {
        let certs: Vec<CertificateDer> = CertificateDer::pem_file_iter(cert)
            .and_then(Iterator::collect)
            .map_err(|e| format!("{}: {e}", cert.display()))?;
        let key =
            PrivateKeyDer::from_pem_file(key).map_err(|e| format!("{}: {e}", key.display()))?;
        // 1.2 too: Java 8 before 8u261 and Android 8-9 have nothing newer
        // ring has no post-quantum key exchange, and neither has the TLS of Java or Android: the chat inside brings its own
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let mut c = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|e| e.to_string())?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| e.to_string())?;
        // who comes back resumes with a ticket that the app keeps: no list of sessions here
        c.ticketer = rustls::crypto::ring::Ticketer::new().map_err(|e| e.to_string())?;
        c.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        c.send_tls13_tickets = 1;
        c.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(TlsAcceptor::from(Arc::new(c)))
    }

    fn acceptor(&self) -> TlsAcceptor {
        lock(&self.now).1.clone()
    }

    /// A renewed certificate is used without a restart
    pub fn refresh(&self) {
        let at = Self::age(&self.cert);
        if at.is_none() || at == lock(&self.now).0 {
            return;
        }
        match Self::load(&self.cert, &self.key) {
            Ok(a) => {
                *lock(&self.now) = (at, a);
                eprintln!("new certificate in use");
            }
            Err(e) => eprintln!("the new certificate cannot be used, the old one stays: {e}"),
        }
    }
}

// ------------------------------------------------------------------------------------------------------- HTTP

async fn read(body: Incoming) -> Option<Secret> {
    let expected = body.size_hint().lower() as usize;
    if expected > BODY_MAX {
        return None;
    }
    // big enough from the start: a buffer that grows leaves copies behind
    let mut all = Vec::with_capacity(if expected > 0 { expected } else { 4_096 });
    let mut body = body;
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame.ok()?.into_data() {
            if all.len() + data.len() > BODY_MAX {
                drop(Secret::new(all));
                return None;
            }
            if all.len() + data.len() > all.capacity() {
                let mut bigger = Vec::with_capacity((all.len() + data.len()) * 2);
                bigger.extend_from_slice(&all);
                drop(Secret::new(std::mem::replace(&mut all, bigger)));
            }
            all.extend_from_slice(&data);
        }
    }
    Some(Secret::new(all))
}

fn answer(r: Reply) -> Out {
    let status = r.status;
    // the buffer is overwritten when the last byte has gone to the socket
    let mut out = Response::new(Full::new(Bytes::from_owner(r.body)));
    *out.status_mut() =
        hyper::StatusCode::from_u16(status).unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR);
    let h = out.headers_mut();
    h.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    h.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    h.insert("keep-alive", HeaderValue::from_static(IDLE_TOLD));
    h.insert(CONNECTION, HeaderValue::from_static("keep-alive"));
    if status == 429 || status == 503 {
        h.insert(
            RETRY_AFTER,
            HeaderValue::from_static(if status == 503 { "3" } else { "30" }),
        );
    }
    out
}

/// The apps write their calls after the address they were given (`https://host/any/thing/v1/...`), or in `?r=/v1/...&more`
fn route<'a>(path: &'a str, query: &'a str) -> Option<(&'a str, &'a str)> {
    if let Some(r) = query.strip_prefix("r=").filter(|r| r.starts_with("/v1/")) {
        return Some(r.split_once('&').unwrap_or((r, "")));
    }
    path.find("/v1/").map(|i| (&path[i..], query))
}

async fn public(
    ctx: Arc<Ctx>,
    ip: IpAddr,
    req: Request<Incoming>,
) -> Result<Out, std::convert::Infallible> {
    let (head, body) = req.into_parts();
    let post = head.method == Method::POST;
    if !post && head.method != Method::GET {
        return Ok(answer(Reply::error(405, "method", "Use GET or POST")));
    }
    let query = head.uri.query().unwrap_or("");
    let Some((r, query)) = route(head.uri.path(), query) else {
        // not JSON on purpose: an app that comes here by mistake goes back to its first address
        let mut out = Response::new(Full::new(Bytes::from_static(
            b"SCPT Link relay: https://github.com/AlessioMoraschini/scpt-link-relay\n",
        )));
        *out.status_mut() = if head.uri.path() == "/" {
            hyper::StatusCode::OK
        } else {
            hyper::StatusCode::NOT_FOUND
        };
        out.headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        return Ok(out);
    };
    let sent = if post {
        tokio::time::timeout(BODY_TIME, read(body))
            .await
            .ok()
            .flatten()
    } else {
        Some(Secret::default())
    };
    let Some(sent) = sent else {
        return Ok(answer(Reply::error(
            413,
            "too_large",
            "The request is too large or too slow",
        )));
    };
    let code = head
        .headers
        .get("x-scpt-code")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    Ok(answer(
        api::handle(
            &ctx,
            Call {
                post,
                route: r.trim_end_matches('/'),
                query,
                code,
                ip,
                body: sent.bytes(),
            },
        )
        .await,
    ))
}

fn http() -> hyper::server::conn::http1::Builder {
    let mut b = hyper::server::conn::http1::Builder::new();
    b.timer(TokioTimer::new())
        .header_read_timeout(IDLE)
        .max_buf_size(16 * 1024);
    b
}

/// IPv4 addresses arrive written as IPv6 on a socket that takes both; the apps need the plain one
pub fn plain(ip: IpAddr) -> IpAddr {
    ip.to_canonical()
}

pub fn listen(addr: SocketAddr) -> io::Result<TcpListener> {
    let s = if addr.is_ipv6() {
        TcpSocket::new_v6()?
    } else {
        TcpSocket::new_v4()?
    };
    #[cfg(unix)]
    s.set_reuseaddr(true)?;
    s.bind(addr)?;
    s.listen(4_096)
}

pub async fn serve(ctx: Arc<Ctx>, listener: TcpListener, tls: Option<Arc<Tls>>) {
    let guests = Arc::new(Guests::default());
    loop {
        let (io, from) = match listener.accept().await {
            Ok(x) => x,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(50)).await; // out of sockets: some will be free soon
                continue;
            }
        };
        let ip = plain(from.ip());
        let Some(guest) = Guest::enter(&guests, &ctx, ip) else {
            continue;
        };
        let _ = io.set_nodelay(true);
        ctx.audit.record(ip, now());
        let (ctx, tls) = (ctx.clone(), tls.clone());
        tokio::spawn(async move {
            let _guest = guest;
            let io = Counted {
                io,
                ctx: ctx.clone(),
            };
            let service = hyper::service::service_fn(move |req| public(ctx.clone(), ip, req));
            // a broken line is everyday life: nothing to say
            match tls {
                None => drop(http().serve_connection(TokioIo::new(io), service).await),
                Some(t) => {
                    let shaken = tokio::time::timeout(TLS_TIME, t.acceptor().accept(io)).await;
                    if let Ok(Ok(io)) = shaken {
                        drop(http().serve_connection(TokioIo::new(io), service).await);
                    }
                }
            }
        });
    }
}

/// The dashboard: another port, on this machine only
pub async fn serve_dash(ctx: Arc<Ctx>, listener: TcpListener, dash: Arc<dash::Dash>) {
    loop {
        let Ok((io, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let (ctx, dash) = (ctx.clone(), dash.clone());
        tokio::spawn(async move {
            let service = hyper::service::service_fn(move |req: Request<Incoming>| {
                let (ctx, dash) = (ctx.clone(), dash.clone());
                async move {
                    let (head, body) = req.into_parts();
                    let sent = tokio::time::timeout(BODY_TIME, read(body))
                        .await
                        .ok()
                        .flatten()
                        .unwrap_or_default();
                    Ok::<_, std::convert::Infallible>(dash.answer(&ctx, &head, sent.bytes()).await)
                }
            });
            drop(http().serve_connection(TokioIo::new(io), service).await);
        });
    }
}

/// What has to be done now and then: forgetting, counting, renewing
pub async fn housekeeping(ctx: Arc<Ctx>, tls: Option<Arc<Tls>>) {
    let mut every = tokio::time::interval(Duration::from_secs(5));
    let mut round = 0u64;
    loop {
        every.tick().await;
        let t = now();
        ctx.pipes.sweep(t);
        ctx.directory.sweep(t);
        ctx.audit.sweep(t);
        ctx.metrics.tick();
        if round % 12 == 0 {
            save_counts(&ctx).await;
            if let Some(tls) = &tls {
                tls.refresh();
            }
        }
        if round % 720 == 0 {
            if ctx.store.cleanup(t).await.is_err() {
                eprintln!("the hourly cleaning did not work");
            }
            if let Ok(rows) = ctx.store.stats(t.saturating_sub(30 * 86_400)).await {
                let sent = rows
                    .iter()
                    .filter(|r| r.1 == "bytes_out")
                    .map(|r| r.2 as u64)
                    .sum();
                ctx.metrics.month_out.store(sent, Relaxed);
            }
        }
        round += 1;
    }
}

pub async fn save_counts(ctx: &Ctx) {
    let fresh = ctx.metrics.fresh();
    for (k, v) in &fresh {
        if *k == "bytes_out" {
            add(&ctx.metrics.month_out, *v);
        }
    }
    let peaks = vec![
        ("online_max", ctx.directory.online()),
        ("open_max", get(&ctx.metrics.open)),
        ("chats_max", ctx.pipes.active()),
    ];
    let _ = ctx.store.count(now(), fresh, peaks).await; // a count that is lost stops nobody
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calls_are_found_behind_any_address() {
        assert_eq!(
            route("/wp-json/scpt-link/v1/info", ""),
            Some(("/v1/info", ""))
        );
        assert_eq!(
            route("/v1/pipe/a/0", "after=1&wait=2"),
            Some(("/v1/pipe/a/0", "after=1&wait=2"))
        );
        assert_eq!(
            route("/fast.php", "r=/v1/pipe/a/0&after=1&wait=2"),
            Some(("/v1/pipe/a/0", "after=1&wait=2"))
        );
        assert_eq!(route("/", ""), None);
        assert_eq!(route("/index.html", "r=/etc"), None);
    }

    #[test]
    fn ipv4_is_shown_as_the_apps_expect() {
        assert_eq!(
            plain("::ffff:1.2.3.4".parse().unwrap()).to_string(),
            "1.2.3.4"
        );
        assert_eq!(
            plain("2001:db8::1".parse().unwrap()).to_string(),
            "2001:db8::1"
        );
    }
}
