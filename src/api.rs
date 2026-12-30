//! The protocol of the apps, version 1: the same calls, answers and errors as SCPT Link Server (PHP), so an app only changes the
//! address. It knows nothing of sockets: `server` turns a request into a `Call` and a `Reply` into an answer.

use crate::crypto::{sha256, sha256_hex, Handle, PublicKey};
use crate::directory::{Contact, Here};
use crate::limits::Limits;
use crate::metrics::add;
use crate::pipes::{Poll, Put, Token, HELD};
use crate::settings::Settings;
use crate::store::{Fail, MailPut, Saved, UserRec};
use crate::util::{hex, is_base64, now, unhex, Secret};
use crate::{access, Ctx};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

const PROTOCOL: u32 = 1;
/// Signed calls older or newer than this (milliseconds) are refused
const CLOCK_SKEW: i64 = 300_000;
/// Apps before this server send 22 KB at most; bigger pieces make files faster when the server is far
const CHUNK_MAX: usize = 131_072;
const LETTER_MAX: usize = 49_152;
/// Texts are smaller than this: they are never slowed
const SMALL: usize = 6_000;
const SLOW: Duration = Duration::from_secs(2);
const SLOW_MAX: Duration = Duration::from_secs(8);
const MB: u64 = 1_048_576;

const RATE_PRESENCE: u64 = 30;
const RATE_LOOKUP: u64 = 60;
const RATE_MAIL: u64 = 90;
const RATE_MAIL_BOX: u64 = 40;
const RATE_INVITE: u64 = 5;

pub struct Call<'a> {
    pub post: bool,
    /// From /v1 on
    pub route: &'a str,
    pub query: &'a str,
    pub code: &'a str,
    pub ip: IpAddr,
    pub body: &'a [u8],
}

pub struct Reply {
    pub status: u16,
    pub body: Secret,
}

impl Reply {
    fn json(status: u16, v: Value) -> Reply {
        Reply {
            status,
            body: Secret::new(v.to_string().into_bytes()),
        }
    }
    fn ok(v: Value) -> Reply {
        Reply::json(200, v)
    }
    pub fn error(status: u16, code: &str, message: &str) -> Reply {
        Reply::json(status, json!({ "error": code, "message": message }))
    }
    pub fn busy() -> Reply {
        Reply::json(
            503,
            json!({ "error": "busy", "message": "The server is busy: try again in a moment", "retry": 3 }),
        )
    }
    fn bad(message: &str) -> Reply {
        Reply::error(400, "bad_request", message)
    }
    fn clock(now: u64) -> Reply {
        Reply::json(
            400,
            json!({ "error": "clock", "message": "The time of the request is too far from the server time", "time": now }),
        )
    }
}

impl From<Fail> for Reply {
    fn from(f: Fail) -> Reply {
        match f {
            Fail::Busy => Reply::busy(),
            Fail::Broken => Reply::error(
                500,
                "server_error",
                "The server could not complete the request",
            ),
        }
    }
}

type Answer = Result<Reply, Reply>;

pub async fn handle(ctx: &Arc<Ctx>, call: Call<'_>) -> Reply {
    let m = &ctx.metrics.total;
    add(&m.requests, 1);
    let reply = answer(ctx, &call).await.unwrap_or_else(|e| e);
    match reply.status {
        401 | 403 => add(&m.denied, 1),
        429 => add(&m.limited, 1),
        503 => add(&m.busy, 1),
        500 => add(&m.errors, 1),
        _ => {}
    }
    reply
}

async fn answer(ctx: &Arc<Ctx>, call: &Call<'_>) -> Answer {
    let s = ctx.settings.get();
    let now = now();
    if call.route == "/v1/info" && !call.post {
        return Ok(info(&s, call.ip, now));
    }
    let ip = Limits::ip_id(call.ip);
    let poll = call.route == "/v1/news" || (!call.post && call.route.starts_with("/v1/pipe/"));
    let piece = call.post && call.route.starts_with("/v1/pipe/");
    let (kind, most) = if poll {
        ("poll", s.rate_ip_polls)
    } else if piece {
        ("piece", s.rate_ip_polls * 2) // a file is thousands of them: what counts is the traffic of the day
    } else {
        ("ip", s.rate_ip)
    };
    if !ctx.limits.hit(kind, &ip, now, most) {
        return Err(Reply::error(429, "rate_limited", "Too many requests"));
    }
    if !access::allowed(&s, call.code, now) {
        return Err(Reply::error(
            401,
            "access_code",
            "A valid access code is needed",
        ));
    }
    if let Some(rest) = call.route.strip_prefix("/v1/pipe/") {
        return pipe(ctx, &s, call, rest, &ip, now).await;
    }
    match (call.post, call.route) {
        (true, "/v1/news") => news(ctx, call.body, now),
        (true, "/v1/presence") => presence(ctx, &s, call, &ip, now).await,
        (true, "/v1/lookup") => lookup(ctx, call.body, now).await,
        (true, "/v1/invite") => invite(ctx, call.body, now).await,
        (true, "/v1/invite/done") => invite_done(ctx, call.body, now).await,
        (true, "/v1/forget") => forget(ctx, call.body, now).await,
        (true, "/v1/mail/put") => mail_put(ctx, &s, call.body, now).await,
        (true, "/v1/mail") => mail(ctx, call.body).await,
        (false, "/v1/usage") => usage(ctx, &s, call, &ip, now),
        // Android 0.6.1 asks it to know whether its code is good
        (false, r)
            if r.strip_prefix("/v1/mailbox/get/")
                .is_some_and(|b| unhex::<32>(b).is_some()) =>
        {
            Ok(Reply::ok(json!({ "items": [] })))
        }
        _ => Err(Reply::error(404, "not_found", "Unknown call")),
    }
}

fn info(s: &Settings, ip: IpAddr, now: u64) -> Reply {
    Reply::ok(json!({
        "name": s.server_name,
        "proto": PROTOCOL,
        "version": env!("CARGO_PKG_VERSION"),
        "time": now,
        "code_required": s.code_required,
        "signatures": true,
        "features": ["directory", "pipe", "invites", "contacts", "letters", "news", "usage"],
        "limits": {
            "pipe_chunk_max": CHUNK_MAX,
            "pipe_wait_max": s.pipe_wait_max,
            "pipe_wait_talk": s.pipe_wait_talk,
            "mailbox_blob_max": LETTER_MAX,
            "mailbox_ttl_days_max": s.mailbox_days,
            "online_window": crate::directory::ONLINE,
            "chat_mb_day": s.chat_mb_day,
            "address_mb_day": s.ip_mb_day,
        },
        "seen": ip.to_string(),
    }))
}

// ------------------------------------------------------------------------------------------------------- reading what was sent

fn parse(body: &[u8]) -> Value {
    serde_json::from_slice(body)
        .ok()
        .filter(Value::is_object)
        .unwrap_or(Value::Null)
}

fn text<'a>(b: &'a Value, key: &str) -> &'a str {
    b.get(key).and_then(Value::as_str).unwrap_or("")
}

fn digits(s: &str) -> Option<i64> {
    let d = s.strip_prefix('-').unwrap_or(s);
    (!d.is_empty() && d.len() <= 18 && d.bytes().all(|c| c.is_ascii_digit()))
        .then(|| s.parse().ok())
        .flatten()
}

/// A number, or a string of digits
fn int(v: Option<&Value>) -> Option<i64> {
    let v = v?;
    v.as_i64().or_else(|| v.as_str().and_then(digits))
}

fn is_name(s: &str) -> bool {
    let b = s.as_bytes();
    (3..=24).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(c))
}

fn late(ts: i64, now: u64) -> bool {
    (now as i64 * 1000).abs_diff(ts) > CLOCK_SKEW as u64
}

fn param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query
        .split('&')
        .find_map(|p| p.strip_prefix(key)?.strip_prefix('='))
}

/// Who signs has to be registered: the key comes from memory, or from the disk for who has not come back yet
async fn registered(ctx: &Ctx, h: &Handle) -> Result<Option<(PublicKey, Arc<UserRec>)>, Fail> {
    if let Some(p) = ctx.directory.with(h, |p| (p.key.clone(), p.rec.clone())) {
        return Ok(Some(p));
    }
    Ok(ctx
        .store
        .user(h)
        .await?
        .and_then(|u| Some((PublicKey::parse(&u.key)?, Arc::new(u)))))
}

async fn signed(ctx: &Ctx, h: &Handle, message: &[&str], sig: &str) -> Result<Arc<UserRec>, Reply> {
    match registered(ctx, h).await? {
        Some((key, rec)) if key.verify(&message.join("\n"), sig) => Ok(rec),
        _ => Err(Reply::error(
            403,
            "bad_signature",
            "Register first, then sign with the same key",
        )),
    }
}

fn limited(ctx: &Ctx, kind: &str, id: &[u8], now: u64, most: u64) -> Result<(), Reply> {
    if ctx.limits.hit(kind, id, now, most) {
        Ok(())
    } else {
        Err(Reply::error(
            429,
            "rate_limited",
            "Too many of these in a minute",
        ))
    }
}

// ------------------------------------------------------------------------------------------------------- directory

async fn presence(
    ctx: &Arc<Ctx>,
    s: &Settings,
    call: &Call<'_>,
    ip: &[u8; 16],
    now: u64,
) -> Answer {
    let b = parse(call.body);
    let bad = |code: &str, message: &str| Err(Reply::error(400, code, message));
    let Some(key) = PublicKey::parse(text(&b, "key")) else {
        return bad("bad_key", "The key must be an ECDSA P-256 public key");
    };
    let handle = key.handle();
    let hh = hex(&handle);
    if text(&b, "handle") != hh {
        return bad("bad_handle", "The handle must be derived from the key");
    }
    let (username, name, app) = (text(&b, "username"), text(&b, "name"), text(&b, "app"));
    let (allow, sealed_text, calling_text) =
        (text(&b, "allow"), text(&b, "sealed"), text(&b, "calling"));
    let Some(ts) = int(b.get("ts")) else {
        return Err(Reply::bad("ts must be an integer"));
    };
    if !username.is_empty() && !is_name(username) {
        return bad(
            "bad_username",
            "A user name has 3-24 characters: a-z A-Z 0-9 . _ -",
        );
    }
    if name.chars().count() > 40 || name.bytes().any(|c| c < 0x20 || c == 0x7f) {
        return bad(
            "bad_name",
            "The name has at most 40 characters and no control characters",
        );
    }
    if app.len() > 40
        || !app
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b" ._-".contains(&c))
    {
        return bad("bad_app", "Invalid application label");
    }
    let Some(list) = handles(allow) else {
        return bad("bad_allow", "At most 200 distinct 32-digit hex handles");
    };
    let mut sealed: Vec<(Handle, String)> = Vec::new();
    for entry in sealed_text.split(',').filter(|_| !sealed_text.is_empty()) {
        let pair = entry
            .split_once(':')
            .and_then(|(h, blob)| Some((unhex::<16>(h)?, blob)));
        match pair {
            Some((h, blob))
                if list.contains(&h)
                    && !sealed.iter().any(|x| x.0 == h)
                    && (16..=400).contains(&blob.len())
                    && blob
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"+/=".contains(&c)) =>
            {
                sealed.push((h, blob.to_string()));
            }
            _ => {
                return bad(
                    "bad_sealed",
                    "sealed holds handle:blob pairs for handles of the allow list",
                )
            }
        }
    }
    let mut calling: Vec<Handle> = Vec::new();
    for c in calling_text.split(',').filter(|_| !calling_text.is_empty()) {
        match unhex::<16>(c) {
            Some(h) if list.contains(&h) => calling.push(h),
            _ => return bad("bad_calling", "calling holds handles of the allow list"),
        }
    }
    if late(ts, now) {
        return Err(Reply::clock(now));
    }
    limited(ctx, "presence", &handle, now, RATE_PRESENCE)?;
    let message = [
        "SCPT-LINK-PRESENCE-2",
        &hh,
        &ts.to_string(),
        username,
        name,
        app,
        &sha256_hex(allow.as_bytes()),
        &sha256_hex(sealed_text.as_bytes()),
    ]
    .join("\n");
    if !key.verify(&message, text(&b, "sig")) {
        return Err(Reply::error(
            403,
            "bad_signature",
            "The signature does not match",
        ));
    }
    let stale = || {
        Err(Reply::error(
            409,
            "stale",
            "A newer update is already stored",
        ))
    };
    let rec = Arc::new(UserRec {
        key: text(&b, "key").into(),
        username: username.into(),
        name: name.into(),
        app: app.into(),
    });
    let known = ctx.directory.with(&handle, |p| {
        (p.stamp, p.rec == rec && p.seen / 86_400 == now / 86_400)
    });
    if known.is_some_and(|k| ts <= k.0) {
        return stale();
    }
    let mut created = false;
    if !known.is_some_and(|k| k.1) {
        // only now and then the disk has something to learn: a new name, a new app, a new day
        if known.is_none()
            && ctx.limits.use_today("new", ip, now, 0) >= s.new_users_ip_day
            && ctx.store.user(&handle).await?.is_none()
        {
            return Err(Reply::error(
                429,
                "rate_limited",
                "Too many new people from this address today",
            ));
        }
        match ctx.store.save_user(&handle, &rec, now, s.max_users).await? {
            Saved::NameTaken => {
                return Err(Reply::error(
                    409,
                    "username_taken",
                    "That user name belongs to somebody else",
                ))
            }
            Saved::Full => {
                return Err(Reply::error(
                    503,
                    "full",
                    "The server cannot take more users",
                ))
            }
            Saved::Created => {
                created = true;
                ctx.limits.use_today("new", ip, now, 1);
                add(&ctx.metrics.total.new_users, 1);
            }
            Saved::Updated => {}
        }
    }
    let here = Here {
        rec,
        key,
        stamp: ts,
        seen: now,
        allow: list.clone(),
        sealed,
        calling,
    };
    if !ctx.directory.arrive(handle, here) {
        return stale();
    }
    let mut out = json!({ "ok": true, "handle": hh, "created": created, "seen": call.ip.to_string(), "time": now });
    if b.get("contacts").and_then(Value::as_bool) == Some(true) {
        out["contacts"] = list
            .iter()
            .filter_map(|h| ctx.directory.contact(&handle, h, now))
            .map(contact)
            .collect();
        // everybody together stays within some 300 updates in a second
        out["every"] = json!((ctx.directory.online() / 300).clamp(
            if ctx.directory.online() <= 2_000 {
                30
            } else {
                60
            },
            120
        ));
    }
    let mut invites = Vec::new();
    for i in ctx.store.invites_for(&handle, now).await? {
        if let Some((_, from)) = registered(ctx, &i.from).await? {
            invites.push(json!({ "from": hex(&i.from), "username": from.username, "name": from.name, "blob": i.blob }));
        }
    }
    if !invites.is_empty() {
        out["invites"] = Value::Array(invites);
    }
    Ok(Reply::ok(out))
}

fn handles(list: &str) -> Option<Vec<Handle>> {
    if list.is_empty() {
        return Some(Vec::new());
    }
    let all: Vec<Handle> = list
        .split(',')
        .take(201)
        .map(unhex::<16>)
        .collect::<Option<_>>()?;
    let distinct: std::collections::HashSet<_> = all.iter().collect();
    (all.len() <= 200 && distinct.len() == all.len()).then_some(all)
}

fn contact(c: Contact) -> Value {
    let mut v = json!({ "handle": hex(&c.handle), "online": c.online, "last_seen": c.seen });
    if let Some(s) = c.sealed {
        v["sealed"] = json!(s);
    }
    if let Some(n) = c.called {
        v["called"] = json!(n);
    }
    v
}

async fn lookup(ctx: &Ctx, body: &[u8], now: u64) -> Answer {
    let b = parse(body);
    let (req, who) = (text(&b, "req"), text(&b, "who"));
    let (Some(me), Some(ts)) = (unhex::<16>(req), int(b.get("ts"))) else {
        return Err(Reply::bad("req, who and ts are needed"));
    };
    let by_handle = unhex::<16>(who);
    if by_handle.is_none() && !is_name(who) {
        return Err(Reply::bad("req, who and ts are needed"));
    }
    if late(ts, now) {
        return Err(Reply::clock(now));
    }
    limited(ctx, "lookup", &me, now, RATE_LOOKUP)?;
    signed(
        ctx,
        &me,
        &["SCPT-LINK-LOOKUP-1", req, &ts.to_string(), who],
        text(&b, "sig"),
    )
    .await?;
    let target = match by_handle {
        Some(h) => Some(h),
        None => ctx.store.handle_of(who).await?,
    };
    let found = match target {
        Some(h) => registered(ctx, &h).await?.map(|(_, rec)| (h, rec)),
        None => None,
    };
    let Some((h, rec)) = found else {
        return Ok(Reply::ok(json!({ "found": false })));
    };
    // only the people that somebody lists learn whether they are online
    let seen = ctx.directory.contact(&me, &h, now);
    let mut out = json!({
        "found": true,
        "handle": hex(&h),
        "username": if rec.username.is_empty() { Value::Null } else { json!(rec.username) },
        "name": rec.name,
        "key": rec.key,
        "online": seen.as_ref().is_some_and(|c| c.online),
        "last_seen": seen.as_ref().map_or(0, |c| c.seen),
    });
    if let Some(s) = seen.and_then(|c| c.sealed) {
        out["sealed"] = json!(s);
    }
    Ok(Reply::ok(out))
}

async fn invite(ctx: &Ctx, body: &[u8], now: u64) -> Answer {
    let b = parse(body);
    let (req, who, blob) = (text(&b, "req"), text(&b, "who"), text(&b, "blob"));
    let wrong = || {
        Reply::bad("req and who are handles, ttl is 60-86400 seconds, blob is base64 up to 6000 characters")
    };
    let (Some(me), Some(to), Some(ts), Some(ttl)) = (
        unhex::<16>(req),
        unhex::<16>(who),
        int(b.get("ts")),
        int(b.get("ttl")),
    ) else {
        return Err(wrong());
    };
    if !(60..=86_400).contains(&ttl) || !(40..=6_000).contains(&blob.len()) || !is_base64(blob) {
        return Err(wrong());
    }
    if late(ts, now) {
        return Err(Reply::clock(now));
    }
    let message = [
        "SCPT-LINK-INVITE-1",
        req,
        &ts.to_string(),
        who,
        &ttl.to_string(),
        &sha256_hex(blob.as_bytes()),
    ];
    let rec = signed(ctx, &me, &message, text(&b, "sig")).await?;
    limited(ctx, "invite", &me, now, RATE_INVITE)?;
    if rec.username.is_empty() {
        return Err(Reply::error(
            403,
            "no_name",
            "Choose a user name first: who receives the invite must see who it is from",
        ));
    }
    if me == to
        || !registered(ctx, &to)
            .await?
            .is_some_and(|(_, r)| !r.username.is_empty())
    {
        return Err(Reply::error(
            404,
            "unknown_user",
            "Nobody with that name can be invited",
        ));
    }
    if !ctx
        .store
        .put_invite(&me, &to, blob.to_string(), now, ttl as u64)
        .await?
    {
        return Err(Reply::error(
            507,
            "invites_full",
            "Too many invites are waiting for that person",
        ));
    }
    add(&ctx.metrics.total.invites, 1);
    Ok(Reply::json(201, json!({ "ok": true })))
}

async fn invite_done(ctx: &Ctx, body: &[u8], now: u64) -> Answer {
    let b = parse(body);
    let (req, who) = (text(&b, "req"), text(&b, "who"));
    let (Some(me), Some(from), Some(ts)) = (unhex::<16>(req), unhex::<16>(who), int(b.get("ts")))
    else {
        return Err(Reply::bad("req and who are handles"));
    };
    if late(ts, now) {
        return Err(Reply::clock(now));
    }
    signed(
        ctx,
        &me,
        &["SCPT-LINK-INVITE-DONE-1", req, &ts.to_string(), who],
        text(&b, "sig"),
    )
    .await?;
    ctx.store.drop_invite(&from, &me).await?;
    Ok(Reply::ok(json!({ "ok": true })))
}

async fn forget(ctx: &Ctx, body: &[u8], now: u64) -> Answer {
    let b = parse(body);
    let (Some(key), Some(ts)) = (
        PublicKey::parse(text(&b, "key")),
        int(b.get("ts")).filter(|t| !late(*t, now)),
    ) else {
        return Err(Reply::bad("key and a current ts are needed"));
    };
    let h = key.handle();
    if !key.verify(
        &["SCPT-LINK-FORGET-1", &hex(&h), &ts.to_string()].join("\n"),
        text(&b, "sig"),
    ) {
        return Err(Reply::error(
            403,
            "bad_signature",
            "The signature does not match",
        ));
    }
    ctx.directory.forget(&h);
    let deleted = ctx.store.forget(&h).await?;
    Ok(Reply::ok(json!({ "ok": true, "deleted": deleted })))
}

// ------------------------------------------------------------------------------------------------------- live chats

#[derive(Deserialize)]
struct Piece {
    seq: Value,
    #[serde(default)]
    data: Secret,
}

async fn pipe(
    ctx: &Arc<Ctx>,
    s: &Settings,
    call: &Call<'_>,
    rest: &str,
    ip: &[u8; 16],
    now: u64,
) -> Answer {
    let mut parts = rest.split('/');
    let token = parts.next().and_then(unhex::<32>);
    let side = parts
        .next()
        .and_then(|x| ["0", "1"].iter().position(|y| *y == x));
    let end = (parts.next(), parts.next());
    let (Some(token), Some(side)) = (token, side) else {
        return Err(Reply::error(404, "not_found", "Unknown call"));
    };
    match (call.post, end) {
        (true, (Some("close"), None)) => {
            ctx.pipes.close(&token, side, now);
            Ok(Reply::ok(json!({ "ok": true })))
        }
        (false, (Some("close"), None)) => Err(Reply::error(405, "method", "Use POST")),
        (true, (None, _)) => pipe_put(ctx, s, &token, side, call.body, ip, now).await,
        (false, (None, _)) => pipe_poll(ctx, s, &token, side, call.query, now).await,
        _ => Err(Reply::error(404, "not_found", "Unknown call")),
    }
}

async fn pipe_put(
    ctx: &Ctx,
    s: &Settings,
    token: &Token,
    side: usize,
    body: &[u8],
    ip: &[u8; 16],
    now: u64,
) -> Answer {
    let piece: Option<Piece> = serde_json::from_slice(body).ok();
    let seq = piece
        .as_ref()
        .and_then(|p| int(Some(&p.seq)))
        .filter(|n| (1..=i64::from(i32::MAX)).contains(n));
    let (Some(piece), Some(seq)) = (piece, seq) else {
        return Err(Reply::error(400, "bad_seq", "seq is an integer from 1"));
    };
    if !is_base64(piece.data.text()) {
        return Err(Reply::error(400, "bad_data", "data is base64"));
    }
    let size = piece.data.bytes().len();
    if size > CHUNK_MAX {
        return Err(Reply::error(413, "too_large", "The chunk is too large"));
    }
    if size > SMALL && over(ctx, s, token, ip, now) {
        add(&ctx.metrics.total.slowed, 1);
        tokio::time::sleep((SLOW * (size / 24_576 + 1) as u32).min(SLOW_MAX)).await;
        // the file goes on, slowly; the texts between its pieces too
    }
    let end = tokio::time::Instant::now() + Duration::from_secs(HELD);
    let mut mine = false;
    while let Some(news) = ctx
        .pipes
        .full(token, side, seq as u32, size, crate::util::now(), mine)
    {
        mine = true;
        let rung = news.notified();
        tokio::pin!(rung);
        rung.as_mut().enable(); // from here on nothing is missed
        let still = ctx
            .pipes
            .full(token, side, seq as u32, size, crate::util::now(), true);
        if still.is_none() || tokio::time::timeout_at(end, rung).await.is_err() {
            break;
        }
    }
    if mine {
        ctx.pipes.let_go(token, side);
    }
    let put = ctx.pipes.put(
        token,
        side,
        seq as u32,
        piece.data,
        now,
        s.pipes_max,
        s.pipes_ram_mb * MB,
    );
    match put {
        Put::Ok => {
            let raw = (size / 4 * 3) as u64;
            ctx.limits.use_today("chat", token, now, raw);
            ctx.limits.use_today("traffic", ip, now, raw);
            add(&ctx.metrics.total.messages, 1);
            add(&ctx.metrics.total.message_bytes, raw);
            Ok(Reply::ok(json!({ "ok": true, "dup": false })))
        }
        Put::Dup => Ok(Reply::ok(json!({ "ok": true, "dup": true }))),
        Put::Busy => Err(Reply::busy()),
        Put::Gone => Err(Reply::error(
            409,
            "pipe_gone",
            "This chat has to begin again",
        )),
    }
}

fn over(ctx: &Ctx, s: &Settings, token: &Token, ip: &[u8; 16], now: u64) -> bool {
    ctx.limits.use_today("chat", token, now, 0) >= s.chat_mb_day * MB
        || ctx.limits.use_today("traffic", ip, now, 0) >= s.ip_mb_day * MB
        || crate::metrics::get(&ctx.metrics.month_out) >= s.month_gb * 1_000_000_000
}

/// How much of today's traffic was used: by this address and, with `chat=token`, by one chat. It takes no name and keeps none.
fn usage(ctx: &Ctx, s: &Settings, call: &Call<'_>, ip: &[u8; 16], now: u64) -> Answer {
    let part = |used: u64, mb: u64| json!({ "used": used, "limit": mb * MB });
    let mut out = json!({
        "address": part(ctx.limits.use_today("traffic", ip, now, 0), s.ip_mb_day),
        "resets": (now / 86_400 + 1) * 86_400,
        "over": "slow",
    });
    if let Some(t) = param(call.query, "chat").and_then(unhex::<32>) {
        out["chat"] = part(ctx.limits.use_today("chat", &t, now, 0), s.chat_mb_day);
    }
    Ok(Reply::ok(out))
}

async fn pipe_poll(
    ctx: &Ctx,
    s: &Settings,
    token: &Token,
    side: usize,
    query: &str,
    now: u64,
) -> Answer {
    let after = match param(query, "after").map(digits) {
        None => 0,
        Some(Some(n)) if (0..=i64::from(i32::MAX)).contains(&n) => n as u32,
        _ => return Err(Reply::bad("after is an integer from 0")),
    };
    let wait = param(query, "wait")
        .and_then(digits)
        .unwrap_or(0)
        .clamp(0, s.pipe_wait_max.max(s.pipe_wait_talk) as i64) as u64;
    let Some((mut poll, news)) = ctx.pipes.poll(token, side, after, now, s.pipes_max) else {
        return Err(Reply::busy());
    };
    // Back as soon as there is something to say: a piece, the end, or, for who has read nothing yet, that the other side is there.
    // Holding this last answer would leave the two waiting for each other, long enough for the app to try a second time.
    let say = |p: &Poll| !p.chunks.is_empty() || p.closed || (after == 0 && p.peer);
    let end = tokio::time::Instant::now() + Duration::from_secs(wait);
    while wait > 0 && !say(&poll) {
        let rung = news.notified();
        tokio::pin!(rung);
        rung.as_mut().enable(); // from here on nothing is missed
        poll = ctx
            .pipes
            .look(token, side, after, &poll, crate::util::now());
        if say(&poll) || tokio::time::timeout_at(end, rung).await.is_err() {
            break;
        }
        poll = ctx
            .pipes
            .look(token, side, after, &poll, crate::util::now());
    }
    let size: usize = poll.chunks.iter().map(|c| c.1.bytes().len() + 40).sum();
    // written by hand in one buffer of the right size: no copies left behind
    let mut out = Vec::with_capacity(size + 100);
    out.extend_from_slice(b"{\"chunks\":[");
    for (i, (seq, data)) in poll.chunks.iter().enumerate() {
        out.extend_from_slice(if i == 0 { b"{\"seq\":" } else { b",{\"seq\":" });
        out.extend_from_slice(seq.to_string().as_bytes());
        out.extend_from_slice(b",\"data\":\"");
        out.extend_from_slice(data.bytes());
        out.extend_from_slice(b"\"}");
    }
    let next = match wait {
        0 => 500,
        _ if after == 0 && poll.chunks.is_empty() => 200, // this one did not wait
        _ => 0,
    };
    out.extend_from_slice(
        format!(
            "],\"peer\":{},\"closed\":{},\"next\":{next}}}",
            poll.peer, poll.closed
        )
        .as_bytes(),
    );
    Ok(Reply {
        status: 200,
        body: Secret::new(out),
    })
}

/// One small question for all the chats of a device
fn news(ctx: &Ctx, body: &[u8], now: u64) -> Answer {
    let b = parse(body);
    let (pipes, mail) = (text(&b, "pipes"), text(&b, "mail"));
    let wrong = || Reply::bad("pipes and mail are lists");
    if pipes.len() > 100 * 80 || mail.len() > 200 * 65 {
        return Err(wrong());
    }
    let mut asked: Vec<(Token, usize, u32)> = Vec::new();
    for p in pipes.split(',').filter(|_| !pipes.is_empty()) {
        let mut x = p.split('/');
        let (t, side, after, end) = (
            x.next().and_then(unhex::<32>),
            x.next(),
            x.next().and_then(|n| n.parse::<u32>().ok()),
            x.next(),
        );
        match (t, side, after, end) {
            (Some(t), Some(side @ ("0" | "1")), Some(after), None) => {
                asked.push((t, usize::from(side == "1"), after))
            }
            _ => return Err(wrong()),
        }
    }
    let drops: Vec<[u8; 32]> = mail
        .split(',')
        .filter(|_| !mail.is_empty())
        .map(unhex::<32>)
        .collect::<Option<_>>()
        .ok_or_else(wrong)?;
    if asked.len() > 100 || drops.len() > 200 {
        return Err(wrong());
    }
    let pipes: Vec<usize> = asked
        .iter()
        .enumerate()
        .filter(|(_, p)| ctx.pipes.waits(&p.0, p.1, p.2, now))
        .map(|(i, _)| i)
        .collect();
    let mail: Vec<usize> = drops
        .iter()
        .enumerate()
        .filter(|(_, d)| ctx.store.has_mail(d))
        .map(|(i, _)| i)
        .collect();
    // all the devices together stay within some 3000 of these in a second
    let next = (ctx.directory.online() / 3).clamp(1_000, 60_000);
    Ok(Reply::ok(
        json!({ "pipes": pipes, "mail": mail, "next": next }),
    ))
}

// ------------------------------------------------------------------------------------------------------- letters

#[derive(Deserialize)]
struct Posted {
    #[serde(default)]
    req: String,
    #[serde(default)]
    drop: String,
    #[serde(default)]
    ts: Value,
    #[serde(default)]
    sig: String,
    #[serde(default)]
    blob: Secret,
}

async fn mail_put(ctx: &Ctx, s: &Settings, body: &[u8], now: u64) -> Answer {
    let wrong = || Reply::bad("req, drop, ts and a base64 blob are needed");
    let p: Posted = serde_json::from_slice(body).map_err(|_| wrong())?;
    let (Some(me), Some(drop), Some(ts)) =
        (unhex::<16>(&p.req), unhex::<32>(&p.drop), int(Some(&p.ts)))
    else {
        return Err(wrong());
    };
    if !is_base64(p.blob.text()) {
        return Err(wrong());
    }
    if p.blob.bytes().len() > LETTER_MAX {
        return Err(Reply::error(413, "too_large", "The message is too large"));
    }
    if late(ts, now) {
        return Err(Reply::clock(now));
    }
    signed(
        ctx,
        &me,
        &[
            "SCPT-LINK-MAIL-1",
            &p.req,
            &ts.to_string(),
            &p.drop,
            &sha256_hex(p.blob.bytes()),
        ],
        &p.sig,
    )
    .await?;
    // only now: nobody can use up what belongs to somebody else
    limited(ctx, "mail", &me, now, RATE_MAIL)?;
    limited(ctx, "box", &drop, now, RATE_MAIL_BOX)?;
    let full = |code: &str| Err(Reply::error(507, code, "No room for this message"));
    match ctx
        .store
        .mail_put(
            &me,
            &drop,
            &p.blob,
            now,
            s.mailbox_days,
            s.mailbox_total_mb * MB,
        )
        .await?
    {
        MailPut::Ok => {
            add(&ctx.metrics.total.letters_in, 1);
            Ok(Reply::json(201, json!({ "ok": true })))
        }
        MailPut::BoxFull => full("box_full"),
        MailPut::SenderFull => full("sender_full"),
        MailPut::ServerFull => full("server_full"),
    }
}

/// boxes = "box:id,box:id": what is up to that id is safe on the device and is deleted, what waits is given
async fn mail(ctx: &Ctx, body: &[u8]) -> Answer {
    let b = parse(body);
    let list = text(&b, "boxes");
    let wrong = || Reply::bad("boxes holds at most 200 box:id");
    let mut boxes: Vec<([u8; 32], i64)> = Vec::new();
    for entry in list.split(',').filter(|_| !list.is_empty()).take(201) {
        let (name, id) = entry.split_once(':').ok_or_else(wrong)?;
        let (Some(name), Some(id)) = (unhex::<32>(name), digits(id).filter(|n| *n >= 0)) else {
            return Err(wrong());
        };
        boxes.push((sha256(&name), id)); // the drop: what the sender was given
    }
    if boxes.len() > 200 {
        return Err(wrong());
    }
    let (items, more) = ctx.store.mail_take(&boxes).await?;
    add(&ctx.metrics.total.letters_out, items.len() as u64);
    let size: usize = items.iter().map(|i| i.blob.bytes().len() + 60).sum();
    let mut out = Vec::with_capacity(size + 40);
    out.extend_from_slice(b"{\"items\":[");
    for (n, i) in items.iter().enumerate() {
        out.extend_from_slice(
            format!(
                "{}{{\"box\":{},\"id\":{},\"blob\":\"",
                if n == 0 { "" } else { "," },
                i.place,
                i.id
            )
            .as_bytes(),
        );
        out.extend_from_slice(i.blob.bytes());
        out.extend_from_slice(b"\"}");
    }
    out.extend_from_slice(format!("],\"more\":{more}}}").as_bytes());
    Ok(Reply {
        status: 200,
        body: Secret::new(out),
    })
}
