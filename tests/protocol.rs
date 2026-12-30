//! The calls of the apps, one by one, on a server that lives in a temporary folder.

use scpt_link_relay::api::{handle, Call};
use scpt_link_relay::client::{drop_of, Identity};
use scpt_link_relay::util::{hex, now};
use scpt_link_relay::{crypto, Ctx};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

struct Server {
    ctx: Arc<Ctx>,
    dir: PathBuf,
}

impl Server {
    fn new() -> Server {
        let dir = std::env::temp_dir().join(format!(
            "scpt-relay-{}",
            hex(&crypto::random::<8>().unwrap())
        ));
        Server {
            ctx: Ctx::open(&dir).unwrap(),
            dir,
        }
    }
    async fn call(&self, post: bool, path: &str, body: &str) -> (u16, Value) {
        let (route, query) = path.split_once('?').unwrap_or((path, ""));
        let ip = "203.0.113.7".parse().unwrap();
        let r = handle(
            &self.ctx,
            Call {
                post,
                route,
                query,
                code: "",
                ip,
                body: body.as_bytes(),
            },
        )
        .await;
        (r.status, serde_json::from_str(r.body.text()).unwrap())
    }
    async fn post(&self, path: &str, body: Value) -> (u16, Value) {
        self.call(true, path, &body.to_string()).await
    }
    async fn get(&self, path: &str) -> (u16, Value) {
        self.call(false, path, "").await
    }
    async fn arrive(&self, who: &Identity, name: &str, allow: &[&str]) -> Value {
        tokio::time::sleep(Duration::from_millis(2)).await; // each update has a later time
        let (status, v) = self
            .post("/v1/presence", who.presence(ms(), name, allow, "", ""))
            .await;
        assert_eq!(status, 200, "{v}");
        v
    }
    /// Every byte the database has on the disk
    fn disk(&self) -> Vec<u8> {
        ["relay.db", "relay.db-wal", "settings.json"]
            .iter()
            .flat_map(|f| std::fs::read(self.dir.join(f)).unwrap_or_default())
            .collect()
    }
    /// The database empties its log a moment after the last change
    async fn settled(&self) {
        for _ in 0..100 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if std::fs::metadata(self.dir.join("relay.db-wal")).map_or(0, |m| m.len()) == 0 {
                return;
            }
        }
        panic!("the log of the database was not emptied");
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir); // the database may still have it open on Windows
    }
}

fn ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}
fn holds(all: &[u8], part: &[u8]) -> bool {
    all.windows(part.len()).any(|w| w == part)
}
fn error(r: &(u16, Value)) -> (u16, &str) {
    (r.0, r.1["error"].as_str().unwrap_or(""))
}
const BOX: [u8; 32] = [42; 32];

fn copy(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for f in std::fs::read_dir(from).unwrap() {
        let f = f.unwrap().path();
        std::fs::copy(&f, to.join(f.file_name().unwrap())).unwrap();
    }
}

#[tokio::test]
async fn info_tells_what_the_apps_read() {
    let s = Server::new();
    let (status, v) = s.get("/v1/info").await;
    assert_eq!(
        (
            status,
            &v["proto"],
            &v["seen"],
            &v["limits"]["pipe_chunk_max"]
        ),
        (200, &json!(1), &json!("203.0.113.7"), &json!(131072))
    );
    assert!(v["fast"].is_null());
    assert_eq!(error(&s.get("/v1/nothing").await), (404, "not_found"));
}

#[tokio::test]
async fn people_find_each_other_only_if_they_want() {
    let s = Server::new();
    let (a, b) = (Identity::new().unwrap(), Identity::new().unwrap());
    let blob = "QUJDREVGR0hJSktMTU5PUA==";
    assert_eq!(s.arrive(&a, "Alice", &[]).await["created"], true);
    s.arrive(&b, "", &[&a.handle]).await;
    let seen = s
        .post(
            "/v1/presence",
            a.presence(
                ms() + 5,
                "Alice",
                &[&b.handle],
                &format!("{}:{blob}", b.handle),
                &b.handle,
            ),
        )
        .await
        .1;
    assert_eq!(
        (
            &seen["created"],
            &seen["contacts"][0]["handle"],
            &seen["contacts"][0]["online"]
        ),
        (&json!(false), &json!(b.handle), &json!(true))
    );
    let seen = s.arrive(&b, "", &[&a.handle]).await;
    assert_eq!(
        (
            &seen["contacts"][0]["sealed"],
            &seen["contacts"][0]["called"]
        ),
        (&json!(blob), &json!(0))
    );

    let found = s.post("/v1/lookup", b.lookup(ms(), "aLICE")).await.1;
    assert_eq!(
        (&found["handle"], &found["key"], &found["online"]),
        (&json!(a.handle), &json!(a.key), &json!(true))
    );
    let c = Identity::new().unwrap();
    assert_eq!(
        error(&s.post("/v1/lookup", c.lookup(ms(), "alice")).await),
        (403, "bad_signature")
    );
    s.arrive(&c, "carl", &[]).await;
    let found = s.post("/v1/lookup", c.lookup(ms(), "alice")).await.1;
    assert_eq!(
        (
            &found["found"],
            &found["online"],
            &found["last_seen"],
            found.get("sealed")
        ),
        (&json!(true), &json!(false), &json!(0), None)
    );
    assert_eq!(
        s.post("/v1/lookup", c.lookup(ms(), "nobody")).await.1,
        json!({ "found": false })
    );
}

#[tokio::test]
async fn presence_refuses_what_is_wrong() {
    let s = Server::new();
    let (a, b) = (Identity::new().unwrap(), Identity::new().unwrap());
    s.arrive(&a, "Alice", &[]).await;
    let t = ms() + 10;
    assert_eq!(
        error(
            &s.post("/v1/presence", b.presence(t, "ALICE", &[], "", ""))
                .await
        ),
        (409, "username_taken")
    );
    assert_eq!(
        error(
            &s.post("/v1/presence", b.presence(t, "a", &[], "", ""))
                .await
        ),
        (400, "bad_username")
    );
    assert_eq!(
        error(
            &s.post("/v1/presence", b.presence(t, "", &["zz"], "", ""))
                .await
        ),
        (400, "bad_allow")
    );
    assert_eq!(
        error(
            &s.post(
                "/v1/presence",
                b.presence(t, "", &[&a.handle, &a.handle], "", "")
            )
            .await
        ),
        (400, "bad_allow")
    );
    assert_eq!(
        error(
            &s.post("/v1/presence", b.presence(t, "", &[], "x:y", ""))
                .await
        ),
        (400, "bad_sealed")
    );
    assert_eq!(
        error(
            &s.post("/v1/presence", b.presence(t, "", &[], "", &a.handle))
                .await
        ),
        (400, "bad_calling")
    );
    assert_eq!(
        error(
            &s.post("/v1/presence", b.presence(t - 400_000, "", &[], "", ""))
                .await
        ),
        (400, "clock")
    );
    let mut forged = b.presence(t, "bob", &[], "", "");
    forged["name"] = json!("Somebody else");
    assert_eq!(
        error(&s.post("/v1/presence", forged).await),
        (403, "bad_signature")
    );
    let once = b.presence(t, "bob", &[], "", "");
    assert_eq!(s.post("/v1/presence", once.clone()).await.0, 200);
    assert_eq!(error(&s.post("/v1/presence", once).await), (409, "stale"));
    assert_eq!(
        error(&s.call(true, "/v1/presence", "not json").await),
        (400, "bad_key")
    );
}

#[tokio::test]
async fn names_free_up_and_people_are_forgotten() {
    let s = Server::new();
    let (a, b) = (Identity::new().unwrap(), Identity::new().unwrap());
    s.arrive(&a, "Alice", &[]).await;
    s.arrive(&b, "bob", &[]).await;
    let drop = drop_of(&BOX);
    assert_eq!(
        s.post("/v1/mail/put", a.letter(ms(), &drop, "QUJD"))
            .await
            .0,
        201
    );
    assert_eq!(
        s.post("/v1/forget", a.forget(ms())).await.1,
        json!({ "ok": true, "deleted": true })
    );
    assert_eq!(s.ctx.store.letters(), (0, 0));
    assert_eq!(s.ctx.store.users(), 1);
    s.arrive(&b, "alice", &[]).await;
    assert_eq!(
        error(&s.post("/v1/lookup", a.lookup(ms(), "alice")).await),
        (403, "bad_signature")
    );
}

#[tokio::test]
async fn invites_wait_for_their_receiver() {
    let s = Server::new();
    let (a, b) = (Identity::new().unwrap(), Identity::new().unwrap());
    let blob = "QUJD".repeat(20);
    s.arrive(&a, "", &[]).await;
    assert_eq!(
        error(&s.post("/v1/invite", a.invite(ms(), &b.handle, &blob)).await),
        (403, "no_name")
    );
    s.arrive(&a, "alice", &[]).await;
    assert_eq!(
        error(&s.post("/v1/invite", a.invite(ms(), &b.handle, &blob)).await),
        (404, "unknown_user")
    );
    s.arrive(&b, "bob", &[]).await;
    assert_eq!(
        s.post("/v1/invite", a.invite(ms(), &b.handle, &blob))
            .await
            .0,
        201
    );
    let got = s.arrive(&b, "bob", &[]).await;
    assert_eq!(
        got["invites"],
        json!([{ "from": a.handle, "username": "alice", "name": "Name", "blob": blob }])
    );
    assert_eq!(
        s.post("/v1/invite/done", b.invite_done(ms(), &a.handle))
            .await
            .0,
        200
    );
    assert!(s.arrive(&b, "bob", &[]).await.get("invites").is_none());
}

#[tokio::test]
async fn a_chat_passes_and_nothing_of_it_stays() {
    let s = Server::new();
    let token = "ab".repeat(32);
    let at = |side: u8, rest: &str| format!("/v1/pipe/{token}/{side}{rest}");
    let secret = "U0VDUkVUU0VDUkVU";
    assert_eq!(
        s.post(&at(0, ""), json!({ "seq": 1, "data": secret }))
            .await
            .1,
        json!({ "ok": true, "dup": false })
    );
    assert_eq!(
        s.post(&at(0, ""), json!({ "seq": 1, "data": secret }))
            .await
            .1["dup"],
        true
    );
    let news = json!({ "pipes": format!("{token}/1/0,{token}/1/1"), "mail": "" });
    assert_eq!(
        s.post("/v1/news", news.clone()).await.1["pipes"],
        json!([0])
    );
    let got = s.get(&at(1, "?after=0&soft=1&wait=0")).await.1;
    assert_eq!(
        got,
        json!({ "chunks": [{ "seq": 1, "data": secret }], "peer": true, "closed": false, "next": 500 })
    );
    assert_eq!(s.ctx.pipes.waiting_bytes(), 16);
    assert_eq!(s.get(&at(1, "?after=1")).await.1["chunks"], json!([]));
    assert_eq!(s.ctx.pipes.waiting_bytes(), 0);
    assert!(!holds(&s.disk(), secret.as_bytes()));
    assert_eq!(s.post(&at(0, "/close"), json!({})).await.0, 200);
    assert_eq!(s.get(&at(1, "?after=1")).await.1["closed"], true);
    // wrong pieces
    assert_eq!(
        error(
            &s.post(&at(0, ""), json!({ "seq": 0, "data": "QUJD" }))
                .await
        ),
        (400, "bad_seq")
    );
    assert_eq!(
        error(
            &s.post(&at(0, ""), json!({ "seq": 1, "data": "a\"b" }))
                .await
        ),
        (400, "bad_data")
    );
    assert_eq!(
        error(
            &s.post(
                &at(0, ""),
                json!({ "seq": 1, "data": "QUJD".repeat(33000) })
            )
            .await
        ),
        (413, "too_large")
    );
    assert_eq!(error(&s.get(&at(0, "/close")).await), (405, "method"));
    assert_eq!(s.get("/v1/pipe/xyz/0").await.0, 404);
    // the traffic of the day is told, without a name
    let u = s.get(&format!("/v1/usage?chat={token}")).await.1;
    assert_eq!(
        (&u["chat"]["used"], &u["address"]["used"]),
        (&json!(12), &json!(12))
    );
}

#[tokio::test]
async fn a_poll_that_waits_comes_back_with_the_news() {
    let s = Arc::new(Server::new());
    s.ctx
        .settings
        .change(|x| {
            x.pipe_wait_max = 8;
            Ok(())
        })
        .unwrap();
    let path = format!("/v1/pipe/{}/", "cd".repeat(32));
    let started = std::time::Instant::now();
    let (s2, p2) = (s.clone(), path.clone());
    let waiting = tokio::spawn(async move { s2.get(&format!("{p2}1?after=0&wait=8")).await.1 });
    tokio::time::sleep(Duration::from_millis(200)).await;
    s.get(&format!("{path}0?after=0")).await;
    let v = waiting.await.unwrap();
    assert_eq!((&v["peer"], &v["chunks"]), (&json!(true), &json!([])));
    // the other side is there already: this is said at once, also to who asks to wait
    let t = std::time::Instant::now();
    let v = s.get(&format!("{path}0?after=0&wait=8")).await.1;
    assert_eq!((&v["peer"], &v["next"]), (&json!(true), &json!(200)));
    assert!(t.elapsed() < Duration::from_secs(1));
    // later on it waits for the next piece
    s.post(&format!("{path}0"), json!({ "seq": 1, "data": "QUJD" }))
        .await;
    let (s2, p2) = (s.clone(), path.clone());
    let waiting = tokio::spawn(async move { s2.get(&format!("{p2}1?after=1&wait=8")).await.1 });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!waiting.is_finished());
    s.post(&format!("{path}0"), json!({ "seq": 2, "data": "QUJE" }))
        .await;
    assert_eq!(waiting.await.unwrap()["chunks"][0]["data"], "QUJE");
    assert!(started.elapsed() < Duration::from_secs(4));
}

/// The promise about the disk: a letter is there until the app says that it has it, and afterwards there is no trace of it, neither
/// in the database nor in its log. And what was there could not be read anyway.
#[tokio::test]
async fn a_letter_stays_until_it_is_read_and_then_leaves_no_trace() {
    let s = Server::new();
    let a = Identity::new().unwrap();
    s.arrive(&a, "alice_marker", &[]).await;
    let drop = drop_of(&BOX);
    let blob = "TEVUVEVSTEVUVEVS".repeat(300);
    assert_eq!(
        s.post("/v1/mail/put", a.letter(ms(), &drop, &blob)).await.0,
        201
    );
    assert_eq!(
        s.post("/v1/mail/put", a.letter(ms(), &drop, &blob)).await.0,
        201
    ); // again: the same one
    assert_eq!(s.ctx.store.letters().0, 1);
    s.settled().await;

    let db = rusqlite::Connection::open_with_flags(
        s.dir.join("relay.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let row: Vec<u8> = db
        .query_row("SELECT data FROM letters", [], |r| r.get(0))
        .unwrap();
    drop_connection(db);
    let disk = s.disk();
    let piece = &row[200..232];
    assert!(holds(&disk, piece), "the sealed letter is on the disk");
    for clear in [
        &blob.as_bytes()[..16],
        drop.as_bytes(),
        &sha(&BOX),
        a.handle.as_bytes(),
        a.key.as_bytes(),
        b"alice_marker",
    ] {
        assert!(!holds(&disk, clear), "nothing on the disk can be read");
    }

    assert_eq!(
        s.post("/v1/news", json!({ "pipes": "", "mail": drop }))
            .await
            .1["mail"],
        json!([0])
    );
    let ask = |id: i64| json!({ "boxes": format!("{}:{id}", hex(&BOX)) });
    let got = s.post("/v1/mail", ask(0)).await.1;
    assert_eq!(
        (
            &got["items"][0]["blob"],
            &got["items"][0]["box"],
            &got["more"]
        ),
        (&json!(blob), &json!(0), &json!(false))
    );
    let id = got["items"][0]["id"].as_i64().unwrap();
    assert_eq!(
        s.post("/v1/mail", ask(0)).await.1["items"][0]["id"],
        id,
        "it is given again until it is confirmed"
    );

    assert_eq!(
        s.post("/v1/mail", ask(id)).await.1,
        json!({ "items": [], "more": false })
    );
    assert_eq!(s.ctx.store.letters(), (0, 0));
    s.settled().await;
    let disk = s.disk();
    for chunk in row.as_chunks::<32>().0 {
        assert!(
            !holds(&disk, chunk),
            "something of the letter is still on the disk"
        );
    }
    assert_eq!(
        s.post("/v1/news", json!({ "pipes": "", "mail": drop }))
            .await
            .1["mail"],
        json!([])
    );
    s.post("/v1/mail/put", a.letter(ms(), &drop, "QUJD")).await;
    assert!(
        s.post("/v1/mail", ask(0)).await.1["items"][0]["id"]
            .as_i64()
            .unwrap()
            > id,
        "numbers are never used twice"
    );
}

fn sha(b: &[u8]) -> [u8; 32] {
    crypto::sha256(b)
}
fn drop_connection(c: rusqlite::Connection) {
    c.close().unwrap();
}

/// A power cut right after "201": the files are copied as they are at that moment, and another server starts on the copy
#[tokio::test]
async fn an_accepted_letter_survives_a_crash() {
    let s = Server::new();
    let a = Identity::new().unwrap();
    s.arrive(&a, "alice", &[]).await;
    let drop = drop_of(&BOX);
    for i in 0..20 {
        assert_eq!(
            s.post(
                "/v1/mail/put",
                a.letter(ms(), &drop, &format!("QUJD{i:04}"))
            )
            .await
            .0,
            201
        );
    }
    let other = s.dir.with_extension("copy");
    copy(&s.dir, &other);
    let back = Server {
        ctx: Ctx::open(&other).unwrap(),
        dir: other,
    };
    let got = back
        .post("/v1/mail", json!({ "boxes": format!("{}:0", hex(&BOX)) }))
        .await
        .1;
    let blobs: Vec<String> = got["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["blob"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        blobs,
        (0..20).map(|i| format!("QUJD{i:04}")).collect::<Vec<_>>()
    );
    // who had registered is still known, and whom they allow was never written
    assert_eq!(
        back.post("/v1/lookup", a.lookup(ms(), "alice")).await.1["found"],
        true
    );
}

#[tokio::test]
async fn letters_have_limits_and_expire() {
    let s = Server::new();
    let a = Identity::new().unwrap();
    s.arrive(&a, "alice", &[]).await;
    let drop = drop_of(&BOX);
    let c = Identity::new().unwrap();
    assert_eq!(
        error(&s.post("/v1/mail/put", c.letter(ms(), &drop, "QUJD")).await),
        (403, "bad_signature")
    );
    let mut wrong = a.letter(ms(), &drop, "QUJD");
    wrong["blob"] = json!("QUJE");
    assert_eq!(
        error(&s.post("/v1/mail/put", wrong).await),
        (403, "bad_signature")
    );
    let mut codes = Vec::new();
    for i in 0..41 {
        codes.push(
            error(
                &s.post(
                    "/v1/mail/put",
                    a.letter(ms(), &drop, &format!("QUJD{i:04}")),
                )
                .await,
            )
            .0,
        );
    }
    assert_eq!(
        (codes.iter().filter(|c| **c == 201).count(), codes[40]),
        (40, 429)
    );
    s.ctx.store.cleanup(now() + 32 * 86_400).await.unwrap();
    assert_eq!(s.ctx.store.letters(), (0, 0));
}

#[tokio::test]
async fn codes_open_the_door_when_it_is_closed() {
    let s = Server::new();
    s.ctx
        .settings
        .change(|x| {
            x.code_required = true;
            x.people.push(scpt_link_relay::settings::Person {
                name: "Anna".into(),
                code_hash: scpt_link_relay::access::hash("sesame"),
                expires: 0,
                off: false,
            });
            Ok(())
        })
        .unwrap();
    assert_eq!(s.get("/v1/info").await.1["code_required"], true);
    assert_eq!(
        error(&s.post("/v1/news", json!({})).await),
        (401, "access_code")
    );
    let ip = "203.0.113.7".parse().unwrap();
    let r = handle(
        &s.ctx,
        Call {
            post: true,
            route: "/v1/news",
            query: "",
            code: "sesame",
            ip,
            body: b"{}",
        },
    )
    .await;
    assert_eq!(r.status, 200);
    assert!(!holds(&s.disk(), b"sesame"));
}

/// An app that sends a big file leaves thousands of pieces in a minute: the limits on the calls must not stop it
#[tokio::test]
async fn a_big_file_is_not_stopped_by_the_limits_on_the_calls() {
    let s = Server::new();
    let path = format!("/v1/pipe/{}/", "ab".repeat(32));
    let data = "QUJD".repeat(5400);
    for n in 1..=2000 {
        let (status, v) = s
            .post(&format!("{path}0"), json!({ "seq": n, "data": data }))
            .await;
        assert_eq!(status, 200, "piece {n}: {v}");
        if n % 50 == 0 {
            s.get(&format!("{path}1?after={n}")).await;
        }
    }
}

/// Who sends a file faster than the other side reads waits for room, and is not told to come back in seconds
#[tokio::test]
async fn a_quick_sender_goes_at_the_pace_of_who_reads() {
    let s = Server::new();
    let path = format!("/v1/pipe/{}/", "ad".repeat(32));
    let data = "QUJD".repeat(131_072 / 4);
    let mut sent = 0;
    for n in 1..=32 {
        assert_eq!(
            s.post(&format!("{path}0"), json!({ "seq": n, "data": data }))
                .await
                .0,
            200
        );
        sent = n;
    }
    let (next, to) = (json!({ "seq": sent + 1, "data": data }), format!("{path}0"));
    let started = std::time::Instant::now();
    let read = async {
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let other = s.post(&to, next.clone()).await; // the same piece twice: only one waits
        assert_eq!(error(&other), (503, "busy"));
        s.get(&format!("{path}1?after=5")).await
    };
    let (put, _) = tokio::join!(s.post(&to, next.clone()), read);
    assert_eq!(put.0, 200);
    let took = started.elapsed().as_millis();
    assert!((300..2000).contains(&took), "{took} ms");
    // nobody reads any more: it is told after a while, and may wait again at once
    let mut seq = sent + 2;
    let mut waited = Vec::new();
    while waited.len() < 2 && seq < sent + 20 {
        let started = std::time::Instant::now();
        match s.post(&to, json!({ "seq": seq, "data": data })).await.0 {
            200 => seq += 1,
            _ => waited.push(started.elapsed().as_millis()),
        }
    }
    assert!(
        waited.len() == 2 && waited.iter().all(|t| *t > 4000),
        "{waited:?}"
    );
}

#[tokio::test]
async fn big_pieces_pass_but_an_answer_stays_small_enough_for_the_apps() {
    let s = Server::new();
    let path = format!("/v1/pipe/{}/", "ac".repeat(32));
    let data = "QUJD".repeat(131_072 / 4);
    for n in 1..=20 {
        assert_eq!(
            s.post(&format!("{path}0"), json!({ "seq": n, "data": data }))
                .await
                .0,
            200
        );
    }
    assert_eq!(
        error(
            &s.post(
                &format!("{path}0"),
                json!({ "seq": 21, "data": format!("{data}QUJD") })
            )
            .await
        ),
        (413, "too_large")
    );
    let mut read = 0;
    while read < 20 {
        let v = s.get(&format!("{path}1?after={read}")).await.1;
        let got = v["chunks"].as_array().unwrap();
        assert!(!got.is_empty() && got.len() <= 12);
        assert_eq!(got[0]["seq"], read + 1);
        read += got.len();
    }
}

#[tokio::test]
async fn too_much_traffic_goes_slowly_but_texts_do_not() {
    let s = Server::new();
    s.ctx
        .settings
        .change(|x| {
            x.chat_mb_day = 0;
            Ok(())
        })
        .unwrap();
    let path = format!("/v1/pipe/{}/0", "ef".repeat(32));
    let t = std::time::Instant::now();
    s.post(&path, json!({ "seq": 1, "data": "QUJD" })).await;
    assert!(t.elapsed() < Duration::from_secs(1));
    assert_eq!(
        s.post(&path, json!({ "seq": 2, "data": "QUJD".repeat(5000) }))
            .await
            .0,
        200
    );
    assert!(t.elapsed() >= Duration::from_secs(2));
}
