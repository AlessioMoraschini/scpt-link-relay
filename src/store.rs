//! The disk: letters for who is away, invites, names and keys. One thread owns the database; calls that come together share one
//! commit, and nobody is told "done" before that commit is on the disk.
//!
//! What identifies people is not written: rows are named with keyed hashes, and what they hold is sealed with keys made from things
//! that only come with the calls (see crypto::Vault). Deleted rows are overwritten and the log of the database is emptied soon
//! after; blocks that an SSD or a snapshot of the provider may keep are still sealed.

use crate::crypto::{Handle, Tag, Vault};
use crate::util::{lock, Secret};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

type Done = Box<dyn FnOnce(bool) + Send>;
type Job = Box<dyn FnOnce(&Connection) -> Done + Send>;

const QUEUE: usize = 20_000;
const BATCH: usize = 500;
const DAY: u64 = 86_400;
/// About how much one answer with letters holds
const ANSWER_BYTES: u64 = 262_144;
const ANSWER_LETTERS: usize = 200;
const PER_BOX: i64 = 200;
const PER_SENDER: i64 = 500;
const PER_SENDER_BYTES: i64 = 1_048_576;
const INVITES_WAITING: i64 = 20;
const USER_DAYS: u64 = 90;
const STATS_DAYS: u64 = 120;

#[derive(Debug, PartialEq)]
pub enum Fail {
    Busy,
    Broken,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct UserRec {
    pub key: String,
    pub username: String,
    pub name: String,
    pub app: String,
}

#[derive(Debug, PartialEq)]
pub enum Saved {
    Created,
    Updated,
    NameTaken,
    Full,
}

#[derive(Debug, PartialEq)]
pub enum MailPut {
    Ok,
    BoxFull,
    SenderFull,
    ServerFull,
}

pub struct Letter {
    /// Place of its box in the question
    pub place: usize,
    pub id: i64,
    pub blob: Secret,
}

#[derive(Serialize, Deserialize)]
struct InviteBox {
    from: String,
    blob: String,
    expires: u64,
}

pub struct Invite {
    pub from: Handle,
    pub blob: String,
}

/// What waits, by box: so that asking "is there something?" needs no disk
#[derive(Default)]
struct Waiting {
    letters: HashMap<Tag, u32>,
    invites: HashMap<Tag, u32>,
}

#[derive(Default)]
struct Shared {
    waiting: Mutex<Waiting>,
    letters: AtomicU64,
    letter_bytes: AtomicU64,
    users: AtomicU64,
}

pub struct Store {
    tx: SyncSender<Job>,
    vault: Arc<Vault>,
    shared: Arc<Shared>,
}

impl Shared {
    fn letters_gone(&self, gone: &[(Tag, i64)]) {
        let mut w = lock(&self.waiting);
        for (tag, size) in gone {
            take_one(&mut w.letters, tag);
            self.letters.fetch_sub(1, Relaxed);
            self.letter_bytes.fetch_sub(*size as u64, Relaxed);
        }
    }

    fn invites_gone(&self, gone: &[Tag]) {
        let mut w = lock(&self.waiting);
        for tag in gone {
            take_one(&mut w.invites, tag);
        }
    }
}

fn take_one(map: &mut HashMap<Tag, u32>, tag: &Tag) {
    if let Some(n) = map.get_mut(tag) {
        *n -= 1;
        if *n == 0 {
            map.remove(tag);
        }
    }
}

fn delete_letters(
    c: &Connection,
    filter: &str,
    p: &[&dyn rusqlite::ToSql],
) -> rusqlite::Result<Vec<(Tag, i64)>> {
    c.prepare_cached(&format!(
        "DELETE FROM letters WHERE {filter} RETURNING box, size"
    ))?
    .query_map(p, |r| Ok((r.get(0)?, r.get(1)?)))?
    .collect()
}

fn delete_invites(
    c: &Connection,
    filter: &str,
    p: &[&dyn rusqlite::ToSql],
) -> rusqlite::Result<Vec<Tag>> {
    c.prepare_cached(&format!(
        "DELETE FROM invites WHERE {filter} RETURNING for_tag"
    ))?
    .query_map(p, |r| r.get(0))?
    .collect()
}

fn prepare(c: &Connection) -> rusqlite::Result<()> {
    // auto_vacuum counts only before the first table
    c.execute_batch(
        "PRAGMA auto_vacuum = FULL;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;
         PRAGMA secure_delete = ON;
         PRAGMA temp_store = MEMORY;
         PRAGMA cache_size = -8000;
         CREATE TABLE IF NOT EXISTS users (id BLOB PRIMARY KEY, name_tag BLOB UNIQUE, name_box BLOB, box BLOB NOT NULL, day INTEGER NOT NULL) WITHOUT ROWID;
         CREATE INDEX IF NOT EXISTS users_day ON users (day);
         CREATE TABLE IF NOT EXISTS letters (id INTEGER PRIMARY KEY AUTOINCREMENT, box BLOB NOT NULL, tag BLOB NOT NULL, owner BLOB NOT NULL,
            size INTEGER NOT NULL, day INTEGER NOT NULL, data BLOB NOT NULL, UNIQUE (box, tag));
         CREATE INDEX IF NOT EXISTS letters_owner ON letters (owner, size);
         CREATE INDEX IF NOT EXISTS letters_day ON letters (day);
         CREATE TABLE IF NOT EXISTS invites (id INTEGER PRIMARY KEY AUTOINCREMENT, for_tag BLOB NOT NULL, owner BLOB NOT NULL, box BLOB NOT NULL,
            hour INTEGER NOT NULL, UNIQUE (for_tag, owner));
         CREATE TABLE IF NOT EXISTS stats (hr INTEGER NOT NULL, metric TEXT NOT NULL, val INTEGER NOT NULL, PRIMARY KEY (hr, metric)) WITHOUT ROWID;",
    )
}

fn work(mut c: Connection, rx: Receiver<Job>) {
    c.set_prepared_statement_cache_capacity(64);
    let mut emptied = Instant::now();
    let mut dirty = false;
    loop {
        let first = match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(job) => Some(job),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => break,
        };
        let idle = first.is_none();
        if let Some(first) = first {
            let before = c.total_changes();
            dirty |= batch(&mut c, first, &rx) || c.total_changes() != before;
        }
        if dirty && (idle || emptied.elapsed() > Duration::from_secs(2)) {
            // the log holds old copies of what was deleted: back to zero bytes
            dirty = !matches!(
                c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r
                    .get::<_, i64>(0)),
                Ok(0)
            );
            emptied = Instant::now();
        }
    }
    let _ = c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
        r.get::<_, i64>(0)
    });
}

/// Runs what waits in one transaction; who asked is answered after the commit. Returns true when something went wrong.
fn batch(c: &mut Connection, first: Job, rx: &Receiver<Job>) -> bool {
    let Ok(tx) = c.transaction() else {
        return true; // the answers are dropped: every caller gets Broken
    };
    let mut done = vec![first(&tx)];
    while done.len() < BATCH {
        match rx.try_recv() {
            Ok(job) => done.push(job(&tx)),
            Err(_) => break,
        }
    }
    let ok = tx.commit().is_ok();
    if !ok {
        eprintln!("the database could not write");
    }
    for d in done {
        d(ok);
    }
    !ok
}

impl Store {
    pub fn open(file: &Path, vault: Arc<Vault>) -> Result<Store, String> {
        let why = |e: rusqlite::Error| format!("{}: {e}", file.display());
        let c = Connection::open(file).map_err(why)?;
        prepare(&c).map_err(why)?;
        #[cfg(unix)]
        let _ = std::fs::set_permissions(file, std::os::unix::fs::PermissionsExt::from_mode(0o600));
        let shared = Arc::new(Shared::default());
        {
            let mut w = lock(&shared.waiting);
            let count = |sql: &str| -> rusqlite::Result<HashMap<Tag, u32>> {
                c.prepare(sql)?
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect()
            };
            w.letters = count("SELECT box, COUNT(*) FROM letters GROUP BY box").map_err(why)?;
            w.invites =
                count("SELECT for_tag, COUNT(*) FROM invites GROUP BY for_tag").map_err(why)?;
            let one = |sql: &str| {
                c.query_row(sql, [], |r| r.get::<_, i64>(0))
                    .map(|n| n as u64)
            };
            shared
                .letters
                .store(one("SELECT COUNT(*) FROM letters").map_err(why)?, Relaxed);
            shared.letter_bytes.store(
                one("SELECT COALESCE(SUM(size), 0) FROM letters").map_err(why)?,
                Relaxed,
            );
            shared
                .users
                .store(one("SELECT COUNT(*) FROM users").map_err(why)?, Relaxed);
        }
        let (tx, rx) = sync_channel(QUEUE);
        std::thread::Builder::new()
            .name("disk".into())
            .spawn(move || work(c, rx))
            .map_err(|e| e.to_string())?;
        Ok(Store { tx, vault, shared })
    }

    /// Runs `job` in the thread of the database. `after` runs there too, in order, once what the job did is safe on the disk.
    async fn run<R: Send + 'static>(
        &self,
        job: impl FnOnce(&Connection) -> rusqlite::Result<R> + Send + 'static,
        after: impl FnOnce(&R, &Shared) + Send + 'static,
    ) -> Result<R, Fail> {
        let (tell, told) = tokio::sync::oneshot::channel();
        let shared = self.shared.clone();
        let boxed: Job = Box::new(move |c| {
            let r = c.execute_batch("SAVEPOINT job").and_then(|()| job(c));
            let end = c.execute_batch(if r.is_ok() {
                "RELEASE job"
            } else {
                "ROLLBACK TO job; RELEASE job"
            });
            Box::new(move |committed| {
                let r = match (r, end) {
                    (Ok(r), Ok(())) if committed => {
                        after(&r, &shared);
                        Ok(r)
                    }
                    _ => Err(Fail::Broken),
                };
                let _ = tell.send(r); // who asked may have gone away
            })
        });
        self.tx.try_send(boxed).map_err(|_| Fail::Busy)?;
        told.await.unwrap_or(Err(Fail::Broken))
    }

    // ------------------------------------------------------------------------------------------------- counts

    pub fn users(&self) -> u64 {
        self.shared.users.load(Relaxed)
    }
    pub fn letters(&self) -> (u64, u64) {
        (
            self.shared.letters.load(Relaxed),
            self.shared.letter_bytes.load(Relaxed),
        )
    }

    // ------------------------------------------------------------------------------------------------- people

    pub async fn user(&self, h: &Handle) -> Result<Option<UserRec>, Fail> {
        let id = self.vault.tag("user", h);
        let sealed: Option<Vec<u8>> = self
            .run(
                move |c| {
                    c.prepare_cached("SELECT box FROM users WHERE id = ?")?
                        .query_row([id], |r| r.get(0))
                        .optional()
                },
                |_, _| (),
            )
            .await?;
        Ok(sealed
            .and_then(|b| self.vault.open_sealed("user", h, &b))
            .and_then(|t| serde_json::from_slice(&t).ok()))
    }

    /// Capital letters do not make another name
    pub async fn handle_of(&self, username: &str) -> Result<Option<Handle>, Fail> {
        let low = username.to_ascii_lowercase();
        let tag = self.vault.tag("name", low.as_bytes());
        let sealed: Option<Vec<u8>> = self
            .run(
                move |c| {
                    c.prepare_cached("SELECT name_box FROM users WHERE name_tag = ?")?
                        .query_row([tag], |r| r.get(0))
                        .optional()
                },
                |_, _| (),
            )
            .await?;
        Ok(sealed
            .and_then(|b| self.vault.open_sealed("name", low.as_bytes(), &b))
            .and_then(|h| h[..].try_into().ok()))
    }

    pub async fn save_user(
        &self,
        h: &Handle,
        u: &UserRec,
        now: u64,
        max: u64,
    ) -> Result<Saved, Fail> {
        let id = self.vault.tag("user", h);
        let text = serde_json::to_vec(u).map_err(|_| Fail::Broken)?;
        let sealed = self
            .vault
            .seal("user", h, &text)
            .map_err(|_| Fail::Broken)?;
        let low = u.username.to_ascii_lowercase();
        let (tag, name) = if low.is_empty() {
            (None, None)
        } else {
            (
                Some(self.vault.tag("name", low.as_bytes())),
                Some(
                    self.vault
                        .seal("name", low.as_bytes(), h)
                        .map_err(|_| Fail::Broken)?,
                ),
            )
        };
        let day = now / DAY;
        self.run(
            move |c| {
                if let Some(t) = tag {
                    let owner: Option<Tag> = c.prepare_cached("SELECT id FROM users WHERE name_tag = ?")?.query_row([t], |r| r.get(0)).optional()?;
                    if owner.is_some_and(|o| o != id) {
                        return Ok(Saved::NameTaken);
                    }
                }
                let n = c.prepare_cached("UPDATE users SET name_tag = ?, name_box = ?, box = ?, day = ? WHERE id = ?")?.execute(params![tag, name, sealed, day, id])?;
                if n > 0 {
                    return Ok(Saved::Updated);
                }
                if c.prepare_cached("SELECT COUNT(*) FROM users")?.query_row([], |r| r.get::<_, i64>(0))? as u64 >= max {
                    return Ok(Saved::Full);
                }
                c.prepare_cached("INSERT INTO users (id, name_tag, name_box, box, day) VALUES (?, ?, ?, ?, ?)")?.execute(params![id, tag, name, sealed, day])?;
                Ok(Saved::Created)
            },
            |r, s| {
                if *r == Saved::Created {
                    s.users.fetch_add(1, Relaxed);
                }
            },
        )
        .await
    }

    /// Everything of a person goes away: the record, the invites sent and received, the letters left for others
    pub async fn forget(&self, h: &Handle) -> Result<bool, Fail> {
        let (id, owner, inbox) = (
            self.vault.tag("user", h),
            self.vault.tag("owner", h),
            self.vault.tag("inbox", h),
        );
        self.run(
            move |c| {
                let letters = delete_letters(c, "owner = ?", &[&owner])?;
                let invites = delete_invites(c, "owner = ? OR for_tag = ?", &[&owner, &inbox])?;
                Ok((
                    c.execute("DELETE FROM users WHERE id = ?", [id])? > 0,
                    letters,
                    invites,
                ))
            },
            |(was, letters, invites), s| {
                s.letters_gone(letters);
                s.invites_gone(invites);
                s.users.fetch_sub(u64::from(*was), Relaxed);
            },
        )
        .await
        .map(|r| r.0)
    }

    // ------------------------------------------------------------------------------------------------- invites

    /// Another invite of the same sender takes the place of the old one. false = too many wait for that person.
    pub async fn put_invite(
        &self,
        from: &Handle,
        to: &Handle,
        blob: String,
        now: u64,
        ttl: u64,
    ) -> Result<bool, Fail> {
        let (owner, inbox) = (self.vault.tag("owner", from), self.vault.tag("inbox", to));
        let text = serde_json::to_vec(&InviteBox {
            from: crate::util::hex(from),
            blob,
            expires: now + ttl,
        })
        .map_err(|_| Fail::Broken)?;
        let sealed = self
            .vault
            .seal("invite", to, &text)
            .map_err(|_| Fail::Broken)?;
        let hour = (now + ttl) / 3600 + 1;
        self.run(
            move |c| {
                let n: i64 = c
                    .prepare_cached(
                        "SELECT COUNT(*) FROM invites WHERE for_tag = ? AND owner <> ?",
                    )?
                    .query_row(params![inbox, owner], |r| r.get(0))?;
                if n >= INVITES_WAITING {
                    return Ok((false, Vec::new()));
                }
                let old = delete_invites(c, "for_tag = ? AND owner = ?", &[&inbox, &owner])?;
                c.prepare_cached(
                    "INSERT INTO invites (for_tag, owner, box, hour) VALUES (?, ?, ?, ?)",
                )?
                .execute(params![inbox, owner, sealed, hour])?;
                Ok((true, old))
            },
            move |(put, old), s| {
                s.invites_gone(old);
                if *put {
                    *lock(&s.waiting).invites.entry(inbox).or_insert(0) += 1;
                }
            },
        )
        .await
        .map(|r| r.0)
    }

    pub async fn drop_invite(&self, from: &Handle, to: &Handle) -> Result<(), Fail> {
        let (owner, inbox) = (self.vault.tag("owner", from), self.vault.tag("inbox", to));
        self.run(
            move |c| delete_invites(c, "for_tag = ? AND owner = ?", &[&inbox, &owner]),
            |old, s| s.invites_gone(old),
        )
        .await
        .map(|_| ())
    }

    pub async fn invites_for(&self, h: &Handle, now: u64) -> Result<Vec<Invite>, Fail> {
        let inbox = self.vault.tag("inbox", h);
        if !lock(&self.shared.waiting).invites.contains_key(&inbox) {
            return Ok(Vec::new());
        }
        let boxes: Vec<Vec<u8>> = self
            .run(
                move |c| {
                    c.prepare_cached("SELECT box FROM invites WHERE for_tag = ? ORDER BY id")?
                        .query_map([inbox], |r| r.get(0))?
                        .collect()
                },
                |_, _| (),
            )
            .await?;
        let open = |b: &Vec<u8>| -> Option<Invite> {
            let i: InviteBox =
                serde_json::from_slice(&self.vault.open_sealed("invite", h, b)?).ok()?;
            (i.expires >= now).then_some(Invite {
                from: crate::util::unhex(&i.from)?,
                blob: i.blob,
            })
        };
        Ok(boxes.iter().filter_map(open).collect())
    }

    // ------------------------------------------------------------------------------------------------- letters

    /// Is there something in the box of this drop? No disk.
    pub fn has_mail(&self, drop: &[u8; 32]) -> bool {
        let tag = self.vault.tag("drop", drop);
        lock(&self.shared.waiting).letters.contains_key(&tag)
    }

    /// Keeps a letter until its receiver has it. When this says Ok the letter is on the disk. The same letter again changes nothing.
    pub async fn mail_put(
        &self,
        from: &Handle,
        drop: &[u8; 32],
        blob: &Secret,
        now: u64,
        days: u64,
        total_max: u64,
    ) -> Result<MailPut, Fail> {
        let (owner, name) = (self.vault.tag("owner", from), self.vault.tag("drop", drop));
        let tag = self.vault.tag("letter", blob.bytes());
        let sealed = self
            .vault
            .seal("letter", drop, blob.bytes())
            .map_err(|_| Fail::Broken)?;
        let size = blob.bytes().len() as i64;
        let day = now / DAY + days + 1;
        let shared = self.shared.clone();
        self.run(
            move |c| {
                if c.prepare_cached("SELECT 1 FROM letters WHERE box = ? AND tag = ?")?.exists(params![name, tag])? {
                    return Ok((MailPut::Ok, false));
                }
                let (n, sum): (i64, i64) = c
                    .prepare_cached("SELECT COUNT(*), COALESCE(SUM(size), 0) FROM letters WHERE owner = ?")?
                    .query_row([owner], |r| Ok((r.get(0)?, r.get(1)?)))?;
                if n >= PER_SENDER || sum + size > PER_SENDER_BYTES {
                    return Ok((MailPut::SenderFull, false));
                }
                let n: i64 = c.prepare_cached("SELECT COUNT(*) FROM letters WHERE box = ?")?.query_row([name], |r| r.get(0))?;
                if n >= PER_BOX {
                    return Ok((MailPut::BoxFull, false));
                }
                if shared.letter_bytes.load(Relaxed) + size as u64 > total_max {
                    return Ok((MailPut::ServerFull, false));
                }
                c.prepare_cached("INSERT INTO letters (box, tag, owner, size, day, data) VALUES (?, ?, ?, ?, ?, ?)")?
                    .execute(params![name, tag, owner, size, day, sealed])?;
                Ok((MailPut::Ok, true))
            },
            move |(_, new), s| {
                if *new {
                    *lock(&s.waiting).letters.entry(name).or_insert(0) += 1;
                    s.letters.fetch_add(1, Relaxed);
                    s.letter_bytes.fetch_add(size as u64, Relaxed);
                }
            },
        )
        .await
        .map(|r| r.0)
    }

    /// For each box: what is up to that id was saved by the app and is deleted, what waits is given, oldest first
    pub async fn mail_take(&self, boxes: &[([u8; 32], i64)]) -> Result<(Vec<Letter>, bool), Fail> {
        let mut asked: Vec<(usize, Tag, i64)> = Vec::new();
        {
            let tags: Vec<Tag> = boxes.iter().map(|b| self.vault.tag("drop", &b.0)).collect();
            let w = lock(&self.shared.waiting);
            asked.extend(
                tags.iter()
                    .enumerate()
                    .filter(|(_, t)| w.letters.contains_key(*t))
                    .map(|(i, t)| (i, *t, boxes[i].1)),
            );
        }
        if asked.is_empty() {
            return Ok((Vec::new(), false)); // nearly always
        }
        let (rows, more, _) = self
            .run(
                move |c| {
                    let mut gone = Vec::new();
                    let mut ids: Vec<(i64, i64, usize)> = Vec::new();
                    for (place, tag, after) in &asked {
                        if *after > 0 {
                            gone.extend(delete_letters(c, "box = ? AND id <= ?", &[tag, after])?);
                        }
                        let mut q = c.prepare_cached(
                            "SELECT id, size FROM letters WHERE box = ? ORDER BY id LIMIT 200",
                        )?;
                        for r in q.query_map([tag], |r| Ok((r.get(0)?, r.get(1)?, *place)))? {
                            ids.push(r?);
                        }
                    }
                    ids.sort_unstable();
                    let (mut rows, mut sum) = (Vec::new(), 0u64);
                    for (id, size, place) in ids.iter().take(ANSWER_LETTERS) {
                        let data: Vec<u8> = c
                            .prepare_cached("SELECT data FROM letters WHERE id = ?")?
                            .query_row([id], |r| r.get(0))?;
                        rows.push((*place, *id, data));
                        sum += *size as u64;
                        if sum >= ANSWER_BYTES {
                            break;
                        }
                    }
                    let more = rows.len() < ids.len() || rows.len() >= ANSWER_LETTERS;
                    Ok((rows, more, gone))
                },
                |(_, _, gone), s| s.letters_gone(gone),
            )
            .await?;
        let open = |(place, id, data): (usize, i64, Vec<u8>)| {
            self.vault
                .open_sealed("letter", &boxes[place].0, &data)
                .map(|mut t| Letter {
                    place,
                    id,
                    blob: Secret::new(std::mem::take(&mut *t)),
                })
        };
        Ok((rows.into_iter().filter_map(open).collect(), more))
    }

    // ------------------------------------------------------------------------------------------------- the rest

    pub async fn cleanup(&self, now: u64) -> Result<(), Fail> {
        let day = now / DAY;
        self.run(
            move |c| {
                let letters = delete_letters(c, "day <= ?", &[&day])?;
                let invites = delete_invites(c, "hour <= ?", &[&(now / 3600)])?;
                let users = c.execute(
                    "DELETE FROM users WHERE day < ?",
                    [day.saturating_sub(USER_DAYS)],
                )?;
                c.execute(
                    "DELETE FROM stats WHERE hr < ?",
                    [now.saturating_sub(STATS_DAYS * DAY)],
                )?;
                Ok((letters, invites, users as u64))
            },
            |(letters, invites, users), s| {
                s.letters_gone(letters);
                s.invites_gone(invites);
                s.users.fetch_sub(*users, Relaxed);
            },
        )
        .await
        .map(|_| ())
    }

    /// Adds to the counters of this hour, or (`peak`) keeps the highest value
    pub async fn count(
        &self,
        now: u64,
        add: Vec<(&'static str, u64)>,
        peak: Vec<(&'static str, u64)>,
    ) -> Result<(), Fail> {
        let hr = now / 3600 * 3600;
        self.run(
            move |c| {
                for (sql, list) in [
                    ("val + excluded.val", add),
                    ("MAX(val, excluded.val)", peak),
                ] {
                    let mut q = c.prepare_cached(&format!(
                        "INSERT INTO stats VALUES (?, ?, ?) ON CONFLICT DO UPDATE SET val = {sql}"
                    ))?;
                    for (metric, v) in list {
                        q.execute(params![hr, metric, v as i64])?;
                    }
                }
                Ok(())
            },
            |_, _| (),
        )
        .await
    }

    pub async fn stats(&self, since: u64) -> Result<Vec<(i64, String, i64)>, Fail> {
        self.run(
            move |c| {
                c.prepare_cached("SELECT hr, metric, val FROM stats WHERE hr >= ? ORDER BY hr")?
                    .query_map([since], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                    .collect()
            },
            |_, _| (),
        )
        .await
    }

    /// Bytes sent in the last 30 days; read once, at the start, before anybody is served
    pub fn month_out(&self, now: u64) -> u64 {
        let (tell, told) = std::sync::mpsc::channel();
        let job: Job = Box::new(move |c| {
            let n = c
                .query_row("SELECT COALESCE(SUM(val), 0) FROM stats WHERE metric = 'bytes_out' AND hr >= ?", [now.saturating_sub(30 * DAY)], |r| r.get::<_, i64>(0))
                .unwrap_or(0);
            let _ = tell.send(n as u64);
            Box::new(|_| ())
        });
        self.tx
            .try_send(job)
            .ok()
            .and_then(|()| told.recv().ok())
            .unwrap_or(0)
    }
}
