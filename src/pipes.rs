//! Live chats. Two apps meet at a token and leave pieces for each other: only in memory, and overwritten as soon as the other side
//! says that it has them. A server that starts again knows no pipe: the apps notice (see `Poll::Closed`) and begin again.

use crate::util::{lock, Secret};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;

pub type Token = [u8; 32];

/// The other side is there when it asked within this time
const PEER_GONE: u64 = 40;
/// Pipes are forgotten this long after their last use
pub const TTL: u64 = 900;
const CHUNKS_IN_AN_ANSWER: usize = 64;
/// The apps refuse answers above 4 MB
const ANSWER_BYTES: usize = 1_572_864;
/// Bytes that may wait for one side: a sender faster than the receiver is told to wait
const SIDE_MAX: usize = 4 * 1024 * 1024;
/// Seconds that a piece may wait for room: less than what the apps wait for an answer (15)
pub const HELD: u64 = 5;
const SHARDS: usize = 64;

#[derive(Default)]
struct Side {
    seen: u64,
    closed: bool,
    /// How many times this side began again after closing
    turn: u32,
    /// Last piece left, and the last one ever (which stays when this side begins again)
    last: u32,
    ever: u32,
    queue: VecDeque<(u32, Arc<Secret>)>,
    bytes: usize,
    /// Until when a piece of this side is kept waiting for room
    held: u64,
}

struct Pipe {
    active: u64,
    sides: [Side; 2],
    news: Arc<Notify>,
}

impl Pipe {
    /// What the other side has for this one
    fn view(&self, side: usize, after: u32, now: u64) -> Poll {
        let o = &self.sides[1 - side];
        let gone = o.closed && after == 0; // it left before we read anything: an earlier attempt, so wait for the next one
        let chunks: Vec<_> = if gone {
            Vec::new()
        } else {
            let mut size = 0;
            o.queue
                .iter()
                .filter(|(n, _)| *n > after)
                .take(CHUNKS_IN_AN_ANSWER)
                .take_while(|(_, d)| {
                    let first = size == 0;
                    size += d.bytes().len();
                    first || size <= ANSWER_BYTES
                })
                .cloned()
                .collect()
        };
        // it read more than this server ever had: the server started again in the middle of the chat
        let lost = after > o.ever;
        Poll {
            peer: !gone && !lost && o.seen > 0 && o.seen + PEER_GONE >= now,
            closed: lost || (o.closed && !gone && chunks.is_empty()),
            chunks,
            turn: self.sides[side].turn,
        }
    }
}

pub enum Put {
    Ok,
    Dup,
    /// No room now: the app waits and tries again
    Busy,
    /// A piece is missing before this one: the server started again, so must the chat
    Gone,
}

pub struct Poll {
    pub chunks: Vec<(u32, Arc<Secret>)>,
    pub peer: bool,
    pub closed: bool,
    turn: u32,
}

pub struct Pipes {
    shards: Vec<Mutex<HashMap<Token, Pipe>>>,
    bytes: AtomicU64,
    active: AtomicU64,
    known: AtomicU64,
}

impl Default for Pipes {
    fn default() -> Self {
        Self::new()
    }
}

impl Pipes {
    pub fn new() -> Pipes {
        Pipes {
            shards: (0..SHARDS).map(|_| Mutex::default()).collect(),
            bytes: AtomicU64::new(0),
            active: AtomicU64::new(0),
            known: AtomicU64::new(0),
        }
    }

    fn shard(&self, t: &Token) -> &Mutex<HashMap<Token, Pipe>> {
        &self.shards[t[0] as usize % SHARDS]
    }

    /// Chats with both sides there, as counted by the last sweep
    pub fn active(&self) -> u64 {
        self.active.load(Relaxed)
    }

    pub fn waiting_bytes(&self) -> u64 {
        self.bytes.load(Relaxed)
    }

    fn room(&self, max: u64) -> bool {
        self.active.load(Relaxed) < max && self.known.load(Relaxed) < max.saturating_mul(8)
    }

    fn clear(&self, s: &mut Side) {
        s.queue.clear();
        self.bytes.fetch_sub(s.bytes as u64, Relaxed);
        s.bytes = 0;
        s.last = 0;
    }

    /// This side is here. If it had closed it begins again from nothing: what a failed attempt left must not stop the next one.
    fn enter(&self, p: &mut Pipe, side: usize, now: u64) -> bool {
        let came = p.sides[side].seen + PEER_GONE < now || p.sides[side].closed;
        p.active = now;
        if p.sides[side].closed {
            self.clear(&mut p.sides[side]);
            p.sides[side].closed = false;
            p.sides[side].turn = p.sides[side].turn.wrapping_add(1);
        }
        p.sides[side].seen = now;
        came
    }

    fn fresh(&self, now: u64) -> Pipe {
        self.known.fetch_add(1, Relaxed);
        Pipe {
            active: now,
            sides: Default::default(),
            news: Arc::new(Notify::new()),
        }
    }

    /// `pipes_max` chats, `ram` bytes in all
    #[allow(clippy::too_many_arguments)]
    pub fn put(
        &self,
        t: &Token,
        side: usize,
        seq: u32,
        data: Secret,
        now: u64,
        pipes_max: u64,
        ram: u64,
    ) -> Put {
        let mut map = lock(self.shard(t));
        if !map.contains_key(t) {
            if seq != 1 {
                return Put::Gone;
            }
            if !self.room(pipes_max) {
                return Put::Busy;
            }
            map.insert(*t, self.fresh(now));
        }
        let Some(p) = map.get_mut(t) else {
            return Put::Busy;
        };
        self.enter(p, side, now);
        let s = &mut p.sides[side];
        if seq == 1 && s.last >= 1 {
            if s.queue
                .front()
                .is_some_and(|(n, d)| *n == 1 && d.bytes() == data.bytes())
            {
                return Put::Dup;
            }
            self.clear(s); // it begins again without having closed: the app was killed, the network went away
        }
        if seq <= s.last {
            return Put::Dup;
        }
        if seq != s.last + 1 {
            return Put::Gone;
        }
        let size = data.bytes().len();
        if s.bytes + size > SIDE_MAX || self.bytes.load(Relaxed) + size as u64 > ram {
            return Put::Busy;
        }
        s.queue.push_back((seq, Arc::new(data)));
        s.bytes += size;
        self.bytes.fetch_add(size as u64, Relaxed);
        s.last = seq;
        s.ever = s.ever.max(seq);
        p.news.notify_waiters();
        Put::Ok
    }

    /// Some when this piece has to wait for the other side to read: whoever sends then goes at the pace of who receives, instead of
    /// being told "busy" and staying away for seconds. One piece at a time for each side (`mine`: it is the one already waiting).
    pub fn full(
        &self,
        t: &Token,
        side: usize,
        seq: u32,
        size: usize,
        now: u64,
        mine: bool,
    ) -> Option<Arc<Notify>> {
        let mut map = lock(self.shard(t));
        let p = map.get_mut(t)?;
        let gone = p.sides[1 - side].closed;
        let s = &mut p.sides[side];
        if s.closed || seq != s.last + 1 || (!mine && s.held > now) {
            return None;
        }
        if s.bytes + size <= SIDE_MAX || gone {
            s.held = 0;
            return None;
        }
        s.held = now + HELD;
        s.seen = now;
        Some(p.news.clone())
    }

    /// The piece that waited goes away: the next try may wait again at once
    pub fn let_go(&self, t: &Token, side: usize) {
        if let Some(p) = lock(self.shard(t)).get_mut(t) {
            p.sides[side].held = 0;
        }
    }

    /// What the other side left after `after`; what is up to `after` was read, and is destroyed. None = no room for another chat.
    pub fn poll(
        &self,
        t: &Token,
        side: usize,
        after: u32,
        now: u64,
        pipes_max: u64,
    ) -> Option<(Poll, Arc<Notify>)> {
        let mut map = lock(self.shard(t));
        if !map.contains_key(t) {
            if after > 0 {
                return Some((
                    Poll {
                        chunks: Vec::new(),
                        peer: false,
                        closed: true,
                        turn: 0,
                    },
                    Arc::new(Notify::new()),
                ));
            }
            if !self.room(pipes_max) {
                return None;
            }
            map.insert(*t, self.fresh(now));
        }
        let p = map.get_mut(t)?;
        if self.enter(p, side, now) {
            p.news.notify_waiters(); // who waits for somebody to come is told
        }
        let o = &mut p.sides[1 - side];
        let before = o.bytes;
        while o.queue.front().is_some_and(|(n, _)| *n <= after) {
            if let Some((_, d)) = o.queue.pop_front() {
                o.bytes -= d.bytes().len();
                self.bytes.fetch_sub(d.bytes().len() as u64, Relaxed);
            }
        }
        if o.bytes < before && o.held > 0 {
            p.news.notify_waiters(); // there is room for the piece that waits
        }
        Some((p.view(side, after, now), p.news.clone()))
    }

    /// The same question again, by a request that was waiting. It only looks: who asked may have closed or begun again in the meantime,
    /// and then an old request must not open the chat again, nor destroy what is for the new one.
    pub fn look(&self, t: &Token, side: usize, after: u32, before: &Poll, now: u64) -> Poll {
        match lock(self.shard(t)).get(t) {
            Some(p) if !p.sides[side].closed && p.sides[side].turn == before.turn => {
                p.view(side, after, now)
            }
            _ => Poll {
                chunks: Vec::new(),
                peer: false,
                closed: true,
                turn: before.turn,
            },
        }
    }

    pub fn close(&self, t: &Token, side: usize, now: u64) {
        if let Some(p) = lock(self.shard(t)).get_mut(t) {
            p.active = now;
            p.sides[side].closed = true;
            p.news.notify_waiters();
        }
    }

    /// Is there something for this side after `after`? Also when the pipe is unknown here: the app has to ask and begin again.
    pub fn waits(&self, t: &Token, side: usize, after: u32, now: u64) -> bool {
        let mut map = lock(self.shard(t));
        let Some(p) = map.get_mut(t) else { return true };
        let o = &p.sides[1 - side];
        if p.sides[side].closed
            || after > o.ever
            || (o.closed && after > 0)
            || (!o.closed && o.last > after)
        {
            return true;
        }
        p.active = now;
        p.sides[side].seen = now;
        false
    }

    /// Forgets what nobody uses, and counts
    pub fn sweep(&self, now: u64) {
        let (mut active, mut known) = (0, 0);
        for shard in &self.shards {
            let mut map = lock(shard);
            map.retain(|_, p| {
                let keep = p.active + TTL >= now;
                if !keep {
                    for s in &mut p.sides {
                        self.clear(s);
                    }
                }
                keep
            });
            if map.capacity() > 1024 && map.len() * 4 < map.capacity() {
                map.shrink_to_fit();
            }
            known += map.len() as u64;
            active += map
                .values()
                .filter(|p| p.sides.iter().all(|s| !s.closed && s.seen + 60 >= now))
                .count() as u64;
        }
        self.active.store(active, Relaxed);
        self.known.store(known, Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: Token = [9; 32];
    fn s(x: &str) -> Secret {
        Secret::new(x.as_bytes().to_vec())
    }
    fn put(p: &Pipes, side: usize, seq: u32, x: &str) -> Put {
        p.put(&T, side, seq, s(x), 1000, 10, 1 << 20)
    }
    fn poll(p: &Pipes, side: usize, after: u32) -> Poll {
        p.poll(&T, side, after, 1000, 10).unwrap().0
    }
    fn texts(p: &Poll) -> Vec<&str> {
        p.chunks.iter().map(|c| c.1.text()).collect()
    }

    #[test]
    fn pieces_pass_in_order_and_go_away_when_read() {
        let p = Pipes::new();
        assert!(matches!(put(&p, 0, 1, "AAAA"), Put::Ok));
        assert!(matches!(put(&p, 0, 1, "AAAA"), Put::Dup));
        assert!(matches!(put(&p, 0, 2, "BBBB"), Put::Ok));
        assert!(matches!(put(&p, 0, 4, "DDDD"), Put::Gone));
        let got = poll(&p, 1, 0);
        assert_eq!(texts(&got), ["AAAA", "BBBB"]);
        assert!(got.peer && !got.closed);
        assert_eq!(p.waiting_bytes(), 8);
        assert_eq!(texts(&poll(&p, 1, 1)), ["BBBB"]);
        assert_eq!(p.waiting_bytes(), 4);
        assert!(p.waits(&T, 1, 1, 1000) && !p.waits(&T, 1, 2, 1000));
        poll(&p, 1, 2);
        assert_eq!(p.waiting_bytes(), 0);
        assert!(matches!(put(&p, 0, 2, "BBBB"), Put::Dup));
    }

    #[test]
    fn what_was_read_is_destroyed() {
        let p = Pipes::new();
        put(&p, 0, 1, "AAAA");
        let weak = Arc::downgrade(&poll(&p, 1, 0).chunks[0].1);
        assert!(weak.upgrade().is_some());
        poll(&p, 1, 1);
        assert!(weak.upgrade().is_none());
    }

    #[test]
    fn a_request_that_waited_does_not_open_a_closed_chat_again() {
        let p = Pipes::new();
        put(&p, 0, 1, "AAAA");
        put(&p, 1, 1, "BBBB");
        let waiting = poll(&p, 1, 1);
        poll(&p, 0, 1);
        p.close(&T, 1, 1000);
        assert!(p.look(&T, 1, 1, &waiting, 1000).closed);
        assert!(poll(&p, 0, 1).closed, "the other side is told");
        poll(&p, 1, 0); // it begins again, and the other one too
        p.close(&T, 0, 1000);
        put(&p, 0, 1, "CCCC");
        assert!(p.look(&T, 1, 1, &waiting, 1000).closed);
        assert_eq!(
            texts(&poll(&p, 1, 0)),
            ["CCCC"],
            "nothing of the new chat is destroyed"
        );
    }

    #[test]
    fn a_closed_side_is_told_and_may_begin_again() {
        let p = Pipes::new();
        put(&p, 0, 1, "AAAA");
        poll(&p, 1, 0);
        p.close(&T, 0, 1000);
        assert!(poll(&p, 1, 1).closed);
        let late = poll(&p, 1, 0);
        assert!(!late.closed && !late.peer && late.chunks.is_empty());
        assert!(matches!(put(&p, 0, 1, "CCCC"), Put::Ok));
        assert_eq!(texts(&poll(&p, 1, 0)), ["CCCC"]);
        assert!(matches!(put(&p, 0, 1, "EEEE"), Put::Ok));
        assert_eq!(texts(&poll(&p, 1, 0)), ["EEEE"]);
    }

    #[test]
    fn after_a_new_start_the_apps_are_told_to_begin_again() {
        let p = Pipes::new();
        assert!(poll(&p, 1, 5).closed);
        assert!(matches!(put(&p, 0, 6, "AAAA"), Put::Gone));
        assert!(p.waits(&T, 1, 5, 1000));
        poll(&p, 0, 0);
        assert!(poll(&p, 1, 5).closed);
    }

    #[test]
    fn there_is_a_limit_to_what_waits_and_everything_expires() {
        let p = Pipes::new();
        assert!(matches!(p.put(&T, 0, 1, s("AAAA"), 1000, 10, 6), Put::Ok));
        assert!(matches!(p.put(&T, 0, 2, s("AAAA"), 1000, 10, 6), Put::Busy));
        poll(&p, 1, 1);
        assert!(matches!(p.put(&T, 0, 2, s("AAAA"), 1000, 10, 6), Put::Ok));
        p.sweep(1000);
        assert_eq!(p.active(), 1);
        assert!(p.poll(&[1; 32], 0, 0, 1000, 1).is_none());
        p.sweep(1000 + TTL + 1);
        assert_eq!((p.active(), p.waiting_bytes()), (0, 0));
    }
}
