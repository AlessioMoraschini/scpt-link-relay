# Architecture

One process, asynchronous (tokio, hyper, rustls). HTTP/1.1 with JSON, the protocol v1 of the apps, under any path that ends with `/v1/...`.

| Module | Does |
|---|---|
| `server` | sockets, TLS 1.2 and 1.3, limits on connections, new certificates without a restart, periodic work |
| `api` | the calls of the protocol: checks, signatures, answers |
| `pipes` | live chats: queues in memory only |
| `directory` | who is online and who may see whom: in memory only |
| `store` | SQLite, on a thread of its own: people, invites, letters, hourly counters |
| `crypto` | sealed records, keys, signatures |
| `audit` | addresses and times, when they are kept |
| `limits`, `settings`, `access`, `metrics`, `dash` | traffic limits, `settings.json`, access codes, counters, dashboard |

## The way of a message

- **Both are there**: a piece goes in the queue of the pipe (RAM) and is given to the other side. When that side asks for what comes *after* it,
  the piece is overwritten with zeros and freed. A restart loses the queues: the apps notice and begin again, and send what was not confirmed.
- **One is away**: the app leaves a letter. The answer comes only after the letter is on the disk (`synchronous=FULL`; letters that arrive together
  share one write). It is given again until the app asks for what comes after it; only then it is deleted.

## Secure delete

`secure_delete=ON` overwrites the content with zeros in the database, `auto_vacuum=FULL` gives the pages back, and the write-ahead log is
truncated right after. On the disk letters are sealed with AES-256-GCM, with a key made from the name of the letter box, which only the apps
know: the server has just its hash. So what an SSD or a snapshot of the provider might still hold cannot be read either.
`tests/protocol.rs` looks for the bytes of a delivered letter in all the files.

What cannot be promised: copies that the kernel or the TLS library make in memory for a moment. Swap and core dumps are off in the service.

## Addresses and times

Off by default (`retention` 0): nothing is recorded and the structure is empty. When on, entries live in memory only, grouped by minute. Each
minute has its own ECDH key (P-256) against the public key of the administrator; the private one is encrypted with the password, in the
browser. The server can add entries and delete them, not read them. They fall off when their time is over; "Purge now", a shorter time or a new
password delete at once. A restart forgets them.

## Additions to the protocol

- `GET /v1/usage[?chat=token]`: traffic of today for this address, and for a chat: `{"address":{"used","limit"},"chat":{...}}`, in bytes.
- `limits.pipe_wait_talk` in `/v1/info`: seconds that a poll may wait while two people are writing. Apps that do not know it are not affected.
- `409 pipe_gone`: a piece is missing before this one, the chat has to begin again.
- A piece that finds no room (4 MB wait for each side) is held up to 5 seconds, one for each side: who sends goes at the pace of who reads.
- Connections: `max_connections`, or what fits in the memory of the machine (about 13,000 with 1 GB).
- Above the daily or monthly traffic big pieces (files) wait two seconds each. Texts are never slowed.

Limits are for an address and for a chat, not for a person: to count a person's traffic the server would have to link identities to chats, and
would then know who talks with whom.
