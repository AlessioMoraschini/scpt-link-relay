# What the server knows

A description of the program, for who runs a server and for who uses it. It is not a legal notice: who runs a server has to write their own.

| | Where | For how long |
|---|---|---|
| Content of messages and files | never readable; encrypted pieces in memory, letters on the disk | until delivered, letters for the days set on the server and one more at most (30 by default) |
| Invites sent by user name: sealed, with who sent and for whom under keyed hashes | disk | until answered, or the time the sender chose (a day at most) |
| Public key, user name and display name | disk, sealed with a key in a file of the server | until the person removes them, or about 90 days after the last visit |
| Day (without the time) of the last visit | disk | as long as the line above |
| When the app was last here, whom it allows to see it | memory | 7 days after the last visit, or until a restart |
| Address that an app publishes for its contacts, sealed by the app for each of them | memory | 10 minutes after the last visit |
| Address of a connection | memory, to answer and to apply the limits (for the limits as a hash with a random salt of the day) | at most a day |
| Addresses and times as a list | nowhere, unless turned on; then memory, and only a password that the server does not have opens it | as set |
| Hourly counters (requests, bytes, highest number of people online) | disk | 120 days, no person is in them |

**What it could know.** Who controls the machine can read its memory while it works: whom an app allows to see it, who leaves a letter in which
box, which address is connected now. The contents stay closed anyway. Who does not want the server to see their address can use Tor: it is not blocked.

**Removal.** The app removes its own data ("forget"); the administrator can do it from the dashboard with the user name or the handle.

**Logs.** The program writes to the log only its start, its stop and faults of the machine: no addresses, names or contents.
