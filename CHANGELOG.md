# Changelog

## 0.1.4
- Dashboard: "Save" of the limits did nothing and said "pipe_wait_talk cannot be changed here".
- install.sh: works also on a minimal system, where two folders were missing.
- docs/PRIVACY.md: also tells about the invites and the day of the last visit kept on disk.

## 0.1.3
(0.1.2 was never published)
- Files to somebody who receives slower than the other sends (a phone): the sender waits for room instead of being told "busy" and staying away for seconds. Measured with the Android app: 20 MB in 4 seconds instead of 12-16. Works with the apps already installed.
- On a small machine the connections accepted are as many as its memory can hold, whatever the settings say.

## 0.1.1
- Files: pieces up to 96 KB instead of 18 (for the apps that use them), and the limit on the calls no longer stops a big file.
- Apps that know it may leave a question open only while two people are writing (`pipe_wait_talk`): texts arrive at once, with half of the calls.
- An answer is never bigger than what the apps accept.

## 0.1.0
First version: protocol v1 of the SCPT-Link apps, live chats in memory, letters with secure delete, optional sealed list of addresses, dashboard,
installer for Linux.
