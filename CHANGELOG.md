# Changelog

## 0.1.1
- Files: pieces up to 96 KB instead of 18 (for the apps that use them), and the limit on the calls no longer stops a big file.
- Apps that know it may leave a question open only while two people are writing (`pipe_wait_talk`): texts arrive at once, with half of the calls.
- An answer is never bigger than what the apps accept.

## 0.1.0
First version: protocol v1 of the SCPT-Link apps, live chats in memory, letters with secure delete, optional sealed list of addresses, dashboard,
installer for Linux.
