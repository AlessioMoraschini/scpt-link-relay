# SCPT Link relay

The server of the ScreepT chat (SCPT-Link): it puts two apps in touch and carries what they write, already encrypted by the apps end
to end. One small program in Rust, no other service needed. It speaks the protocol of the apps as they are today: only the address changes.

- **It cannot read the messages.** It has no key for them, and never writes any part of them to a log.
- **Live chats pass only through memory**, and each piece is overwritten when the other side has it.
- **Letters** for who is away wait on the disk, encrypted once more with a key that the server does not keep; after delivery nothing of them
  stays in the database files.
- **Addresses and times are not kept**, unless the administrator turns it on; then only a password that the server never sees opens them.

What it does know, and what it does not, is written in [docs/PRIVACY.md](docs/PRIVACY.md). How it works: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
The cryptography has not been reviewed by a third party.

## Install (Linux, x86_64 or ARM)

A machine with a name that points to it (record A), and ports 80 (only for the certificate) and 443 open in the network of the provider.

    tar xzf scpt-link-relay-aarch64.tar.gz && cd scpt-link-relay-aarch64
    sudo ./install.sh chat.example.com ./scpt-link-relay

It makes a user without rights, gets the certificate from Let's Encrypt and renews it, and starts the service. Run it again with a newer binary to
update. In the app: server address `https://chat.example.com/v1`.

## Dashboard

It listens only on the machine itself. From Windows, `dashboard.bat` opens it through SSH; from anywhere else:

    ssh -L 8787:127.0.0.1:8787 user@chat.example.com
    # then http://127.0.0.1:8787, with the token in /var/lib/scpt-link-relay/dashboard.token

Traffic, limits, access codes, removal of a person, and the retention of addresses with "Purge now".

## Build and test

    cargo test
    cargo build --release
    deploy/loadtest.sh 10000     # Linux: server and 10,000 clients with TLS on this machine

The binaries of the releases are built by GitHub Actions from this source, for musl: they need no library.

Apache License 2.0.
