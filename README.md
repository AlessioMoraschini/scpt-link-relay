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

**Contents:** [Install](#install) · [SSH key](#ssh-key) · [Use it in the apps](#use-it-in-the-apps) · [Dashboard](#dashboard) ·
[Commands](#commands-on-the-server) · [Update](#update) · [Backup](#backup-and-restore) · [Problems](#problems) ·
[Oracle Cloud](#oracle-cloud-always-free) · [Build](#build-and-test)

In the examples replace:

| Placeholder | Meaning |
|---|---|
| `chat.example.com` | the name of your server |
| `SERVER_IP` | its public address |
| `user` | the account you log in with (`opc` on Oracle Linux, `ubuntu` on Ubuntu) |
| `~/.ssh/my-server.key` | your private SSH key |
| `VERSION` | a version from the [releases page](../../releases), without the `v` |

## Install

You need:

- a Linux machine with systemd (`apt` or `dnf`), x86_64 or ARM. 1 GB of memory is enough to start;
- a name that points to it (DNS record of type A to `SERVER_IP`);
- ports **22** (SSH), **80** (only for the certificate) and **443** open in the network of the provider.

Log in to the server (see [SSH key](#ssh-key)), then:

```bash
mkdir -p ~/relay && cd ~/relay
# x86_64, or aarch64 for ARM: `uname -m` tells which one
F=scpt-link-relay-x86_64.tar.gz
B=https://github.com/AlessioMoraschini/scpt-link-relay/releases/download/vVERSION
curl -fLO $B/$F && curl -fLO $B/$F.sha256
sha256sum -c $F.sha256          # must say OK
tar xzf $F && cd ${F%.tar.gz}
sudo ./install.sh chat.example.com ./scpt-link-relay
```

The script installs `certbot`, makes a user without rights, opens ports 80 and 443 in the firewall of the machine, gets the certificate from
Let's Encrypt (and renews it), and starts the service. At the end it must show `active (running)` and `It works on this machine`.
Then open `https://chat.example.com/v1/info` from another computer: it answers with the name and the version.

The certificate is requested without an e-mail address, accepting the terms of Let's Encrypt.

### What is where

| Path | What |
|---|---|
| `/usr/local/bin/scpt-link-relay` | the program (`.old` is the version before) |
| `/var/lib/scpt-link-relay/server.key` | **key of the data: without it the saved users cannot be read** |
| `/var/lib/scpt-link-relay/relay.db` | users, waiting letters and invites, hourly counters |
| `/var/lib/scpt-link-relay/settings.json` | limits and settings; it appears only after the first change |
| `/var/lib/scpt-link-relay/dashboard.token` | the token of the dashboard |
| `/etc/scpt-link-relay/` | copy of the certificate used by the program |
| `/etc/systemd/system/scpt-link-relay.service` | the service |

## SSH key

A key is a pair of files: the **private** one stays on your computer, the **public** one (`.pub`) goes on the server. Providers usually ask for the
public key when you create the machine, or let you download a private key made by them.

Make one (Windows PowerShell, Linux or macOS):

```bash
ssh-keygen -t ed25519 -f ~/.ssh/my-server.key
```

Give it a passphrase. Put the private key in the `.ssh` folder of your user (`%USERPROFILE%\.ssh\` on Windows, `~/.ssh/` elsewhere), then:

```bash
ssh -i ~/.ssh/my-server.key user@chat.example.com
```

You are in when the prompt shows the name of the server; `exit` leaves. If SSH refuses the key because others can read it:

```bash
chmod 600 ~/.ssh/my-server.key                                    # Linux, macOS
```
```powershell
icacls "$env:USERPROFILE\.ssh\my-server.key" /inheritance:r /grant:r "$($env:USERNAME):(R)"    # Windows
```

Never put the private key in a repository, and keep a safe copy of it: without it you cannot get in.

## Use it in the apps

In ScreepT (desktop or Android) set the server address of the secure chat to `https://chat.example.com/v1`. Both people of a chat must use
the same server. If you turned on access codes, each person also writes their code.

## Dashboard

It listens only on the machine itself (`127.0.0.1:8787`): you reach it through SSH, never from the internet.

**From Windows:** double click `dashboard.bat` (in `deploy/`, and in the release package). The first time it asks `user@chat.example.com` and the
path of the SSH key, and remembers them in `dashboard.cfg` next to it (delete that file to be asked again). Then Ctrl+click the link it shows.

**From anywhere else:**

```bash
ssh -i ~/.ssh/my-server.key -L 8787:127.0.0.1:8787 user@chat.example.com
sudo cat /var/lib/scpt-link-relay/dashboard.token      # in that session
# then open http://127.0.0.1:8787 in the browser and write the token
```

Keep the window open: closing it closes the dashboard. The link and the token give full control: do not send them to anyone.

- **Now**: people online, connections, live chats, waiting letters, traffic of 30 days, memory, disk, errors, and charts up to 120 days.
  Connections are not people: an app keeps about three.
- **Settings**: the limits (they count at once, without a restart), who may come in (open, or only with personal access codes), and removal of one
  person (key, name, invites and letters: the right to erasure).
- **Addresses**: the list of addresses and times. It is **off**. Before you turn it on, check which duties your law gives you to keep such data, or
  not to keep it.

### Settings

| In the dashboard | Name | Default |
|---|---|---|
| Name | `server_name` | SCPT Link relay |
| Registered people | `max_users` | 200000 |
| New people a day (per address) | `new_users_ip_day` | 50 |
| Open connections, all / per address | `max_connections` / `max_connections_ip` | 60000 / 300 |
| Live chats | `pipes_max` | 20000 |
| Calls / polls a minute per address | `rate_ip` / `rate_ip_polls` | 600 / 6000 |
| MB a day for a chat / an address (above it files go slowly) | `chat_mb_day` / `ip_mb_day` | 300 / 500 |
| GB a month, all together | `month_gb` | 9000 |
| MB of letters on the disk | `mailbox_total_mb` | 2048 |
| Days a letter waits (1 to 30) | `mailbox_days` | 30 |
| MB of memory for chats | `pipes_ram_mb` | 256 |
| Seconds a poll waits | `pipe_wait_talk` / `pipe_wait_max` | 8 / 0 |

A letter can stay up to one day more than `mailbox_days`: set 29 if you promise "at most 30 days".

A setting can also be changed from a session on the server, without the page:

```bash
sudo sh -c 'curl -s -H "Authorization: Bearer $(cat /var/lib/scpt-link-relay/dashboard.token)" -d "{\"mailbox_days\":29}" http://127.0.0.1:8787/api/settings'; echo
```

### Letters and disk

Letters are only the messages for who is away; live chats never touch the disk. Each sender can have at most 500 letters or 1 MB waiting, and 200
for the same chat. So `mailbox_total_mb` divided by 1 MB is about the number of senders who, all using their whole share, fill it. Make it bigger
if the disk has room: leave several GB free for the system, and remember that a bigger box makes the backup longer.

## Commands on the server

```bash
systemctl status scpt-link-relay --no-pager             # is it running?
sudo systemctl restart scpt-link-relay                  # restart the service
sudo journalctl -u scpt-link-relay -n 50 --no-pager     # last events (never addresses, names or messages)
curl -s https://chat.example.com/v1/info                # does it answer? which version?
free -h                                                 # memory
df -h /                                                 # disk
systemctl list-timers | grep certbot                    # certificate renewal is scheduled
sudo certbot renew --dry-run                            # try a renewal, changes nothing
sudo grep mailbox /var/lib/scpt-link-relay/settings.json   # "No such file" = all defaults
cat /sys/fs/cgroup/system.slice/scpt-link-relay.service/memory.swap.max    # 0: the memory of the relay is never swapped
sudo reboot                                             # the relay starts again by itself
```

A restart cuts the open chats for some seconds (the apps come back by themselves; a file halfway may stop). Waiting letters stay.

## Update

1. Make a [backup](#backup-and-restore).
2. Download the new release and run `install.sh` again, exactly as in [Install](#install). Data and settings stay.
3. Check `/v1/info` shows the new version.

To go back to the version before (only one step, and only if the [changelog](CHANGELOG.md) says nothing about the data):

```bash
sudo cp /usr/local/bin/scpt-link-relay.old /usr/local/bin/scpt-link-relay.new
sudo mv /usr/local/bin/scpt-link-relay.new /usr/local/bin/scpt-link-relay
command -v restorecon && sudo restorecon /usr/local/bin/scpt-link-relay
sudo systemctl restart scpt-link-relay
```

## Backup and restore

The relay stops while the copy is made. Prepare a new password first and keep it in a password manager: without it the copy is useless.

**On the server**, one command at a time (`openssl` asks the password twice, nothing shows while you type):

```bash
umask 077
sudo systemctl stop scpt-link-relay
sudo tar czf - -C /var/lib scpt-link-relay | openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt -out ~/relay-backup.enc
sudo systemctl start scpt-link-relay; systemctl is-active scpt-link-relay
# check that the copy opens: it must list server.key and relay.db
openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -in ~/relay-backup.enc | tar tzf -
```

**On your computer**, download it; then remove it from the server (`rm ~/relay-backup.enc`):

```bash
scp -i ~/.ssh/my-server.key user@chat.example.com:relay-backup.enc .
```

The copy holds data of people: keep only the last one, or who asked to be removed lives on in the old ones.

**Restore** (relay installed, copy in `~`):

```bash
sudo systemctl stop scpt-link-relay
sudo mv /var/lib/scpt-link-relay /var/lib/scpt-link-relay.before
openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -in ~/relay-backup.enc | sudo tar xzf - -C /var/lib
sudo chown -R scpt-relay:scpt-relay /var/lib/scpt-link-relay
command -v restorecon && sudo restorecon -R /var/lib/scpt-link-relay
sudo systemctl start scpt-link-relay; systemctl is-active scpt-link-relay
```

When all works, delete the `.before` folder.

## Problems

| What you see | What to do |
|---|---|
| The apps do not connect | Open `/v1/info` in a browser. No answer: `systemctl status scpt-link-relay`, then ports 443 in the provider and in the firewall |
| SSH does not answer | Console of the provider: is the machine running? Start or reboot it |
| `install.sh` cannot get the certificate | The name must already point to the machine, and port 80 must be open |
| The certificate expired | `sudo certbot renew`, with port 80 open |
| "Too many requests" | Limits per address in the dashboard: people behind one network share one address |
| A download gives 404 | The release is still being built, or the address is broken: paste it whole, on one line |

To be warned when it stops answering: `deploy/watch.sh https://chat.example.com`, run from another machine. The workflow
`.github/workflows/watch.yml` does it from GitHub Actions: in your fork change the address and the owner in it.

## Oracle Cloud (Always Free)

What worked on a `VM.Standard.E2.1.Micro` (x86, 1 GB) with Oracle Linux 9. An ARM `A1` machine works too, with the `aarch64` package.

**1. Make the machine.** Compute > Instances > Create: image Oracle Linux 9, shape Always Free, upload your public key (or download the one offered).
The user is `opc`.

**2. Keep the address.** Networking > reserve a public IP and assign it to the instance, so that it survives a new machine. Point your DNS record to it.

**3. Open the ports.** In the subnet of the instance, Security List: ingress rules for TCP **80** and **443** from `0.0.0.0/0` (22 is already open).
The firewall inside the machine is opened by `install.sh`.

**4. On the 1 GB machine, before installing.** `dnf` can use all the memory and freeze it. Add swap, free the memory that `kdump` keeps, and use only
the repositories needed:

```bash
sudo dd if=/dev/zero of=/swap2 bs=1M count=2048 && sudo chmod 600 /swap2 && sudo mkswap /swap2 && sudo swapon /swap2
echo '/swap2 none swap sw 0 0' | sudo tee -a /etc/fstab
sudo systemctl disable --now kdump dnf-makecache.timer
sudo grubby --update-kernel=ALL --remove-args=crashkernel
sudo reboot
```
```bash
sudo dnf install -y --disablerepo='*' --enablerepo=ol9_baseos_latest,ol9_appstream oracle-epel-release-el9
sudo dnf install -y --disablerepo='*' --enablerepo=ol9_baseos_latest,ol9_appstream,ol9_developer_EPEL certbot
```

The swap does not break the promise on memory: the service of the relay may not use it.

**5. Install** as in [Install](#install).

**Update the system** by hand, about once a month, after a backup:

```bash
sudo dnf upgrade -y --disablerepo='*' --enablerepo=ol9_baseos_latest,ol9_appstream
sudo reboot
```

**Disk.** A boot volume of 47 GB is not all for the relay: `/` is about 30 GB, the rest is `/var/oled` and `/boot`. Check with `df -h /` before you
raise `mailbox_total_mb`.

**Idle machines.** Oracle may take back Always Free machines that stay idle for some days: read the
[current rules](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm). Keep a recent backup and a reserved IP.

**Account.** Turn on two-step verification: who gets into the console gets the machine.

## Build and test

    cargo test
    cargo build --release
    deploy/loadtest.sh 10000     # Linux: server and 10,000 clients with TLS on this machine

The binaries of the releases are built by GitHub Actions from this source, for musl: they need no library.

Apache License 2.0.
