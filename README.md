<h1 align="center">🐧 Linux Server Hardening Handbook</h1>

<p align="center">
  <b>A practical, step-by-step guide to securing an Ubuntu / Debian server — with ready-to-use configs and an audit script that checks everything for you.</b>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Ubuntu-22.04%20%7C%2024.04-E95420?logo=ubuntu&logoColor=white" alt="Ubuntu">
  <img src="https://img.shields.io/badge/Debian-12-A81D33?logo=debian&logoColor=white" alt="Debian">
  <img src="https://img.shields.io/badge/audit.sh-read--only-3fb950" alt="read-only audit">
  <img src="https://github.com/aitanibadova-commits/linux-hardening-handbook/actions/workflows/ci.yml/badge.svg" alt="CI">
  <img src="https://img.shields.io/badge/license-CC%20BY%204.0-lightgrey" alt="license">
</p>

---

Most servers are not broken into with zero-days. They fall to **weak SSH passwords, missing updates, services
listening on the internet that nobody remembers, and nobody looking at the logs.** This handbook fixes those,
in order of impact, and explains *why* each setting exists — so you can make your own decisions instead of
pasting commands blindly.

```bash
git clone https://github.com/aitanibadova-commits/linux-hardening-handbook
cd linux-hardening-handbook
sudo ./audit.sh          # read-only: shows what to fix, changes nothing
```

<details>
<summary><b>📸 Example audit output</b></summary>

```text
linux-hardening-handbook audit — web-01, kernel 6.8.0-49-generic, 2026-12-11 23:40:12

3. SSH
  [FAIL] PermitRootLogin is 'without-password'
         → set 'PermitRootLogin no'
  [FAIL] SSH accepts passwords
         → use keys, then set 'PasswordAuthentication no'
  [PASS] keyboard-interactive authentication disabled
  [WARN] MaxAuthTries 6
         → 4 or less slows down brute force

5. Kernel (sysctl)
  [PASS] kernel.randomize_va_space = 2
  [WARN] kernel.kptr_restrict = 0 (want 1)
         → hide kernel pointers from unprivileged users
  ...
Summary: 21 passed, 17 warnings, 3 failed, 2 skipped — score 68/100
```
</details>

## 📑 Contents

| # | Section | Effort | Impact |
|---|---|---|---|
| 0 | [Before you start](#0-before-you-start) | 5 min | — |
| 1 | [Updates](#1-updates) | 5 min | 🔴 critical |
| 2 | [Users and sudo](#2-users-and-sudo) | 10 min | 🔴 critical |
| 3 | [SSH](#3-ssh) | 15 min | 🔴 critical |
| 4 | [Firewall](#4-firewall) | 15 min | 🔴 critical |
| 5 | [Kernel parameters](#5-kernel-parameters-sysctl) | 5 min | 🟠 high |
| 6 | [Filesystem](#6-filesystem) | 15 min | 🟠 high |
| 7 | [Logging and auditing](#7-logging-and-auditing) | 20 min | 🟠 high |
| 8 | [Services and sandboxing](#8-services-and-systemd-sandboxing) | 30 min | 🟠 high |
| 9 | [Brute-force protection](#9-brute-force-protection) | 10 min | 🟡 medium |
| 10 | [File integrity and malware scanning](#10-file-integrity-and-malware-scanning) | 15 min | 🟡 medium |
| 11 | [Backups](#11-backups) | 30 min | 🔴 critical |
| 12 | [If you think you were hacked](#12-if-you-think-you-were-hacked) | — | — |
| | [Quick checklist](#-quick-checklist) · [Configs](#-configs-in-this-repository) · [References](#-references) | | |

---

## 0. Before you start

**Rule #1: never lock yourself out.** Almost every mistake in hardening is "I changed SSH / the firewall and can't log in anymore".

- Keep **one SSH session open** while you change SSH or firewall settings, and test the new settings from a **second** terminal.
- Know how to reach the **out-of-band console** of your provider (web console / VNC / serial) before you start.
- Change **one thing at a time**, test, then continue.
- For firewall changes on a remote machine, schedule an automatic rollback (see [§4](#4-firewall)).

**Threat model.** This guide targets an internet-facing server (web, API, VPN, small business). The attacker is
an automated scanner or an opportunist, not a nation-state. That covers the vast majority of real incidents.

---

## 1. Updates

Unpatched software is the most common way in. Automate security updates and reboot when the kernel changes.

```bash
sudo apt update && sudo apt full-upgrade
sudo apt install unattended-upgrades needrestart
sudo dpkg-reconfigure -plow unattended-upgrades     # answer "Yes"
```

Check that it is on:

```bash
cat /etc/apt/apt.conf.d/20auto-upgrades
# APT::Periodic::Update-Package-Lists "1";
# APT::Periodic::Unattended-Upgrade "1";
```

Optional, in `/etc/apt/apt.conf.d/50unattended-upgrades`:

```text
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "04:00";
Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";
```

> **Why automatic reboots?** A patched kernel or `libc` is not used until you reboot (or restart the services).
> `ls /var/run/reboot-required` tells you if one is pending. If a 04:00 reboot is not acceptable, use livepatching
> (Ubuntu Pro) or schedule maintenance windows — but do not skip them.

---

## 2. Users and sudo

### Work as a normal user, never as root

```bash
sudo adduser maga
sudo usermod -aG sudo maga        # Debian/Ubuntu ("wheel" on RHEL)
sudo passwd -l root               # lock root's password: root is reached through sudo only
```

### Audit accounts

```bash
awk -F: '$3 == 0' /etc/passwd                            # only "root" should have UID 0
sudo awk -F: '$2 == ""' /etc/shadow                      # accounts with no password at all
awk -F: '$7 !~ /(nologin|false)$/' /etc/passwd           # accounts that can log in
lastlog | grep -v 'Never logged in'                      # who has logged in, and when
```

A second account with UID 0 or an unknown account with a shell is a classic **backdoor**: investigate immediately.

### Harden sudo — `sudo visudo -f /etc/sudoers.d/hardening`

```text
Defaults use_pty                      # the command cannot inject keystrokes into your terminal
Defaults logfile="/var/log/sudo.log"
Defaults timestamp_timeout=5          # re-ask the password after 5 minutes
Defaults passwd_tries=3
```

Avoid `NOPASSWD:` rules for humans. If a script needs root, give it **one specific command**:
`deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart myapp`.

### Password quality (for the passwords that still exist)

```bash
sudo apt install libpam-pwquality
# /etc/security/pwquality.conf
minlen = 14
dcredit = -1
ucredit = -1
lcredit = -1
```

---

## 3. SSH

SSH is the front door. Every public IPv4 address receives SSH brute-force attempts within minutes of going online.

### Step 1 — keys, not passwords

On **your computer**:

```bash
ssh-keygen -t ed25519 -C "maga@laptop"          # protect it with a passphrase
ssh-copy-id maga@server
ssh maga@server                                 # must work without a password prompt
```

### Step 2 — the hardened config

Copy [`configs/sshd_config.d/10-hardening.conf`](configs/sshd_config.d/10-hardening.conf) to
`/etc/ssh/sshd_config.d/`. A drop-in file survives package upgrades that rewrite `sshd_config`.

```bash
sudo groupadd ssh-users && sudo usermod -aG ssh-users maga
sudo cp configs/sshd_config.d/10-hardening.conf /etc/ssh/sshd_config.d/
sudo sshd -t                      # syntax check: must print nothing
sudo systemctl reload ssh
# now, from a SECOND terminal:
ssh maga@server
```

What the important lines do:

| Setting | Why |
|---|---|
| `PermitRootLogin no` | attackers always try `root`; with it disabled they must guess a username too |
| `PasswordAuthentication no` + `KbdInteractiveAuthentication no` | brute force becomes pointless: there is nothing to guess |
| `AllowGroups ssh-users` | an account created by a compromised app (e.g. `www-data`) can never log in over SSH |
| `MaxAuthTries 3`, `LoginGraceTime 20` | each connection gets 3 tries and 20 seconds |
| `X11Forwarding no`, `AllowAgentForwarding no`, `AllowTcpForwarding no` | features a server rarely needs, each one an attack surface |
| `LogLevel VERBOSE` | logs **which key** was used for each login — essential when investigating |
| `KexAlgorithms`, `Ciphers`, `MACs` | only modern algorithms (needs OpenSSH 8.5+; Ubuntu 22.04+ and Debian 12 are fine) |

> **Changing the SSH port** (e.g. to 2222) does not make SSH more secure, but it cuts log noise from scanners by ~99 %.
> If you do it, update the firewall *first*. With key-only auth and fail2ban, it is optional.

### Step 3 — check with an external tool

```bash
pip install ssh-audit && ssh-audit server
```

### Optional: second factor

`libpam-google-authenticator` adds a TOTP code on top of the key (`AuthenticationMethods publickey,keyboard-interactive`).
Worth it for bastion hosts.

---

## 4. Firewall

**Default deny**: drop everything coming in, then open only what you serve.

### Option A — nftables (recommended, the modern Linux firewall)

The full ruleset is in [`configs/nftables.conf`](configs/nftables.conf): SSH rate-limited per source address
(IPv4 and IPv6), HTTP/HTTPS/HTTP3 open, ICMP allowed but rate-limited, dropped packets logged without flooding.

```bash
sudo apt install nftables
sudo cp configs/nftables.conf /etc/nftables.conf
sudo nft -c -f /etc/nftables.conf                    # check syntax without applying

# safety net: if you lock yourself out, the rules are flushed in 5 minutes
sudo systemd-run --on-active=5m --unit=nft-rollback nft flush ruleset
sudo nft -f /etc/nftables.conf
# reconnect from a new terminal; if it works, cancel the rollback:
sudo systemctl stop nft-rollback.timer
sudo systemctl enable nftables
```

The core of it:

```nft
chain input {
    type filter hook input priority filter; policy drop;
    ct state established,related accept      # replies to connections we started
    ct state invalid drop
    iif "lo" accept
    tcp dport 22 ct state new add @ssh_rate4 { ip saddr limit rate 4/minute burst 4 packets } accept
    tcp dport { 80, 443 } accept
}
```

### Option B — ufw (simpler)

```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw limit 22/tcp              # allow, with rate limiting
sudo ufw allow 80,443/tcp
sudo ufw enable
sudo ufw status verbose
```

### ⚠️ Docker bypasses your firewall

Docker writes its own iptables rules: `docker run -p 5432:5432` publishes the port to **the whole internet**,
whatever ufw says. Bind to localhost instead:

```bash
docker run -p 127.0.0.1:5432:5432 postgres
```

### What is actually listening?

```bash
sudo ss -tulpn
```

Anything on `0.0.0.0` or `[::]` that is not meant to be public (databases, Redis, admin panels, metrics)
should listen on `127.0.0.1` instead. Redis, MongoDB and Elasticsearch exposed to the internet are among the most
common causes of data leaks.

---

## 5. Kernel parameters (sysctl)

[`configs/sysctl.d/90-hardening.conf`](configs/sysctl.d/90-hardening.conf) — apply with:

```bash
sudo cp configs/sysctl.d/90-hardening.conf /etc/sysctl.d/
sudo sysctl --system
```

| Parameter | Value | What it prevents |
|---|---|---|
| `kernel.randomize_va_space` | 2 | full ASLR: memory addresses differ on every run, so exploits can't hardcode them |
| `kernel.kptr_restrict` | 2 | kernel addresses in `/proc` are hidden; they help defeat kernel ASLR |
| `kernel.dmesg_restrict` | 1 | only root reads the kernel log (it leaks addresses and hardware details) |
| `kernel.yama.ptrace_scope` | 1 | a process can only debug its own children: malware can't read your SSH agent or browser memory |
| `kernel.unprivileged_bpf_disabled` | 1 | unprivileged eBPF has been the entry point of many kernel exploits |
| `net.core.bpf_jit_harden` | 2 | hardens the BPF JIT against JIT spraying |
| `kernel.kexec_load_disabled` | 1 | no loading a new kernel at runtime (a rootkit technique) |
| `fs.protected_symlinks` / `hardlinks` | 1 | blocks classic `/tmp` symlink races against root processes |
| `fs.protected_fifos` / `regular` | 2 | same idea for FIFOs and regular files in sticky directories |
| `fs.suid_dumpable` | 0 | setuid programs never write core dumps (which may contain password hashes) |
| `net.ipv4.tcp_syncookies` | 1 | the server keeps answering during a SYN flood |
| `net.ipv4.conf.*.rp_filter` | 1 | drops packets with spoofed source addresses |
| `net.ipv4.conf.*.accept_redirects` | 0 | ICMP redirects can silently reroute your traffic through an attacker |
| `net.ipv4.conf.*.send_redirects` | 0 | only routers should send them |
| `net.ipv4.conf.*.accept_source_route` | 0 | senders must not choose the route of their packets |
| `net.ipv4.conf.all.log_martians` | 1 | logs packets with impossible addresses (often spoofing) |

> **Docker, Kubernetes and VPN servers** need `net.ipv4.ip_forward = 1`. The file sets it to 0 with a comment.

---

## 6. Filesystem

### `/tmp` and `/dev/shm` without execution

Malware usually lands in world-writable directories first. `noexec` stops it from running there directly.

```bash
# /tmp as tmpfs (RAM), using systemd's unit
# (Ubuntu ships it in /usr/share/systemd; Debian 13+ enables it by default)
[ -f /etc/systemd/system/tmp.mount ] || sudo cp /usr/share/systemd/tmp.mount /etc/systemd/system/
sudo systemctl enable --now tmp.mount
sudo systemctl edit tmp.mount
#   [Mount]
#   Options=mode=1777,strictatime,nosuid,nodev,noexec,size=2G

# /dev/shm: add to /etc/fstab
tmpfs  /dev/shm  tmpfs  defaults,nosuid,nodev,noexec  0  0
sudo mount -o remount /dev/shm
findmnt /tmp /dev/shm
```

> `noexec` is a speed bump, not a wall: `bash /tmp/x.sh` still works. Some installers that build in `/tmp` break;
> set `TMPDIR=/var/tmp` for them.

### Find dangerous permissions

```bash
# setuid / setgid binaries: each one runs with its owner's rights — know every one of them
sudo find / -xdev \( -perm -4000 -o -perm -2000 \) -type f -exec ls -l {} \;

# world-writable files outside /tmp
sudo find / -xdev -type f -perm -0002 ! -path '/proc/*' ! -path '/tmp/*' ! -path '/var/tmp/*'

# files owned by deleted users
sudo find / -xdev \( -nouser -o -nogroup \)
```

A setuid binary that is not from a package (`dpkg -S /path/to/file` finds nothing) is a strong sign of compromise.

### Sensible defaults

```bash
# /etc/login.defs
UMASK 027                  # new files: owner rw, group r, others nothing
sudo chmod 640 /etc/shadow /etc/gshadow
sudo chmod 700 /root
```

---

## 7. Logging and auditing

You can't respond to what you can't see.

### Keep logs across reboots

```bash
sudo mkdir -p /var/log/journal
sudo systemctl restart systemd-journald
journalctl --disk-usage
```

### Commands every admin should know

```bash
journalctl -u ssh --since "1 hour ago"           # SSH logins
journalctl _COMM=sudo --since today              # sudo usage
last -a | head                                   # recent logins with source IPs
lastb | head                                     # failed logins (root)
grep "Accepted" /var/log/auth.log | awk '{print $9, $11}' | sort | uniq -c   # who logged in from where
```

### auditd: a tamper-resistant record of what happened

```bash
sudo apt install auditd
sudo cp configs/audit/hardening.rules /etc/audit/rules.d/
sudo augenrules --load
sudo auditctl -l
```

The rules in [`configs/audit/hardening.rules`](configs/audit/hardening.rules) watch:

- account and authentication files (`/etc/passwd`, `shadow`, `sudoers`, PAM)
- SSH config and root's authorized keys
- persistence locations: cron, systemd units, `/etc/ld.so.preload`
- **every command executed as root by a logged-in user**
- kernel module loading and clock changes

Search them by key:

```bash
sudo ausearch -k identity -i          # who changed users or passwords
sudo ausearch -k root_cmd -i | tail   # commands run as root
sudo aureport --summary
```

Once the rules are stable, uncomment `-e 2`: the rules become immutable until reboot, so an attacker with root
cannot quietly switch auditing off.

### Ship logs off the machine

Logs on a compromised machine can be erased. Send them elsewhere: `rsyslog` to a log server, Vector / Fluent Bit,
or a hosted service. Even a nightly `rsync` of `/var/log` to another host is better than nothing.

---

## 8. Services and systemd sandboxing

### Fewer services, smaller attack surface

```bash
systemctl list-units --type=service --state=running
sudo ss -tulpn
sudo systemctl disable --now cups avahi-daemon bluetooth   # typical desktop leftovers on servers
sudo apt purge telnetd rsh-server tftpd-hpa xinetd         # legacy, unencrypted
```

### Sandbox your own services

systemd can isolate a service with a few lines — often more effectively than anything you could add to the app.
Score your services first:

```bash
systemd-analyze security                 # every service, 0 = locked down, 10 = fully exposed
systemd-analyze security myapp.service   # details for one
```

Then apply [`configs/systemd/sandbox-override.conf`](configs/systemd/sandbox-override.conf):

```bash
sudo systemctl edit myapp.service        # paste, adjust ReadWritePaths
sudo systemctl restart myapp
systemd-analyze security myapp.service   # typically goes from ~9.6 to ~2
```

| Directive | Effect |
|---|---|
| `NoNewPrivileges=yes` | setuid binaries can't raise privileges from inside the service |
| `ProtectSystem=strict` + `ReadWritePaths=` | the whole filesystem is read-only except the listed paths |
| `ProtectHome=yes`, `PrivateTmp=yes` | no access to `/home`; a private `/tmp` |
| `CapabilityBoundingSet=` | no Linux capabilities at all (add `CAP_NET_BIND_SERVICE` only for ports < 1024) |
| `SystemCallFilter=@system-service` | only the system calls normal services use; `@mount`, `@debug`, `@privileged` are refused |
| `RestrictAddressFamilies=` | e.g. no raw sockets, no netlink |
| `MemoryDenyWriteExecute=yes` | no memory that is both writable and executable (breaks JITs: Node, Java) |

A web app sandboxed like this, even with a remote-code-execution bug, can't read `/etc/shadow`, can't write
outside its data directory, and can't load kernel modules.

---

## 9. Brute-force protection

With key-only SSH, brute force can't succeed, but it still fills logs and wastes resources. fail2ban bans IPs that
keep failing.

```bash
sudo apt install fail2ban
sudo cp configs/fail2ban/jail.local /etc/fail2ban/jail.local
sudo systemctl restart fail2ban
sudo fail2ban-client status sshd
```

[`configs/fail2ban/jail.local`](configs/fail2ban/jail.local) uses the systemd journal and nftables, bans for one hour,
**doubles the ban for repeat offenders** (up to a week) and has a `recidive` jail for IPs that keep coming back.

Unban yourself: `sudo fail2ban-client set sshd unbanip 203.0.113.7`.

Alternatives: **sshguard** (lighter), **CrowdSec** (shares blocklists between servers).

---

## 10. File integrity and malware scanning

### Know when system files change

After a break-in, attackers modify `/etc/passwd`, drop cron jobs, replace binaries. A file integrity monitor
compares the system with a known-good baseline.

**AIDE** (packaged):

```bash
sudo apt install aide
sudo aideinit                         # create the baseline (takes a while)
sudo aide --check
```

**[integrity-guard](https://github.com/aitanibadova-commits/integrity-guard)** — my lightweight C++ alternative with
an HMAC-signed baseline (an attacker who edits the baseline gets caught too):

```bash
export IG_KEY="$(openssl rand -hex 32)"     # store it off the server
sudo -E ig init /etc -o /var/lib/ig/etc.ig -k IG_KEY
sudo -E ig check /etc -b /var/lib/ig/etc.ig -k IG_KEY
```

Create the baseline **right after installation**, before the server is exposed, and keep a copy off-site.

### Scan for webshells, reverse shells and miners

**[sigscan](https://github.com/aitanibadova-commits/sigscan)** scans files with signatures for PHP webshells,
reverse-shell one-liners, cron download-and-execute persistence, leaked private keys and crypto miners:

```bash
sigscan -r rules/ /var/www /etc/cron.d /tmp /var/tmp /dev/shm
```

Also worth knowing: **rkhunter** and **chkrootkit** (rootkit checks), **Lynis** (a broad audit tool), **ClamAV**.

### Check the hardening of your own binaries

**[binscope](https://github.com/aitanibadova-commits/binscope)** shows whether a binary was built with PIE, NX,
RELRO, stack canaries and FORTIFY — useful for software you compile yourself:

```bash
binscope /usr/local/bin/*
```

---

## 11. Backups

Ransomware, a bad `rm -rf`, a dead disk: backups are the only fix for all of them. Follow **3-2-1**:
**3** copies, on **2** different media, **1** off-site — and ideally one that the server itself **cannot delete**.

```bash
sudo apt install restic
export RESTIC_REPOSITORY=sftp:backup@backup-host:/srv/restic/web-01
export RESTIC_PASSWORD_FILE=/root/.restic-pass
restic init
restic backup /etc /var/www /var/lib/postgresql-dumps --exclude-caches
restic forget --keep-daily 7 --keep-weekly 4 --keep-monthly 6 --prune
```

- Dump databases first (`pg_dump`, `mysqldump`) instead of copying their live files.
- Use **append-only** storage when possible (restic `rest-server --append-only`, S3 object lock) so an attacker
  with root on the server can't wipe the backups.
- **A backup you have never restored is not a backup.** Test a restore every month.

---

## 12. If you think you were hacked

Stay calm and don't destroy evidence.

1. **Don't reboot and don't delete anything yet.** Memory and running processes are evidence.
2. **Isolate** the machine at the network level (provider firewall / security group) while keeping your own access.
3. **Collect** what is volatile:
   ```bash
   date; uptime; w; last -a | head -30
   ps auxf > /root/ir-ps.txt
   ss -tupan > /root/ir-net.txt
   ls -la /tmp /var/tmp /dev/shm
   crontab -l; ls -la /etc/cron.*; systemctl list-timers --all
   find / -xdev -mtime -3 -type f 2>/dev/null | grep -v '^/proc' > /root/ir-recent.txt
   cat /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys
   ```
   Copy the results **off the machine**.
4. **Look for persistence**: new users, SSH keys, cron jobs, systemd units and timers, `/etc/ld.so.preload`,
   modified binaries (`debsums -c` lists files that differ from their packages).
5. **Rotate every secret** the machine had: SSH keys, API tokens, database passwords, cloud credentials.
6. **Rebuild from a clean image** and restore data from a backup taken *before* the intrusion.
   A cleaned system can never be fully trusted again.
7. **Find the entry point** (logs, outdated software, exposed service) and close it, or it will happen again.

---

## ✅ Quick checklist

- [ ] automatic security updates on, reboots scheduled
- [ ] personal user with sudo; root password locked
- [ ] SSH: keys only, `PermitRootLogin no`, `AllowGroups`
- [ ] firewall: default deny, only needed ports open
- [ ] nothing internal listens on `0.0.0.0` (databases, Redis, admin panels)
- [ ] Docker ports bound to `127.0.0.1` unless public on purpose
- [ ] sysctl hardening applied
- [ ] `/tmp` and `/dev/shm` mounted `nodev,nosuid,noexec`
- [ ] persistent journald, auditd running with rules
- [ ] logs shipped to another machine
- [ ] unused services removed; own services sandboxed with systemd
- [ ] fail2ban (or sshguard / CrowdSec) active
- [ ] file integrity baseline created and stored off-site
- [ ] backups: 3-2-1, append-only, **restore tested**
- [ ] `sudo ./audit.sh` shows no FAIL

---

## 📂 Configs in this repository

```
audit.sh                                   read-only audit, ~45 checks in 8 areas
configs/
  sshd_config.d/10-hardening.conf          SSH (validated with sshd -t)
  nftables.conf                            default-deny firewall (validated with nft -c)
  sysctl.d/90-hardening.conf               kernel parameters
  fail2ban/jail.local                      incremental bans, recidive jail
  audit/hardening.rules                    auditd rules
  systemd/sandbox-override.conf            service sandbox template
```

CI checks `audit.sh` with ShellCheck, runs it on Ubuntu, and validates the nftables and SSH configs with the real
tools on every push.

---

## 📚 References

- [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks) — the industry-standard hardening baselines
- [Kernel Self Protection Project — recommended settings](https://kspp.github.io/Recommended_Settings)
- [Mozilla OpenSSH guidelines](https://infosec.mozilla.org/guidelines/openssh)
- [ssh-audit](https://github.com/jtesta/ssh-audit) · [Lynis](https://github.com/CISOfy/lynis)
- `man systemd.exec` — every sandboxing directive explained
- [nftables wiki](https://wiki.nftables.org/)

Contributions and corrections are welcome: open an issue or a pull request.

## License

Text: [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Scripts and configs: MIT.
