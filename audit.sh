#!/usr/bin/env bash
# audit.sh — read-only security audit of a Linux server, companion to the handbook.
#
#   sudo ./audit.sh            full report
#   sudo ./audit.sh --quiet    only problems
#   ./audit.sh --no-color
#
# It changes nothing. Exit code: 0 if no FAIL, 1 otherwise.
set -uo pipefail

QUIET=0
COLOR=1
for arg in "$@"; do
    case "$arg" in
        -q|--quiet) QUIET=1 ;;
        --no-color) COLOR=0 ;;
        -h|--help) sed -n '2,9p' "$0"; exit 0 ;;
        *) echo "unknown option: $arg" >&2; exit 2 ;;
    esac
done
[[ -t 1 ]] || COLOR=0

if (( COLOR )); then
    G=$'\e[32m'; Y=$'\e[33m'; R=$'\e[31m'; B=$'\e[1m'; D=$'\e[90m'; N=$'\e[0m'
else
    G=; Y=; R=; B=; D=; N=
fi

PASS=0; WARN=0; FAIL=0; SKIP=0
pass() { PASS=$((PASS + 1)); (( QUIET )) || printf '  %s[PASS]%s %s\n' "$G" "$N" "$1"; }
warn() { WARN=$((WARN + 1)); printf '  %s[WARN]%s %s\n' "$Y" "$N" "$1"; [[ -n "${2:-}" ]] && printf '         %s→ %s%s\n' "$D" "$2" "$N"; }
fail() { FAIL=$((FAIL + 1)); printf '  %s[FAIL]%s %s\n' "$R" "$N" "$1"; [[ -n "${2:-}" ]] && printf '         %s→ %s%s\n' "$D" "$2" "$N"; }
skip() { SKIP=$((SKIP + 1)); (( QUIET )) || printf '  %s[SKIP]%s %s\n' "$D" "$N" "$1"; }
section() { (( QUIET )) || printf '\n%s%s%s\n' "$B" "$1" "$N"; }
have() { command -v "$1" >/dev/null 2>&1; }

IS_ROOT=0
[[ $EUID -eq 0 ]] && IS_ROOT=1

printf '%slinux-hardening-handbook audit%s — %s, kernel %s, %s\n' "$B" "$N" "$(hostname)" "$(uname -r)" "$(date '+%F %T')"
(( IS_ROOT )) || printf '%sNot running as root: some checks will be skipped.%s\n' "$Y" "$N"

# ---------------------------------------------------------------------------------------
section "1. Updates"
if have apt-get; then
    pending=$(apt-get -s -o Debug::NoLocking=true upgrade 2>/dev/null | grep -c '^Inst' || true)
    security=$(apt-get -s -o Debug::NoLocking=true upgrade 2>/dev/null | grep '^Inst' | grep -ci security || true)
    if (( security > 0 )); then fail "$security pending security updates ($pending total)" "apt update && apt upgrade"
    elif (( pending > 0 )); then warn "$pending pending updates" "apt update && apt upgrade"
    else pass "no pending updates (as of the last apt update)"; fi
    if dpkg -s unattended-upgrades >/dev/null 2>&1 && grep -qs '"1"' /etc/apt/apt.conf.d/20auto-upgrades; then
        pass "unattended-upgrades is enabled"
    else
        warn "automatic security updates are not enabled" "apt install unattended-upgrades && dpkg-reconfigure -plow unattended-upgrades"
    fi
elif have dnf; then
    if systemctl is-enabled dnf-automatic.timer >/dev/null 2>&1 || systemctl is-enabled dnf-automatic-install.timer >/dev/null 2>&1; then
        pass "dnf-automatic is enabled"
    else
        warn "automatic updates are not enabled" "dnf install dnf-automatic && systemctl enable --now dnf-automatic-install.timer"
    fi
else
    skip "unknown package manager"
fi
if [[ -f /var/run/reboot-required ]]; then warn "a reboot is required to finish updates (new kernel or libc)"; fi

# ---------------------------------------------------------------------------------------
section "2. Accounts"
uid0=$(awk -F: '$3 == 0 && $1 != "root" {print $1}' /etc/passwd | tr '\n' ' ')
if [[ -n "$uid0" ]]; then fail "accounts other than root with UID 0: $uid0" "a second UID 0 account is a classic backdoor"
else pass "only root has UID 0"; fi

if (( IS_ROOT )); then
    empty=$(awk -F: '$2 == "" {print $1}' /etc/shadow | tr '\n' ' ')
    if [[ -n "$empty" ]]; then fail "accounts with an empty password: $empty" "passwd -l <user>"
    else pass "no account has an empty password"; fi
    root_pw=$(awk -F: '$1 == "root" {print substr($2,1,1)}' /etc/shadow)
    if [[ "$root_pw" == "!" || "$root_pw" == "*" ]]; then pass "root password login is locked"
    else warn "root has a usable password" "use sudo; lock it with: passwd -l root"; fi
else
    skip "empty passwords (needs root to read /etc/shadow)"
fi

shells=$(awk -F: '$3 >= 1000 && $3 < 65534 && $7 !~ /(nologin|false)$/ {print $1}' /etc/passwd | tr '\n' ' ')
pass "human accounts with a login shell: ${shells:-none}"

if grep -Eqs '^\s*Defaults\s+.*use_pty' /etc/sudoers /etc/sudoers.d/* 2>/dev/null; then pass "sudo runs commands in a pty (use_pty)"
elif (( IS_ROOT )); then warn "sudo 'Defaults use_pty' not set" "prevents a sudo'd program from injecting into your terminal"
else skip "sudoers (needs root)"; fi
nopasswd=$(grep -Ehs '^[^#].*NOPASSWD' /etc/sudoers /etc/sudoers.d/* 2>/dev/null | head -3)
[[ -n "$nopasswd" ]] && warn "NOPASSWD sudo rules exist" "$(echo "$nopasswd" | head -1)"

# ---------------------------------------------------------------------------------------
section "3. SSH"
if have sshd && (( IS_ROOT )); then
    cfg=$(sshd -T 2>/dev/null)
    get() { awk -v k="$1" '$1 == k {print $2; exit}' <<< "$cfg"; }
    [[ "$(get permitrootlogin)" == "no" ]] && pass "PermitRootLogin no" || fail "PermitRootLogin is '$(get permitrootlogin)'" "set 'PermitRootLogin no'"
    [[ "$(get passwordauthentication)" == "no" ]] && pass "password authentication disabled" || fail "SSH accepts passwords" "use keys, then set 'PasswordAuthentication no'"
    [[ "$(get kbdinteractiveauthentication)" == "no" ]] && pass "keyboard-interactive authentication disabled" || warn "KbdInteractiveAuthentication is enabled" "can re-enable password logins through PAM"
    (( $(get maxauthtries) <= 4 )) && pass "MaxAuthTries $(get maxauthtries)" || warn "MaxAuthTries $(get maxauthtries)" "4 or less slows down brute force"
    [[ "$(get x11forwarding)" == "no" ]] && pass "X11 forwarding disabled" || warn "X11Forwarding is on" "turn it off on servers"
    [[ "$(get permitemptypasswords)" == "no" ]] && pass "empty passwords refused" || fail "PermitEmptyPasswords is on"
    if [[ -n "$(get allowusers)$(get allowgroups)" ]]; then pass "logins restricted with AllowUsers/AllowGroups"
    else warn "no AllowUsers / AllowGroups" "e.g. 'AllowGroups ssh-users'"; fi
elif have sshd; then
    skip "sshd configuration (needs root for sshd -T)"
else
    pass "no SSH server installed"
fi

# ---------------------------------------------------------------------------------------
section "4. Firewall"
fw=""
if have nft && (( IS_ROOT )) && nft list ruleset 2>/dev/null | grep -q 'hook input'; then
    fw="nftables"
    if nft list ruleset | grep -A3 'hook input' | grep -q 'policy drop'; then pass "nftables input policy is drop"
    else warn "nftables is loaded but the input policy is not drop" "default-deny: only open what you need"; fi
fi
if [[ -z "$fw" ]] && have ufw && (( IS_ROOT )) && ufw status 2>/dev/null | grep -q 'Status: active'; then fw="ufw"; pass "ufw is active"; fi
if [[ -z "$fw" ]] && systemctl is-active firewalld >/dev/null 2>&1; then fw="firewalld"; pass "firewalld is active"; fi
if [[ -z "$fw" ]]; then
    if (( IS_ROOT )); then fail "no active firewall found" "see section 4 of the handbook (nftables or ufw)"
    else skip "firewall (needs root)"; fi
fi

if have ss; then
    exposed=$(ss -Htuln 2>/dev/null | awk '{print $5}' | grep -Ev '^(127\.|\[::1\]|::1)' | sed 's/.*://' | sort -un | tr '\n' ' ')
    if [[ -n "$exposed" ]]; then warn "ports listening on all interfaces: $exposed" "bind internal services to 127.0.0.1; check: ss -tulpn"
    else pass "no service listens on a public interface"; fi
fi

if systemctl is-active fail2ban >/dev/null 2>&1 || systemctl is-active sshguard >/dev/null 2>&1 || systemctl is-active crowdsec >/dev/null 2>&1; then
    pass "brute-force protection is running (fail2ban / sshguard / crowdsec)"
else
    warn "no brute-force protection service" "apt install fail2ban"
fi

# ---------------------------------------------------------------------------------------
section "5. Kernel (sysctl)"
check_sysctl() {
    local key=$1 want=$2 why=$3 have
    have=$(sysctl -n "$key" 2>/dev/null) || { skip "$key (not available on this kernel, or needs root)"; return; }
    if [[ "$have" -ge "$want" ]] 2>/dev/null; then pass "$key = $have"
    else warn "$key = $have (want $want)" "$why"; fi
}
check_sysctl_eq() {
    local key=$1 want=$2 why=$3 have
    have=$(sysctl -n "$key" 2>/dev/null) || { skip "$key (not available on this kernel, or needs root)"; return; }
    if [[ "$have" == "$want" ]]; then pass "$key = $have"
    else warn "$key = $have (want $want)" "$why"; fi
}
check_sysctl    kernel.randomize_va_space 2           "full ASLR"
check_sysctl    kernel.kptr_restrict 1                "hide kernel pointers from unprivileged users"
check_sysctl    kernel.dmesg_restrict 1               "kernel log can leak addresses"
check_sysctl    kernel.yama.ptrace_scope 1            "stop processes from reading each other's memory"
check_sysctl    kernel.unprivileged_bpf_disabled 1    "unprivileged eBPF has a long history of exploits"
check_sysctl    net.core.bpf_jit_harden 2             "JIT spraying protection"
check_sysctl    fs.protected_symlinks 1               "symlink attacks in /tmp"
check_sysctl    fs.protected_hardlinks 1              "hardlink attacks"
check_sysctl    fs.protected_fifos 2                  "FIFO attacks in sticky directories"
check_sysctl    fs.protected_regular 2                "file-creation attacks in sticky directories"
check_sysctl_eq fs.suid_dumpable 0                    "setuid programs must not dump core (secrets in memory)"
check_sysctl    net.ipv4.tcp_syncookies 1             "SYN flood protection"
check_sysctl    net.ipv4.conf.all.rp_filter 1         "drop spoofed source addresses"
check_sysctl_eq net.ipv4.conf.all.accept_redirects 0  "ICMP redirects can reroute your traffic"
check_sysctl_eq net.ipv4.conf.all.send_redirects 0    "only routers send redirects"
check_sysctl_eq net.ipv4.conf.all.accept_source_route 0 "source routing lets senders choose the path"
check_sysctl_eq net.ipv6.conf.all.accept_redirects 0  "same for IPv6"
check_sysctl    net.ipv4.conf.all.log_martians 1      "log impossible source addresses"

# ---------------------------------------------------------------------------------------
section "6. Filesystem"
check_mount() {
    local mp=$1 opts
    opts=$(findmnt -no OPTIONS "$mp" 2>/dev/null | tail -n1); [[ -n "$opts" ]] || { warn "$mp is not a separate mount" "mount it with nodev,nosuid,noexec (handbook §6)"; return; }
    local missing=""
    for o in nodev nosuid noexec; do [[ ",$opts," == *",$o,"* ]] || missing+="$o "; done
    if [[ -z "$missing" ]]; then pass "$mp mounted with nodev,nosuid,noexec"
    else warn "$mp is missing: $missing" "attackers love dropping binaries in $mp"; fi
}
check_mount /tmp
check_mount /dev/shm

for f in /etc/shadow /etc/gshadow; do
    [[ -e $f ]] || continue
    perm=$(stat -c '%a' "$f")
    if (( 8#$perm & 8#007 )); then fail "$f is readable by everyone ($perm)" "chmod 640 $f"
    else pass "$f permissions $perm"; fi
done
if (( IS_ROOT )); then
    ww=$(find /etc /usr /bin /sbin -xdev -type f -perm -0002 2>/dev/null | head -5)
    if [[ -n "$ww" ]]; then fail "world-writable system files found" "$(echo "$ww" | tr '\n' ' ')"
    else pass "no world-writable files in /etc, /usr, /bin, /sbin"; fi
    suid_count=$(find / -xdev \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null | wc -l)
    pass "$suid_count setuid/setgid files (review them: find / -xdev -perm -4000 -type f)"
    unowned=$(find / -xdev \( -nouser -o -nogroup \) 2>/dev/null | head -3)
    [[ -n "$unowned" ]] && warn "files without an owner (left over from deleted users)" "$(echo "$unowned" | tr '\n' ' ')"
else
    skip "filesystem scans (need root)"
fi

# ---------------------------------------------------------------------------------------
section "7. Logging and auditing"
if systemctl is-active auditd >/dev/null 2>&1; then
    rules=$( (( IS_ROOT )) && auditctl -l 2>/dev/null | grep -vc 'No rules' || echo "?")
    pass "auditd is running ($rules rules)"
else
    warn "auditd is not running" "apt install auditd; see handbook §7 for rules"
fi
if [[ -d /var/log/journal ]] || grep -Eqs '^\s*Storage=persistent' /etc/systemd/journald.conf /etc/systemd/journald.conf.d/*.conf; then
    pass "journald keeps logs across reboots"
else
    warn "journald logs are lost on reboot" "mkdir -p /var/log/journal && systemctl restart systemd-journald"
fi
if have aide || have ig || have tripwire; then pass "a file integrity monitor is installed"
else warn "no file integrity monitoring" "aide, or integrity-guard (handbook §10)"; fi

# ---------------------------------------------------------------------------------------
section "8. Services"
if have systemctl; then
    for svc in telnet.socket rsh.socket rlogin.socket tftp.socket vsftpd avahi-daemon cups; do
        if systemctl is-active "$svc" >/dev/null 2>&1; then warn "$svc is running" "disable it unless you really need it: systemctl disable --now $svc"; fi
    done
    pass "$(systemctl list-units --type=service --state=running --no-legend 2>/dev/null | wc -l) services running (review: systemctl list-units --type=service --state=running)"
fi
if [[ "$(ulimit -c)" == "0" ]] || grep -Eqs '^\s*\*\s+hard\s+core\s+0' /etc/security/limits.conf /etc/security/limits.d/*; then
    pass "core dumps are disabled"
else
    warn "core dumps are allowed" "they can contain passwords and keys; set '* hard core 0'"
fi

# ---------------------------------------------------------------------------------------
TOTAL=$((PASS + WARN + FAIL))
SCORE=$(( TOTAL > 0 ? (PASS * 100 + WARN * 40) / TOTAL : 0 ))
printf '\n%sSummary:%s %s%d passed%s, %s%d warnings%s, %s%d failed%s, %d skipped — score %d/100\n' \
    "$B" "$N" "$G" "$PASS" "$N" "$Y" "$WARN" "$N" "$R" "$FAIL" "$N" "$SKIP" "$SCORE"
(( FAIL == 0 ))
