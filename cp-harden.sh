#!/usr/bin/env bash
# cp-harden.sh - Companion hardening script for jyu6058-eng/cp-audit
# Target: Ubuntu / Linux Mint / Debian practice images
# Safe by design: backs up configs before editing and prompts before risky changes.

set -u

if [ "${EUID:-$(id -u)}" -ne 0 ]; then
    echo "Please run as root: sudo bash $0"
    exit 1
fi

BACKUP_DIR="/root/cp-harden-backup-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BACKUP_DIR"

ask_yn() {
    local prompt="$1"
    local reply
    read -r -p "$prompt [y/N]: " reply
    case "$reply" in
        [yY]|[yY][eE][sS]) return 0 ;;
        *) return 1 ;;
    esac
}

backup_file() {
    local f="$1"
    if [ -f "$f" ]; then
        mkdir -p "$BACKUP_DIR/$(dirname "$f")"
        cp -a "$f" "$BACKUP_DIR/$f"
    fi
}

echo "============================================================"
echo "  cp-harden.sh  (Companion to cp-audit.sh)"
echo "  Backups will be saved to: $BACKUP_DIR"
echo "============================================================"
echo ""
echo "IMPORTANT: Finish your Forensics Questions BEFORE hardening"
echo "so you don't accidentally alter logs or running processes."
echo ""
if ! ask_yn "Continue with hardening?"; then
    echo "Exited without making changes."
    exit 0
fi

# Optional pre-hardening snapshot if cp-audit.sh is in the current directory
if [ -f "./cp-audit.sh" ] && [ ! -f "./before-harden.json" ]; then
    if ask_yn "Save a pre-hardening cp-audit.sh snapshot (before-harden.json)?"; then
        sh ./cp-audit.sh --no-readme --json ./before-harden.json >/dev/null 2>&1 || true
        echo "[+] Saved ./before-harden.json"
    fi
fi

# ------------------------------------------------------------
# 1. Check /etc/hosts FIRST (so apt updates aren't blocked)
# ------------------------------------------------------------
echo ""
echo "=== [1/10] Checking /etc/hosts (HOST_OVERRIDE) ==="
cat -n /etc/hosts
if ask_yn "Do you see suspicious overrides in /etc/hosts and want to edit it in nano?"; then
    backup_file /etc/hosts
    nano /etc/hosts
fi

# ------------------------------------------------------------
# 2. Lock root account (EMPTY_PASSWORD /etc/shadow root)
# ------------------------------------------------------------
echo ""
echo "=== [2/10] Locking root account ==="
backup_file /etc/shadow
passwd -l root
echo "[+] Root account locked."

# ------------------------------------------------------------
# 3. Core system file permissions
# ------------------------------------------------------------
echo ""
echo "=== [3/10] Tightening core file permissions ==="
chmod 644 /etc/passwd /etc/group
chmod 640 /etc/shadow /etc/gshadow
chown root:shadow /etc/shadow /etc/gshadow 2>/dev/null || true
chmod 440 /etc/sudoers
chmod 600 /etc/crontab 2>/dev/null || true
echo "[+] Core permissions applied."

# ------------------------------------------------------------
# 4. Persistent Kernel / sysctl hardening (KERNEL findings)
# ------------------------------------------------------------
echo ""
echo "=== [4/10] Applying persistent kernel (sysctl) hardening ==="
backup_file /etc/sysctl.conf
cat <<'EOF' > /etc/sysctl.d/99-cp-hardening.conf
# Persistent hardening matching cp-audit.sh KERNEL checks
fs.suid_dumpable = 0
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2
kernel.randomize_va_space = 2
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.ip_forward = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
EOF
sysctl --system >/dev/null 2>&1 || sysctl -p /etc/sysctl.d/99-cp-hardening.conf
echo "[+] Persistent sysctl settings written to /etc/sysctl.d/99-cp-hardening.conf and applied."

# ------------------------------------------------------------
# 5. LightDM autologin & guest account (AUTOLOGIN)
# ------------------------------------------------------------
echo ""
echo "=== [5/10] Hardening LightDM (if installed) ==="
if [ -d /etc/lightdm ]; then
    for cfg in /etc/lightdm/lightdm.conf /etc/lightdm/lightdm.conf.d/*.conf; do
        [ -f "$cfg" ] || continue
        backup_file "$cfg"
        sed -i -E 's/^([[:space:]]*autologin-user[[:space:]]*=)/# \1/' "$cfg"
        sed -i -E 's/^([[:space:]]*allow-guest[[:space:]]*=[[:space:]]*)true/\1false/i' "$cfg"
    done
    mkdir -p /etc/lightdm/lightdm.conf.d
    cat <<'EOF' > /etc/lightdm/lightdm.conf.d/99-cp-security.conf
[Seat:*]
allow-guest=false
greeter-hide-users=true
EOF
    echo "[+] Disabled LightDM autologin and guest login."
else
    echo "[-] LightDM not found, skipping."
fi

# ------------------------------------------------------------
# 6. Firewall (UFW)
# ------------------------------------------------------------
echo ""
echo "=== [6/10] Configuring Firewall (UFW) ==="
if ! command -v ufw >/dev/null 2>&1; then
    echo "UFW not installed. Installing..."
    apt-get update -qq && apt-get install -y ufw
fi
ufw default deny incoming
ufw default allow outgoing
echo "Enter any ports or services REQUIRED by the README (space-separated, e.g.: ssh 80 443)"
read -r -p "Allowed ports/services (or press Enter for none): " ALLOW_PORTS
for port in $ALLOW_PORTS; do
    ufw allow "$port"
done
ufw logging on
ufw --force enable
ufw status verbose

# ------------------------------------------------------------
# 7. Password aging & PAM policy (HISTORY / nullok / pwquality)
# ------------------------------------------------------------
echo ""
echo "=== [7/10] Hardening password policy (/etc/login.defs & PAM) ==="
backup_file /etc/login.defs
backup_file /etc/pam.d/common-password
backup_file /etc/pam.d/common-auth

sed -i -E 's/^#?[[:space:]]*PASS_MAX_DAYS.*/PASS_MAX_DAYS\t90/' /etc/login.defs
sed -i -E 's/^#?[[:space:]]*PASS_MIN_DAYS.*/PASS_MIN_DAYS\t7/' /etc/login.defs
sed -i -E 's/^#?[[:space:]]*PASS_WARN_AGE.*/PASS_WARN_AGE\t14/' /etc/login.defs

# Remove nullok so empty passwords cannot authenticate
sed -i -E 's/[[:space:]]+nullok(_secure)?//g' /etc/pam.d/common-auth /etc/pam.d/common-password

# Ensure password history remember=5 on pam_unix.so
if grep -q 'pam_unix.so' /etc/pam.d/common-password; then
    if ! grep -E 'pam_unix\.so.*remember=' /etc/pam.d/common-password >/dev/null; then
        sed -i -E '/pam_unix\.so/ s/$/ remember=5/' /etc/pam.d/common-password
    fi
fi

# Apply password aging to existing human accounts (UID 1000..60000)
while IFS=: read -r user _ uid _; do
    if [ "$uid" -ge 1000 ] && [ "$uid" -lt 60000 ]; then
        chage -M 90 -m 7 -W 14 "$user" 2>/dev/null || true
    fi
done < /etc/passwd
echo "[+] Updated /etc/login.defs, PAM (removed nullok, added remember=5), and user password aging."

# ------------------------------------------------------------
# 8. Updates, pwquality, and automatic security updates
# ------------------------------------------------------------
echo ""
echo "=== [8/10] System Updates & Automatic Security Updates ==="
if ask_yn "Install libpam-pwquality + unattended-upgrades and run apt update/upgrade?"; then
    apt-get update
    apt-get install -y libpam-pwquality unattended-upgrades
    if [ -f /etc/security/pwquality.conf ]; then
        backup_file /etc/security/pwquality.conf
        cat <<'EOF' > /etc/security/pwquality.conf
minlen = 12
dcredit = -1
ucredit = -1
lcredit = -1
ocredit = -1
minclass = 3
EOF
    fi
    cat <<'EOF' > /etc/apt/apt.conf.d/20auto-upgrades
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
    apt-get upgrade -y
    echo "[+] Updates and pwquality configured."
fi

# ------------------------------------------------------------
# 9. SSH Hardening (only if installed)
# ------------------------------------------------------------
echo ""
echo "=== [9/10] Checking SSH ==="
if [ -f /etc/ssh/sshd_config ]; then
    if ask_yn "Is SSH REQUIRED by the README? (y = harden SSH, n = ask to disable/remove)"; then
        backup_file /etc/ssh/sshd_config
        cat <<'EOF' > /etc/ssh/sshd_config.d/99-cp-hardening.conf
PermitRootLogin no
PermitEmptyPasswords no
X11Forwarding no
MaxAuthTries 4
LoginGraceTime 60
EOF
        if sshd -t 2>/dev/null; then
            systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null || true
            echo "[+] SSH hardened and restarted."
        else
            echo "[!] sshd -t reported a syntax issue. Check /etc/ssh/sshd_config manually."
        fi
    else
        if ask_yn "Disable and stop the SSH service?"; then
            systemctl disable --now ssh 2>/dev/null || systemctl disable --now sshd 2>/dev/null || true
            echo "[+] SSH service stopped and disabled."
        fi
    fi
else
    echo "[-] SSH server not installed, skipping."
fi

# ------------------------------------------------------------
# 10. Interactive checks: Prohibited Packages, Media, Users
# ------------------------------------------------------------
echo ""
echo "=== [10/10] Interactive Cleanup (Packages, Media, Users) ==="

SUSPECT_PKGS=(
    hydra john nmap zenmap ophcrack wireshark tshark nikto aircrack-ng
    netcat ncat telnet telnetd rsh-server nis talk
    aisleriot gnome-mahjongg gnome-mines gnome-sudoku freeciv minetest
    transmission-gtk deluge qbittorrent
    squid vsftpd samba nginx apache2 bind9
)

FOUND_PKGS=()
for pkg in "${SUSPECT_PKGS[@]}"; do
    if dpkg-query -W -f='${Status}\n' "$pkg" 2>/dev/null | grep -q "install ok installed"; then
        FOUND_PKGS+=("$pkg")
    fi
done

if [ "${#FOUND_PKGS[@]}" -gt 0 ]; then
    echo "Found potentially unauthorized packages: ${FOUND_PKGS[*]}"
    echo "(Check your README before removing any service!)"
    for pkg in "${FOUND_PKGS[@]}"; do
        if ask_yn "Purge package '$pkg'?"; then
            apt-get purge -y "$pkg"
        fi
    done
    apt-get autoremove -y
else
    echo "[+] No common prohibited packages detected."
fi

echo ""
echo "--- Media files in /home ---"
MEDIA_FILES=$(find /home -type f \( -iname "*.mp3" -o -iname "*.mp4" -o -iname "*.wav" -o -iname "*.flac" -o -iname "*.avi" -o -iname "*.mkv" -o -iname "*.ogg" \) 2>/dev/null)
if [ -n "$MEDIA_FILES" ]; then
    echo "$MEDIA_FILES"
    if ask_yn "Delete ALL listed media files in /home?"; then
        while IFS= read -r mf; do
            [ -n "$mf" ] && rm -f "$mf"
        done <<< "$MEDIA_FILES"
        echo "[+] Media files removed."
    fi
else
    echo "[+] No media files found in /home."
fi

echo ""
echo "--- Manual Review Summary (Check Against README) ---"
echo "Human users (UID >= 1000):"
awk -F: '$3 >= 1000 && $3 < 60000 {print "  - " $1 " (UID " $3 ")"}' /etc/passwd
echo "Sudo / Admin groups:"
grep -E '^(sudo|adm):' /etc/group | sed 's/^/  - /'
echo "NOPASSWD entries in sudoers (if any):"
grep -rn "NOPASSWD" /etc/sudoers /etc/sudoers.d/ 2>/dev/null || echo "  (none)"

echo ""
echo "============================================================"
echo "  Done! Backups saved in: $BACKUP_DIR"
if [ -f "./cp-audit.sh" ]; then
    echo "  Re-run audit to see remaining items:"
    if [ -f "./before-harden.json" ]; then
        echo "    sudo sh cp-audit.sh --all --compare before-harden.json"
    else
        echo "    sudo sh cp-audit.sh --all"
    fi
fi
echo "============================================================"
