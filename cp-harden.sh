#!/usr/bin/env bash
# cp-harden.sh v2 - High-scoring companion hardening script for jyu6058-eng/cp-audit
# Target: Ubuntu / Linux Mint / Debian practice images
# Safe by design: backs up every modified config and prompts before destructive/README-dependent actions.

set -u

if [ "${EUID:-$(id -u)}" -ne 0 ]; then
    echo "Please run as root: sudo bash $0"
    exit 1
fi

CURRENT_USER="${SUDO_USER:-$(logname 2>/dev/null || echo "")}"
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

set_kv() {
    # set_kv <file> <key> <value> [separator]
    local file="$1" key="$2" val="$3" sep="${4:-=}"
    if grep -Eq "^#?[[:space:]]*${key}[[:space:]]*${sep}" "$file"; then
        sed -i -E "s|^#?[[:space:]]*${key}[[:space:]]*${sep}.*|${key}${sep}${val}|" "$file"
    else
        echo "${key}${sep}${val}" >> "$file"
    fi
}

echo "============================================================"
echo "  cp-harden.sh v2  (Companion to cp-audit.sh)"
echo "  Current user: ${CURRENT_USER:-root}"
echo "  Backups saved to: $BACKUP_DIR"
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
echo "=== [1/12] Checking /etc/hosts (HOST_OVERRIDE) ==="
cat -n /etc/hosts
if ask_yn "Do you see suspicious overrides in /etc/hosts and want to edit it in nano?"; then
    backup_file /etc/hosts
    nano /etc/hosts
fi

# ------------------------------------------------------------
# 2. Lock root account & check for extra UID 0 accounts
# ------------------------------------------------------------
echo ""
echo "=== [2/12] Locking root account & checking UID 0 ==="
backup_file /etc/shadow
passwd -l root
echo "[+] Root account locked."
EXTRA_UID0=$(awk -F: '$3 == 0 && $1 != "root" {print $1}' /etc/passwd)
if [ -n "$EXTRA_UID0" ]; then
    echo "[!] WARNING: Non-root accounts with UID 0 found: $EXTRA_UID0"
    echo "    Inspect /etc/passwd manually!"
fi

# ------------------------------------------------------------
# 3. Interactive README User & Admin Sync (High-Value!)
# ------------------------------------------------------------
echo ""
echo "=== [3/12] README User, Admin & Password Sync ==="
echo "Current human users (UID 1000..59999):"
awk -F: '$3 >= 1000 && $3 < 60000 {print "  - " $1}' /etc/passwd
echo "Current sudo/adm members:"
grep -E '^(sudo|adm):' /etc/group | sed 's/^/  - /'

if ask_yn "Sync users & admins against your README right now?"; then
    echo ""
    echo "Enter ALL authorized ADMINISTRATORS from the README (space-separated)."
    echo "(Make sure to include your current user '${CURRENT_USER:-}' if authorized!)"
    read -r -p "Authorized ADMINS: " AUTH_ADMINS
    echo "Enter ALL authorized REGULAR (non-admin) users from the README (space-separated):"
    read -r -p "Authorized REGULAR users: " AUTH_USERS

    ALL_AUTH=" $AUTH_ADMINS $AUTH_USERS "
    ADMIN_SET=" $AUTH_ADMINS "

    # 3a. Find unauthorized users
    UNAUTH_USERS=()
    while IFS=: read -r u _ uid _; do
        if [ "$uid" -ge 1000 ] && [ "$uid" -lt 60000 ]; then
            if [[ "$ALL_AUTH" != *" $u "* ]] && [ "$u" != "$CURRENT_USER" ]; then
                UNAUTH_USERS+=("$u")
            fi
        fi
    done < /etc/passwd

    if [ "${#UNAUTH_USERS[@]}" -gt 0 ]; then
        echo "Unauthorized users to DELETE: ${UNAUTH_USERS[*]}"
        if ask_yn "Delete these unauthorized users and their home folders?"; then
            for u in "${UNAUTH_USERS[@]}"; do
                deluser --remove-home "$u" 2>/dev/null || userdel -r "$u" 2>/dev/null || true
                echo "[+] Deleted user: $u"
            done
        fi
    else
        echo "[+] No unauthorized human users found."
    fi

    # 3b. Add missing authorized users
    for u in $AUTH_ADMINS $AUTH_USERS; do
        if ! id "$u" >/dev/null 2>&1; then
            adduser --disabled-password --gecos "" "$u"
            echo "[+] Created missing user: $u"
        fi
    done

    # 3c. Sync sudo and adm groups
    for u in $AUTH_ADMINS; do
        usermod -aG sudo "$u" 2>/dev/null || true
        usermod -aG adm "$u" 2>/dev/null || true
    done
    for u in $AUTH_USERS; do
        if [[ "$ADMIN_SET" != *" $u "* ]] && [ "$u" != "$CURRENT_USER" ]; then
            gpasswd -d "$u" sudo 2>/dev/null || true
            gpasswd -d "$u" adm 2>/dev/null || true
        fi
    done
    echo "[+] Synced sudo/adm group memberships."

    # 3d. Set strong passwords on authorized users (fixes weak/blank passwords)
    if ask_yn "Set a strong password on all authorized users (except '${CURRENT_USER:-none}')?"; then
        read -r -p "Enter strong password to set (default: CyberPatriot2026!): " NEW_PASS
        NEW_PASS="${NEW_PASS:-CyberPatriot2026!}"
        for u in $AUTH_ADMINS $AUTH_USERS; do
            if [ "$u" != "$CURRENT_USER" ]; then
                echo "${u}:${NEW_PASS}" | chpasswd
            fi
        done
        echo "[+] Updated passwords for authorized users."
    fi
fi

# ------------------------------------------------------------
# 4. Sudoers Cleanup (NOPASSWD / !authenticate)
# ------------------------------------------------------------
echo ""
echo "=== [4/12] Checking sudoers for NOPASSWD / !authenticate ==="
SUDO_HITS=$(grep -rnE 'NOPASSWD|!authenticate' /etc/sudoers /etc/sudoers.d/ 2>/dev/null | grep -v '^[[:space:]]*#' || true)
if [ -n "$SUDO_HITS" ]; then
    echo "$SUDO_HITS"
    if ask_yn "Comment out all NOPASSWD / !authenticate lines in sudoers?"; then
        for sf in /etc/sudoers /etc/sudoers.d/*; do
            [ -f "$sf" ] || continue
            if grep -Eq 'NOPASSWD|!authenticate' "$sf"; then
                backup_file "$sf"
                sed -i -E '/NOPASSWD|!authenticate/ s/^([^#])/# \1/' "$sf"
                if ! visudo -cf "$sf" >/dev/null 2>&1; then
                    echo "[!] Syntax error in $sf — restoring backup!"
                    cp -a "$BACKUP_DIR/$sf" "$sf"
                else
                    echo "[+] Cleaned $sf"
                fi
            fi
        done
    fi
else
    echo "[+] No NOPASSWD / !authenticate entries found."
fi

# ------------------------------------------------------------
# 5. Core system file permissions
# ------------------------------------------------------------
echo ""
echo "=== [5/12] Tightening core file permissions ==="
chmod 644 /etc/passwd /etc/group
chmod 640 /etc/shadow /etc/gshadow
chown root:shadow /etc/shadow /etc/gshadow 2>/dev/null || true
chmod 440 /etc/sudoers
chmod 600 /etc/crontab 2>/dev/null || true
echo "[+] Core permissions applied."

# ------------------------------------------------------------
# 6. Persistent Kernel / sysctl hardening (KERNEL findings)
# ------------------------------------------------------------
echo ""
echo "=== [6/12] Applying persistent kernel (sysctl) hardening ==="
backup_file /etc/sysctl.conf
# Clean conflicting overrides in /etc/sysctl.conf and /etc/sysctl.d/*.conf
for sf in /etc/sysctl.conf /etc/sysctl.d/*.conf; do
    [ -f "$sf" ] && [ ! -L "$sf" ] || continue
    backup_file "$sf"
    sed -i -E 's/^([[:space:]]*kernel\.randomize_va_space[[:space:]]*=[[:space:]]*).*/\12/' "$sf"
    sed -i -E 's/^([[:space:]]*net\.ipv4\.tcp_syncookies[[:space:]]*=[[:space:]]*).*/\11/' "$sf"
    sed -i -E 's/^([[:space:]]*net\.ipv4\.conf\.all\.rp_filter[[:space:]]*=[[:space:]]*).*/\11/' "$sf"
    sed -i -E 's/^([[:space:]]*net\.ipv4\.conf\.default\.rp_filter[[:space:]]*=[[:space:]]*).*/\11/' "$sf"
    sed -i -E 's/^([[:space:]]*fs\.suid_dumpable[[:space:]]*=[[:space:]]*).*/\10/' "$sf"
    sed -i -E 's/^([[:space:]]*kernel\.dmesg_restrict[[:space:]]*=[[:space:]]*).*/\11/' "$sf"
done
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
echo "[+] Persistent sysctl settings applied."

# ------------------------------------------------------------
# 7. LightDM autologin & guest account (AUTOLOGIN)
# ------------------------------------------------------------
echo ""
echo "=== [7/12] Hardening LightDM (if installed) ==="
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
# 8. Firewall (UFW)
# ------------------------------------------------------------
echo ""
echo "=== [8/12] Configuring Firewall (UFW) ==="
if ! command -v ufw >/dev/null 2>&1; then
    apt-get update -qq && apt-get install -y ufw
fi
ufw default deny incoming
ufw default allow outgoing
echo "Enter any ports or services REQUIRED by the README (space-separated, e.g.: ftp ssh 80 443)"
read -r -p "Allowed ports/services (or press Enter for none): " ALLOW_PORTS
for port in $ALLOW_PORTS; do
    ufw allow "$port"
done
ufw logging on
ufw --force enable
ufw status verbose

# ------------------------------------------------------------
# 9. Password aging, PAM policy, pwquality & faillock
# ------------------------------------------------------------
echo ""
echo "=== [9/12] Hardening password policy (/etc/login.defs, PAM, faillock) ==="
backup_file /etc/login.defs
backup_file /etc/pam.d/common-password
backup_file /etc/pam.d/common-auth

sed -i -E 's/^#?[[:space:]]*PASS_MAX_DAYS.*/PASS_MAX_DAYS\t90/' /etc/login.defs
sed -i -E 's/^#?[[:space:]]*PASS_MIN_DAYS.*/PASS_MIN_DAYS\t7/' /etc/login.defs
sed -i -E 's/^#?[[:space:]]*PASS_WARN_AGE.*/PASS_WARN_AGE\t14/' /etc/login.defs

# Remove nullok so empty passwords cannot authenticate
sed -i -E 's/[[:space:]]+nullok(_secure)?//g' /etc/pam.d/common-auth /etc/pam.d/common-password

# Ensure password history remember=5 and minlen=12 on pam_unix.so
if grep -q 'pam_unix.so' /etc/pam.d/common-password; then
    if ! grep -Eq 'pam_unix\.so.*remember=' /etc/pam.d/common-password; then
        sed -i -E '/pam_unix\.so/ s/$/ remember=5/' /etc/pam.d/common-password
    fi
    if ! grep -Eq 'pam_unix\.so.*minlen=' /etc/pam.d/common-password; then
        sed -i -E '/pam_unix\.so/ s/$/ minlen=12/' /etc/pam.d/common-password
    fi
fi

# Configure faillock defaults (Ubuntu 22.04+ / Mint 21+)
if [ -f /etc/security/faillock.conf ]; then
    backup_file /etc/security/faillock.conf
    set_kv /etc/security/faillock.conf "deny" "5" " = "
    set_kv /etc/security/faillock.conf "unlock_time" "900" " = "
    set_kv /etc/security/faillock.conf "fail_interval" "900" " = "
fi

# Apply password aging to all existing human accounts
while IFS=: read -r user _ uid _; do
    if [ "$uid" -ge 1000 ] && [ "$uid" -lt 60000 ]; then
        chage -M 90 -m 7 -W 14 "$user" 2>/dev/null || true
    fi
done < /etc/passwd
echo "[+] Password aging, PAM (remember=5, minlen=12, no nullok), and faillock configured."

# ------------------------------------------------------------
# 10. Updates, pwquality, auditd & automatic security updates
# ------------------------------------------------------------
echo ""
echo "=== [10/12] System Updates, pwquality & auditd ==="
if ask_yn "Install libpam-pwquality + auditd + unattended-upgrades and run apt update/upgrade?"; then
    apt-get update
    apt-get install -y libpam-pwquality auditd unattended-upgrades

    if [ -f /etc/security/pwquality.conf ]; then
        backup_file /etc/security/pwquality.conf
        cat <<'EOF' > /etc/security/pwquality.conf
minlen = 12
dcredit = -1
ucredit = -1
lcredit = -1
ocredit = -1
minclass = 3
maxrepeat = 3
EOF
    fi

    # Also ensure pam_pwquality.so line has retry=3 minlen=12 if present
    if grep -q 'pam_pwquality.so' /etc/pam.d/common-password; then
        if ! grep -Eq 'pam_pwquality\.so.*minlen=' /etc/pam.d/common-password; then
            sed -i -E '/pam_pwquality\.so/ s/$/ minlen=12 ucredit=-1 lcredit=-1 dcredit=-1 ocredit=-1/' /etc/pam.d/common-password
        fi
    fi

    systemctl enable --now auditd 2>/dev/null || true

    cat <<'EOF' > /etc/apt/apt.conf.d/10periodic
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Download-Upgradeable-Packages "1";
APT::Periodic::AutocleanInterval "7";
APT::Periodic::Unattended-Upgrade "1";
EOF
    cat <<'EOF' > /etc/apt/apt.conf.d/20auto-upgrades
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
    apt-get upgrade -y
    echo "[+] Updates, pwquality, and auditd configured."
fi

# ------------------------------------------------------------
# 11. Required Services Hardening (VSFTP & SSH)
# ------------------------------------------------------------
echo ""
echo "=== [11/12] Service Hardening (VSFTP & SSH) ==="

if [ -f /etc/vsftpd.conf ] || dpkg-query -W -f='${Status}\n' vsftpd 2>/dev/null | grep -q "install ok installed"; then
    if ask_yn "Is VSFTP REQUIRED by the README? (y = harden vsftpd, n = ask to disable/remove)"; then
        backup_file /etc/vsftpd.conf
        set_kv /etc/vsftpd.conf "anonymous_enable" "NO" "="
        set_kv /etc/vsftpd.conf "local_enable" "YES" "="
        set_kv /etc/vsftpd.conf "chroot_local_user" "YES" "="
        set_kv /etc/vsftpd.conf "xferlog_enable" "YES" "="
        set_kv /etc/vsftpd.conf "log_ftp_protocol" "YES" "="
        if [ -f /etc/ssl/certs/ssl-cert-snakeoil.pem ] && [ -f /etc/ssl/private/ssl-cert-snakeoil.key ]; then
            if ask_yn "Enable SSL/TLS in vsftpd.conf?"; then
                set_kv /etc/vsftpd.conf "ssl_enable" "YES" "="
                set_kv /etc/vsftpd.conf "allow_anon_ssl" "NO" "="
                set_kv /etc/vsftpd.conf "force_local_data_ssl" "YES" "="
                set_kv /etc/vsftpd.conf "force_local_logins_ssl" "YES" "="
            fi
        fi
        ufw allow ftp >/dev/null 2>&1 || true
        systemctl enable --now vsftpd 2>/dev/null || true
        systemctl restart vsftpd 2>/dev/null || true
        echo "[+] VSFTP hardened, allowed in UFW, and restarted."
    else
        if ask_yn "Stop, disable, and purge vsftpd?"; then
            systemctl disable --now vsftpd 2>/dev/null || true
            apt-get purge -y vsftpd
        fi
    fi
fi

if [ -f /etc/ssh/sshd_config ]; then
    if ask_yn "Is SSH REQUIRED by the README? (y = harden SSH, n = ask to disable)"; then
        backup_file /etc/ssh/sshd_config
        mkdir -p /etc/ssh/sshd_config.d
        cat <<'EOF' > /etc/ssh/sshd_config.d/99-cp-hardening.conf
PermitRootLogin no
PermitEmptyPasswords no
X11Forwarding no
MaxAuthTries 4
LoginGraceTime 60
UsePAM yes
EOF
        if sshd -t 2>/dev/null; then
            ufw allow ssh >/dev/null 2>&1 || true
            systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null || true
            echo "[+] SSH hardened, allowed in UFW, and restarted."
        else
            echo "[!] sshd -t reported a syntax issue. Check /etc/ssh/sshd_config manually."
        fi
    else
        if ask_yn "Disable and stop the SSH service?"; then
            systemctl disable --now ssh 2>/dev/null || systemctl disable --now sshd 2>/dev/null || true
            echo "[+] SSH service stopped and disabled."
        fi
    fi
fi

# ------------------------------------------------------------
# 12. Interactive Cleanup: Packages, Media & Persistence Scan
# ------------------------------------------------------------
echo ""
echo "=== [12/12] Interactive Cleanup & Persistence Scan ==="

SUSPECT_PKGS=(
    hydra john nmap zenmap ophcrack wireshark tshark nikto aircrack-ng
    ettercap-common ettercap-graphical medusa dsniff yersinia fcrackzip sqlmap gobuster
    netcat netcat-openbsd netcat-traditional ncat
    telnet telnetd rsh-server rsh-client nis talk talkd xinetd tftpd tftpd-hpa finger snmpd
    aisleriot gnome-mahjongg gnome-mines gnome-sudoku freeciv minetest wesnoth zangband quadrapassel
    transmission-gtk transmission-common deluge qbittorrent amule
    squid nginx apache2 samba bind9 proftpd pure-ftpd tightvncserver x11vnc xrdp
)

FOUND_PKGS=()
for pkg in "${SUSPECT_PKGS[@]}"; do
    if dpkg-query -W -f='${Status}\n' "$pkg" 2>/dev/null | grep -q "install ok installed"; then
        FOUND_PKGS+=("$pkg")
    fi
done

if [ "${#FOUND_PKGS[@]}" -gt 0 ]; then
    echo "Found potentially unauthorized packages: ${FOUND_PKGS[*]}"
    echo "(Check your README before removing any required service!)"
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
echo "--- Listening Network Services (ss -tulnp) ---"
ss -tulnp

echo ""
echo "--- Cron Jobs to Inspect Manually ---"
echo "User crontabs:"
ls -la /var/spool/cron/crontabs 2>/dev/null || true
echo "/etc/cron.d:"
ls -la /etc/cron.d 2>/dev/null || true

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
