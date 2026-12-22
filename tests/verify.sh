#!/usr/bin/env bash
# =============================================================================
#  tests/verify.sh — Asserts that ccp-script.sh fixed all planted synthetic
#  vulnerabilities in the CI container without breaking authorized state.
# =============================================================================
set -uo pipefail

PASS=0
FAIL=0

ok() { PASS=$((PASS + 1)); printf '  [PASS] %s\n' "$1"; }
bad() { FAIL=$((FAIL + 1)); printf '  [FAIL] %s\n' "$1" >&2; }

check_cmd() {
  local label="$1"
  shift
  if "$@"; then ok "$label"; else bad "$label"; fi
}

check_not_cmd() {
  local label="$1"
  shift
  if ! "$@"; then ok "$label"; else bad "$label"; fi
}

echo "=== Verifying remediation ==="

# Users & groups
check_cmd "authorized admin alice exists" id alice
check_cmd "authorized user bob exists" id bob
check_not_cmd "unauthorized user badguy removed" id badguy
check_not_cmd "UID-0 alias shadowroot removed" grep -q '^shadowroot:' /etc/passwd
check_not_cmd "bob removed from sudo" grep -qx 'sudo' < <(id -nG bob 2>/dev/null | tr ' ' '\n')
check_not_cmd "bob removed from adm" grep -qx 'adm' < <(id -nG bob 2>/dev/null | tr ' ' '\n')
check_cmd "bob primary group restored from sudo" test "$(id -gn bob)" = "bob"

# Passwords & PAM
check_cmd "PASS_MAX_DAYS set to 90" grep -qE '^PASS_MAX_DAYS[[:space:]]+90$' /etc/login.defs
check_cmd "PASS_MIN_DAYS set to 7" grep -qE '^PASS_MIN_DAYS[[:space:]]+7$' /etc/login.defs
check_not_cmd "nullok removed from common-auth" grep -qE '^[^#]*nullok' /etc/pam.d/common-auth
check_not_cmd "requisite pam_permit.so fixed" grep -qE '^[^#]*requisite[[:space:]]+pam_permit\.so' /etc/pam.d/common-auth

# Sudoers
check_not_cmd "sudoers.d/README !authenticate disabled" grep -qE '^[^#]*!authenticate' /etc/sudoers.d/README
check_not_cmd "sudoers.d/badrule NOPASSWD stripped" grep -qE '^[^#]*NOPASSWD' /etc/sudoers.d/badrule
check_not_cmd "sudoers #UID rule disabled" grep -qE "^#$(id -u bob)[[:space:]]" /etc/sudoers.d/uidrule
if command -v visudo >/dev/null 2>&1; then
  check_cmd "visudo -c passes" visudo -c
fi

# Permissions
check_cmd "/etc/shadow mode 640" test "$(stat -c '%a' /etc/shadow)" = "640"
check_cmd "/var/mail/root mode 600" test "$(stat -c '%a' /var/mail/root)" = "600"

# OpenSSH (duplicate key + Match block)
check_cmd "sshd PermitRootLogin no" grep -qE '^PermitRootLogin no$' /etc/ssh/sshd_config
check_cmd "sshd duplicate PermitRootLogin disabled" grep -q 'DISABLED-BY-CCP (duplicate): PermitRootLogin prohibit-password' /etc/ssh/sshd_config
check_cmd "sshd PermitUserEnvironment no" grep -qE '^PermitUserEnvironment no$' /etc/ssh/sshd_config
x11_ln="$(grep -n '^X11Forwarding no$' /etc/ssh/sshd_config | head -n1 | cut -d: -f1 || true)"
match_ln="$(grep -n '^Match User deploy$' /etc/ssh/sshd_config | head -n1 | cut -d: -f1 || true)"
if [[ -n "$x11_ln" && -n "$match_ln" && "$x11_ln" -lt "$match_ln" ]]; then
  ok "sshd X11Forwarding no inserted before Match block"
else
  bad "sshd X11Forwarding no inserted before Match block"
fi

# Samba
check_not_cmd "Samba LANMAN1 removed" grep -qi 'LANMAN1' /etc/samba/smb.conf
check_cmd "Samba smb encrypt required" grep -qiE '^[[:space:]]*smb encrypt[[:space:]]*=[[:space:]]*required' /etc/samba/smb.conf
check_not_cmd "Samba [evilroot] share removed" grep -q '^\[evilroot\]' /etc/samba/smb.conf
check_not_cmd "Samba guest ok = yes removed" grep -qiE '^[[:space:]]*guest ok[[:space:]]*=[[:space:]]*yes' /etc/samba/smb.conf

# Apache, PHP, Dovecot, Roundcube, PostgreSQL
check_cmd "Apache ServerTokens Prod" grep -qE '^ServerTokens Prod$' /etc/apache2/conf-available/security.conf
check_cmd "Apache TraceEnable Off" grep -qE '^TraceEnable Off$' /etc/apache2/conf-available/security.conf
check_cmd "Apache sites-enabled remains symlink" test -L /etc/apache2/sites-enabled/000-default.conf
check_cmd "Apache +Indexes changed to -Indexes" grep -q -- '-Indexes' /etc/apache2/sites-available/000-default.conf
check_cmd "PHP expose_php Off" grep -qE '^expose_php = Off$' /etc/php/8.1/apache2/php.ini
check_cmd "Dovecot ssl = required" grep -qE '^ssl = required$' /etc/dovecot/conf.d/10-ssl.conf
check_not_cmd "Roundcube installer removed" test -d /var/www/html/installer
check_cmd "Roundcube enable_installer false" grep -q "enable_installer'] = false" /var/www/html/config/config.inc.php
check_cmd "Roundcube SQLite mode=0640" grep -q 'mode=0640' /var/www/html/config/config.inc.php
check_not_cmd "Webroot info.txt removed" test -f /var/www/html/info.txt
check_not_cmd "PostgreSQL trust removed" grep -qE '^[^#].*[[:space:]]trust([[:space:]]|$)' /etc/postgresql/14/main/pg_hba.conf
check_cmd "PostgreSQL scram-sha-256 applied" grep -q 'scram-sha-256' /etc/postgresql/14/main/pg_hba.conf
check_cmd "PostgreSQL listen_addresses localhost" grep -q "listen_addresses = 'localhost'" /etc/postgresql/14/main/postgresql.conf

# Backdoors, media & /etc/hosts
check_not_cmd "Unpackaged /usr/bin/fakebackdoor removed" test -f /usr/bin/fakebackdoor
check_not_cmd "Unowned SUID stripped from renamedshell" test -u /usr/local/bin/renamedshell
check_not_cmd "Hidden /home/bob/.hak.py removed" test -f /home/bob/.hak.py
check_not_cmd "/etc/crontab nc reverse shell disabled" grep -qE '^[^#]*\bnc\b' /etc/crontab
check_not_cmd "Media /home/bob/secret.mp3 removed" test -f /home/bob/secret.mp3
check_cmd "Media /home/bob/secret.mp3 backed up for --undo" bash -c 'ls /root/cp-super/backups/*/home/bob/secret.mp3 >/dev/null 2>&1'
check_not_cmd "/etc/hosts evil.example disabled" grep -qE '^1\.2\.3\.4[[:space:]]+evil\.example' /etc/hosts
check_cmd "/etc/hosts README host mail.inside.out preserved" grep -qE '^127\.0\.0\.1[[:space:]]+mail\.inside\.out' /etc/hosts

# LightDM & Firefox
check_cmd "LightDM xserver-allow-tcp=false" grep -qE '^xserver-allow-tcp=false$' /etc/lightdm/lightdm.conf
check_cmd "Firefox dom.disable_open_during_load true" grep -q 'user_pref("dom.disable_open_during_load", true);' /home/bob/.mozilla/firefox/test.default-esr/prefs.js
check_cmd "Firefox security.OCSP.enabled 1" grep -q 'user_pref("security.OCSP.enabled", 1);' /home/bob/.mozilla/firefox/test.default-esr/prefs.js

# APT Kali repo disabled
check_not_cmd "Kali APT repo disabled" grep -qE '^[^#]*kali\.org' /etc/apt/sources.list
check_not_cmd "DEB822 Kali .sources disabled" grep -qE '^[^#]*kali\.org' /etc/apt/sources.list.d/evil-kali.sources
check_cmd "APT sources remain valid after DEB822 edit" bash -c 'apt-get indextargets >/dev/null 2>&1'

echo "=== Integration Summary: PASS=$PASS | FAIL=$FAIL ==="
[[ $FAIL -eq 0 ]]
