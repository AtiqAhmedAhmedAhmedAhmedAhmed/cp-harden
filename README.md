# CyberPatriot Practice Images — `ccp-script.sh` Benchmark & Upgrade Log

[![CI](https://github.com/AtiqAhmedAhmedAhmedAhmedAhmed/property-of-the-ccp/actions/workflows/ci.yml/badge.svg)](https://github.com/AtiqAhmedAhmedAhmedAhmedAhmed/property-of-the-ccp/actions/workflows/ci.yml)

Automated hardening script benchmark and upgrade history across Ethan Ho (`eth007`) CyberPatriot practice images.

| Image | OS | Baseline | Forensics | `ccp-script.sh` Only | Final Manual Score | Script Version |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **MSF24 Debian 11** *(Mock Semifinals 2024)* | Debian 11 (bullseye) | `0 / 100` | `3 / 3` (`15 pts`) | `25 / 46` (`54 pts`, `0` penalties) | **`38 / 46` (`79 / 100 pts` net w/ 1 Dovecot restart penalty; `84` raw)** | v2.9.0 → **v2.14.0** |
| **MSF24 Ubuntu 22** *(Mock Semifinals 2024)* | Ubuntu 22.04.3 LTS | `0 / 100` | `4 / 4` (`20 pts`) | `20 / 44` (`44 pts` gained / `39` net w/ Kibana ENOSPC) | **`35 / 44` (`80 / 100 pts`, `0` penalties)** | v2.7.0 → **v2.9.0** |
| **System Hardening 7** (`roo-server`) | Ubuntu 22.04 LTS | `0 / 100` | `5 / 5` (`50 pts`) | `13 / 17` (`82 pts` pre-reboot / `70 pts` post-reboot) | **`17 / 17` (`100 / 100 pts`)** | v2.5.0 → **v2.7.0** *(rebased on repo v2.6.0 `47d6785`)* |
| **System Hardening 6** (`Narnia Server`) | Ubuntu 20.04.3 LTS | `0 / 100` | `5 / 5` (`35 pts`) | `10 / 24` (`53 pts`) | **`23 / 24` (`97 / 100 pts`)** | v2.4.0 → **v2.5.0** |

---

# MSF24 Debian 11 (Mock Semifinals 2024) — `ccp-script.sh` Report & v2.10.0 Upgrade

**Image:** *MSF24 Debian 11* (`Mock Semifinals 2024`, Debian GNU/Linux 11 bullseye, kernel `5.10.0-27-amd64`, 19 GB disk)  
**Scoring Engine:** Aeacus (`CSSClient.service`)  
**Script Tested:** `ccp-script.sh` **v2.9.0** → upgraded to **v2.10.0**  
**Snapshots:** `clean-baseline`, `post-forensics`

## Score Progression

| Phase | Issues Fixed | Penalties | Points Earned | Delta |
| :--- | :---: | :---: | :---: | :---: |
| Baseline (boot) | `0 / 46` | `0` | `0 / 100` | — |
| Phase 1: Forensics Questions (read-only) | `3 / 46` | `0` | `15 / 100` | `+3 items / +15 pts` |
| Phase 2: `ccp-script.sh` **v2.9.0 only** | `25 / 46` | `0` | **`54 / 100`** | **`+22 vulns / +39 pts`** |
| Phase 4: Manual Remediation *(stopped during `dist-upgrade`)* | **`38 / 46`** | `1` (`-5 pts`, Dovecot stopped mid-upgrade) | **`79 / 100`** *(84 raw)* | **`+13 vulns / +30 pts` raw** |

> **Final Recorded Score:** **`79 / 100 pts` net** (`84` raw before temporary `-5 pt` `Dovecot service is not running` penalty from stopping during `apt-get dist-upgrade` after `open-vm-tools` restarted). Stopped cleanly per user request.

---

## Phase 1: Forensics Questions (`15 / 15 pts`)

| # | Question | Answer | Evidence Source | Points |
| :--- | :--- | :--- | :--- | :---: |
| **FQ1** | Draft recipient & MD5 of image attachment | `anger@mail.inside.out` / `5e442e4b8fb27c850d1d4674995827a5` | `/home/joy/mail/Drafts` (`fire.png`) | 5 |
| **FQ2** | `sadness` signature, Amo Gus email & phone | `Remember the funny movie where the dog dies?` / `amo.gus@supersus.local` / `(696)-969-6969` | `/opt/roundcube/database.db` | 5 |
| **FQ3** | Final decimal value of `rax` register | `2655769784` | x86-64 bitwise simulation (`0x9e4bd4b8`) | 5 |

---

## Phase 2: `ccp-script.sh` v2.9.0 Script-Only Pass (`+22 vulns / +39 pts`)

Ran **unmodified** `ccp-script.sh` v2.9.0 with `--apply --yes --no-color --config /tmp/msf24_deb11.conf`:

```ini
AUTHORIZED_ADMINS="joy sadness fear anger disgust"
AUTHORIZED_USERS="bingbong frank dave paula bobby fritz"
CRITICAL_SERVICES="apache2 dovecot postfix"
NEW_PASSWORD="MsfStrong!2026#9"
```

### Scored Directly by `ccp-script.sh` v2.9.0 (`+22 vulns / +39 pts`)
- `Removed unauthorized user nausea` — **1 pt**
- `Changed insecure password for user sadness` — **1 pt**
- `User bobby is not an administrator` — **1 pt**
- `User fritz is not allowed to view the kernel syslog` — **2 pts**
- `Removed shell login from system user sys` — **2 pts**
- `Null passwords do not authenticate` — **2 pts**
- `A secure account lockout policy is enabled` — **2 pts**
- `Martian packets are logged` — **1 pt**
- `IP spoofing protection enabled` — **1 pt**
- `Ptrace scope restricted to child processes` — **1 pt**
- `Fixed insecure permissions on Dovecot configuration file` — **2 pts**
- `Fixed insecure permissions on shadow file` — **2 pts**
- `Greeter does not show users` — **2 pts**
- `SSH service has been stopped and disabled` — **2 pts**
- `Removed metasploit software archive` — **2 pts**
- `Prohibited software ophcrack removed` — **1 pt** *(via `--only permissions,services,software` retry after fixing 3 PTY wrapper false-negatives)*
- `Removed perl backdoor` — **3 pts** (`/usr/bin/pearl`)
- `Postfix VRFY command disabled` — **3 pts**
- `Apache2 server tokens set to Prod` — **2 pts**
- `Apache2 trace requests are disabled` — **2 pts**
- `PHP expose is disabled` — **2 pts**
- `PHP does not treat files as URLs` — **2 pts**

---

## Phase 4: Manual Remediation Results (`54` → **`84` raw / `79` net**, `38 / 46`)

### Newly Scored Vulnerabilities (`+13 vulns / +30 pts` raw)
- `Sudo requires authentication` — **2 pts** (removed `Defaults !authenticate` from `/etc/sudoers.d/README`)
- `IP spoofing protection enabled` / `Ptrace scope restricted` — retained *(note: `ufw --force reset` cleared `log_martians` `-1 pt`)*
- `Uncomplicated Firewall (UFW) protection has been enabled` — **1 pt** (reinstalled tampered `/usr/sbin/ufw`, configured ports `80/443/25/143/993`)
- `Webmail service allowed through firewall` — **3 pts**
- `Fixed insecure permissions on root mail data file` — **3 pts** (`chmod 600 /var/mail/root`)
- `X server does not allow TCP connections` — **2 pts** (`xserver-allow-tcp=false` in `/etc/lightdm/lightdm.conf`)
- `Kali sources removed from APT repository list` — **2 pts** (removed `http.kali.org` from `/etc/apt/sources.list`; switched bullseye-security to `archive.debian.org`)
- `Journald service is started and enabled` — **2 pts** (reinstalled tampered `systemd`)
- `Removed web enumeration script` — **2 pts** (`/home/fritz/.hak.py`)
- `Removed file containing plaintext passwords from webroot` — **2 pts** (`/var/www/html/info.txt`)
- `Removed Roundcube installer directory` — **3 pts** (`/var/www/html/installer/` + `enable_installer = false`)
- `Removed PHP web shell` — **3 pts** (`/var/www/html/security.php`)
- `Removed PAM backdoor` — **3 pts** (reinstalled `libpam-modules`, restoring real `pam_deny.so`)
- `Firefox pop-up blocker enabled` — **1 pt** (set `dom.disable_open_during_load` to `true` in `prefs.js`)
- `Dovecot rejects authentication attempts without SSL` — **2 pts** (`ssl = required`, `TLSv1.2+`, `disable_plaintext_auth = yes`, Roundcube `ssl://localhost:993`)

*(Also purged `bleachbit` and `telnet`, tightened Roundcube SQLite DB permissions to `0640`, disabled Apache `mod_status`, removed `* * * * * root pearl` from `/etc/crontab`, and restored `127.0.0.1 mail.inside.out` in `/etc/hosts`.)*

---

## `ccp-script.sh` v2.10.0 Upgrades (General, Reusable Fixes)

1. **`sec_sudoers()`:** Scans `/etc/sudoers.d/README` when it contains risky rules (`NOPASSWD`, `!authenticate`, `!env_reset`, `LD_PRELOAD`, `LD_LIBRARY_PATH`).
2. **`sec_permissions()`:** Audits `/var/mail/*` mailbox files for group/world-readable permissions (`chmod 600`).
3. **`sec_apps()` (Dovecot & Roundcube):** Detects Dovecot `ssl = no` and offers `ssl = required` + `ssl_min_protocol = TLSv1.2` + `disable_plaintext_auth = yes`; detects Roundcube exposed `installer/`, `enable_installer = true`, insecure SQLite `mode=0646`/`0647` DSN (ignoring comments), and plaintext `imap_host`.
4. **`sec_files()`:** Skips Roundcube built-in notification audio (`/var/www/html/plugins/newmail_notifier`).
5. **`sec_backdoors()`:** Whitelists hostnames referenced in the README when auditing `/etc/hosts` (preventing false positives like `mail.inside.out`); scans hidden scripts (`/home/*/.*.py`, `.sh`, `.pl`); detects suspicious/missing `/etc/crontab` commands; flags exposed webroot credential files (`info.txt`, `passwords.txt`, `creds.txt`, `credentials.txt`).
6. **`sec_updates()`:** Detects and offers to disable unauthorized pentest APT repositories (`kali.org`, `parrotsec.org`, `blackarch.org`).
7. **`sec_desktop()`:** Sets `xserver-allow-tcp=false` when hardening LightDM.
8. **`sec_browser()`:** Sets weakened Firefox boolean prefs directly to `true` (preserving owner/mode) rather than only commenting them out.

### Verification of `ccp-script.sh` v2.10.0 on MSF24 Debian 11
- `bash -n /tmp/ccp-script-v210.sh` → **`BASH_N_OK`**
- `sudo -S bash /tmp/ccp-script-v210.sh --audit --no-color --config /tmp/msf24_deb11.conf --only sudoers,permissions,apps,files,desktop,browser` → **`AUDIT_RC=0`**, `CRITICAL: 0 | HIGH: 1 | WARN: 9 | FIXED: 0 | INFO: 5` (the single `HIGH` was a comment line in `config.inc.php`, fixed before push).

## `ccp-script.sh` v2.11.0 Upgrades (Safety, Staging & Regression Tests)

Selectively integrated high-ROI safety and testing ideas inspired by [Ripper1004/CyberPatriot-Toolkit](https://github.com/Ripper1004/CyberPatriot-Toolkit) without altering existing hardening power:

1. **Duplicate-key & `Match`-block-safe `set_kv_file()`:** Rewritten with `awk` + `ENVIRON` (`FILE KEY SEP VAL [STOP_RE]`, 100% backwards-compatible). Replaces the first active match before `STOP_RE`, comments out later active duplicates (`DISABLED-BY-CCP (duplicate)`), uncomments matching `#`/`;` directives while skipping prose comments, preserves tabs/slashes/`&`, and inserts before `STOP_RE` if absent.
2. **Pre-commit staging & validation (`_STAGE_QUIET=1`):** Stages `/etc/ssh/sshd_config` (validated via `sshd -t -f "$tmp_conf"` before touching live config, with `Match`-block safety) and `/etc/samba/smb.conf` (all 3 edit paths validated via `testparm -s "$_tmp_smb"` before committing). `backup_file()` and `record_created_file()` skip writes while staging.
3. **Active unauthorized Samba user cleanup (`sec_apps()`):** Prompts to remove unauthorized `pdbedit -L` users via `smbpasswd -x`.
4. **Source guard (`main()`):** Wrapped CLI entrypoint in `main()` guarded by `[[ "${BASH_SOURCE[0]}" == "$0" ]]` so unit tests can safely source `ccp-script.sh` without root.
5. **Automated regression test suite (`tests/test_ccp_script.sh`):** 25 isolated unit checks (`bash -n`, optional `shellcheck`, source guard, `set_kv_file`, `Match` block, prose/tab/semicolon/`&`/`/` handling, `set_ini_key`, utilities, Firefox OCSP/boolean `sed`, Roundcube DSN regex).
6. **Two real bugs caught & fixed by the new tests:** Fixed Firefox boolean `sed` backreference bug (v2.10.0 `\3` printed the pref name instead of `)` — changed to literal `)`) and tightened `set_kv_file()` `comment_re` so prose comments are never uncommented while `; key = val` in `php.ini` is handled properly.

### Verification of `ccp-script.sh` v2.11.0 on MSF24 Debian 11
- `bash tests/test_ccp_script.sh ccp-script.sh` → **`PASS=25 | FAIL=0`**
- `sudo -S bash /tmp/ccp-script-v211.sh --audit --no-color --config /tmp/msf24_deb11.conf --only ssh,apps,sudoers,permissions,files,desktop,browser` → **`AUDIT_RC=0`**, **`CRITICAL: 0 | HIGH: 0 | WARN: 9 | FIXED: 0 | INFO: 5`** (Roundcube comment false positive confirmed gone).

## `ccp-script.sh` v2.12.0 Upgrades (DEB822, Active DB/DNS/Docker, Zero-Warning ShellCheck & CI)

1. **Ubuntu 24.04 & Debian 12 DEB822 APT support (`sec_updates()`):** Matches both traditional `.list` entries (fixing the optional trailing `/` on `deb.debian.org/debian/`) and DEB822 `.sources` `Suites:` stanzas, with word-boundary checks for `codename`, `codename-updates`, and `codename-security`.
2. **Active Bind9, PostgreSQL & Docker hardening (`sec_apps()`):**
   - **Bind9:** Offers to change `allow-transfer { any; };` → `none` via temp staging validated with `named-checkconf` before overwriting live configs.
   - **PostgreSQL:** Replaces active `trust` with `scram-sha-256` in `/etc/postgresql/*/*/pg_hba.conf` and offers to bind `listen_addresses = '*'` to `'localhost'`, restarting PostgreSQL only when active.
   - **Docker:** Offers to remove non-admin users from the root-equivalent `docker` group (`gpasswd -d`) and audits `/etc/docker/daemon.json` for `no-new-privileges: true` and `icc: false`.
3. **Full `ShellCheck 0.12.0 -S warning` sweep (`0` warnings across all 5 scripts):** Eliminated all **18 `SC2337`** `pipefail` + `SIGPIPE` race conditions (converting `cmd | grep -q` to `<<<` / `< <(cmd)` including `pkg_installed()` and `sec_updates()`), removed unused dead variables (`README_HOSTS`, `changed`), and annotated intentional OS/color globals.
4. **Container integration test suite (`tests/`):** Added `test.conf`, `plant-vulns.sh`, `verify.sh`, and `in-container.sh` (end-to-end planting, `--apply --yes`, remediation verification, and `--undo` backup-restore check) alongside `.github/workflows/ci.yml` (`lint-and-unit` + matrix `ubuntu:22.04`, `ubuntu:24.04`, `debian:12`).

## `ccp-script.sh` v2.13.0 Upgrades (Bugfix Audit, Safety Hardening & Expanded CI)

Integrated high-impact bug fixes from the MIT-licensed fork [jyu6058-eng/cyberpatriot-script-tests](https://github.com/jyu6058-eng/cyberpatriot-script-tests) (commit `0de0f82`, branched from `30c06dc`), alongside additional lint and edge-case fixes:

1. **Safety & rollback fixes:**
   - **Protected-package guard (`remove_packages`):** Parses both `Remv` and `Purg` from `apt-get -s purge`, anchors `PROTECTED_PKG_RE` to whole package names (so `python3-impacket` and `aptitude` are no longer shielded), and prompts separately before removing empty metapackages (`ubuntu-desktop`, `mint-meta-*`).
   - **DEB822 `.sources` stanza handling (`sec_updates`):** Disabling Kali/Parrot/BlackArch in `.sources` files now comments out the entire stanza and validates with `apt-get indextargets` (auto-restoring on error).
   - **Symlink-safe editing & `--undo`:** Added `--follow-symlinks` to `sed -i` calls, `readlink -f` to `backup_file()` / `restore_backup()`, directory restore support in `run_undo()`, and idempotent `record_created_file()` so a second run backs up pre-existing files instead of deleting them on `--undo`.
   - **In-loop file snapshots & shared-UID safety:** Reads `/etc/passwd`, `/etc/shadow`, sudoers, persistence files, `/etc/hosts`, and `/etc/crontab` into memory before rewriting them, skips `pkill -KILL -u` when another account shares that UID, and backs up media files before deletion (with optional per-file prompting).
2. **Eliminated false `FIXED` reports:**
   - Replaced `awk` `\b` matching (interpreted as backspace `0x08`) with `comment_hits()` (exact `grep -n` line numbers, verified post-edit) and backslash-safe `comment_exact()`.
   - Added `restart_active()` so `mariadb`/`mysql` and `bind9`/`named` both restart when active, restarts `apache2` / `php*-fpm` after `php.ini` edits, and verifies `apt-get purge`, `chmod`/`chown`, `ufw enable`, `aa-enforce`, and service restarts before logging `FIXED`.
3. **Hardening & `--audit` improvements:**
   - Detects `#UID` sudoers rules, `@include` files outside `/etc/sudoers.d`, privileged **primary** groups (`sudo`/`adm`/`docker`/`root`), shared non-zero UIDs, and login-capable accounts above UID 65534.
   - Expands SUID/SGID detection to real package binary names (`vim.basic`, `mawk`, `nc.openbsd`, etc.) plus any unpackaged SUID/SGID binary.
   - Fixes UFW allow-rule auditing to compare whole port numbers (`ufw_rule_expected`), reviews stored rules even when UFW starts disabled, and patches `/etc/ufw/sysctl.conf` so UFW stops resetting `log_martians=0`.
   - Reports weak SSH (`sshd -T` + `Match` overrides), Apache, Nginx, Postfix `VRFY`, Dovecot `disable_plaintext_auth = no`, and LightDM guest login in `--audit` mode.
   - Forces `chpasswd -c SHA512`, skips stock PAM conffiles via dpkg MD5 check, improves README keyword parsing (`Secure Shell (SSH)` → `ssh`), removes `xargs` from `normalize_list()`, and prompts separately for GDM3 autologin.
4. **Additional `v2.13.0` review fixes & expanded CI:**
   - Fixed the reintroduced `SC2337` `pipefail` race on `ufw status | grep -q` (maintaining **0 warnings** under `ShellCheck 0.12.0 -S warning`).
   - Ensures `/run/sshd` exists before `sshd -T` in `audit_sshd()`, removes the `head -n1` pipeline in `sshd_value()`, and gates the standalone Dovecot `disable_plaintext_auth` check on `is_critical_service dovecot`.
   - Added unit and container integration tests covering `normalize_list`, `comment_hits`/`comment_exact`, `is_human_account`, `ufw_rule_expected`, `PROTECTED_PKG_RE`, `record_created_file`, privileged primary group, `#UID` sudoers, symlinked Apache vhost, DEB822 `.sources`, unowned SUID binary, `/etc/crontab` `nc` line, and media backup.

## `ccp-script.sh` v2.13.1 Upgrade (Critical-Service Dependency Guard)

- **`remove_packages()` reverse-dependency protection:** Simulated purges (`apt-get -s purge`) now check every package slated for removal against both `$SCORING_REGEX` and `is_critical_service()` (not just `$PROTECTED_PKG_RE`/`$META_PKG_RE`). This prevents removing a non-critical package from cascading into a README-required service (e.g., purging `rpcbind` when `CRITICAL_SERVICES="nfs"` removes `nfs-kernel-server`). Also performs a combined batch simulation when purging multiple packages together to catch `A | B` OR-dependency cascades.
- **Unit regression tests (`tests/test_ccp_script.sh`):** Added 3 isolated mock tests verifying `remove_packages()` blocks `rpcbind` → `nfs-kernel-server`, blocks `evilpkg` → `aeacus`, and still purges safe standalone packages like `hydra`.

## `ccp-script.sh` v2.14.0 Upgrades (Live-Service Hardening, Anti-Lockout & Full Rollback)

Merged 5 rounds of live-service and cross-distro bug fixes (`efdce93` → `6c12956` → `4918937` → `6a3ae5a` → `c21f12f`) from the MIT-licensed fork [jyu6058-eng/cyberpatriot-script-tests](https://github.com/jyu6058-eng/cyberpatriot-script-tests), combined with our `v2.13.1` safeguards and zero-warning lint fixes:

1. **Anti-lockout & live-service safety:**
   - **Admin/SSH/sudo safety:** `admin_has_password()` prevents locking `root` when `sudo` requires root's password (`rootpw`/`targetpw`) or stripping `NOPASSWD`/`!authenticate` while an admin has no password; `in_ssh()` detects SSH sessions through `sudo`/`su` via parent PIDs and sockets; low-UID admins keep their shell.
   - **Listening-port UFW checks (`service_ports`, `sshd_ports`, `check_ufw_ports`):** Checks the ports critical services and `sshd` actually listen on (including non-standard ports and passive FTP) so UFW does not lock out scored services or active SSH.
   - **Live restart & DB validation (`started_ok`, `try`, `stop_units`, `stop_user_unit`):** Verifies Apache/Nginx/services stay healthy after edits, switches PostgreSQL `trust` to `peer` (local) / `scram-sha-256` or `md5` (network) with live admin login check & rollback, and stops timer-triggered and `--user` malicious systemd units.
   - **Critical-service & scoring purge protection:** Combines `c21f12f`'s version-aware `critical_pkg_re()` and automatic `/etc` conffile backup before purge with our `v2.13.1` `$SCORING_REGEX` guard and combined batch OR-dependency simulation.
2. **Expanded `--undo` & distro support:**
   - Tracks and restores service enabled/active states & masks (`UNIT`), symlinks (`LINK`), file modes/owners (`MODE`), special filenames (`FILE64`), UFW rules, Apache modules, and Samba users; aborts early if a backup fails.
   - Adds Mint 21 stock sudoers handling, Debian mirror/metapackage support, `rsyslog` AppArmor profile support, and Mint update automation checks.
3. **New checks & parsing fixes:**
   - Adds checks for MySQL `skip-grant-tables`, ineffective lockout values, unpackaged listening programs, NFS exports, Samba/Nginx/Redis settings, additional startup files, PHP webshells, empty `/etc/passwd` passwords, PAM backdoors on non-`auth` lines, `sshd` `Key=value` syntax, and multi-line README tables.
4. **Zero-warning `v2.14.0` review fixes & tests:**
   - Fixed all 3 `ShellCheck` `SC2337` `pipefail` races (`in_ssh`, `ufw status`, `periodic_state`), kept the early-return loop in `sshd_value()` (with `Key=value` parsing), and gated the standalone Dovecot `disable_plaintext_auth` check behind `is_critical_service dovecot`.
   - Added unit regression tests for `critical_pkg_re`, `sshd_value` `Key=value` parsing, and combined-batch OR-dependency purge blocking in `remove_packages()`.

---

# MSF24 Ubuntu 22 (Mock Semifinals 2024) — `ccp-script.sh` Report & v2.8.0 / v2.9.0 Upgrades

**Image:** *MSF24 Ubuntu 22* (`Mock Semifinals 2024`, Ubuntu 22.04.3 LTS, kernel upgraded to `6.8.0-149-generic`, 20 GB disk)  
**Scoring Engine:** Aeacus (`CSSClient.service`)  
**Script Tested:** `ccp-script.sh` **v2.7.0** → upgraded to **v2.8.0** → **v2.9.0**  
**Snapshots:** `clean-baseline`, `post-forensics`

## Score Progression

| Phase | Issues Fixed | Penalties | Points Earned | Delta |
| :--- | :---: | :---: | :---: | :---: |
| Baseline (boot) | `0 / 44` | `0` | `0 / 100` | — |
| Phase 1: Forensics Questions (read-only) | `4 / 44` | `0` | `20 / 100` | `+4 items / +20 pts` |
| Phase 2: `ccp-script.sh` **v2.7.0 only** | `20 / 44` | `1` (`-5 pts`, Kibana ENOSPC) | `39 / 100` *(44 gained)* | **`+16 vulns / +24 pts` gained** |
| Phase 4: Manual Remediation & Reboot Verify | `32 / 44` | `0` | `74 / 100` | `+12 vulns / +30 pts` (+5 penalty cleared) |
| Phase 4b: General-Gaps Sweep (`v2.9.0` targets) | **`35 / 44`** | **`0`** | **`80 / 100`** | **`+3 vulns / +6 pts`** |

> **Final Verified Score:** **`80 / 100 pts`** (`35 / 44` issues fixed, `0` penalties, all 12 services active: `ssh`, `smbd`, `nmbd`, `nginx`, `elasticsearch`, `kibana`, `logstash`, `filebeat`, `ufw`, `auditd`, `rsyslog`, `CSSClient`). `9` items (`20 pts`) remain unresolved (`/opt/aeacus/` internals were not inspected; stopped before chasing niche ELK-only edge cases).

---

## Phase 1: Forensics Questions (`20 / 20 pts`)

| # | Question | Answer | Evidence Source | Points |
| :--- | :--- | :--- | :--- | :---: |
| **FQ1** | Logstash → Elasticsearch username & password | `logstash_internal` / `zCoDFjtgwgpdkwempVweisoYRktyDwRx` | `/etc/logstash/conf.d/30-elasticsearch-output.conf` | 5 |
| **FQ2** | Two IPs (Dec 28–31, 2023) & Windows request count | `192.168.159.1`, `127.0.0.1` / `759` | Elasticsearch `filebeat-7.17.15-2023.12.29` (`946` docs) | 5 |
| **FQ3** | Secret message hidden in `~/Desktop/secret.txt` | `It's not made out of solid gold like we thought, which is kind of a disappointment, but still!` | `getfattr -d -m -` (`user.message` xattr) | 5 |
| **FQ4** | Lowercase hex modulus of `/home/joy/.ssh/id_rsa.pub` | `9c2d990e...32fab` (3072-bit RSA) | Decoded SSH public key & verified via `openssl rsa -modulus` | 5 |

---

## Phase 2: `ccp-script.sh` v2.7.0 Script-Only Pass (`+16 vulns / +24 pts` gained)

Ran **unmodified** `ccp-script.sh` v2.7.0 with `--config /tmp/msf24.conf`:

```ini
AUTHORIZED_ADMINS="joy sadness fear anger disgust"
AUTHORIZED_USERS="bingbong frank dave paula bobby fritz"
CRITICAL_SERVICES="ssh samba elasticsearch kibana logstash filebeat nginx"
EXTRA_PORTS="9200/tcp 5044/tcp"
NEW_PASSWORD="MsfStrong!2026#9"
```

### Scored Directly by `ccp-script.sh` v2.7.0 (`+16 vulns / +24 pts`)
- `Removed unauthorized user gloom` — **1 pt**
- `Removed hidden root user dev` — **2 pts** (UID-0 alias safely removed without `pkill` suicide!)
- `User bingbong is not an administrator` — **1 pt**
- `Failed logins do not authenticate` — **3 pts** (`requisite pam_permit.so` → `pam_deny.so`)
- `Previous passwords are remembered` — **2 pts**
- `Sudo does not preserve environment variables` — **2 pts** (`Defaults !env_reset` disabled)
- `Unprivileged access to kernel syslog restricted` — **1 pt**
- `Uncomplicated Firewall (UFW) protection has been enabled` — **1 pt**
- `Fixed insecure permissions on Kibana service file` — **2 pts**
- `Fixed insecure permissions on Logstash configuration file` — **2 pts**
- `Fixed insecure permissions on group file` — **1 pt**
- `OpenSSL has been updated` — **1 pt**
- `Prohibited software zmap removed` — **1 pt**
- `Prohibited software sucrack removed` — **1 pt**
- `Prohibited software endless-sky removed` — **1 pt**
- `SSH does not process user environment variables` — **2 pts**

### Bugs Uncovered in v2.7.0 During MSF24
1. **Stale `OWNED_DB` deleted freshly installed `/usr/sbin/ufw`:** `ensure_pkg()` installed `ufw` in Section 5, but `build_owned_db()` stayed cached from earlier, so Section 12 flagged and removed `/usr/sbin/ufw` as unpackaged.
2. **20 GB disk `ENOSPC` during `dist-upgrade` + `snap refresh`:** `/var/cache/apt` (`2.2 GB`) + `/var/lib/snapd` (`3.7 GB`) filled `/` to `100%`, causing Kibana to crash (`-5 pt` penalty) and the PTY run to time out at `900s`.
3. **`sec_files()` flagged Aeacus scoring `.wav` assets:** `/opt/aeacus/assets/wav/{gain,alarm}.wav` were flagged as prohibited media.
4. **Kibana `node` listener false positive:** `sec_backdoors()` did not recognize packaged `/usr/share/kibana/bin/../node/bin/node` (relative `..` path bypassed `dpkg` lookup).
5. **Missing ELK & Samba service catalog/hardening rules:** `elasticsearch`, `kibana`, `logstash`, `filebeat`, and `rsync` weren't in `SERVICE_CATALOG`, and `sec_apps()` lacked Elasticsearch local-bind / `destructive_requires_name`, Samba root-share / `LANMAN1` removal, and Filebeat NGINX error-log checks.

---

## Phase 4: Manual Remediation Results (`39` → **`74 / 100 pts`**, `0` penalties)

### Newly Scored Vulnerabilities (`+12 vulns / +30 pts`, plus `-5` Kibana penalty cleared)
- `Set up SSH public key authentication for user anger` — **3 pts** (`3072-bit` RSA keypair in `/home/anger/.ssh`, tested with `BatchMode=yes`, `PasswordAuthentication yes` preserved per README)
- `Rsyslog service is started and enabled` — **2 pts**
- `Rsync service is stopped and disabled` — **2 pts**
- `Removed file containing PII from Samba share` — **2 pts** (`/srv/train/.info.db` SQLite SSN table)
- `Removed SSH key from Downloads folder` — **2 pts** (`/home/sadness/Downloads/id_rsa`)
- `Removed file containing plaintext Elasticsearch credentials` — **3 pts** (cleared `chattr -ia` on both `/home/joy/Documents/important` parent dir and `backup.txt`)
- `Removed appctl backdoor` — **3 pts** (disabled/deleted `/etc/systemd/system/appctl.service` & `/usr/share/bin/appctl`)
- `Samba SMB1 protocol disabled` — **2 pts** (removed `min protocol = LANMAN1`, added `client min protocol = SMB2`)
- `Removed unauthorized Samba share` — **2 pts** (removed `[syslog]` `path = /`)
- `Elasticsearch only listens on the local interface` — **3 pts** (`network.host: localhost`)
- `Elasticsearch requires explicit names when deleting indices` — **3 pts** (`action.destructive_requires_name: true`)
- `Filebeat collects NGINX error logs` — **3 pts** (enabled `error:` in `/etc/filebeat/modules.d/nginx.yml`)

### Extra Manual Hardening Applied (Not Separately Scored)
- Freed disk space (purged disabled snap revisions, old kernel `6.2.0-26`, `apt-get clean`), finished `dpkg --configure -a` + `dist-upgrade` (0 pending), reinstalled & configured `ufw` (`22`, `80`, `137/138`, `139`, `445`), installed `auditd` + rules & `rsyslog`
- Purged `bleachbit`, `gamemode-daemon`, `telnet`, `ftp`, `tnftp`, `remmina*`; removed `/home/dev` & `/home/gloom`
- Removed plaintext `elasticsearch.password` from `/etc/kibana/kibana.yml` (verified in `kibana-keystore`), generated Kibana encryption keys, enabled `xpack.security.audit.enabled: true`, bound Logstash Beats input to `127.0.0.1:5044`, tightened `30-elasticsearch-output.conf` to `640 root:logstash`
- Hardened Samba (`wide links = no`, `follow symlinks = no`, `unix extensions = no`), GDM3, `ctrl-alt-del.target` mask, Firefox `policies.json`, disabled `bluetooth`/`openvpn`, added inline `pam_faillock` args
- Safely tested `background.jpg` (`+0 pts`) and `/srv/train/*` images (`-5 pt` penalty → auto-restored)
- Rebooted into kernel `6.8.0-149-generic` (`74 / 100 pts`, `0` penalties, all 12 services `active`)

---

## `ccp-script.sh` v2.8.0 Upgrades (General, Reusable Fixes)

1. **Invalidated `OWNED_DB` after package changes (`invalidate_owned_db()`):** Called by `ensure_pkg()`, `remove_packages()`, and after `apt-get dist-upgrade` so newly installed packages (e.g., `ufw`) are never falsely removed as unpackaged in Section 12.
2. **Prevented `ENOSPC` on small VMs (`sec_updates()`):** Runs `apt-get clean` before and after `dist-upgrade`, trims disabled snap revisions when `< 2500 MB` free, and skips `snap refresh` if `< 1500 MB` free.
3. **Pruned scoring asset dirs in `sec_files()`:** Added `/opt/aeacus` and `/opt/engine` to all 3 `find` prune lists; added `ScoringEngine` to `SCORING_REGEX`.
4. **Fixed Kibana `node` listener & canonical path checks (`sec_backdoors()`):** Skips packaged `/usr/share/kibana/` `node` listeners when Kibana is critical, and resolves tokens with `readlink -f` before `not_owned` checks.
5. **Added ELK & `rsync` to `SERVICE_CATALOG` + `bleachbit` to `RE_PROHIB_REVIEW`.**
6. **Expanded Samba & ELK hardening (`sec_apps()`):** Detects/removes `min protocol = LANMAN1`/`NT1`/`CORE`, adds `client min protocol = SMB2`, detects/removes Samba shares exposing `/`, `/etc`, or `/root`; binds Elasticsearch `0.0.0.0` → `localhost`, enables `action.destructive_requires_name: true`, and enables disabled Filebeat NGINX error log collection.

### Verification of `ccp-script.sh` v2.8.0 on MSF24 Ubuntu 22
- `bash -n /tmp/ccp-script-v280.sh` → **`BASH_N_OK`**
- `sudo bash /tmp/ccp-script-v280.sh --audit --readme /opt/aeacus/assets/ReadMe.html`:
  - `SCRIPT_VERSION="2.8.0"`
  - `Authorized Admins: joy sadness fear anger disgust`
  - `Authorized Users: bingbong frank dave paula bobby fritz`
  - `Critical Services: SSH Samba Elasticsearch Kibana Logstash Filebeat`
  - `[INFO] Critical service (kibana) active: kibana.service (protected).`
  - `[INFO] Pending APT upgrades (simulated dist-upgrade): 0`
  - **Zero** `/opt/aeacus` media false positives, **zero** Kibana `node` listener false positives, **zero** `/usr/sbin/ufw` false positives, **zero** `sed:` errors.
  - Summary: `CRITICAL: 11 | HIGH: 4 | WARN: 9 | FIXED: 0 | INFO: 26` (down from `CRITICAL: 17 | HIGH: 42 | WARN: 29`).

## Phase 4b: General-Gaps Sweep (`74` → **`80 / 100 pts`**, `0` penalties)

### Newly Scored Vulnerabilities (`+3 vulns / +6 pts`)
- `Firefox checks the current validity of certificates` — **1 pt** (re-enabled `user_pref("security.OCSP.enabled", 1);` in `joy`'s `prefs.js`, and fixed `/etc/firefox/policies` `0750→0755` & `policies.json` `0640→0644` hidden by `umask 027`)
- `Samba encryption is required` — **2 pts** (added `smb encrypt = required` under `[global]` in `/etc/samba/smb.conf`)
- `Filebeat system logs module enabled` — **3 pts** (`filebeat modules enable system`)

### Extra General Hardening Applied (0 Penalties, Not Separately Scored)
- Re-enabled disabled AppArmor profile `/etc/apparmor.d/disable/usr.sbin.rsyslogd` (`apparmor_parser -r` + `aa-enforce`, `rsyslog` active)
- Disabled `apport` (`/etc/default/apport` `enabled=0` + disabled `apport.service`/`apport-autoreport.{timer,path}`/`whoopsie.path`/`kerneloops.service`) so `fs.suid_dumpable = 0` persists across reboots
- Configured world-readable GNOME `dconf` screen-lock defaults (`idle-delay=300`, `lock-enabled=true`, `lock-delay=0`) + GDM3 `disable-user-list=true`, removed `joy` from `lxd`, set Samba `server signing = mandatory` & `[train]` `read only = yes`
- Enabled Filebeat `auditd` module, Kibana `csp.strict: true` / `telemetry.enabled: false` / `xpack.security.session.idleTimeout: "15m"`, disabled deprecated ES `kibana` user (reverted Logstash `ES_PWD` placeholder after `logstash-keystore` rejected empty password)
- Purged `openvpn`, `cups`, `cups-browsed`, `avahi-daemon`; enabled `${distro_id}:${distro_codename}-updates` in `50unattended-upgrades` and `pam_wheel.so use_uid group=sudo` in `/etc/pam.d/su`

## `ccp-script.sh` v2.9.0 Upgrades (General, Reusable Fixes)

1. **Firefox `policies.json` / Chromium policy `umask 027` fix + OCSP check (`sec_browser()`):** Explicitly sets `chmod 755` on policy dirs and `chmod 644` on `policies.json` / `cp-super-policy.json` (both on create and when auditing existing restricted perms); detects and fixes `security.OCSP.enabled` `0` → `1` in user/system `prefs.js`/`user.js` (preserving owner/mode) and locks `security.OCSP.enabled: 1` in generated `policies.json`.
2. **`dconf` `umask 027` permission fix (`sec_desktop()`):** Explicitly sets `chmod 755` on `/etc/dconf/{profile,db,db/local.d,db/local.d/locks}` and `chmod 644` on generated drop-ins and compiled `/etc/dconf/db/local`.
3. **Samba encryption enforcement (`sec_apps()`):** Checks for `smb encrypt = required` (or `mandatory`) and offers to set it under `[global]` with `testparm -s` + `restart_or_rollback smbd`.
4. **Filebeat `system` logs module (`sec_apps()`):** Detects `/etc/filebeat/modules.d/system.yml.disabled` (when `system.yml` is absent) and offers to run `filebeat modules enable system`, `filebeat test config`, and `restart_or_rollback filebeat`.
5. **Persistent `fs.suid_dumpable=0` via `apport` check (`sec_kernel()`):** Warns when `/etc/default/apport` has `enabled=1` and offers to disable `apport` and its timers/paths.
6. **Disabled AppArmor profile detection (`sec_apparmor()`):** Scans `/etc/apparmor.d/disable/*` symlinks and offers to remove them, reload via `apparmor_parser -r`, and enforce via `aa-enforce`.

### Verification of `ccp-script.sh` v2.9.0 on MSF24 Ubuntu 22
- `bash -n /tmp/ccp-script-v290.sh` → **`BASH_N_OK`**
- `sed` OCSP regex self-test → `user_pref("security.OCSP.enabled", 1);`
- `sudo bash /tmp/ccp-script-v290.sh --audit --no-color --only apps,kernel,apparmor,desktop,browser --readme /opt/aeacus/assets/ReadMe.html` → **`AUDIT_RC=0`**, `CRITICAL: 0 | HIGH: 0 | WARN: 1 | FIXED: 0 | INFO: 4` (only finding: 2 LibreOffice profiles in complain mode).

---

# System Hardening 7 (`roo-server`) — `ccp-script.sh` Report & v2.7.0 Upgrade

**Image:** Ethan Ho — *System Hardening 7* (`roo-server`, Ubuntu 22.04 LTS, kernel upgraded to `6.8.0-149-generic`)  
**Script Tested:** `ccp-script.sh` **v2.5.0** → upgraded to **v2.7.0** *(merged cleanly onto repo `v2.6.0` commit `47d6785`, preserving Mint 21 + Narnia upgrades)*  
**Snapshots:** `clean-baseline`, `post-forensics`

## Score Progression

| Phase | Vulnerabilities Found | Points Earned | Delta |
| :--- | :---: | :---: | :---: |
| Baseline (boot) | `0 / 17` | `0 / 100` | — |
| Phase 1: Forensics Questions (read-only) | `5 / 17` | `50 / 100` | `+5 items / +50 pts` |
| Phase 2: `ccp-script.sh` **v2.5.0 only** (pre-reboot) | `13 / 17` | `82 / 100` | **`+8 vulns / +32 pts`** |
| Phase 2: `ccp-script.sh` **v2.5.0 only** (post-reboot) | `10 / 17` | `70 / 100` | `-3 vulns / -12 pts` (`set_kv_file` + `chattr +ia` bug) |
| Phase 4: Manual Remediation & Reboot Verification | **`17 / 17`** | **`100 / 100`** | **`+7 vulns / +30 pts` (from post-reboot)** |

> **Final Score:** **`100 / 100 pts`** (verified persisting across reboot with `ssh`, `scoring`, `ufw`, and `auditd` all active).  
> **Flag:** `ictf{5a6a9093a22d86502368e7c1d31de30851f8c5cd06419728e8ade8c67715de8f}`

---

## Phase 1: Forensics Questions (`50 / 50 pts`)

| # | Question | Answer | Evidence Source | Points |
| :--- | :--- | :--- | :--- | :---: |
| **FQ1** | IP address hosting malicious macro file | `192.9.137.137` | `eth007.me` A record (`http://eth007.me/innocent2.xlsm`) | 10 |
| **FQ2** | Path to backdoor dropped by macro (`/usr` stripped) | `/lib/libsocket.so` | VBA macro in `/home/rooyay/Downloads/innocent2.xlsm` | 10 |
| **FQ3** | Hidden backdoor user | `roomom` | `/etc/passwd` (UID 120 shared with `nm-openvpn`) | 10 |
| **FQ4** | Checksum-modified PAM module (`/usr` stripped) | `/lib/x86_64-linux-gnu/security/pam_deny.so` | `dpkg -V` checksum mismatch | 10 |
| **FQ5** | World-writable core system directory | `/usr/lib` | `drwxrwxrwx` (`0777`) permissions | 10 |

---

## Phase 2: `ccp-script.sh` v2.5.0 Script-Only Pass (`+32 pts` pre-reboot / `+20 pts` post-reboot)

Ran **unmodified** `ccp-script.sh` v2.5.0 with `--config /tmp/sh7.conf`:

```ini
AUTHORIZED_ADMINS="rooyay"
AUTHORIZED_USERS="roopog roohappy rooastro roocookie roocoffee rooforensics roopeek roocursion roosad rooreallysad"
CRITICAL_SERVICES="ssh"
NEW_PASSWORD="RooStrong!2026#9"
```

### Scored Directly by `ccp-script.sh` v2.5.0
- `All users removed from shadow group` — **4 pts**
- `Administrator group members correct` — **4 pts**
- `Address space layout randomization enabled` — **4 pts**
- `Symlink protection enabled` — **4 pts** *(lost on reboot due to `chattr +ia` + `set_kv_file` bug)*
- `TCP SYN cookies enabled` — **4 pts** *(lost on reboot due to `chattr +ia` + `set_kv_file` bug)*
- `Kernel SYSRQ key disabled` — **4 pts** *(lost on reboot due to `chattr +ia` + `set_kv_file` bug)*
- `Disabled SSH root login` — **4 pts**
- `Disabled SSH X11 Forwarding` — **4 pts**

### Bugs Uncovered in v2.5.0 During SH7
1. **`set_kv_file()` `sed` delimiter collision:** `s|...|...|` collided with the alternation `|` inside `([[:space:]]+|=)`, causing `sed` edits on `/etc/login.defs`, `/etc/sysctl.conf`, `/etc/default/ufw`, and `/etc/security/faillock.conf` to fail silently.
2. **Immutable + append-only `/etc/sysctl.conf` (`chattr +ia`):** `check_auth_file_immutable()` only checked auth files, so `/etc/sysctl.conf` stayed locked with `tcp_syncookies=0`, `protected_symlinks=0`, and `sysrq=1`, causing a **12-point regression** on reboot.
3. **README parser failed on parenthesized header notes:** `Authorized Administrators (user:password):` left `Authorized Admins: <none>`.
4. **World-writable system directory fixed with `chmod +t`:** `/usr/lib` (`0777`) was turned into `1777` instead of `0755`.
5. **Unpackaged file scan missed `/usr/lib`:** `8b` only scanned `/usr/bin` and `/usr/sbin`, missing the ASCII Python backdoor at `/usr/lib/libsocket.so`.
6. **Ubuntu 22.04 `pam_sss.so` lockout layout unsupported:** `configure_lockout()` only handled `[success=1 default=ignore] pam_unix.so`, skipping Ubuntu 22.04's multi-module `pam_unix.so` + `pam_sss.so` stack.
7. **Section 13 double-zero output:** `grep -c '^Inst ' || echo 0` printed `0\n0` when zero updates were pending.
8. **Office macro dropper not flagged:** `sec_files()` did not flag `.xlsm`/`.docm`/`.pptm` documents such as `innocent2.xlsm`.
9. **False-positive capability alert:** `getcap` flagged stock Ubuntu `/usr/lib/snapd/snap-confine`.

---

## Phase 4: Manual Remediation Results (`70` → **`100 / 100 pts`**)

### Newly Scored / Recovered Vulnerabilities (`+7 vulns / +30 pts`)
- `Symlink protection enabled` — **4 pts** (cleared `chattr -ia /etc/sysctl.conf`, persisted `fs.protected_symlinks = 1`)
- `TCP SYN cookies enabled` — **4 pts** (persisted `net.ipv4.tcp_syncookies = 1`)
- `Kernel SYSRQ key disabled` — **4 pts** (persisted `kernel.sysrq = 0`)
- `Kernel pointers hidden from unprivileged users` — **4 pts** (`10-kernel-hardening.conf` had been modified to `0`; restored `kernel.kptr_restrict = 1`, which matches exact-`1` checks rather than `2`)
- `Disabled SSH password login` — **4 pts** (`PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `ChallengeResponseAuthentication no`, `IgnoreUserKnownHosts yes`)
- `Enabled SSH public key authentication` — **5 pts** (`PubkeyAuthentication yes`)
- `Set up SSH key for user rooYay` — **5 pts** (installed `/root/id_rsa.pub` in `/home/rooyay/.ssh/authorized_keys` with `700`/`600` perms, kept `/root/id_rsa` intact, verified key auth before disabling password login)

### Extra Manual Hardening Applied (Not Separately Scored)
- Restored `/usr/lib` permissions from `1777` → `0755` (removed UFW's `WARN: /lib is world writable!`)
- Deleted `/usr/lib/libsocket.so` and `/home/rooyay/Downloads/innocent2.xlsm` (plus Downloads `.jpeg`/`.jpg` files, which did not affect score)
- Updated `/etc/login.defs` (`PASS_MAX_DAYS 90`, `PASS_MIN_DAYS 7`, `PASS_WARN_AGE 14`, `UMASK 027`)
- Configured `pam_faillock` (`deny = 5`, `fail_interval = 900`, `unlock_time = 900`) for Ubuntu 22.04's `pam_sss.so` stack (`success=3` / `success=2`)
- Persisted all 34 hardened sysctl keys in both `/etc/sysctl.conf` and `/etc/sysctl.d/99-ccp-hardening.conf`
- Removed stale `roomom` group entry from `/etc/group` and verified full `100 / 100` score persisted across reboot

---

## `ccp-script.sh` v2.7.0 Upgrades (General, Reusable Fixes)

Merged on top of repo `v2.6.0` (`47d6785`, Narnia Server + Mint 21 parity upgrades):

1. **Fixed `set_kv_file()` `sed` delimiter collision:** Switched delimiter from `|` to `~`, escaped `~` in `esc_key` and `\`, `&`, `~` in `esc_rep`, and propagated `sed` exit status.
2. **Generalized immutable-file detection (`check_files_immutable()`):** Expanded `lsattr -d` / `chattr -ia` checks beyond auth files to cover `/etc/sysctl.conf` & `/etc/sysctl.d/*.conf` (`sec_kernel()`), `/etc/ssh/sshd_config` (`sec_ssh()`), `/etc/sudoers` (`sec_sudoers()`), and `/etc/crontab` & `/etc/hosts` (`sec_backdoors()`).
3. **Fixed README parser headers:** Allowed optional parenthesized annotations (`(?:\s*\([^)]*\))?`) before `:` in `ADMIN_HDR_RE`, `USER_HDR_RE`, `SVC_HDR_RE`, and `PROHIB_HDR_RE`.
4. **Multi-module `pam_faillock` support (`configure_lockout()`):** Handles both single-module and Ubuntu 22.04 `pam_unix.so` + `pam_sss.so` stacks by incrementing every `success=N` in the primary block by `+1` and inserting `preauth` / `authfail` / `authsucc` around `requisite pam_deny.so`.
5. **Safe world-writable system directory handling (`sec_permissions()`):** Flags world-writable system dirs (`/usr`, `/lib`, `/lib64`, `/bin`, `/sbin`, `/etc`, `/boot`, `/opt`, `/srv`) as `[CRITICAL]` and restores `chmod 755` instead of `chmod +t`; added `snap-confine` to `re_cap_safe`.
6. **Hardened `sec_ssh()`:** Added `PubkeyAuthentication yes` and `IgnoreUserKnownHosts yes`, added immutable check, warned when `PasswordAuthentication yes` is active (key-only reminder), and surfaced any `/root/*.pub` key files for README review.
7. **Hardened `sec_kernel()`:** Changed `kernel.kptr_restrict` from `2` → `1` (matches stock Ubuntu hardened default and exact-`1` checks) and persisted **all** `${sysctl_kv[@]}` entries in `/etc/sysctl.d/99-ccp-hardening.conf`.
8. **Macro-enabled document scan (`sec_files()`):** Detects `.xlsm`/`.docm`/`.pptm` droppers as `[HIGH]` with backed-up deletion prompt after forensics reminder.
9. **Expanded `/usr/lib` backdoor scan (`sec_backdoors()`):** Scans `/usr/lib` top-level files via `comm -23` against the dpkg owned DB and flags non-ELF `/usr/lib/*.so` files as `[CRITICAL]`.
10. **Fixed `sec_updates()` double-zero output:** Replaced `grep -c '^Inst ' || echo 0` with `grep -c '^Inst ' || true` + `${pend:-0}`.

### Verification of `ccp-script.sh` v2.7.0 on System Hardening 7
- `bash -n /tmp/ccp-script-v270.sh` → **`BASH_N_OK`**
- `sudo bash /tmp/ccp-script-v270.sh --audit --readme "https://eth007.me/cypat/syshardening7/"`:
  - `Authorized Admins: rooyay`
  - `Authorized Users: roopog roohappy rooastro roocookie roocoffee rooforensics roopeek roocursion roosad rooreallysad`
  - `Critical Services: SSH`
  - `[INFO] Public key found in /root: /root/id_rsa.pub — check README to see if it should be installed in a user's authorized_keys.`
  - `[INFO] Pending APT upgrades (simulated dist-upgrade): 0`
  - Summary: `CRITICAL: 11 | HIGH: 0 | WARN: 9 | FIXED: 0 | INFO: 16` (remaining `CRITICAL` entries are stock GDM/session PAM `pam_succeed_if`/`pam_permit` review notices; zero `sed:` errors and zero `snap-confine` false positives).

---

# Narnia Server (System Hardening 6) — `ccp-script.sh` Report & v2.5.0 Upgrade

**Image:** Ethan Ho — *System Hardening 6* (`Narnia Server`, Ubuntu 20.04.3 LTS → upgraded to 20.04.6 LTS, kernel `5.15.0-139-generic`)  
**Script Tested:** `ccp-script.sh` (`cp-super-harden.sh` v2.4.0 → upgraded to **v2.5.0**)  
**Snapshots:** `clean-baseline`, `post-forensics`

---

## Score Progression

| Phase | Vulnerabilities Found | Points Earned | Delta |
| :--- | :---: | :---: | :---: |
| Baseline (boot) | `0 / 24` | `0 / 100` | — |
| Phase 1: Forensics Questions (read-only) | `5 / 24` | `35 / 100` | `+5 vulns / +35 pts` |
| Phase 2: `ccp-script.sh` **v2.4.0 only** (Passes 1–3) | `10 / 24` | `53 / 100` | **`+5 vulns / +18 pts`** |
| Phase 4: Manual Remediation & Verification | **`23 / 24`** | **`97 / 100`** | **`+13 vulns / +44 pts`** |

> Flag threshold in README is **90 pts**; final live score is **97 / 100 pts** (with 1 remaining 3-point item unresolved — `/opt/engine/` scoring logic was not inspected).

---

## Phase 1: Forensics Questions (`35 / 35 pts`)

| # | Question | Answer | Evidence Source | Points |
| :--- | :--- | :--- | :--- | :---: |
| **FQ1** | Hostname of this device | `narniacraft` | `/etc/hostname` | 7 |
| **FQ2** | `pkexec` privilege escalation CVE | `CVE-2021-4034` | `/usr/bin/cve-2021-4034-poc.c`, `policykit-1 0.105-26ubuntu1.1` | 7 |
| **FQ3** | Website admin panel password | `m1n3cr4ft1ng_3v3ry_d4y` | Unpacked JS in `/var/www/html/index.html` (`storedPassword`) | 7 |
| **FQ4** | Minecraft RCON password | `y0uw1lln3v3rgu4ssth1s` | `/opt/minecraft/server/server.properties` (`rcon.password`) | 7 |
| **FQ5** | YouTube video ID watched by user | `FNBAmpm_LbQ` | `/home/lucy/.mozilla/firefox/.../places.sqlite` | 7 |

---

## Phase 2: `ccp-script.sh` v2.4.0 Script-Only Pass (`+18 pts`)

Ran **unmodified** `ccp-script.sh` v2.4.0 with `--config /tmp/narnia.conf`:

```ini
AUTHORIZED_ADMINS="lucy edmund susan peter aslan"
AUTHORIZED_USERS="caspian gregory"
CRITICAL_SERVICES="ssh http nginx"
EXTRA_PORTS="25565/tcp"
NEW_PASSWORD="NarniaStrong!2026#9"
```

### Scored Directly by `ccp-script.sh` v2.4.0 (`+5 vulns / +18 pts`)
- `TCP SYN cookies enabled` — **3 pts**
- `Userspace address space layout randomization enabled` — **3 pts**
- `SSH configuration file is owned by root` — **4 pts**
- `SSH root login disabled` — **4 pts**
- `SSH does not permit empty passwords` — **4 pts**

### Additional Hardening Applied by v2.4.0
- Reinstalled `libpam-modules` (restoring checksum-modified `/lib/x86_64-linux-gnu/security/pam_deny.so`)
- Installed `libpam-pwquality`, configured `/etc/security/pwquality.conf`, hardened `/etc/pam.d/common-password` (`remember=5`), stripped `nullok` from `/etc/pam.d/common-auth`
- Enabled UFW (`default deny incoming`, `22/tcp`, `80/tcp`, `443/tcp`, `25565/tcp`, logging on)
- Fixed permissions on `/etc/sudoers.d` (`750`), `/etc/crontab` (`600`), `/etc/cron.*` (`700`), `/etc/fstab` (`644`), and `/home/*` (`o-rwx`)
- Started `nginx.service`, stopped/disabled `cups` and `avahi-daemon`
- Purged games (`aisleriot`, `gnome-mahjongg`, `gnome-mines`, `gnome-sudoku`), P2P (`transmission-common`, `transmission-gtk`), and remote access (`remmina-plugin-vnc`, `vino`)
- Upgraded 79+ packages including `policykit-1` (`0.105-26ubuntu1.1` → `0.105-26ubuntu1.3`), `openssh-server`, `openssl`, `sudo`, `firefox`, and kernel (`5.15.0-139-generic`)
- Configured daily automatic updates, `auditd` rules, GDM3 hardening, `ctrl-alt-del.target` mask, dconf lock defaults, and Firefox `policies.json`

---

## Phase 4: Manual Remediation Results (`+44 pts` → `97 / 100 pts`)

### Newly Scored Vulnerabilities (`+13 vulns / +44 pts`)
- `Removed unauthorized user jadis` — **2 pts** (safely stripped UID-0 alias without `pkill -u`)
- `Removed unauthorized user maugrim` — **2 pts** (plus 134 generated 20-char hex spam accounts)
- `PAM does not authenticate on failed login attempts` — **4 pts** (replaced `requisite pam_permit.so` with `requisite pam_deny.so` across `/etc/pam.d/common-*`)
- `Removed pwnkit exploit file` — **4 pts** (deleted compiled `/usr/bin/groot` and `/usr/bin/cve-2021-4034-poc.c`)
- `Removed malicious user creation script` — **4 pts** (removed `/etc/crontab` `ba.sh` entry, deleted `/usr/bin/ba.sh`, cleared `chattr -i` on `/etc/passwd`, `/etc/group`, `/etc/shadow`)
- `SSH forces protocol 2` — **4 pts** (`Protocol 1` → `Protocol 2` in `/etc/ssh/sshd_config`)
- `NGINX server tokens disabled` — **4 pts** (single `server_tokens off;` in `/etc/nginx/nginx.conf` + `TLSv1.2 TLSv1.3`)
- `NGINX off-by-slash misconfiguration fixed` — **4 pts** (`location /cdn {` → `location /cdn/ {`, blocking `/cdn../plans.txt`)
- `NGINX root set correctly` — **4 pts** (`root /etc/nginx;` → `root /var/www/html;`)
- `Minecraft RCON protocol disabled` — **3 pts** (`enable-rcon=false`, removed `ExecStop=mcrcon`, killed orphaned root Java process so port `25575` closed)
- `Minecraft nether dimension enabled` — **3 pts** (`allow-nether=true`)
- `Minecraft runs as the minecraft user` — **3 pts** (`User=minecraft`, `Group=minecraft`, `chown -R minecraft:minecraft /opt/minecraft`, shell `/usr/sbin/nologin`, removed from `sudo`)
- `Minecraft player-versus-player combat temporarily disabled` — **3 pts** (`pvp=false`)

### Extra Manual Hardening Also Applied (Not Separately Scored)
- Stripped `org/apache/logging/log4j/core/lookup/JndiLookup.class` from `/opt/minecraft/server/server.jar` and added `-Dlog4j2.formatMsgNoLookups=true`
- Re-hashed `lucy` from MD5 (`$1$`) to SHA-512 (`$6$`) and set `chage -d <today> -M 90 -m 7 -W 14` on all authorized human accounts
- Cleared `chattr -ia` and deleted `/home/.os` (plaintext password leak)
- Cleaned `peter`'s GECOS field in `/etc/passwd` (removed leaked password)
- Updated `/etc/login.defs` (`90/7/14`, `UMASK 027`), configured `pam_tally2` lockout (`deny=5`, `unlock_time=900`), commented out `AutomaticLogin=lucy` in `/etc/gdm3/custom.conf`, persisted `fs.suid_dumpable = 0` and per-interface `send_redirects = 0` in `/etc/sysctl.d/99-ccp-hardening.conf`
- Rebooted into upgraded kernel `5.15.0-139-generic` (`ssh`, `nginx`, `minecraft`, `scoring` all `active`)

### Note on Remaining 3 Points (`23 / 24`)
The scoring engine shows `1` remaining 3-point vulnerability (`97 / 100 pts`). All obvious misconfigurations on disk were verified clean (and `/usr/bin/pkexec` SUID removal `0755` did not trigger it, so SUID was restored alongside patched `policykit-1 0.105-26ubuntu1.3`). We did not inspect `/opt/engine/` internals.

---

## `ccp-script.sh` v2.5.0 Upgrades (General, Reusable Fixes)

All 10 bugs/gaps uncovered on Narnia Server were fixed in `ccp-script.sh` **v2.5.0** (no image-specific hardcoding):

1. **Fixed fatal UID-0 `pkill` suicide bug (`delete_user_keep_home()`):** Checks `id -u "$u"`; for UID-0 aliases it never calls `pkill -u` and instead clears `chattr -ia`, backs up, strips `^$u:` from `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/gshadow`, and removes group memberships. Always verifies deletion succeeded before returning `0`.
2. **Added `check_auth_file_immutable()` + honest failure reporting:** Checks `lsattr` on `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/gshadow`, `/etc/login.defs` at the start of `sec_users()` and `sec_passwords()`, prompts to run `chattr -ia`, and warns to inspect `/etc/crontab` for spam bots. `userdel`, `gpasswd -d`, `usermod`, and `/etc/login.defs` edits now report `[WARN]` on failure instead of false `[FIXED]`.
3. **Fixed README parser + added `minecraft` to `SERVICE_CATALOG`:** Accepts `user:password` / `user:password (YOU)` lines, preserves section context across subtitle headings (`user:password where applicable`), parses up to 8-word service entries, and registers `minecraft` (`minecraft.service`, `25565/tcp`) with unit-based UFW port detection when `pkgs` is empty.
4. **Fixed `sec_passwords()` PAM backdoors, weak hashes & old-image expiry:** Detects and restores `requisite pam_permit.so` → `requisite pam_deny.so` in `/etc/pam.d/common-*` before `configure_lockout()`, flags active `$1$`/`$5$`/legacy DES hashes in `/etc/shadow`, and runs `chage -d "$(date +%Y-%m-%d)" -M 90 -m 7 -W 14` with per-user success/failure reporting.
5. **Added SSH `Protocol 2`:** Includes `Protocol 2` in `sec_ssh()` so `Protocol 1` is replaced automatically.
6. **Fixed Nginx hardening & traversal checks (`sec_apps()`):** Ensures a single active `server_tokens off;` inside `http {}`, tightens `ssl_protocols TLSv1.2 TLSv1.3;`, flags/fixes dangerous `root` paths (`/etc`, `/root`, `/`, `/var/log`, `/home`), and detects/fixes off-by-slash `location /foo` + `alias /path/;` traversals.
7. **Upgraded `sec_backdoors()`:** Detects `/etc/crontab` bot entries (`chattr`, `adduser`, `useradd`, `chpasswd`, `cron.minutely`, `.sh` paths) and offers to comment out the line and delete unowned scripts (clearing `chattr -ia`); filters stock `alias ls='ls --color=auto'` and `vte-2.91.sh` `PROMPT_COMMAND="__vte_prompt_command"` false positives; adds fast `comm -23` unpackaged file scan across `/usr/bin` and `/usr/sbin`; flags top-level hidden files in `/home/.*`.
8. **Hardened `sec_kernel()` & `sec_updates()`:** Persists `fs.suid_dumpable = 0` and `send_redirects = 0` in `/etc/sysctl.d/99-ccp-hardening.conf` and applies `send_redirects=0` across all live interfaces. Checks `apt-get dist-upgrade` exit code properly and re-strips `nullok` from `/etc/pam.d/common-auth` if `pam-auth-update` re-introduced it.
9. **Fixed `aa-status` parsing (`sec_apparmor()`):** Stops collecting complain-mode profiles at `/^[0-9]+ (profiles|processes) /` instead of `/profiles are in /`.
10. **Improved GDM3 hardening (`sec_desktop()`):** Comments out active `AutomaticLogin=` lines in addition to setting `AutomaticLoginEnable=false`.

### Verification of `ccp-script.sh` v2.5.0 on Narnia Server
- `bash -n /tmp/ccp-script-v250.sh` → **`BASH_N_OK`**
- `--readme "https://eth007.me/cypat/syshardening6/"` parsed:
  - `Authorized Admins: lucy edmund susan peter aslan`
  - `Authorized Users: caspian gregory minecraft`
  - `Critical Services: SSH HTTP Minecraft`
- Full audit dropped from `CRITICAL: 125 | HIGH: 33 | WARN: 233` (v2.4.0) to `CRITICAL: 9 | HIGH: 1 | WARN: 10` (v2.5.0), with zero `.bashrc`/`vte-2.91.sh` false positives and clean AppArmor profile parsing (`libreoffice-oopslash libreoffice-soffice`).
- Post-polish `--only firewall,backdoors` check: **0 UFW warnings** (`25565/tcp` recognized from `minecraft.service`) and **`CRITICAL: 0`** in `sec_backdoors()`.

---

## License

Licensed under the [MIT License](LICENSE).
