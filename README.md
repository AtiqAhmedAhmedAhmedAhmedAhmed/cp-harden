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
