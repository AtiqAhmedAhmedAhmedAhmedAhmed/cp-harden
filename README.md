# Narnia Server (System Hardening 6) — `ccp-script.sh` Report

**Image:** Ethan Ho — *System Hardening 6* (`Narnia Server`, Ubuntu 20.04.3 LTS)  
**Script Tested:** `ccp-script.sh` (`cp-super-harden.sh` v2.4.0, unmodified)  
**Baseline Snapshot:** `clean-baseline` / `post-forensics`

---

## Score Summary

| Phase | Vulnerabilities Found | Points Earned | Delta |
| :--- | :---: | :---: | :---: |
| Baseline (boot) | `0 / 24` | `0 / 100` | — |
| Phase 1: Forensics Questions (manual, read-only) | `5 / 24` | `35 / 100` | `+5 vulns / +35 pts` |
| Phase 2: `ccp-script.sh` v2.4.0 only (Passes 1–3) | `10 / 24` | `53 / 100` | **`+5 vulns / +18 pts`** |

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

Ran **unmodified** `ccp-script.sh` with `--config /tmp/narnia.conf` matching the README:

```ini
AUTHORIZED_ADMINS="lucy edmund susan peter aslan"
AUTHORIZED_USERS="caspian gregory"
CRITICAL_SERVICES="ssh http nginx"
EXTRA_PORTS="25565/tcp"
NEW_PASSWORD="NarniaStrong!2026#9"
```

### Points Earned Directly by `ccp-script.sh`
- `TCP SYN cookies enabled` — **3 pts**
- `Userspace address space layout randomization enabled` — **3 pts**
- `SSH configuration file is owned by root` — **4 pts**
- `SSH root login disabled` — **4 pts**
- `SSH does not permit empty passwords` — **4 pts**

### Additional Hardening Applied (Not Individually Scored or Blocked by Bugs)
- Reinstalled `libpam-modules` (restoring checksum-modified `/lib/x86_64-linux-gnu/security/pam_deny.so`)
- Installed `libpam-pwquality`, configured `/etc/security/pwquality.conf`, hardened `/etc/pam.d/common-password` (`remember=5`), removed `nullok` from `/etc/pam.d/common-auth`
- Enabled UFW (`default deny incoming`, `22/tcp`, `80/tcp`, `443/tcp`, `25565/tcp`, logging on)
- Fixed permissions on `/etc/sudoers.d` (`750`), `/etc/crontab` (`600`), `/etc/cron.*` (`700`), `/etc/fstab` (`644`), and `/home/*` (`o-rwx`)
- Started `nginx.service`, stopped/disabled `cups` and `avahi-daemon`
- Purged games (`aisleriot`, `gnome-mahjongg`, `gnome-mines`, `gnome-sudoku`), P2P (`transmission-common`, `transmission-gtk`), and remote access (`remmina-plugin-vnc`, `vino`)
- Upgraded 79+ packages including `policykit-1` (`0.105-26ubuntu1.1` → `0.105-26ubuntu1.3`), `openssh-server`, `openssl`, `sudo`, `firefox`, and kernel
- Configured daily automatic updates, `auditd` rules, GDM3 hardening, `ctrl-alt-del.target` mask, dconf lock defaults, and Firefox `policies.json`

---

## Bugs & Gaps Discovered in `ccp-script.sh` v2.4.0

1. **Fatal UID-0 `pkill` suicide bug (`delete_user_keep_home()`, lines 468–473):**
   `pkill -KILL -u jadis` resolves `jadis` to UID `0` and SIGKILLs every root process on the host — killing `sudo`, `ccp-script.sh` itself, and `minecraft.service` (running as `User=root`).
2. **Missed immutable flags (`chattr +i`) & cron user-spam bot, plus silent `[FIXED]` lies:**
   `/etc/crontab` ran `/usr/bin/ba.sh` every minute, toggling `chattr -i`, adding random 20-char hex users, and re-applying `chattr +i` on `/etc/passwd`, `/etc/group`, and `/etc/shadow`. `userdel`, `gpasswd -d`, `usermod`, and `chage` all failed silently while `ccp-script.sh` still logged `[FIXED]`.
3. **README parser failed on `https://eth007.me/cypat/syshardening6/`:**
   Parsed `Authorized Admins: <none>` and `Critical Services: SSH HTTP` (missed `lucy edmund susan peter aslan`, `minecraft`, and port `25565/tcp`).
4. **Old-image password expiry trap:**
   `chage -M 90 -m 7 -W 14` does not pass `-d "$(date +%Y-%m-%d)"`, which would immediately expire accounts on older VMs where `lastchg` is years in the past.
5. **Nginx `server_tokens` rollback bug (`sec_apps()`):**
   `sed` matched commented/active lines and caused `nginx -t failed — rolling back /etc/nginx/nginx.conf!`.
6. **PAM backdoor hunter missed `requisite pam_permit.so` replacing `pam_deny.so`:**
   Only auto-commented `sufficient pam_permit.so`, leaving `requisite pam_permit.so` across `/etc/pam.d/common-*` untouched (which also caused `configure_lockout()` to skip Ubuntu 20.04 `common-auth`).
7. **Section ordering & `dist-upgrade` exit check:**
   `apt-get dist-upgrade` ran in Section 13 *after* Section 2, re-introducing `nullok` in `/etc/pam.d/common-auth` and resetting `/etc/login.defs`, and printed `[FIXED] Completed dist-upgrade` even though `dpkg` returned error code `1` (`fwupd`).
8. **Shell RC false positives (`sec_backdoors()`):**
   Flagged stock `alias ls='ls --color=auto'` in every `.bashrc` (116+ CRITICAL alerts) and `PROMPT_COMMAND="__vte_prompt_command"` in `/etc/profile.d/vte-2.91.sh`, and commented out `/root/.bashrc`'s `alias ls`.
9. **AppArmor `aa-status` parsing bug:**
   Reported `Enforced AppArmor profiles: libreoffice-oopslash libreoffice-soffice 0 0 0 0`.
10. **Missing checks caught manually:**
    - Weak MD5 (`$1$`) password hashes in `/etc/shadow` (`lucy`)
    - Nginx `root /etc/nginx;` misconfiguration and `location /cdn` alias path-traversal (`/cdn../plans.txt`)
    - Unpackaged exploit PoC files in `/usr/bin` (`/usr/bin/cve-2021-4034-poc.c`)
    - Service-specific Minecraft hardening (`User=minecraft`, `enable-rcon=false`, `allow-nether=true`, `pvp=false`, Log4Shell `JndiLookup.class` / `-Dlog4j2.formatMsgNoLookups=true`)

---

## Manual Remediation & Script Upgrade

*In progress — this section will be updated with the final manual remediation score and `ccp-script.sh` v2.5.0 improvements.*
