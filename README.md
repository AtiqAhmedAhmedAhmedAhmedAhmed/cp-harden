# ccp-script.sh — CyberPatriot Linux Hardening & Audit Script

![Version](https://img.shields.io/badge/version-2.5.0-blue)
![Shell](https://img.shields.io/badge/shell-pure%20Bash-4EAA25)
![OS](https://img.shields.io/badge/OS-Debian%2011--12%20%7C%20Mint%2020--22%20%7C%20Ubuntu%2020.04--24.04-orange)
![Penalties](https://img.shields.io/badge/verified%20penalties-0-brightgreen)

> **Practice VMs Only:** This script is built strictly for **training and practice images** (Round 1/2 practice, team drills, and learning Linux hardening). Do **not** download or run pre-written hardening scripts during official CyberPatriot competition rounds—follow the official competition rules.

`ccp-script.sh` is a single-file, pure-Bash hardening and auditing script designed for CyberPatriot Linux practice VMs on **Debian 11–12**, **Linux Mint 20–22**, and **Ubuntu 20.04–24.04**. It automatically reads the desktop README shortcut (or a local file/URL you pass in), backs up every file it touches, applies modular security fixes across **17 sections**, and logs every manual follow-up item in a plain-text report.

---

## Verified Achievements & Results

| Practice Image | Script Version | Score | Scored Items | Penalties | Notes |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **Debian 12 Training Round 2** | `v1.0.3` | 61 / 100 | — | 0 | Initial combined baseline |
| **Debian 12 Training Round 2** | `v2.1.0` | 76 / 100 | 20 / 26 | 0 | Added built-in prohibited software DB + deeper checks |
| **Debian 12 Training Round 2** | **`v2.2.0`** | **88 / 100** | **23 / 26** | **0** | Fixed `sysctl` symlink override & README group adds (`bselmy` → `queensguard`) |
| **Linux Mint 21 Training Image** | pre-`v2.4.0` | **77 / 100** | **20 / 27** | **0** | Before `v2.4.0` Mint parity upgrades |

### What changed after those verified runs
- **Debian 12 (`v2.3.0`):** Checking the Training Answer Key showed the remaining 3 items (12 points) were all **Item 18**—security, Chromium, and OpenSSH updates blocked because the image was missing official Debian `bookworm-updates` and `bookworm-security` repositories. `v2.3.0` adds automatic official-repo repair for Debian, Ubuntu, and Mint to target those remaining points *(not yet re-verified on a fresh 100/100 run)*.
- **Linux Mint 21 (`v2.4.0` → `v2.5.0`):**
  - `v2.4.0` added Mint parity upgrades (blank `root` `NP` password locking, 8-key `vsftpd` hardening with opt-in FTPS, `10periodic` + `mintupdate-automation` auto-refresh/upgrade settings, `dconf` lock files `00-cp-super-locks`, native Mint Firefox `/usr/lib/firefox/distribution/policies.json` checks, `|`-delimited `dpkg-query` parsing, `warpinator` review, and `sambashare` auditing).
  - **`v2.5.0`** addresses all 7 remaining Mint 21 Training Round 2 items (+23 points from the official Answer Key) while keeping zero penalties: 2-pass README parsing for standalone custom groups and multi-user group additions, expanded hacking-tool DB (`doona`, `xprobe`, and more—keeping `steghide` excluded for forensics), non-packaged archive scanning in `/usr/games` and `/usr/local/*` (e.g., `pyrdp-master.zip`), live listener backing-script deletion and persistence cleanup, README-aware anonymous-only `vsftpd` mode, `/srv/ftp` + `/var/ftp` exclusion in media/file scans to prevent Penalty #2, and EOL Debian 10 (`buster`) `archive.debian.org` repo support *(not yet re-verified on a fresh 100/100 run)*.

### Key Highlights
- **Zero-penalty safety record** across verified Debian 12 and Linux Mint 21 practice runs.
- **Built-in prohibited software scanner:** 276-package database + 19 review-tier packages + dynamic APT `Section: games` scan + Snap, Flatpak, loose binaries, and leftover `rc` package cleanup.
- **Smart README auto-detection:** Finds the scenario README shortcut on your desktop, parses authorized admins, authorized users, custom groups, critical services, and extra prohibited software, and asks you to confirm before making changes.
- **17 modular sections with rollback:** Run everything at once, audit read-only first, run just one or two sections with `--only`, or undo an entire run with `--undo <RUN_ID>`.
- **Single file, zero extra dependencies:** Pure Bash—no Python packages or cloning required.

---

## How to Download & Execute

Run these commands inside your Linux **practice VM** terminal, one step at a time.

### 1. Download the script (raw URL)
Use the **raw** GitHub link—not the normal `/blob/` webpage URL:

```bash
curl -L -o ccp-script.sh https://raw.githubusercontent.com/AtiqAhmedAhmedAhmedAhmedAhmed/property-of-the-ccp/main/ccp-script.sh
```
*(`-L` follows redirects, and lowercase `-o` sets the output filename.)*

If `curl` isn't installed, you can install it first or use `wget`:

```bash
sudo apt install curl
```

Or download with `wget` instead *(uppercase `-O` sets the output filename for `wget`)*:

```bash
wget -O ccp-script.sh https://raw.githubusercontent.com/AtiqAhmedAhmedAhmedAhmedAhmed/property-of-the-ccp/main/ccp-script.sh
```

### 2. Quick syntax check (optional, safe)
Check that you downloaded the actual Bash script and not an HTML webpage (`-n` checks syntax without running anything):

```bash
bash -n ccp-script.sh
```

If nothing prints, the script downloaded cleanly.

### 3. Run the interactive menu (recommended first run)
```bash
sudo bash ccp-script.sh
```

From the menu, you can choose:
1. **Audit only** — read-only scan that changes nothing
2. **Apply hardening** — backs up every edited file and asks before risky actions
3. **Run specific sections only**
4. **Undo a previous run**
5. **Exit**

### 4. Useful CLI flags
| Command | What it does |
| :--- | :--- |
| `sudo bash ccp-script.sh --audit` | Read-only scan (no edits) |
| `sudo bash ccp-script.sh --apply` | Apply fixes and confirm risky/destructive actions |
| `sudo bash ccp-script.sh --apply --yes` | Apply with fewer prompts *(destructive actions still ask)* |
| `sudo bash ccp-script.sh --readme /path/to/README.html` | Use a local README file or URL instead of auto-detect |
| `sudo bash ccp-script.sh --config scenario.conf` | Load scenario lists from a config file |
| `sudo bash ccp-script.sh --only users,ssh` | Run only the listed sections (comma-separated) |
| `sudo bash ccp-script.sh --list` | List all 17 section IDs |
| `sudo bash ccp-script.sh --undo <RUN_ID>` | Restore backed-up files and permissions from a run |
| `sudo bash ccp-script.sh --no-color` | Disable colored terminal output |
| `sudo bash ccp-script.sh --help` | Show CLI help and exit |

### 5. Optional config file (`--config`)
If the scenario README cannot be fetched automatically, or you prefer to supply the lists yourself, create a config file with `nano`:

```bash
nano scenario.conf
```

Paste the keys you need (space-separated lists):

```ini
AUTHORIZED_ADMINS="alice bob"
AUTHORIZED_USERS="alice bob charlie"
CRITICAL_SERVICES="sshd apache2"
PROHIBITED_SOFTWARE="nmap hydra"
CUSTOM_GROUPS="marketing"
CUSTOM_GROUP_ADDS="alice:marketing charlie:marketing"
FTP_MODE="standard"
FTP_ANON_ROOT="/var/ftp"
EXTRA_PORTS="8080/tcp"
NEW_PASSWORD=""
```

Then pass it to the script:

```bash
sudo bash ccp-script.sh --config scenario.conf --apply
```

### 6. Review the findings report
After each run, read the report the script saves so you don't miss manual items or review-tier software:

```bash
sudo ls /root/cp-super
sudo less /root/cp-super/findings-<RUN_ID>.txt
```

---

## Troubleshooting

| Symptom / Error | Cause | Fix |
| :--- | :--- | :--- |
| `Syntax error: newline unexpected` or HTML tags when opening `ccp-script.sh` | Downloaded the GitHub `/blob/` webpage instead of the raw script | Re-download using `https://raw.githubusercontent.com/AtiqAhmedAhmedAhmedAhmedAhmed/property-of-the-ccp/main/ccp-script.sh` |
| `curl: Remote file name has no length!` / `curl: (23)` | Used uppercase `-O` with a filename (`-O` does not accept a filename in `curl`) | Use lowercase `-o`: `curl -L -o ccp-script.sh <RAW_URL>` |
| `Ctrl+V` doesn't paste into the Linux terminal | Linux terminals reserve `Ctrl+V` for literal characters | Press **`Ctrl+Shift+V`** or **Right-click → Paste**. If nothing pastes from your host OS, enable VM clipboard sharing and check `open-vm-tools-desktop` (VMware) or Guest Additions (VirtualBox) |
| `sudo` immediately prints `Sorry, try again.` / `sudo: 3 incorrect password attempts` | `pam_faillock` locked your account after repeated failed password attempts (default 15-minute lockout) | Check status with `faillock --user <you>`. Either wait until `unlock_time = 900` expires, or switch to another admin with `su - <other_admin>` and run `sudo faillock --user <you> --reset` |
| Script fails immediately with `[[ not found` or `declare: not found` | Ran with `sh` instead of `bash` | Always run with `sudo bash ccp-script.sh` |

---

## Do's and Don'ts

### Do
- **Take a VM snapshot first** before applying fixes, especially on a new distro or practice image.
- **Answer Forensics Questions first** before running `--apply`—cleaning files, users, or backdoors can destroy evidence you need to inspect.
- **Run `--audit` first** if you want to preview every planned change safely.
- **Double-check the startup README lists** (`Authorized Admins`, `Authorized Users`, `Critical Services`, and `Extra README Prohibit`) before typing `y`.
- **Test login in a second terminal** (for example, `su - <your_user>`) after changing password or lockout rules—keep your working admin terminal open until you confirm it works.
- **Read the findings report** in `/root/cp-super/findings-*.txt` for manual checks, review-tier software, and forensics clues.

### Don't
- **Don't use this script in official CyberPatriot competitions**—practice VMs only.
- **Don't run it with `sh ccp-script.sh`**—it requires Bash (`sudo bash ccp-script.sh`).
- **Don't download the `/blob/` URL**—always use the `raw.githubusercontent.com` link.
- **Don't blindly disable LightDM autologin** unless the README or scoring scenario requires it.
- **Don't remove README-required services or browsers** (for example, `sshd`, Apache, Samba, Firefox, or Chromium) when prompted about review-tier packages.
- **Don't ignore `--undo` or VM snapshots** if a critical service behaves unexpectedly after a run.

---

## Safety Precautions & Rollback

`ccp-script.sh` is built with multiple guardrails to prevent penalties and accidental lockouts:

- **Automatic per-run backups:** Every modified file and recorded permission change is saved to `/root/cp-super/backups/<RUN_ID>/` with a `manifest.tsv` index.
- **One-command rollback:** List your previous runs and restore one anytime:
  ```bash
  sudo ls /root/cp-super/backups
  sudo bash ccp-script.sh --undo <RUN_ID>
  ```
- **Kept home directories:** Removed unauthorized users keep their `/home/<user>` directories so you don't accidentally delete forensics evidence or scored files.
- **Scoring-engine exclusions:** File and media scans skip `/opt/CyberPatriot` and `*cyberpatriot*` desktop shortcuts/files so scoring components stay intact.
- **Desktop package protection:** Before purging flagged software, the script simulates removal with `apt-get -s purge` to catch dangerous removals that would yank out your desktop environment.
- **Admin & root-lockout guard:** The current `$SUDO_USER` is always preserved as an authorized admin, and blank `root` (`NP`) accounts are locked safely without locking out your working admin account.
- **Validate before reloading (`restart_or_rollback`):** Config changes (such as `sudoers` via `visudo -cf`, SSH, and critical app configs) are validated before restarting services; if a restart fails, the script rolls back the backup automatically.
- **Read-only audit mode:** `--audit` never modifies system files, users, packages, or services.

---

## All 17 Modular Sections

Use `sudo bash ccp-script.sh --only <id1,id2>` to run any combination of these sections:

| # | Section ID | What It Checks / Hardens |
| :---: | :--- | :--- |
| 1 | `users` | Unauthorized/missing users, hidden accounts, custom README group adds (e.g., `bselmy` → `queensguard`), blank `root` (`NP`) lock, and password sync |
| 2 | `passwords` | Password aging (`login.defs`), `libpam-pwquality`, `common-password` hardening, PAM backdoor hunter, and `pam_faillock` / `pam_tally2` lockout policy |
| 3 | `sudoers` | `/etc/sudoers` and `/etc/sudoers.d` audit with staged `visudo -cf` remediation |
| 4 | `permissions` | 24 sensitive file/home paths (mode + owner), world-writable files/sticky bits, GTFOBins SUID/SGID binaries, and file capability checks (`setcap -r`) |
| 5 | `firewall` | UFW setup and dynamic critical service port protection *(always audits even if UFW is already active)* |
| 6 | `ssh` | Direct `/etc/ssh/sshd_config` hardening (16 directives placed before any `Match` block), `/etc/issue.net` banner, `/run/sshd`, and `ssh.socket` handling |
| 7 | `services` | Unwanted services, `.socket`/`.path` units, listening ports, and polling/admin tools (`snmpd`, `nagios`, `zabbix`, `puppet`, `salt`, `cockpit`, `webmin`) |
| 8 | `apps` | Critical service hardening (Apache2, Nginx, PHP, MySQL/MariaDB, vsftpd 8-key + opt-in FTPS, ProFTPD, Pure-FTPd, Samba, Bind9, Postfix, PostgreSQL, Docker) with `restart_or_rollback` |
| 9 | `kernel` | 34 `sysctl` keys written directly to `/etc/sysctl.conf` + core dump hardening (`limits.conf`, `coredump.conf`) |
| 10 | `software` | 276-package prohibited DB + 19 review-tier + dynamic APT `Section: games` + Snap/Flatpak/loose binaries + leftover `rc` package cleanup |
| 11 | `files` | 25 media/torrent extensions + sensitive capture/wordlist scan (skips browser dotdirs and `*cyberpatriot*`) |
| 12 | `backdoors` | Deep persistence hunter: `ld.so.preload`, cron/at, systemd/`rc.local`, shell RC/aliases, `authorized_keys{,2}`, `ss -tulpnH` listeners, token-based `/etc/hosts`, PATH-shadow binaries, autostart entries, PHP webshells, `dpkg --verify`, and `getfacl`/`setfacl -b` |
| 13 | `updates` | APT trust/holds, official Debian/Ubuntu/Mint repo auto-repair, `20auto-upgrades` / `10periodic` / `50unattended-upgrades`, Mint `mintupdate-automation`, `dist-upgrade`, and `snap refresh` |
| 14 | `apparmor` | AppArmor kernel parameter/GRUB check, service enablement, and `aa-enforce` |
| 15 | `logging` | `rsyslog`, `auditd` + `/etc/audit/rules.d/50-cyberpatriot.rules`, and `/var/log` permissions |
| 16 | `desktop` | LightDM main config, GDM3, SDDM, `ctrl-alt-del.target` mask, and `dconf` screen-lock & media automount locks (`00-cp-super-locks`) |
| 17 | `browser` | Firefox `prefs.js`/`user.js` + locked `policies.json` (including native Mint `/usr/lib/firefox/distribution/policies.json` check) and Chromium/Chrome managed policies |

---

## Disclaimer

Always read every prompt and confirm changes match your practice scenario's README. Use this repository responsibly to learn how Linux hardening, PAM, UFW, SSH, APT, and persistence checks work under the hood—and never run pre-written scripts in official competitions.
