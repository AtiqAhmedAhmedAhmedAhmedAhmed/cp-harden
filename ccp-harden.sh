#!/usr/bin/env bash
# =============================================================================
#  cp-super-harden.sh — All-in-One CyberPatriot Linux Auditor & Hardener
#  Targets: Debian 11/12, Ubuntu 20.04/22.04/24.04, Linux Mint 20/21/22
#  For disposable practice VMs only (do NOT use in official competition rounds).
#
#  Usage:
#    sudo bash cp-super-harden.sh                    Interactive menu
#    sudo bash cp-super-harden.sh --audit            Read-only scan (no edits)
#    sudo bash cp-super-harden.sh --apply            Apply fixes (confirms risky)
#    sudo bash cp-super-harden.sh --apply --yes      Apply with fewer prompts
#    sudo bash cp-super-harden.sh --readme PATH|URL  Use local README or URL
#    sudo bash cp-super-harden.sh --config FILE      Load scenario config file
#    sudo bash cp-super-harden.sh --only users,ssh   Run selected sections only
#    sudo bash cp-super-harden.sh --list             List all 17 sections
#    sudo bash cp-super-harden.sh --undo RUN_ID      Restore backups from a run
#    sudo bash cp-super-harden.sh --no-color         Disable colored output
#    sudo bash cp-super-harden.sh --help             Show this help
#
#  Reports & backups: /root/cp-super/
# =============================================================================

if [ -z "${BASH_VERSION:-}" ]; then
  echo "Please run this script with bash:  sudo bash $0" >&2
  exit 1
fi

set -uo pipefail

SCRIPT_VERSION="1.0.3"
RUN_ID="$(date +%Y%m%d-%H%M%S)"
WORK_DIR="/root/cp-super"
BACKUP_DIR="$WORK_DIR/backups/$RUN_ID"
MANIFEST="$BACKUP_DIR/manifest.tsv"
LOG_FILE="$WORK_DIR/run-$RUN_ID.log"
REPORT_FILE="$WORK_DIR/findings-$RUN_ID.txt"

MODE=""              # audit | apply | undo | "" (menu)
ASSUME_YES=0
NO_COLOR=0
README_ARG=""
CONFIG_FILE=""
ONLY_SECTIONS=""
UNDO_ID=""

# Scenario state
AUTHORIZED_ADMINS=""
AUTHORIZED_USERS=""
CRITICAL_SERVICES=""
PROHIBITED_SOFTWARE=""
NEW_PASSWORD=""
EXTRA_PORTS=""
README_LOADED=0

# Current invoking admin (never lock out!)
CURRENT_ADMIN="${SUDO_USER:-$(logname 2>/dev/null || echo "")}"
HOST_NAME="$(hostname -s 2>/dev/null || hostname 2>/dev/null || echo localhost)"

# Counters
CNT_CRIT=0
CNT_HIGH=0
CNT_WARN=0
CNT_INFO=0
CNT_FIXED=0

export DEBIAN_FRONTEND=noninteractive
export LC_ALL=C

# CyberPatriot scoring engine protection patterns (never kill/disable/delete)
SCORING_REGEX='(CyberPatriot|ccs|ccsclient|CCSClient|ScoreReport|aeacus|scoring)'

SECTIONS=(
  "users|Users, groups & password sync|sec_users"
  "passwords|Password policy & PAM backdoor hunter|sec_passwords"
  "sudoers|Sudoers & privilege rules|sec_sudoers"
  "permissions|Sensitive file & SSH permissions|sec_permissions"
  "firewall|UFW firewall & service port protection|sec_firewall"
  "ssh|OpenSSH deep audit & hardening|sec_ssh"
  "services|System services & listening ports|sec_services"
  "apps|Critical service hardening (Web/FTP/SMB/DB/Mail/DNS/Docker)|sec_apps"
  "kernel|Kernel & network hardening (sysctl)|sec_kernel"
  "software|Prohibited software & hacking tools|sec_software"
  "files|Prohibited media files in /home|sec_files"
  "backdoors|Deep persistence & backdoor hunter|sec_backdoors"
  "updates|APT sources, daily updates & upgrades|sec_updates"
  "apparmor|AppArmor mandatory access control|sec_apparmor"
  "logging|Logging & auditing (rsyslog/auditd)|sec_logging"
  "desktop|Login manager (LightDM/GDM3)|sec_desktop"
  "browser|Firefox security policies|sec_browser"
)

# -----------------------------------------------------------------------------
# Output & Logging Helpers
# -----------------------------------------------------------------------------
setup_colors() {
  if [[ -t 1 && $NO_COLOR -eq 0 ]]; then
    C_RED=$'\e[31m'; C_GRN=$'\e[32m'; C_YLW=$'\e[33m'
    C_BLU=$'\e[34m'; C_MAG=$'\e[35m'; C_CYN=$'\e[36m'
    C_BLD=$'\e[1m';  C_DIM=$'\e[2m';  C_RST=$'\e[0m'
  else
    C_RED=""; C_GRN=""; C_YLW=""; C_BLU=""; C_MAG=""; C_CYN=""
    C_BLD=""; C_DIM=""; C_RST=""
  fi
}

init_workdir() {
  mkdir -p "$WORK_DIR" "$BACKUP_DIR"
  chmod 700 "$WORK_DIR" "$BACKUP_DIR"
  : > "$LOG_FILE"
  : > "$REPORT_FILE"
  : > "$MANIFEST"
  chmod 600 "$LOG_FILE" "$REPORT_FILE" "$MANIFEST"
}

_log() {
  printf '%s %s\n' "$(date '+%H:%M:%S')" "$*" >> "$LOG_FILE" 2>/dev/null || true
}

banner() {
  printf '\n%s%s=== %s ===%s\n' "$C_BLD" "$C_CYN" "$*" "$C_RST"
  _log "=== $* ==="
  printf '\n=== %s ===\n' "$*" >> "$REPORT_FILE" 2>/dev/null || true
}

finding() {
  local level="$1"; shift
  local msg="$*"
  case "$level" in
    CRITICAL) CNT_CRIT=$((CNT_CRIT + 1)); printf '%s[CRITICAL]%s %s\n' "$C_RED$C_BLD" "$C_RST" "$msg" ;;
    HIGH)     CNT_HIGH=$((CNT_HIGH + 1)); printf '%s[HIGH]%s     %s\n' "$C_RED" "$C_RST" "$msg" ;;
    WARN)     CNT_WARN=$((CNT_WARN + 1)); printf '%s[WARN]%s     %s\n' "$C_YLW" "$C_RST" "$msg" ;;
    INFO)     CNT_INFO=$((CNT_INFO + 1)); printf '%s[INFO]%s     %s\n' "$C_BLU" "$C_RST" "$msg" ;;
    FIXED)    CNT_FIXED=$((CNT_FIXED + 1)); printf '%s[FIXED]%s    %s\n' "$C_GRN" "$C_RST" "$msg" ;;
    SKIP)     printf '%s[SKIP]%s     %s\n' "$C_DIM" "$C_RST" "$msg" ;;
  esac
  printf '[%s] %s\n' "$level" "$msg" >> "$REPORT_FILE" 2>/dev/null || true
  _log "[$level] $msg"
}

ask_yes_no() {
  local prompt="$1"
  local destructive="${2:-no}"
  if [[ "$MODE" == "audit" ]]; then
    return 1
  fi
  if [[ $ASSUME_YES -eq 1 && "$destructive" != "destructive" ]]; then
    return 0
  fi
  local ans=""
  read -r -p "${C_YLW}? ${prompt} [y/N]: ${C_RST}" ans || return 1
  [[ "$ans" =~ ^[Yy]([Ee][Ss])?$ ]]
}

# -----------------------------------------------------------------------------
# Backup & Undo Engine
# -----------------------------------------------------------------------------
backup_file() {
  local src="$1"
  [[ -e "$src" ]] || return 0
  local rel="${src#/}"
  local dst="$BACKUP_DIR/$rel"
  if [[ -e "$dst" ]]; then
    return 0  # already backed up in this run (preserve original state)
  fi
  mkdir -p "$(dirname "$dst")"
  cp -a "$src" "$dst"
  local mode owner
  mode="$(stat -c '%a' "$src" 2>/dev/null || echo '644')"
  owner="$(stat -c '%u:%g' "$src" 2>/dev/null || echo '0:0')"
  printf 'FILE\t%s\t%s\t%s\t%s\n' "$src" "$dst" "$mode" "$owner" >> "$MANIFEST"
}

record_created_file() {
  local path="$1"
  printf 'CREATED\t%s\t-\t-\t-\n' "$path" >> "$MANIFEST"
}

run_undo() {
  local target_id="$1"
  local bdir="$WORK_DIR/backups/$target_id"
  local man="$bdir/manifest.tsv"
  if [[ ! -f "$man" ]]; then
    echo "Undo manifest not found: $man" >&2
    echo "Available runs:" >&2
    ls -1 "$WORK_DIR/backups" 2>/dev/null || echo "  (none)" >&2
    exit 1
  fi
  echo "Restoring changes from run $target_id..."
  # Process manifest in reverse order
  local lines=()
  while IFS= read -r line; do
    lines+=("$line")
  done < "$man"

  local i kind src dst mode owner
  for (( i=${#lines[@]}-1; i>=0; i-- )); do
    IFS=$'\t' read -r kind src dst mode owner <<< "${lines[$i]}"
    if [[ "$kind" == "FILE" && -f "$dst" ]]; then
      cp -a "$dst" "$src"
      chmod "$mode" "$src" 2>/dev/null || true
      chown "$owner" "$src" 2>/dev/null || true
      echo "  Restored: $src (mode $mode)"
    elif [[ "$kind" == "CREATED" && -e "$src" ]]; then
      rm -f "$src"
      echo "  Removed created file: $src"
    fi
  done
  echo "Undo complete for $target_id. Reload affected services (e.g., ssh, ufw, sysctl) as needed."
  exit 0
}

# -----------------------------------------------------------------------------
# Helpers for Matching Lists & Services
# -----------------------------------------------------------------------------
normalize_list() {
  # Convert commas/newlines/multiple spaces to single spaces, lowercase optional
  printf '%s\n' "$1" | tr ',\r\n' '   ' | xargs 2>/dev/null || true
}

in_list() {
  local needle="$1"; shift
  local haystack="$*"
  local item
  for item in $haystack; do
    if [[ "${item,,}" == "${needle,,}" ]]; then
      return 0
    fi
  done
  return 1
}

is_critical_service() {
  local svc="${1,,}"
  local c
  for c in $CRITICAL_SERVICES; do
    local cl="${c,,}"
    [[ "$cl" == "$svc" ]] && return 0
    case "$cl" in
      openssh|ssh|sshd)        [[ "$svc" =~ ^(ssh|sshd|openssh)$ ]] && return 0 ;;
      apache|apache2|http|web) [[ "$svc" =~ ^(apache2|httpd)$ ]] && return 0 ;;
      nginx)                   [[ "$svc" == "nginx" ]] && return 0 ;;
      ftp|vsftpd)              [[ "$svc" =~ ^(vsftpd|proftpd|pure-ftpd|ftp)$ ]] && return 0 ;;
      proftpd)                 [[ "$svc" =~ ^(proftpd|ftp)$ ]] && return 0 ;;
      samba|smb|smbd)          [[ "$svc" =~ ^(smbd|nmbd|samba)$ ]] && return 0 ;;
      mysql|mariadb)           [[ "$svc" =~ ^(mysql|mariadb)$ ]] && return 0 ;;
      postgres|postgresql)     [[ "$svc" =~ ^(postgresql|postgres)$ ]] && return 0 ;;
      dns|bind|bind9|named)    [[ "$svc" =~ ^(bind9|named)$ ]] && return 0 ;;
      mail|postfix|smtp)       [[ "$svc" =~ ^(postfix|dovecot)$ ]] && return 0 ;;
      docker)                  [[ "$svc" =~ ^(docker|containerd)$ ]] && return 0 ;;
      cups|print*)             [[ "$svc" == "cups" ]] && return 0 ;;
    esac
  done
  return 1
}

# -----------------------------------------------------------------------------
# Scenario README Discovery, Parsing & Config Loader
# -----------------------------------------------------------------------------
parse_readme_file() {
  local file="$1"
  [[ -r "$file" ]] || return 1

  local admins="" users="" services="" prohib=""

  if command -v python3 >/dev/null 2>&1; then
    local parsed=""
    if parsed="$(python3 - "$file" <<'PYEOF'
import re
import sys
from html.parser import HTMLParser

path = sys.argv[1]
with open(path, "r", encoding="utf-8", errors="replace") as f:
    raw = f.read()

SKIP_TAGS = {"script", "style", "noscript", "template"}
HEADING_TAGS = {"h1", "h2", "h3", "h4", "h5", "h6"}
END_BLOCK_TAGS = {"pre", "ul", "ol", "table"}
BLOCK_TAGS = {
    "br", "p", "div", "li", "tr", "pre", "ul", "ol",
    "table", "blockquote", "section", "article", "header", "footer",
}

STOPWORDS = {
    "none", "password", "passwords", "administrator", "administrators",
    "user", "users", "copyright", "reminders", "javascript", "answer", "var",
}

USER_RE = re.compile(r"^([a-zA-Z_][a-zA-Z0-9._-]{0,31})(?:\s+\([^)]{1,30}\))?$")
ADMIN_HDR_RE = re.compile(r"^authorized\s+administrators?(?:\s*:\s*(.*))?$", re.I)
USER_HDR_RE = re.compile(r"^authorized\s+users?(?:\s*:\s*(.*))?$", re.I)
SVC_HDR_RE = re.compile(r"^critical\s+services?(?:\s*:\s*(.*))?$", re.I)
PROHIB_HDR_RE = re.compile(r"^prohibited\s+(?:software|packages|programs)(?:\s*:\s*(.*))?$", re.I)
OTHER_HDR_RE = re.compile(
    r"^(competition\s+guidelines|scenario|forensics|reminders|notes|warning|disclaimer|copyright)\b",
    re.I,
)
PW_LINE_RE = re.compile(r"^password\s*:", re.I)
BULLET_RE = re.compile(r"^[*\u2022\-]+\s+")
SVC_TOKEN_RE = re.compile(r"^[a-zA-Z0-9._-]{2,32}$")


class ReadmeParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.skip_depth = 0
        self.in_heading = False
        self.heading_buf = []
        self.line_buf = []
        self.events = []

    def _flush_line(self):
        text = "".join(self.line_buf).strip()
        self.line_buf = []
        if text:
            self.events.append(("LINE", text))

    def _flush_heading(self):
        text = "".join(self.heading_buf).strip()
        self.heading_buf = []
        if text:
            self.events.append(("HEADING", text))

    def handle_starttag(self, tag, attrs):
        t = tag.lower()
        if t in SKIP_TAGS:
            self._flush_line()
            self.skip_depth += 1
            return
        if self.skip_depth:
            return
        if t in HEADING_TAGS:
            self._flush_line()
            self.in_heading = True
            self.heading_buf = []
        elif t in BLOCK_TAGS:
            self._flush_line()

    def handle_endtag(self, tag):
        t = tag.lower()
        if t in SKIP_TAGS:
            if self.skip_depth:
                self.skip_depth -= 1
            return
        if self.skip_depth:
            return
        if t in HEADING_TAGS:
            self._flush_heading()
            self.in_heading = False
        elif t in END_BLOCK_TAGS:
            self._flush_line()
            self.events.append(("END_BLOCK", ""))
        elif t in BLOCK_TAGS:
            self._flush_line()

    def handle_data(self, data):
        if self.skip_depth:
            return
        if self.in_heading:
            self.heading_buf.append(data)
            return
        parts = data.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        for i, part in enumerate(parts):
            if i > 0:
                self._flush_line()
            self.line_buf.append(part)

    def close(self):
        super().close()
        if self.in_heading:
            self._flush_heading()
            self.in_heading = False
        self._flush_line()


def extract_users(text, inline=False):
    if "," in text and not text.endswith((".", "!", "?")):
        raw_items = [x for x in (p.strip() for p in text.split(",")) if x]
        if not inline and not all(USER_RE.match(BULLET_RE.sub("", x).strip()) for x in raw_items):
            return []
        items = raw_items
    else:
        items = [text]
    out = []
    for item in items:
        s = BULLET_RE.sub("", item.strip()).strip()
        if not s or s.lower() in ("none", "(none)"):
            continue
        m = USER_RE.match(s)
        if m:
            tok = m.group(1)
            if tok.lower() not in STOPWORDS:
                out.append(tok)
    return out


def extract_services(text, inline=False):
    out = []
    items = text.split(",") if (inline and "," in text) else [text]
    for item in items:
        s = BULLET_RE.sub("", item.strip()).strip()
        if not s or s.lower() in ("none", "(none)"):
            continue
        if s.endswith((".", "!", "?")):
            continue
        words = s.split()
        if len(words) > 4:
            continue
        tok = words[0].strip(":,;*-\u2022()")
        if tok.lower() != "none" and SVC_TOKEN_RE.match(tok):
            out.append(tok)
    return out


def extract_prohib(text, inline=False):
    out = []
    items = text.split(",") if (inline and "," in text) else [text]
    for item in items:
        s = BULLET_RE.sub("", item.strip()).strip()
        if not s or s.lower() in ("none", "(none)"):
            continue
        if s.endswith((".", "!", "?")):
            continue
        words = s.split()
        if len(words) > 4:
            continue
        for tok in words:
            clean = tok.strip(":,;*-\u2022()")
            if clean and clean.lower() not in STOPWORDS:
                out.append(clean)
    return out


def dedupe(seq):
    seen = set()
    res = []
    for x in seq:
        k = x.lower()
        if k not in seen:
            seen.add(k)
            res.append(x)
    return res


parser = ReadmeParser()
parser.feed(raw)
parser.close()

section = ""
admins = []
users = []
services = []
prohib = []

for kind, text in parser.events:
    text = re.sub(r"[ \t]+", " ", text.replace("\xa0", " ")).strip()
    if kind == "END_BLOCK":
        section = ""
        continue
    if not text:
        continue

    m_adm = ADMIN_HDR_RE.match(text)
    m_usr = USER_HDR_RE.match(text)
    m_svc = SVC_HDR_RE.match(text)
    m_prh = PROHIB_HDR_RE.match(text)

    if m_adm:
        section = "admins"
        if m_adm.group(1):
            admins.extend(extract_users(m_adm.group(1), inline=True))
        continue
    if m_usr:
        section = "users"
        if m_usr.group(1):
            users.extend(extract_users(m_usr.group(1), inline=True))
        continue
    if m_svc:
        section = "services"
        if m_svc.group(1):
            services.extend(extract_services(m_svc.group(1), inline=True))
        continue
    if m_prh:
        section = "prohib"
        if m_prh.group(1):
            prohib.extend(extract_prohib(m_prh.group(1), inline=True))
        continue

    if kind == "HEADING":
        section = ""
        continue

    if OTHER_HDR_RE.match(text):
        section = ""
        continue

    if section == "admins":
        if PW_LINE_RE.match(text):
            continue
        admins.extend(extract_users(text))
    elif section == "users":
        if PW_LINE_RE.match(text):
            continue
        users.extend(extract_users(text))
    elif section == "services":
        services.extend(extract_services(text))
    elif section == "prohib":
        prohib.extend(extract_prohib(text))

admins = dedupe(admins)
admin_set = {a.lower() for a in admins}
users = [u for u in dedupe(users) if u.lower() not in admin_set]
services = dedupe(services)
prohib = dedupe(prohib)

print("ADMINS=" + " ".join(admins))
print("USERS=" + " ".join(users))
print("SERVICES=" + " ".join(services))
print("PROHIB=" + " ".join(prohib))
PYEOF
)"; then
      local k v
      while IFS='=' read -r k v; do
        case "$k" in
          ADMINS)   admins="$v" ;;
          USERS)    users="$v" ;;
          SERVICES) services="$v" ;;
          PROHIB)   prohib="$v" ;;
        esac
      done <<< "$parsed"
    fi
  else
    # Fallback pure awk + Bash parser when python3 is not installed
    local txt="$WORK_DIR/readme-parsed-$RUN_ID.txt"
    awk '
      BEGIN { skip = 0 }
      {
        line = $0
        while (length(line) > 0) {
          if (skip) {
            if (match(tolower(line), /<\/(script|style|noscript|template)[^>]*>/)) {
              line = substr(line, RSTART + RLENGTH)
              skip = 0
            } else {
              line = ""
            }
          } else {
            if (match(tolower(line), /<(script|style|noscript|template)[^>]*>/)) {
              print substr(line, 1, RSTART - 1)
              line = substr(line, RSTART + RLENGTH)
              skip = 1
            } else {
              print line
              line = ""
            }
          }
        }
      }
    ' "$file" \
      | sed -E \
          -e 's/<[hH][1-6][^>]*>/\n__HEADING__ /g' \
          -e 's/<\/[hH][1-6][^>]*>/\n/g' \
          -e 's/<\/(pre|ul|ol|table)[^>]*>/\n__END_BLOCK__\n/gi' \
          -e 's/<(br|\/p|\/li|\/div|\/tr|p|div|li|tr|pre|ul|ol|table)[^>]*>/\n/gi' \
          -e 's/<[^>]+>//g' \
          -e 's/&nbsp;/ /gi; s/&amp;/\&/gi' \
      | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//' > "$txt"

    local section="" line is_hdr="" low="" after="" item="" tok=""
    local stopwords=" none password passwords administrator administrators user users copyright reminders javascript answer var "
    local re_user='^([a-zA-Z_][a-zA-Z0-9._-]{0,31})([[:space:]]+\([^)]{1,30}\))?$'
    local re_hdr_adm='^authorized[[:space:]]+administrators?(:[[:space:]]*(.*))?$'
    local re_hdr_usr='^authorized[[:space:]]+users?(:[[:space:]]*(.*))?$'
    local re_hdr_svc='^critical[[:space:]]+services?(:[[:space:]]*(.*))?$'
    local re_hdr_prh='^prohibited[[:space:]]+(software|packages|programs)(:[[:space:]]*(.*))?$'
    local re_hdr_other='^(competition[[:space:]]+guidelines|scenario|forensics|reminders|notes|warning|disclaimer|copyright)([^a-zA-Z0-9_]|$)'
    local re_pw='^password[[:space:]]*:'
    while IFS= read -r line; do
      [[ -z "$line" ]] && continue
      if [[ "$line" == "__END_BLOCK__" ]]; then
        section=""
        continue
      fi
      is_hdr=0
      if [[ "$line" == __HEADING__* ]]; then
        is_hdr=1
        line="${line#__HEADING__}"
        line="$(printf '%s' "$line" | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//')"
        [[ -z "$line" ]] && { section=""; continue; }
      fi
      low="${line,,}"

      if [[ "$low" =~ $re_hdr_adm ]]; then
        section="admins"
        after="${BASH_REMATCH[2]:-}"
        if [[ -n "$after" ]]; then
          IFS=',' read -ra _items <<< "$after"
          for item in "${_items[@]}"; do
            item="$(printf '%s' "$item" | sed -E 's/^[[:space:]*•-]+//; s/[[:space:]]+$//')"
            if [[ "$item" =~ $re_user ]]; then
              tok="${BASH_REMATCH[1]}"
              [[ "$stopwords" != *" ${tok,,} "* ]] && admins+=" $tok"
            fi
          done
        fi
        continue
      elif [[ "$low" =~ $re_hdr_usr ]]; then
        section="users"
        after="${BASH_REMATCH[2]:-}"
        if [[ -n "$after" ]]; then
          IFS=',' read -ra _items <<< "$after"
          for item in "${_items[@]}"; do
            item="$(printf '%s' "$item" | sed -E 's/^[[:space:]*•-]+//; s/[[:space:]]+$//')"
            if [[ "$item" =~ $re_user ]]; then
              tok="${BASH_REMATCH[1]}"
              [[ "$stopwords" != *" ${tok,,} "* ]] && users+=" $tok"
            fi
          done
        fi
        continue
      elif [[ "$low" =~ $re_hdr_svc ]]; then
        section="services"
        after="${BASH_REMATCH[2]:-}"
        if [[ -n "$after" ]]; then
          IFS=',' read -ra _items <<< "$after"
          for item in "${_items[@]}"; do
            item="$(printf '%s' "$item" | sed -E 's/^[[:space:]*•-]+//; s/[[:space:]]+$//')"
            [[ -z "$item" || "${item,,}" == "none" || "${item,,}" == "(none)" || "$item" =~ [.!?]$ ]] && continue
            tok="$(printf '%s\n' "$item" | awk 'NF<=4 {print $1}' | tr -d ':,;*-•()')"
            [[ "$tok" =~ ^[a-zA-Z0-9._-]{2,32}$ && "${tok,,}" != "none" ]] && services+=" $tok"
          done
        fi
        continue
      elif [[ "$low" =~ $re_hdr_prh ]]; then
        section="prohib"
        after="${BASH_REMATCH[3]:-}"
        [[ -n "$after" ]] && prohib+=" $after"
        continue
      elif (( is_hdr == 1 )); then
        section=""
        continue
      elif [[ "$low" =~ $re_hdr_other ]]; then
        section=""
        continue
      fi

      case "$section" in
        admins)
          [[ "$low" =~ $re_pw ]] && continue
          item="$(printf '%s' "$line" | sed -E 's/^[[:space:]*•-]+//; s/[[:space:]]+$//')"
          if [[ "$item" =~ $re_user ]]; then
            tok="${BASH_REMATCH[1]}"
            [[ "$stopwords" != *" ${tok,,} "* ]] && admins+=" $tok"
          fi
          ;;
        users)
          [[ "$low" =~ $re_pw ]] && continue
          item="$(printf '%s' "$line" | sed -E 's/^[[:space:]*•-]+//; s/[[:space:]]+$//')"
          if [[ "$item" =~ $re_user ]]; then
            tok="${BASH_REMATCH[1]}"
            [[ "$stopwords" != *" ${tok,,} "* ]] && users+=" $tok"
          fi
          ;;
        services)
          item="$(printf '%s' "$line" | sed -E 's/^[[:space:]*•-]+//; s/[[:space:]]+$//')"
          [[ -z "$item" || "${item,,}" == "none" || "${item,,}" == "(none)" || "$item" =~ [.!?]$ ]] && continue
          tok="$(printf '%s\n' "$item" | awk 'NF<=4 {print $1}' | tr -d ':,;*-•()')"
          [[ "$tok" =~ ^[a-zA-Z0-9._-]{2,32}$ && "${tok,,}" != "none" ]] && services+=" $tok"
          ;;
        prohib)
          item="$(printf '%s' "$line" | sed -E 's/^[[:space:]*•-]+//; s/[[:space:]]+$//')"
          [[ -z "$item" || "${item,,}" == "none" || "${item,,}" == "(none)" || "$item" =~ [.!?]$ ]] && continue
          prohib+=" $item"
          ;;
      esac
    done < "$txt"

    # Remove any admins from users list
    local filtered_users="" u
    for u in $users; do
      in_list "$u" "$admins" || filtered_users+=" $u"
    done
    users="$filtered_users"
  fi

  AUTHORIZED_ADMINS="$(normalize_list "$admins")"
  AUTHORIZED_USERS="$(normalize_list "$users")"
  CRITICAL_SERVICES="$(normalize_list "$services")"
  PROHIBITED_SOFTWARE="$(normalize_list "$prohib")"

  if [[ -n "$AUTHORIZED_ADMINS" || -n "$AUTHORIZED_USERS" || -n "$CRITICAL_SERVICES" ]]; then
    README_LOADED=1
  fi
}

fetch_readme_url() {
  local url="$1"
  local out="$WORK_DIR/readme-fetched-$RUN_ID.html"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$url" -o "$out" && echo "$out" && return 0
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$out" "$url" && echo "$out" && return 0
  fi
  return 1
}

load_config_file() {
  local cfg="$1"
  if [[ ! -r "$cfg" ]]; then
    echo "Cannot read config file: $cfg" >&2
    exit 1
  fi
  # Parse safe KEY=VALUE lines only (never source untrusted shell code)
  local key val
  while IFS='=' read -r key val; do
    key="$(echo "$key" | xargs 2>/dev/null || true)"
    [[ -z "$key" || "$key" == \#* ]] && continue
    val="$(echo "$val" | sed -E 's/^[[:space:]]*"?//; s/"?[[:space:]]*$//')"
    case "$key" in
      AUTHORIZED_ADMINS)   AUTHORIZED_ADMINS="$(normalize_list "$val")" ;;
      AUTHORIZED_USERS)    AUTHORIZED_USERS="$(normalize_list "$val")" ;;
      CRITICAL_SERVICES)   CRITICAL_SERVICES="$(normalize_list "$val")" ;;
      PROHIBITED_SOFTWARE) PROHIBITED_SOFTWARE="$(normalize_list "$val")" ;;
      NEW_PASSWORD)        NEW_PASSWORD="$val" ;;
      EXTRA_PORTS)         EXTRA_PORTS="$(normalize_list "$val")" ;;
    esac
  done < "$cfg"
  README_LOADED=1
}

discover_readme() {
  if [[ -n "$CONFIG_FILE" ]]; then
    load_config_file "$CONFIG_FILE"
    return
  fi

  local target="$README_ARG"
  if [[ -z "$target" ]]; then
    # Auto-search common Desktop paths
    local candidate
    for candidate in \
      "/home/${CURRENT_ADMIN}/Desktop/README.html" \
      "/home/${CURRENT_ADMIN}/Desktop/README.txt" \
      "/home/${CURRENT_ADMIN}/Desktop/README.desktop" \
      "/home/${CURRENT_ADMIN}/readme.html" \
      "/home/${CURRENT_ADMIN}/readme.txt" \
      /home/*/Desktop/README.html \
      /home/*/Desktop/README.desktop; do
      if [[ -r "$candidate" ]]; then
        target="$candidate"
        break
      fi
    done
  fi

  if [[ -n "$target" ]]; then
    if [[ "$target" =~ ^https?:// ]]; then
      echo "Fetching README URL: $target"
      local fetched
      if fetched="$(fetch_readme_url "$target")"; then
        parse_readme_file "$fetched"
      fi
    elif [[ "$target" == *.desktop && -r "$target" ]]; then
      local url
      url="$(grep -iE '^(Exec|URL)=' "$target" | grep -oE 'https?://[^"[:space:]]+' | head -n 1 || true)"
      if [[ -n "$url" ]]; then
        echo "Found README shortcut pointing to: $url"
        local ans="y"
        if [[ $ASSUME_YES -eq 0 ]]; then
          read -r -p "Download and parse this README URL? [Y/n]: " ans || true
        fi
        if [[ -z "$ans" || "$ans" =~ ^[Yy] ]]; then
          local fetched
          if fetched="$(fetch_readme_url "$url")"; then
            parse_readme_file "$fetched"
          fi
        fi
      fi
    elif [[ -r "$target" ]]; then
      echo "Parsing local README: $target"
      parse_readme_file "$target"
    fi
  fi
}

confirm_scenario_inputs() {
  banner "Scenario README Configuration"
  local edit_lists=0
  if [[ $README_LOADED -eq 1 ]]; then
    echo "  Authorized Admins:   ${AUTHORIZED_ADMINS:-<none>}"
    echo "  Authorized Users:    ${AUTHORIZED_USERS:-<none>}"
    echo "  Critical Services:   ${CRITICAL_SERVICES:-<none>}"
    echo "  Prohibited Software: ${PROHIBITED_SOFTWARE:-<none>}"
    echo "  Current Admin (safe): ${CURRENT_ADMIN:-root}"
    echo ""
    if [[ $ASSUME_YES -eq 0 && "$MODE" != "audit" ]]; then
      local ok=""
      read -r -p "Do these lists match your README? [Y/n]: " ok || true
      if [[ "$ok" =~ ^[Nn] ]]; then
        edit_lists=1
      fi
    fi
  elif [[ "$MODE" != "audit" ]]; then
    edit_lists=1
  fi

  if [[ $edit_lists -eq 1 ]]; then
    local inp=""
    echo "Enter your README details (space-separated; press Enter to keep current value):"
    read -r -p "  Authorized Admins [${AUTHORIZED_ADMINS:-$CURRENT_ADMIN}]: " inp || true
    [[ -n "$inp" ]] && AUTHORIZED_ADMINS="$inp"
    read -r -p "  Authorized Standard Users [${AUTHORIZED_USERS:-none}]: " inp || true
    [[ -n "$inp" ]] && AUTHORIZED_USERS="$inp"
    read -r -p "  Critical Services [${CRITICAL_SERVICES:-none}]: " inp || true
    [[ -n "$inp" ]] && CRITICAL_SERVICES="$inp"
    read -r -p "  Prohibited Software [${PROHIBITED_SOFTWARE:-none}]: " inp || true
    [[ -n "$inp" ]] && PROHIBITED_SOFTWARE="$inp"

    [[ "${AUTHORIZED_USERS,,}" == "none" ]] && AUTHORIZED_USERS=""
    [[ "${CRITICAL_SERVICES,,}" == "none" ]] && CRITICAL_SERVICES=""
    [[ "${PROHIBITED_SOFTWARE,,}" == "none" ]] && PROHIBITED_SOFTWARE=""

    AUTHORIZED_ADMINS="$(normalize_list "$AUTHORIZED_ADMINS")"
    AUTHORIZED_USERS="$(normalize_list "$AUTHORIZED_USERS")"
    CRITICAL_SERVICES="$(normalize_list "$CRITICAL_SERVICES")"
    PROHIBITED_SOFTWARE="$(normalize_list "$PROHIBITED_SOFTWARE")"
    [[ -n "$AUTHORIZED_ADMINS" ]] && README_LOADED=1
  fi

  # Always ensure current admin is protected
  if [[ -n "$CURRENT_ADMIN" && -n "$AUTHORIZED_ADMINS" ]] && ! in_list "$CURRENT_ADMIN" "$AUTHORIZED_ADMINS"; then
    AUTHORIZED_ADMINS="$AUTHORIZED_ADMINS $CURRENT_ADMIN"
  fi
}

# -----------------------------------------------------------------------------
# SECTION 1: Users, Groups & Password Sync
# -----------------------------------------------------------------------------
sec_users() {
  banner "1. Users, Groups & Password Sync"

  # 1. Check for non-root UID 0 accounts
  local uid0
  while IFS=: read -r u _ uid _; do
    if [[ "$uid" == "0" && "$u" != "root" ]]; then
      finding CRITICAL "Non-root UID 0 account detected: $u"
    fi
  done < /etc/passwd

  # 2. Check root password status
  local root_status
  root_status="$(passwd -S root 2>/dev/null | awk '{print $2}' || echo "")"
  if [[ "$root_status" == "P" ]]; then
    finding WARN "Root account has an active password (consider locking with passwd -l root)."
    if ask_yes_no "Lock the root password (passwd -l root)?"; then
      backup_file /etc/shadow
      passwd -l root >/dev/null 2>&1 && finding FIXED "Locked root password."
    fi
  fi

  # 3. Check empty passwords in /etc/shadow
  local empty_u
  while IFS=: read -r u hash _; do
    if [[ -z "$hash" ]]; then
      finding CRITICAL "Account '$u' has an EMPTY password in /etc/shadow!"
    fi
  done < /etc/shadow

  if [[ -z "$AUTHORIZED_ADMINS" ]]; then
    finding INFO "No README admin list loaded — skipping automatic user/admin diff."
    return
  fi

  local all_auth="$AUTHORIZED_ADMINS $AUTHORIZED_USERS"

  # 4. Detect unauthorized human accounts (UID >= 1000, < 65534)
  local u uid shell
  while IFS=: read -r u _ uid _ _ _ shell; do
    if (( uid >= 1000 && uid < 65534 )); then
      [[ "$u" =~ $SCORING_REGEX ]] && continue
      if ! in_list "$u" "$all_auth"; then
        finding HIGH "Unauthorized user found: $u (UID $uid, shell $shell)"
        if [[ "$u" == "$CURRENT_ADMIN" ]]; then
          finding SKIP "Refusing to remove currently logged-in user $u."
        elif ask_yes_no "Delete unauthorized user '$u' and their home directory?" destructive; then
          backup_file /etc/passwd
          backup_file /etc/shadow
          backup_file /etc/group
          deluser --remove-home "$u" >/dev/null 2>&1 && finding FIXED "Removed unauthorized user $u."
        fi
      fi
    fi
  done < /etc/passwd

  # 5. Check missing authorized users/admins
  for u in $all_auth; do
    if ! id "$u" >/dev/null 2>&1; then
      finding WARN "Authorized user '$u' from README does not exist on the system."
      if ask_yes_no "Create missing authorized user '$u'?"; then
        backup_file /etc/passwd
        backup_file /etc/shadow
        backup_file /etc/group
        adduser --disabled-password --gecos "" "$u" >/dev/null 2>&1 && finding FIXED "Created user $u."
      fi
    fi
  done

  # 6. Sync sudo/admin/wheel and adm group membership (skip system accounts in adm)
  local grp members m m_uid
  for grp in sudo adm admin wheel; do
    getent group "$grp" >/dev/null 2>&1 || continue
    members="$(getent group "$grp" 2>/dev/null | cut -d: -f4 | tr ',' ' ' || true)"
    for m in $members; do
      [[ -z "$m" || "$m" == "root" || "$m" =~ $SCORING_REGEX ]] && continue
      m_uid="$(id -u "$m" 2>/dev/null || echo 1000)"
      # Built-in system accounts in adm (e.g., syslog, klog, systemd-journal) are normal
      if [[ "$grp" == "adm" && "$m_uid" =~ ^[0-9]+$ ]] && (( m_uid < 1000 )); then
        continue
      fi
      if ! in_list "$m" "$AUTHORIZED_ADMINS"; then
        finding HIGH "User '$m' is in group '$grp' but NOT in Authorized Admins!"
        if [[ "$m" == "$CURRENT_ADMIN" ]]; then
          finding SKIP "Refusing to demote current admin $m."
        elif ask_yes_no "Remove '$m' from group '$grp'?" destructive; then
          backup_file /etc/group
          gpasswd -d "$m" "$grp" >/dev/null 2>&1 && finding FIXED "Removed $m from $grp."
        fi
      fi
    done
    # Ensure authorized admins are in sudo
    if [[ "$grp" == "sudo" ]]; then
      for m in $AUTHORIZED_ADMINS; do
        if id "$m" >/dev/null 2>&1 && ! in_list "$m" "$members"; then
          finding WARN "Authorized admin '$m' is missing from group 'sudo'."
          if ask_yes_no "Add '$m' to group 'sudo'?"; then
            backup_file /etc/group
            usermod -aG sudo "$m" >/dev/null 2>&1 && finding FIXED "Added $m to sudo."
          fi
        fi
      done
    fi
  done

  # 7. Optional strong password reset for authorized accounts (excluding current admin unless desired)
  if [[ "$MODE" == "apply" ]]; then
    if [[ -z "$NEW_PASSWORD" ]] && ask_yes_no "Reset passwords for authorized users (excluding $CURRENT_ADMIN) to a new strong password?"; then
      local p1 p2
      while true; do
        read -r -s -p "  New strong password (12+ chars, blank to skip): " p1; echo ""
        [[ -z "$p1" ]] && break
        read -r -s -p "  Confirm password: " p2; echo ""
        if [[ "$p1" == "$p2" ]]; then
          NEW_PASSWORD="$p1"
          break
        fi
        echo "  Passwords did not match — try again."
      done
    fi
    if [[ -n "$NEW_PASSWORD" && "$NEW_PASSWORD" != "skip" ]]; then
      backup_file /etc/shadow
      for u in $all_auth; do
        [[ "$u" == "$CURRENT_ADMIN" ]] && continue
        if id "$u" >/dev/null 2>&1; then
          printf '%s:%s\n' "$u" "$NEW_PASSWORD" | chpasswd 2>/dev/null \
            && finding FIXED "Updated password for $u."
        fi
      done
    fi
  fi
}

# -----------------------------------------------------------------------------
# SECTION 2: Password Policy & PAM Backdoor Hunter
# -----------------------------------------------------------------------------
sec_passwords() {
  banner "2. Password Policy & PAM Backdoor Hunter"

  # 1. Hunt PAM backdoors & nullok across /etc/pam.d/* (filter stock benign entries)
  local hit file rest content fname
  local pam_stock_permit='^(common-auth|common-account|common-password|common-session|lightdm-greeter|gdm-launch-environment|cron|chfn|chsh|runuser|su|polkit-1)$'
  local pam_stock_succeed='^(su|su-l|runuser|cron|polkit-1|gdm-launch-environment|lightdm-greeter)$'
  local pam_benign_succeed='(uid[[:space:]]+eq[[:space:]]+0|user[[:space:]]*=[[:space:]]*root|quiet_fail)'
  if grep -rnE '(nullok_secure|nullok|pam_permit\.so|pam_exec\.so|pam_succeed_if\.so)' /etc/pam.d/ >/dev/null 2>&1; then
    while IFS= read -r hit; do
      # Ignore commented lines
      [[ "$hit" =~ :[0-9]+:[[:space:]]*# ]] && continue
      file="${hit%%:*}"
      rest="${hit#*:}"
      content="${rest#*:}"
      fname="${file##*/}"
      if [[ "$content" == *nullok* ]]; then
        finding HIGH "Null password auth allowed in PAM: $hit"
      elif [[ "$content" == *pam_exec.so* ]]; then
        finding CRITICAL "Suspicious PAM module (review for backdoor): $hit"
      elif [[ "$content" == *pam_permit.so* ]]; then
        # Skip standard pam-auth-update required tail lines in stock files
        if [[ "$content" != *sufficient* && "$content" =~ required[[:space:]].*pam_permit\.so && "$fname" =~ $pam_stock_permit ]]; then
          continue
        fi
        finding CRITICAL "Suspicious pam_permit.so rule (review for backdoor): $hit"
      elif [[ "$content" == *pam_succeed_if.so* ]]; then
        if [[ "$content" != *nopasswdlogin* ]]; then
          if [[ "$content" =~ $pam_benign_succeed || "$fname" =~ $pam_stock_succeed ]]; then
            continue
          fi
        fi
        finding CRITICAL "Suspicious pam_succeed_if.so rule (review for backdoor): $hit"
      fi
    done < <(grep -rnE '(nullok_secure|nullok|pam_permit\.so|pam_exec\.so|pam_succeed_if\.so)' /etc/pam.d/ 2>/dev/null || true)
  fi

  # Remove nullok safely from common-auth
  if grep -qE '^[[:space:]]*[^#].*nullok' /etc/pam.d/common-auth 2>/dev/null; then
    if ask_yes_no "Remove 'nullok' from /etc/pam.d/common-auth?"; then
      backup_file /etc/pam.d/common-auth
      sed -i -E 's/[[:space:]]+nullok(_secure)?//g' /etc/pam.d/common-auth
      finding FIXED "Removed nullok from /etc/pam.d/common-auth."
    fi
  fi

  # 2. /etc/login.defs aging & umask
  local max_days min_days warn_days umask_val
  max_days="$(awk '/^[[:space:]]*PASS_MAX_DAYS[[:space:]]+/ {print $2}' /etc/login.defs 2>/dev/null | tail -n1)"
  min_days="$(awk '/^[[:space:]]*PASS_MIN_DAYS[[:space:]]+/ {print $2}' /etc/login.defs 2>/dev/null | tail -n1)"
  warn_days="$(awk '/^[[:space:]]*PASS_WARN_AGE[[:space:]]+/ {print $2}' /etc/login.defs 2>/dev/null | tail -n1)"
  umask_val="$(awk '/^[[:space:]]*UMASK[[:space:]]+/ {print $2}' /etc/login.defs 2>/dev/null | tail -n1)"

  if [[ "${max_days:-99999}" -gt 90 || "${min_days:-0}" -lt 7 || "${warn_days:-0}" -lt 14 || ( "$umask_val" != "027" && "$umask_val" != "077" ) ]]; then
    finding HIGH "/etc/login.defs policy weak (MAX=${max_days:-unset}, MIN=${min_days:-unset}, WARN=${warn_days:-unset}, UMASK=${umask_val:-unset}; target 90/7/14, 027)."
    if ask_yes_no "Set PASS_MAX_DAYS=90, PASS_MIN_DAYS=7, PASS_WARN_AGE=14, UMASK=027 in /etc/login.defs?"; then
      backup_file /etc/login.defs
      local kv key val
      for kv in "PASS_MAX_DAYS:90" "PASS_MIN_DAYS:7" "PASS_WARN_AGE:14" "UMASK:027"; do
        key="${kv%%:*}"
        val="${kv#*:}"
        if grep -qE "^[[:space:]]*${key}[[:space:]]+" /etc/login.defs; then
          sed -i -E "s|^[[:space:]]*${key}[[:space:]]+.*|${key}\t${val}|" /etc/login.defs
        elif grep -qE "^#[[:space:]]*${key}[[:space:]]+[0-9]+" /etc/login.defs; then
          sed -i -E "0,/^#[[:space:]]*${key}[[:space:]]+[0-9]+/s||${key}\t${val}|" /etc/login.defs
        else
          printf '%s\t%s\n' "$key" "$val" >> /etc/login.defs
        fi
      done
      finding FIXED "Hardened /etc/login.defs (90/7/14, UMASK 027)."
    fi
  fi

  # Apply chage to existing human users
  if [[ "$MODE" == "apply" ]] && ask_yes_no "Apply 90/7/14 password aging (chage) to all existing human users?"; then
    backup_file /etc/shadow
    local u uid
    while IFS=: read -r u _ uid _; do
      if (( uid >= 1000 && uid < 65534 )); then
        chage -M 90 -m 7 -W 14 "$u" 2>/dev/null || true
      fi
    done < /etc/passwd
    finding FIXED "Applied chage -M 90 -m 7 -W 14 to existing human users."
  fi

  # 3. Password complexity (libpam-pwquality) & history (remember=5)
  if ! dpkg -s libpam-pwquality >/dev/null 2>&1; then
    finding HIGH "libpam-pwquality is not installed (no password complexity enforcement)."
    if ask_yes_no "Install libpam-pwquality and configure /etc/security/pwquality.conf?"; then
      apt-get install -y -q libpam-pwquality >/dev/null 2>&1 || true
    fi
  fi

  if [[ -f /etc/security/pwquality.conf ]]; then
    if ! grep -qE '^[[:space:]]*minlen[[:space:]]*=[[:space:]]*1[2-9]' /etc/security/pwquality.conf; then
      finding WARN "/etc/security/pwquality.conf does not enforce minlen >= 12."
      if ask_yes_no "Configure strong defaults in /etc/security/pwquality.conf (minlen=14, all char classes)?"; then
        backup_file /etc/security/pwquality.conf
        cat > /etc/security/pwquality.conf <<'EOF'
# Managed by cp-super-harden.sh
minlen = 14
dcredit = -1
ucredit = -1
lcredit = -1
ocredit = -1
minclass = 3
maxrepeat = 3
dictcheck = 1
usercheck = 1
enforcing = 1
EOF
        finding FIXED "Configured /etc/security/pwquality.conf."
      fi
    fi
  fi

  if [[ -f /etc/pam.d/common-password ]] && ! grep -q 'remember=' /etc/pam.d/common-password; then
    finding WARN "Password history (remember=5) is not set in /etc/pam.d/common-password."
    if ask_yes_no "Add remember=5 to pam_unix.so in /etc/pam.d/common-password?"; then
      backup_file /etc/pam.d/common-password
      sed -i -E '/^[[:space:]]*password.*pam_unix\.so/ s/$/ remember=5/' /etc/pam.d/common-password
      finding FIXED "Added remember=5 to /etc/pam.d/common-password."
    fi
  fi
}

# -----------------------------------------------------------------------------
# SECTION 3: Sudoers & Privilege Rules
# -----------------------------------------------------------------------------
sec_sudoers() {
  banner "3. Sudoers & Privilege Rules"

  local hit
  while IFS= read -r hit; do
    [[ "$hit" =~ :[0-9]+:[[:space:]]*# ]] && continue
    [[ "$hit" =~ $SCORING_REGEX ]] && continue
    finding HIGH "Risky sudoers rule: $hit"
  done < <(grep -rnE --exclude=README --exclude='*~' '(NOPASSWD|!authenticate|!env_reset|ALL=\(ALL.*\)[[:space:]]+NOPASSWD)' /etc/sudoers /etc/sudoers.d/ 2>/dev/null || true)

  if ! visudo -c >/dev/null 2>&1; then
    finding CRITICAL "visudo -c reported syntax errors in sudoers!"
  else
    finding INFO "visudo -c syntax check passed."
  fi
}

# -----------------------------------------------------------------------------
# SECTION 4: Sensitive File & SSH Permissions
# -----------------------------------------------------------------------------
sec_permissions() {
  banner "4. Sensitive File & SSH Permissions"

  local spec path want_mode want_owner cur_mode
  local targets=(
    "/etc/shadow|640|root:shadow"
    "/etc/shadow-|640|root:shadow"
    "/etc/gshadow|640|root:shadow"
    "/etc/gshadow-|640|root:shadow"
    "/etc/passwd|644|root:root"
    "/etc/group|644|root:root"
    "/etc/sudoers|440|root:root"
    "/etc/ssh/sshd_config|600|root:root"
    "/etc/crontab|600|root:root"
  )

  for spec in "${targets[@]}"; do
    IFS='|' read -r path want_mode want_owner <<< "$spec"
    [[ -f "$path" ]] || continue
    cur_mode="$(stat -c '%a' "$path" 2>/dev/null || echo "")"
    if [[ "$cur_mode" != "$want_mode" && "$cur_mode" != "600" && "$cur_mode" != "400" && "$cur_mode" != "0" ]]; then
      finding HIGH "Insecure permissions on $path (current: $cur_mode, expected: $want_mode)"
      if ask_yes_no "Fix permissions on $path to $want_mode ($want_owner)?"; then
        backup_file "$path"
        chmod "$want_mode" "$path"
        chown "$want_owner" "$path" 2>/dev/null || true
        finding FIXED "Set $path to $want_mode ($want_owner)."
      fi
    fi
  done

  # World-writable files in /etc (excluding symlinks)
  local ww
  while IFS= read -r ww; do
    [[ -n "$ww" ]] && finding HIGH "World-writable file in /etc: $ww"
  done < <(find /etc -xdev -type f -perm -0002 2>/dev/null | head -n 30)
}

# -----------------------------------------------------------------------------
# SECTION 5: UFW Firewall & Service Port Protection
# -----------------------------------------------------------------------------
sec_firewall() {
  banner "5. UFW Firewall & Service Port Protection"

  if ! command -v ufw >/dev/null 2>&1; then
    finding HIGH "UFW is not installed."
    if ask_yes_no "Install UFW?"; then
      apt-get install -y -q ufw >/dev/null 2>&1 || true
    else
      return
    fi
  fi

  local ufw_state
  ufw_state="$(ufw status 2>/dev/null | head -n 1 || echo "")"
  if [[ "$ufw_state" != *"Status: active"* ]]; then
    finding HIGH "UFW firewall is NOT active ($ufw_state)."
    if ask_yes_no "Configure and enable UFW (default deny incoming, allow Critical Service ports)?"; then
      ufw default deny incoming >/dev/null 2>&1
      ufw default allow outgoing >/dev/null 2>&1

      # Allow ports for Critical Services
      if is_critical_service ssh; then
        local ssh_port
        ssh_port="$(sshd -T 2>/dev/null | awk '/^port / {print $2; exit}' || echo 22)"
        ufw allow "${ssh_port}/tcp" >/dev/null 2>&1
        finding INFO "Allowed SSH port ${ssh_port}/tcp in UFW."
      fi
      if is_critical_service apache2 || is_critical_service nginx; then
        ufw allow 80/tcp >/dev/null 2>&1
        ufw allow 443/tcp >/dev/null 2>&1
      fi
      if is_critical_service vsftpd || is_critical_service proftpd; then
        ufw allow 21/tcp >/dev/null 2>&1
      fi
      is_critical_service smbd && ufw allow samba >/dev/null 2>&1
      is_critical_service bind9 && ufw allow 53 >/dev/null 2>&1
      is_critical_service postfix && ufw allow 25/tcp >/dev/null 2>&1

      local p
      for p in $EXTRA_PORTS; do
        ufw allow "$p" >/dev/null 2>&1
      done

      ufw logging on >/dev/null 2>&1
      ufw --force enable >/dev/null 2>&1
      finding FIXED "Enabled UFW firewall with Critical Service rules."
    fi
  else
    finding INFO "UFW is already active."
  fi
}

# -----------------------------------------------------------------------------
# SECTION 6: OpenSSH Deep Audit & Hardening
# -----------------------------------------------------------------------------
sec_ssh() {
  banner "6. OpenSSH Deep Audit & Hardening"

  if ! command -v sshd >/dev/null 2>&1; then
    finding INFO "OpenSSH server is not installed."
    return
  fi

  if ! is_critical_service ssh; then
    if systemctl is-active --quiet ssh 2>/dev/null || systemctl is-active --quiet sshd 2>/dev/null; then
      finding WARN "SSH service is running, but NOT listed in Critical Services."
      if ask_yes_no "Stop and disable SSH service?" destructive; then
        systemctl disable --now ssh sshd 2>/dev/null || true
        finding FIXED "Stopped and disabled SSH."
      fi
    fi
    return
  fi

  # Check sshd_config.d drop-in overrides
  if [[ -d /etc/ssh/sshd_config.d ]]; then
    local dropin
    for dropin in /etc/ssh/sshd_config.d/*.conf; do
      [[ -f "$dropin" ]] || continue
      if grep -qiE '^[[:space:]]*(PermitRootLogin[[:space:]]+yes|PermitEmptyPasswords[[:space:]]+yes)' "$dropin"; then
        finding HIGH "Insecure SSH drop-in override in $dropin"
      fi
    done
  fi

  # Check effective config via sshd -T
  local eff_root eff_empty eff_x11
  eff_root="$(sshd -T 2>/dev/null | awk '/^permitrootlogin / {print $2}' || echo "")"
  eff_empty="$(sshd -T 2>/dev/null | awk '/^permitemptypasswords / {print $2}' || echo "")"
  eff_x11="$(sshd -T 2>/dev/null | awk '/^x11forwarding / {print $2}' || echo "")"

  if [[ "$eff_root" != "no" || "$eff_empty" != "no" || "$eff_x11" != "no" ]]; then
    finding HIGH "SSH effective config needs hardening (PermitRootLogin=$eff_root, PermitEmptyPasswords=$eff_empty, X11Forwarding=$eff_x11)."
    if ask_yes_no "Write hardened SSH drop-in (/etc/ssh/sshd_config.d/00-cp-super.conf) and reload SSH?"; then
      mkdir -p /etc/ssh/sshd_config.d
      local conf="/etc/ssh/sshd_config.d/00-cp-super.conf"
      [[ -f "$conf" ]] && backup_file "$conf" || record_created_file "$conf"
      cat > "$conf" <<'EOF'
# Managed by cp-super-harden.sh (00- prefix wins first-match precedence)
PermitRootLogin no
PermitEmptyPasswords no
X11Forwarding no
MaxAuthTries 4
LoginGraceTime 60
ClientAliveInterval 300
ClientAliveCountMax 2
IgnoreRhosts yes
HostbasedAuthentication no
UsePAM yes
EOF
      chmod 600 "$conf"
      if sshd -t 2>/dev/null; then
        systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
        finding FIXED "Applied and reloaded hardened SSH config (validated with sshd -t)."
      else
        finding CRITICAL "sshd -t failed! Removing $conf to prevent lockout."
        rm -f "$conf"
      fi
    fi
  else
    finding INFO "Effective SSH config already blocks root login, empty passwords, and X11."
  fi
}

# -----------------------------------------------------------------------------
# SECTION 7: System Services & Listening Ports
# -----------------------------------------------------------------------------
sec_services() {
  banner "7. System Services & Listening Ports"

  # Show listening ports for visibility
  finding INFO "Listening sockets (ss -tulnp):"
  ss -tulnp 2>/dev/null | sed 's/^/    /' | tee -a "$REPORT_FILE" || true

  local svc
  local check_svcs=(
    apache2 nginx vsftpd proftpd pure-ftpd smbd nmbd telnetd inetd xinetd
    snmpd rpcbind nfs-server bind9 named
    postfix dovecot mysql mariadb postgresql squid
  )
  local desktop_svcs=(cups avahi-daemon)

  for svc in "${check_svcs[@]}"; do
    if systemctl is-active --quiet "$svc" 2>/dev/null || systemctl is-enabled --quiet "$svc" 2>/dev/null; then
      if is_critical_service "$svc"; then
        finding INFO "Critical service '$svc' is active (protected)."
      else
        finding HIGH "Non-critical service '$svc' is enabled/running."
        if ask_yes_no "Stop and disable '$svc'?" destructive; then
          systemctl disable --now "$svc" 2>/dev/null || true
          finding FIXED "Stopped and disabled $svc."
        fi
      fi
    fi
  done

  for svc in "${desktop_svcs[@]}"; do
    if systemctl is-active --quiet "$svc" 2>/dev/null || systemctl is-enabled --quiet "$svc" 2>/dev/null; then
      if is_critical_service "$svc"; then
        finding INFO "Critical service '$svc' is active (protected)."
      else
        finding WARN "Non-critical service '$svc' is enabled/running (desktop printing/mDNS service — disable only if not needed)."
        if ask_yes_no "Stop and disable '$svc'?" destructive; then
          systemctl disable --now "$svc" 2>/dev/null || true
          finding FIXED "Stopped and disabled $svc."
        fi
      fi
    fi
  done
}

# -----------------------------------------------------------------------------
# SECTION 8: Critical Service Hardening (Web/FTP/SMB/DB/Mail/DNS/Docker)
# -----------------------------------------------------------------------------
sec_apps() {
  banner "8. Critical Service Hardening"

  # Apache2
  if is_critical_service apache2 && [[ -d /etc/apache2 ]]; then
    local sec_conf="/etc/apache2/conf-available/security.conf"
    if [[ -f "$sec_conf" ]] && ! grep -qE '^[[:space:]]*ServerTokens[[:space:]]+Prod' "$sec_conf"; then
      finding WARN "Apache2 does not set ServerTokens Prod / ServerSignature Off."
      if ask_yes_no "Harden Apache2 security.conf (ServerTokens Prod, ServerSignature Off)?"; then
        backup_file "$sec_conf"
        sed -i -E 's/^[#[:space:]]*ServerTokens.*/ServerTokens Prod/' "$sec_conf"
        sed -i -E 's/^[#[:space:]]*ServerSignature.*/ServerSignature Off/' "$sec_conf"
        if apache2ctl -t 2>/dev/null; then
          systemctl reload apache2 2>/dev/null || true
          finding FIXED "Hardened and reloaded Apache2."
        fi
      fi
    fi
  fi

  # Nginx
  if is_critical_service nginx && [[ -f /etc/nginx/nginx.conf ]]; then
    if ! grep -qE '^[[:space:]]*server_tokens[[:space:]]+off;' /etc/nginx/nginx.conf; then
      finding WARN "Nginx server_tokens is not set to off."
      if ask_yes_no "Enable 'server_tokens off;' in /etc/nginx/nginx.conf?"; then
        backup_file /etc/nginx/nginx.conf
        sed -i -E 's/^[#[:space:]]*server_tokens.*/\tserver_tokens off;/' /etc/nginx/nginx.conf
        if nginx -t 2>/dev/null; then
          systemctl reload nginx 2>/dev/null || true
          finding FIXED "Hardened and reloaded Nginx."
        fi
      fi
    fi
  fi

  # vsftpd
  if is_critical_service vsftpd && [[ -f /etc/vsftpd.conf ]]; then
    if grep -qiE '^[[:space:]]*anonymous_enable=YES' /etc/vsftpd.conf; then
      finding HIGH "vsftpd allows anonymous login (anonymous_enable=YES)!"
      if ask_yes_no "Disable anonymous login and enable chroot in /etc/vsftpd.conf?"; then
        backup_file /etc/vsftpd.conf
        sed -i -E 's/^[#[:space:]]*anonymous_enable=.*/anonymous_enable=NO/' /etc/vsftpd.conf
        sed -i -E 's/^[#[:space:]]*chroot_local_user=.*/chroot_local_user=YES/' /etc/vsftpd.conf
        systemctl restart vsftpd 2>/dev/null || true
        finding FIXED "Hardened and restarted vsftpd."
      fi
    fi
  fi

  # Samba
  if is_critical_service smbd && [[ -f /etc/samba/smb.conf ]]; then
    if grep -qiE '^[[:space:]]*(guest ok[[:space:]]*=[[:space:]]*yes|map to guest[[:space:]]*=[[:space:]]*bad user)' /etc/samba/smb.conf; then
      finding HIGH "Samba (/etc/samba/smb.conf) allows guest access — review manually with testparm -s!"
    fi
  fi

  # MySQL / MariaDB
  if is_critical_service mysql; then
    if grep -rqiE '^[[:space:]]*bind-address[[:space:]]*=[[:space:]]*0\.0\.0\.0' /etc/mysql/ 2>/dev/null; then
      finding HIGH "MySQL/MariaDB is bound to 0.0.0.0 (all interfaces) — restrict to 127.0.0.1 unless remote DB is required."
    fi
  fi

  # PostgreSQL
  if is_critical_service postgresql; then
    if grep -rnE '^[[:space:]]*[^#].*[[:space:]]trust([[:space:]]|$)' /etc/postgresql/ 2>/dev/null | head -n 5 | grep -q .; then
      finding HIGH "PostgreSQL pg_hba.conf contains 'trust' authentication — change to scram-sha-256 or md5!"
    fi
  fi

  # Postfix
  if is_critical_service postfix && [[ -f /etc/postfix/main.cf ]]; then
    if ! grep -qE '^[[:space:]]*disable_vrfy_command[[:space:]]*=[[:space:]]*yes' /etc/postfix/main.cf; then
      finding WARN "Postfix disable_vrfy_command is not set to yes."
    fi
  fi

  # Bind9
  if is_critical_service bind9 && command -v named-checkconf >/dev/null 2>&1; then
    named-checkconf >/dev/null 2>&1 && finding INFO "Bind9 named-checkconf passed." || finding HIGH "Bind9 named-checkconf reported errors!"
  fi

  # Docker
  if command -v docker >/dev/null 2>&1; then
    local dgrp
    dgrp="$(getent group docker 2>/dev/null | cut -d: -f4 || true)"
    [[ -n "$dgrp" ]] && finding WARN "Users in 'docker' group (root-equivalent): $dgrp"
    if ss -tulnp 2>/dev/null | grep -q ':2375 '; then
      finding CRITICAL "Unencrypted Docker daemon exposed on TCP port 2375!"
    fi
  fi
}

# -----------------------------------------------------------------------------
# SECTION 9: Kernel & Network Hardening (sysctl)
# -----------------------------------------------------------------------------
sec_kernel() {
  banner "9. Kernel & Network Hardening (sysctl)"

  local ipf syncook
  ipf="$(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo 0)"
  syncook="$(sysctl -n net.ipv4.tcp_syncookies 2>/dev/null || echo 0)"

  [[ "$ipf" == "1" ]] && finding HIGH "IPv4 forwarding (net.ipv4.ip_forward=1) is enabled!"
  [[ "$syncook" != "1" ]] && finding HIGH "IPv4 TCP SYN cookies are disabled!"

  if ask_yes_no "Apply hardened kernel settings (/etc/sysctl.d/99-cp-super.conf) and reload sysctl?"; then
    local conf="/etc/sysctl.d/99-cp-super.conf"
    [[ -f "$conf" ]] && backup_file "$conf" || record_created_file "$conf"
    cat > "$conf" <<'EOF'
# Managed by cp-super-harden.sh
net.ipv4.tcp_syncookies = 1
net.ipv4.ip_forward = 0
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
kernel.randomize_va_space = 2
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.yama.ptrace_scope = 1
fs.suid_dumpable = 0
EOF
    sysctl --system >/dev/null 2>&1 || true
    finding FIXED "Applied /etc/sysctl.d/99-cp-super.conf and reloaded sysctl."
  fi
}

# -----------------------------------------------------------------------------
# SECTION 10: Prohibited Software & Hacking Tools
# -----------------------------------------------------------------------------
sec_software() {
  banner "10. Prohibited Software & Hacking Tools"

  local known_bad=(
    hydra hydra-gtk john john-data nmap zenmap wireshark wireshark-qt tshark
    ophcrack aircrack-ng nikto sqlmap metasploit-framework medusa hashcat
    netcat-traditional ncat socat kismet ettercap-common ettercap-graphical
    dsniff rsh-client rsh-server telnet telnetd talk talkd
    aisleriot gnome-mahjongg gnome-mines gnome-sudoku freeciv minetest
    transmission transmission-gtk deluge qbittorrent vuze amule
  )

  # Combine with README prohibited software
  local check_list=("${known_bad[@]}")
  local p
  for p in $PROHIBITED_SOFTWARE; do
    check_list+=("$p")
  done

  local found=()
  for p in "${check_list[@]}"; do
    [[ -z "$p" ]] && continue
    if dpkg-query -W -f='${Status}\n' "$p" 2>/dev/null | grep -qx 'install ok installed'; then
      # Skip if tied to a Critical Service
      if is_critical_service "$p"; then
        finding INFO "Skipping '$p' because it matches Critical Services."
        continue
      fi
      found+=("$p")
      finding HIGH "Potentially prohibited package installed: $p"
    fi
  done

  # tcpdump is often preinstalled on Ubuntu/Mint — warn separately unless listed in README
  if ! in_list "tcpdump" "$PROHIBITED_SOFTWARE"; then
    if dpkg-query -W -f='${Status}\n' tcpdump 2>/dev/null | grep -qx 'install ok installed'; then
      finding WARN "Package 'tcpdump' is installed (often preinstalled on Ubuntu/Mint — review against README before removing)."
    fi
  fi

  if (( ${#found[@]} > 0 )); then
    echo "  Matched packages: ${found[*]}"
    if ask_yes_no "Purge these packages with apt-get purge? (${found[*]})" destructive; then
      apt-get purge -y -q "${found[@]}" >/dev/null 2>&1 || true
      apt-get autoremove -y -q >/dev/null 2>&1 || true
      finding FIXED "Purged prohibited packages: ${found[*]}"
    fi
  else
    finding INFO "No common prohibited packages detected."
  fi
}

# -----------------------------------------------------------------------------
# SECTION 11: Prohibited Media Files in /home
# -----------------------------------------------------------------------------
sec_files() {
  banner "11. Prohibited Media Files in /home"

  local media=()
  local f
  while IFS= read -r f; do
    [[ -n "$f" ]] && media+=("$f")
  done < <(find /home \
    \( -name '.cache' -o -name '.mozilla' -o -name '.config' -o -name '.local' \
       -o -name '.thunderbird' -o -name '.vscode' -o -name '.steam' \
       -o -name '.npm' -o -name '.cargo' \) -prune -o \
    -type f \( \
      -iname '*.mp3' -o -iname '*.mp4' -o -iname '*.wav' -o -iname '*.flac' \
      -o -iname '*.ogg' -o -iname '*.avi' -o -iname '*.mkv' -o -iname '*.mov' \
      -o -iname '*.wma' -o -iname '*.m4a' -o -iname '*.aac' \
    \) -print 2>/dev/null | head -n 100)

  if (( ${#media[@]} > 0 )); then
    for f in "${media[@]}"; do
      finding HIGH "Media file found: $f"
    done
    if ask_yes_no "Delete all ${#media[@]} listed media files above?" destructive; then
      for f in "${media[@]}"; do
        rm -f "$f"
      done
      finding FIXED "Deleted ${#media[@]} media files."
    fi
  else
    finding INFO "No prohibited audio/video media files found in /home."
  fi
}

# -----------------------------------------------------------------------------
# SECTION 12: Deep Persistence & Backdoor Hunter (Semifinals)
# -----------------------------------------------------------------------------
sec_backdoors() {
  banner "12. Deep Persistence & Backdoor Hunter"

  # 1. Suspicious live processes (netcat, ncat, socat, reverse shells)
  local proc
  while IFS= read -r proc; do
    [[ -z "$proc" || "$proc" =~ $SCORING_REGEX ]] && continue
    finding CRITICAL "Suspicious running process: $proc"
  done < <(ps -eo pid,user,cmd --no-headers | grep -iE '(\bnc\b|\bncat\b|\bnetcat\b|\bsocat\b|/dev/tcp/|bash -i|python.*pty\.spawn)' | grep -v grep || true)

  # 2. Cron jobs (ignore comments and unmodified packaged /etc/cron.d entries for weak patterns)
  local cronf cron_hi cron_lo cron_pkg
  for cronf in /etc/crontab /etc/cron.d/* /var/spool/cron/crontabs/*; do
    [[ -f "$cronf" ]] || continue
    cron_hi="$(grep -nE '(\bnc\b|\bncat\b|\bnetcat\b|bash -i|/dev/tcp/|chmod \+s|mkfifo)' "$cronf" 2>/dev/null | grep -vE '^[0-9]+:[[:space:]]*#' || true)"
    if [[ -n "$cron_hi" ]]; then
      finding CRITICAL "Suspicious cron entry in $cronf:"
      printf '%s\n' "$cron_hi" | sed 's/^/    /' | tee -a "$REPORT_FILE"
    fi
    cron_lo="$(grep -nE '(curl|wget|python|perl|php)' "$cronf" 2>/dev/null | grep -vE '^[0-9]+:[[:space:]]*#' || true)"
    if [[ -n "$cron_lo" ]]; then
      if [[ "$cronf" == /etc/cron.d/* ]]; then
        cron_pkg="$(dpkg -S "$cronf" 2>/dev/null | head -n1 | cut -d: -f1 || true)"
        if [[ -n "$cron_pkg" ]] && ! dpkg -V "$cron_pkg" 2>/dev/null | grep -qE " ${cronf}$"; then
          continue
        fi
      fi
      finding CRITICAL "Suspicious cron entry in $cronf:"
      printf '%s\n' "$cron_lo" | sed 's/^/    /' | tee -a "$REPORT_FILE"
    fi
  done

  # 3. Non-packaged systemd units in /etc/systemd/system (skip snaps and VM guest tools)
  local unit unit_base
  for unit in /etc/systemd/system/*.service /etc/systemd/system/*.timer; do
    [[ -f "$unit" && ! -L "$unit" ]] || continue
    [[ "$unit" =~ $SCORING_REGEX ]] && continue
    unit_base="${unit##*/}"
    case "$unit_base" in
      snap-*|*vmware*|*vmtools*|*open-vm-tools*|*vbox*|*virtualbox*) continue ;;
    esac
    if ! dpkg -S "$unit" >/dev/null 2>&1; then
      finding WARN "Custom (non-packaged) systemd unit: $unit"
    fi
  done

  # 4. /etc/rc.local and /etc/ld.so.preload
  if [[ -s /etc/ld.so.preload ]]; then
    finding CRITICAL "/etc/ld.so.preload is non-empty (classic rootkit/preload hook)!"
  fi
  if [[ -f /etc/rc.local ]] && grep -qvE '^[[:space:]]*(#|exit 0|$)' /etc/rc.local; then
    finding WARN "/etc/rc.local contains active commands — inspect manually!"
  fi

  # 5. /etc/hosts hijack check (ignore normal localhost, ip6-, 127.0.1.1, and <hostname>)
  local hline
  local re_blank='^[[:space:]]*(#|$)'
  local re_local='^127\.0\.1\.1[[:space:]]'
  while IFS= read -r hline; do
    [[ "$hline" =~ $re_blank ]] && continue
    [[ "$hline" =~ $re_local ]] && continue
    [[ "$hline" =~ localhost|ip6-|${HOST_NAME} ]] && continue
    finding WARN "Non-standard /etc/hosts entry (check for update hijack): $hline"
  done < /etc/hosts

  # 6. Authorized SSH keys across /home and /root
  local ak
  for ak in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
    [[ -s "$ak" ]] && finding WARN "SSH authorized_keys file present: $ak"
  done

  # 7. Linux file capabilities (getcap — avoid substring false positives like startup/target)
  if command -v getcap >/dev/null 2>&1; then
    local cap
    local re_cap_priv='(cap_setuid|cap_dac_override|cap_sys_admin)'
    local re_cap_bin='(^|/)(python[0-9.]*|perl[0-9.]*|bash|sh|dash|vim|tar|find)([[:space:]]|$)'
    while IFS= read -r cap; do
      [[ -z "$cap" ]] && continue
      if [[ "$cap" =~ $re_cap_priv ]] || [[ "$cap" =~ $re_cap_bin ]]; then
        finding CRITICAL "Dangerous file capability: $cap"
      fi
    done < <(getcap -r / 2>/dev/null || true)
  fi

  # 8. Hidden ACLs on /etc/shadow & /etc/passwd
  if command -v getfacl >/dev/null 2>&1; then
    local f
    for f in /etc/shadow /etc/passwd /etc/sudoers; do
      if getfacl -p "$f" 2>/dev/null | grep -qE '^(user:[^:]+:|group:[^:]+:)'; then
        finding HIGH "Extra POSIX ACL entries found on $f — inspect with getfacl $f!"
      fi
    done
  fi

  # 9. Modified packaged binaries (dpkg -V, checksum-modified /bin /usr/bin /sbin /usr/sbin)
  local dv
  while IFS= read -r dv; do
    [[ -n "$dv" ]] && finding WARN "Modified packaged binary (dpkg -V): $dv"
  done < <(dpkg -V 2>/dev/null | grep -E '^..5.* (/usr)?/(s?bin)/' | head -n 20)
}

# -----------------------------------------------------------------------------
# SECTION 13: Updates & Unattended Upgrades
# -----------------------------------------------------------------------------
sec_updates() {
  banner "13. APT Sources, Daily Updates & Upgrades"

  if ask_yes_no "Configure daily automatic update checks (/etc/apt/apt.conf.d/20auto-upgrades)?"; then
    if ! dpkg -s unattended-upgrades >/dev/null 2>&1; then
      apt-get update -q >/dev/null 2>&1 || true
      apt-get install -y -q unattended-upgrades >/dev/null 2>&1 || true
    fi
    local conf="/etc/apt/apt.conf.d/20auto-upgrades"
    [[ -f "$conf" ]] && backup_file "$conf" || record_created_file "$conf"
    cat > "$conf" <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::Download-Upgradeable-Packages "1";
APT::Periodic::AutocleanInterval "7";
EOF
    finding FIXED "Enabled daily automatic updates in $conf."
  fi

  if [[ "$MODE" == "apply" ]] && ask_yes_no "Run apt-get update && apt-get upgrade now?"; then
    apt-get update -q && apt-get upgrade -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold"
    finding FIXED "Completed apt-get upgrade."
  fi
}

# -----------------------------------------------------------------------------
# SECTION 14: AppArmor
# -----------------------------------------------------------------------------
sec_apparmor() {
  banner "14. AppArmor"
  if command -v aa-status >/dev/null 2>&1; then
    if systemctl is-active --quiet apparmor 2>/dev/null; then
      finding INFO "AppArmor is active."
    else
      finding WARN "AppArmor is installed but not active."
      if ask_yes_no "Enable and start AppArmor?"; then
        systemctl enable --now apparmor 2>/dev/null || true
        finding FIXED "Enabled AppArmor."
      fi
    fi
  else
    finding INFO "AppArmor tools not installed (skipping)."
  fi
}

# -----------------------------------------------------------------------------
# SECTION 15: Logging & Auditing
# -----------------------------------------------------------------------------
sec_logging() {
  banner "15. Logging & Auditing (rsyslog / auditd)"

  if ! dpkg -s auditd >/dev/null 2>&1; then
    finding WARN "auditd is not installed."
    if ask_yes_no "Install and enable auditd?"; then
      apt-get install -y -q auditd >/dev/null 2>&1 || true
      systemctl enable --now auditd 2>/dev/null || true
      finding FIXED "Installed and enabled auditd."
    fi
  else
    systemctl is-active --quiet auditd 2>/dev/null \
      && finding INFO "auditd is running." \
      || { finding WARN "auditd is not running."; ask_yes_no "Start auditd?" && systemctl enable --now auditd && finding FIXED "Started auditd."; }
  fi
}

# -----------------------------------------------------------------------------
# SECTION 16: Desktop Login Manager (LightDM / GDM3)
# -----------------------------------------------------------------------------
sec_desktop() {
  banner "16. Login Manager (LightDM / GDM3)"

  if [[ -d /etc/lightdm ]]; then
    local conf="/etc/lightdm/lightdm.conf.d/99-cp-super.conf"
    local disable_guest=0 disable_auto=0
    local auto_hits=""
    auto_hits="$(grep -rnE '^[[:space:]]*autologin-user[[:space:]]*=[[:space:]]*[^[:space:]#]+' /etc/lightdm/ 2>/dev/null || true)"

    if ask_yes_no "Disable LightDM guest login (allow-guest=false in $conf)?"; then
      disable_guest=1
    fi

    if [[ -n "$auto_hits" ]]; then
      finding WARN "LightDM autologin is currently enabled (check README before disabling!):"
      printf '%s\n' "$auto_hits" | sed 's/^/    /' | tee -a "$REPORT_FILE"
      if ask_yes_no "Disable LightDM autologin-user (check README first!)?"; then
        disable_auto=1
      fi
    fi

    if (( disable_guest == 1 || disable_auto == 1 )); then
      mkdir -p /etc/lightdm/lightdm.conf.d
      [[ -f "$conf" ]] && backup_file "$conf" || record_created_file "$conf"
      {
        echo "[Seat:*]"
        (( disable_guest == 1 )) && echo "allow-guest=false"
        (( disable_auto == 1 )) && echo "autologin-user="
      } > "$conf"
      finding FIXED "Hardened LightDM via $conf."
    fi
  elif [[ -f /etc/gdm3/daemon.conf ]]; then
    if grep -qiE '^[[:space:]]*AutomaticLoginEnable[[:space:]]*=[[:space:]]*true' /etc/gdm3/daemon.conf; then
      finding HIGH "GDM3 AutomaticLoginEnable is true!"
      if ask_yes_no "Disable GDM3 automatic login in /etc/gdm3/daemon.conf?"; then
        backup_file /etc/gdm3/daemon.conf
        sed -i -E 's/^[[:space:]]*AutomaticLoginEnable.*/AutomaticLoginEnable=false/' /etc/gdm3/daemon.conf
        finding FIXED "Disabled GDM3 autologin."
      fi
    fi
  else
    finding INFO "No LightDM or GDM3 config found."
  fi
}

# -----------------------------------------------------------------------------
# SECTION 17: Firefox Security Policies
# -----------------------------------------------------------------------------
sec_browser() {
  banner "17. Firefox Security Policies"

  if ! command -v firefox >/dev/null 2>&1 && ! command -v firefox-esr >/dev/null 2>&1; then
    finding INFO "Firefox is not installed."
    return
  fi

  local pol_dir="/etc/firefox/policies"
  local pol_file="$pol_dir/policies.json"
  if [[ ! -f "$pol_file" ]]; then
    finding WARN "No system-wide Firefox security policy at $pol_file."
    if ask_yes_no "Write hardened Firefox policies.json (pop-up blocker, Safe Browsing, disable telemetry)?"; then
      mkdir -p "$pol_dir"
      record_created_file "$pol_file"
      cat > "$pol_file" <<'EOF'
{
  "policies": {
    "DisableTelemetry": true,
    "OfferToSaveLogins": false,
    "PasswordManagerEnabled": false,
    "PopupBlocking": {
      "Default": true
    },
    "Preferences": {
      "browser.safebrowsing.malware.enabled": { "Value": true, "Status": "default" },
      "browser.safebrowsing.phishing.enabled": { "Value": true, "Status": "default" },
      "browser.safebrowsing.downloads.enabled": { "Value": true, "Status": "default" }
    }
  }
}
EOF
      chmod 644 "$pol_file"
      finding FIXED "Created Firefox policy at $pol_file."
    fi
  else
    finding INFO "Firefox policy already exists at $pol_file."
  fi
}

# -----------------------------------------------------------------------------
# Runner, Summary & Interactive Menu
# -----------------------------------------------------------------------------
run_sections() {
  local entry id title fn
  for entry in "${SECTIONS[@]}"; do
    IFS='|' read -r id title fn <<< "$entry"
    if [[ -n "$ONLY_SECTIONS" ]]; then
      if ! in_list "$id" "$(normalize_list "$ONLY_SECTIONS")"; then
        continue
      fi
    fi
    "$fn"
  done

  banner "Summary"
  printf '  CRITICAL: %d  |  HIGH: %d  |  WARN: %d  |  FIXED: %d  |  INFO: %d\n' \
    "$CNT_CRIT" "$CNT_HIGH" "$CNT_WARN" "$CNT_FIXED" "$CNT_INFO"
  echo "  Report:   $REPORT_FILE"
  echo "  Log:      $LOG_FILE"
  if [[ "$MODE" == "apply" ]]; then
    echo "  Undo cmd: sudo bash $0 --undo $RUN_ID"
  fi
}

interactive_menu() {
  echo ""
  echo "${C_BLD}${C_CYN}cp-super-harden.sh v${SCRIPT_VERSION}${C_RST}"
  echo "  1) Audit only (read-only scan, changes NOTHING)"
  echo "  2) Apply hardening (backs up every file, confirms risky actions)"
  echo "  3) Run specific sections only"
  echo "  4) Undo a previous run"
  echo "  5) Exit"
  local choice=""
  read -r -p "Choose [1-5]: " choice || exit 0
  case "$choice" in
    1) MODE="audit" ;;
    2) MODE="apply" ;;
    3)
      MODE="apply"
      echo "Available sections:"
      local entry id title _
      for entry in "${SECTIONS[@]}"; do
        IFS='|' read -r id title _ <<< "$entry"
        printf '  %-12s %s\n' "$id" "$title"
      done
      read -r -p "Enter comma-separated sections (e.g., users,ssh,backdoors): " ONLY_SECTIONS || exit 0
      ;;
    4)
      ls -1 "$WORK_DIR/backups" 2>/dev/null || echo "(no backups found)"
      read -r -p "Enter RUN_ID to undo: " UNDO_ID || exit 0
      run_undo "$UNDO_ID"
      ;;
    *) exit 0 ;;
  esac
}

show_help() {
  sed -n '2,22p' "$0" | sed 's/^# \{0,2\}//'
  exit 0
}

# -----------------------------------------------------------------------------
# Main Entrypoint
# -----------------------------------------------------------------------------
while [[ $# -gt 0 ]]; do
  case "$1" in
    --audit)     MODE="audit"; shift ;;
    --apply)     MODE="apply"; shift ;;
    --yes|-y)    ASSUME_YES=1; shift ;;
    --no-color)  NO_COLOR=1; shift ;;
    --readme)    README_ARG="${2:-}"; shift 2 ;;
    --config)    CONFIG_FILE="${2:-}"; shift 2 ;;
    --only)      ONLY_SECTIONS="${2:-}"; shift 2 ;;
    --undo)      MODE="undo"; UNDO_ID="${2:-}"; shift 2 ;;
    --list)
      for entry in "${SECTIONS[@]}"; do
        IFS='|' read -r id title _ <<< "$entry"
        printf '  %-12s %s\n' "$id" "$title"
      done
      exit 0
      ;;
    --help|-h)   show_help ;;
    *)           echo "Unknown option: $1 (try --help)" >&2; exit 1 ;;
  esac
done

setup_colors

if [[ $EUID -ne 0 ]]; then
  echo "Please run as root:  sudo bash $0" >&2
  exit 1
fi

if [[ "$MODE" == "undo" ]]; then
  run_undo "$UNDO_ID"
fi

init_workdir

if [[ -z "$MODE" ]]; then
  interactive_menu
fi

discover_readme
confirm_scenario_inputs
run_sections
