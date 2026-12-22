#!/usr/bin/env bash
# =============================================================================
#  tests/in-container.sh — End-to-end integration test runner for CI containers.
#  Plants synthetic vulns, runs ccp-script.sh --apply --yes via PTY, checks
#  remediation with verify.sh, and verifies --undo restores backups.
# =============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCRIPT="$REPO_ROOT/ccp-script.sh"
CONF="$REPO_ROOT/tests/test.conf"

export DEBIAN_FRONTEND=noninteractive
if command -v apt-get >/dev/null 2>&1; then
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends python3 sudo procps iproute2 cron libpam-pwquality openssh-server apache2 samba-common-bin >/dev/null 2>&1 || true
fi

bash "$REPO_ROOT/tests/plant-vulns.sh"

echo "=== Running ccp-script.sh --apply --yes ==="
python3 - "$SCRIPT" "$CONF" <<'PY'
import os, pty, re, select, subprocess, sys, time
script, conf = sys.argv[1], sys.argv[2]
cmd = [
    "bash", script, "--apply", "--yes", "--no-color",
    "--config", conf,
    "--only", "users,passwords,sudoers,permissions,ssh,apps,files,backdoors,desktop,browser,updates",
]
prompt_re = re.compile(r"(\[y/N\]|\[Y/n\]|\(y/n\)|\[y/n\])\s*[:?]?\s*$", re.I)
master, slave = pty.openpty()
proc = subprocess.Popen(cmd, stdin=slave, stdout=slave, stderr=slave, close_fds=True, start_new_session=True)
os.close(slave)
buf = ""
start = time.time()
while True:
    if time.time() - start > 300:
        proc.terminate()
        sys.exit(124)
    r, _, _ = select.select([master], [], [], 1.0)
    if r:
        try:
            chunk = os.read(master, 4096)
        except OSError:
            break
        if not chunk:
            break
        txt = chunk.decode("utf-8", errors="replace")
        sys.stdout.write(txt)
        sys.stdout.flush()
        buf = (buf + txt)[-500:]
        lines = [ln for ln in buf.splitlines() if ln.strip()]
        if lines and prompt_re.search(lines[-1]):
            low = lines[-1].lower()
            # Skip dist-upgrade prompt inside minimal CI container so test stays fast
            ans = "n" if "dist-upgrade" in low or "upgrade all" in low or "apt-get upgrade" in low else "y"
            os.write(master, (ans + "\n").encode())
            buf = ""
    elif proc.poll() is not None:
        break
rc = proc.wait()
os.close(master)
print(f"\n[in-container] ccp-script.sh exit code: {rc}")
sys.exit(rc)
PY

bash "$REPO_ROOT/tests/verify.sh"

# Smoke-test --undo restores /etc/hosts backup
RUN_ID="$(find /root/cp-super/backups -mindepth 1 -maxdepth 1 -type d -printf '%f\n' | sort | tail -n1 || true)"
if [[ -n "$RUN_ID" ]]; then
  echo "=== Testing --undo $RUN_ID ==="
  bash "$SCRIPT" --undo "$RUN_ID" --no-color </dev/null >/dev/null 2>&1 || true
  if grep -qE '^1\.2\.3\.4[[:space:]]+evil\.example' /etc/hosts; then
    echo "  [PASS] --undo restored /etc/hosts"
  else
    echo "  [FAIL] --undo did not restore /etc/hosts" >&2
    exit 1
  fi
fi

echo "=== All container integration checks PASSED ==="
