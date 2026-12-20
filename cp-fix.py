#!/usr/bin/env python3
"""
cp-fix.py - Interactive remediation runner for jyu6058-eng/cp-audit
Runs cp-audit.sh --json (or loads an existing JSON report), filters common
false positives, and walks through every HIGH / FIX / REVIEW finding with
1-key fixes, file inspection, nano editing, package purging, and shell escape.
"""

import argparse
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

BENIGN_PATHS = {
    "/etc/.java/.systemPrefs",
    "/usr/bin/ping",
    "/usr/bin/arping",
    "/usr/bin/mtr-packet",
    "/usr/bin/traceroute6.iputils",
    "/etc/sudoers.d/mintupdate",
    "/etc/sudoers.d/mintdrivers",
    "/etc/sudoers.d/zfs",
}


def ask(prompt, default="n"):
    try:
        ans = input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        print("\nExiting.")
        sys.exit(0)
    return ans if ans else default


def ask_yn(prompt):
    return ask(f"{prompt} [y/N]: ", "n").lower() in ("y", "yes")


def run_cmd(cmd, check=False):
    return subprocess.run(cmd, check=check)


def backup_file(path_str, backup_dir):
    p = Path(path_str)
    if p.is_file():
        dest = Path(backup_dir) / p.as_posix().lstrip("/")
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(p, dest)


def strip_line_number(path_str):
    # cp-audit sometimes reports /etc/hosts:2 or /etc/lightdm/lightdm.conf:3
    m = re.match(r"^(/[^:\s]+):(\d+)$", path_str)
    if m:
        return m.group(1), int(m.group(2))
    return path_str, None


def extract_paths(text):
    return re.findall(r"(/[A-Za-z0-9._/+@-]+)", text or "")


def is_benign_hosts_override(path_str):
    real_path, lineno = strip_line_number(path_str)
    if real_path != "/etc/hosts" or not Path("/etc/hosts").is_file():
        return False
    try:
        lines = Path("/etc/hosts").read_text(encoding="utf-8", errors="replace").splitlines()
        if lineno and 1 <= lineno <= len(lines):
            line = lines[lineno - 1].strip()
            # Default 127.0.1.1 <hostname> on Ubuntu/Mint
            if re.match(r"^127\.0\.1\.1\s+[A-Za-z0-9._-]+$", line):
                return True
    except OSError:
        pass
    return False


def is_false_positive(row):
    rule = row.get("rule", "")
    path = row.get("path", "")
    detail = row.get("detail", "")
    real_path, _ = strip_line_number(path)

    if real_path in BENIGN_PATHS:
        return True
    if rule == "HOST_OVERRIDE" and is_benign_hosts_override(path):
        return True
    if any(b in detail for b in ("/etc/sudoers.d/mintupdate", "/etc/sudoers.d/mintdrivers")):
        return True
    return False


def apply_permission_plan(plan, backup_dir):
    if not plan:
        return 0
    print("\n=== Batch Fix: File Permissions (FIX items) ===")
    for item in plan:
        print(f"  {item['path']}  ({oct(item['old'])} -> {oct(item['new'])})")
    if not ask_yn(f"Apply all {len(plan)} permission fixes?"):
        return 0
    fixed = 0
    for item in plan:
        try:
            os.chmod(item["path"], item["new"])
            print(f"  [+] chmod {oct(item['new'])[2:]} {item['path']}")
            fixed += 1
        except OSError as e:
            print(f"  [!] Failed on {item['path']}: {e}")
    return fixed


def apply_kernel_plan(kernel_plan, backup_dir):
    # Also check for rp_filter = 0 overrides in /etc/sysctl.d/ even if not in kernel_plan
    extra_keys = {}
    for p in list(Path("/etc/sysctl.d").glob("*.conf")) + [Path("/etc/sysctl.conf")]:
        if not p.is_file():
            continue
        try:
            txt = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for key, want in (("net.ipv4.conf.all.rp_filter", "1"), ("net.ipv4.conf.default.rp_filter", "1")):
            if re.search(rf"(?m)^[ \t]*{re.escape(key)}[ \t]*=[ \t]*0\b", txt):
                extra_keys[key] = want

    items = list(kernel_plan)
    existing_keys = {i["sysctl"] for i in items}
    for k, want in extra_keys.items():
        if k not in existing_keys:
            items.append({"sysctl": k, "old": "0", "new": want})

    if not items:
        return 0

    print("\n=== Batch Fix: Persistent Kernel / sysctl Hardening ===")
    for item in items:
        print(f"  {item['sysctl']}: {item['old']} -> {item['new']}")
    if not ask_yn(f"Fix all {len(items)} kernel settings (cleaning overrides in /etc/sysctl.conf & /etc/sysctl.d/)?"):
        return 0

    # Update conflicting keys directly in /etc/sysctl.conf and /etc/sysctl.d/*.conf
    # so nothing loaded later can override our values back to 0!
    sysctl_files = [Path("/etc/sysctl.conf")] + sorted(Path("/etc/sysctl.d").glob("*.conf"))
    wanted_map = {item["sysctl"]: str(item["new"]) for item in items}

    for sf in sysctl_files:
        if not sf.is_file() or sf.is_symlink():
            continue
        try:
            orig = sf.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        updated = orig
        changed = False
        for key, want in wanted_map.items():
            pattern = rf"(?m)^([ \t]*{re.escape(key)}[ \t]*=[ \t]*).*$"
            if re.search(pattern, updated):
                new_txt = re.sub(pattern, rf"\g<1>{want}", updated)
                if new_txt != updated:
                    updated = new_txt
                    changed = True
        if changed:
            backup_file(str(sf), backup_dir)
            sf.write_text(updated, encoding="utf-8")
            print(f"  [+] Updated overriding values in {sf}")

    # Also write our dedicated persistent drop-in
    conf = Path("/etc/sysctl.d/99-cp-fix.conf")
    backup_file(str(conf), backup_dir)
    lines = ["# Persistent sysctl fixes generated by cp-fix.py from cp-audit.sh\n"]
    for key, want in sorted(wanted_map.items()):
        lines.append(f"{key} = {want}\n")
    conf.write_text("".join(lines), encoding="utf-8")

    # Apply and verify live values
    run_cmd(["sysctl", "--system"])
    verified = 0
    for key, want in wanted_map.items():
        run_cmd(["sysctl", "-w", f"{key}={want}"])
        res = subprocess.run(["sysctl", "-n", key], capture_output=True, text=True)
        live = res.stdout.strip()
        if live == want:
            verified += 1
        else:
            print(f"  [!] Warning: {key} is still {live} (wanted {want})")
    print(f"  [+] Verified {verified}/{len(wanted_map)} persistent sysctl settings.")
    return verified


def fix_lockout_pam(backup_dir):
    auth = Path("/etc/pam.d/common-auth")
    acct = Path("/etc/pam.d/common-account")
    faillock_conf = Path("/etc/security/faillock.conf")

    # Check if pam_faillock.so exists on this system
    has_faillock = any(Path(d).joinpath("pam_faillock.so").exists() for d in (
        "/lib/x86_64-linux-gnu/security", "/usr/lib/x86_64-linux-gnu/security",
        "/lib/security", "/usr/lib/security"
    ))
    if not has_faillock:
        print("  [!] pam_faillock.so not found on this system; skipping auto-edit to avoid lockout.")
        return False

    if faillock_conf.is_file():
        backup_file(str(faillock_conf), backup_dir)
        txt = faillock_conf.read_text(encoding="utf-8", errors="replace")
        for k, v in (("deny", "5"), ("unlock_time", "900"), ("fail_interval", "900")):
            if re.search(rf"(?m)^#?[ \t]*{k}[ \t]*=", txt):
                txt = re.sub(rf"(?m)^#?[ \t]*{k}[ \t]*=.*", f"{k} = {v}", txt)
            else:
                txt += f"\n{k} = {v}\n"
        faillock_conf.write_text(txt, encoding="utf-8")

    if auth.is_file():
        auth_txt = auth.read_text(encoding="utf-8", errors="replace")
        if "pam_faillock.so" not in auth_txt:
            backup_file(str(auth), backup_dir)
            lines = auth_txt.splitlines()
            new_lines = []
            inserted_pre = False
            inserted_fail = False
            for line in lines:
                if not inserted_pre and "pam_unix.so" in line and not line.lstrip().startswith("#"):
                    new_lines.append("auth    required                        pam_faillock.so preauth silent deny=5 unlock_time=900")
                    inserted_pre = True
                    new_lines.append(line)
                    new_lines.append("auth    [default=die]                   pam_faillock.so authfail deny=5 unlock_time=900")
                    inserted_fail = True
                else:
                    new_lines.append(line)
            if inserted_pre and inserted_fail:
                auth.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
                print("  [+] Enabled pam_faillock in /etc/pam.d/common-auth (deny=5, unlock_time=900).")

    if acct.is_file():
        acct_txt = acct.read_text(encoding="utf-8", errors="replace")
        if "pam_faillock.so" not in acct_txt:
            backup_file(str(acct), backup_dir)
            acct.write_text("account required                        pam_faillock.so\n" + acct_txt, encoding="utf-8")
            print("  [+] Enabled pam_faillock in /etc/pam.d/common-account.")
    return True


def inspect_external_listeners(backup_dir):
    res = subprocess.run(["ss", "-tulnp"], capture_output=True, text=True)
    if res.returncode != 0:
        return 0
    suspects = []
    for line in res.stdout.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 5:
            continue
        proto, state, local = parts[0], parts[1], parts[4]
        if proto.startswith("tcp") and state != "LISTEN":
            continue
        # Ignore loopback-only and mDNS/DHCP
        if local.startswith(("127.", "[::1]", "224.", "fe80:")):
            continue
        port = local.rsplit(":", 1)[-1]
        if port in ("5353", "68", "546", "631"):
            continue
        proc_info = " ".join(parts[6:]) if len(parts) > 6 else ""
        m_pid = re.search(r"pid=(\d+)", proc_info)
        m_name = re.search(r'\(\("([^"]+)"', proc_info)
        pid = m_pid.group(1) if m_pid else None
        pname = m_name.group(1) if m_name else "unknown"
        suspects.append((proto, local, port, pname, pid))

    if not suspects:
        return 0

    print("\n=== Batch Review: External Listening Network Ports ===")
    fixed = 0
    seen = set()
    for proto, local, port, pname, pid in suspects:
        key = (proto, port, pname)
        if key in seen:
            continue
        seen.add(key)

        cmdline = ""
        exe_path = ""
        pkg = None
        if pid:
            try:
                cmdline = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", "replace").strip()
            except OSError:
                pass
            try:
                exe_path = os.readlink(f"/proc/{pid}/exe")
                pkg = owning_package(exe_path)
            except OSError:
                pass

        print(f"\n  [{proto.upper()}] {local}  |  process: {pname} (PID {pid or '?'})")
        if cmdline:
            print(f"    cmd: {cmdline}")
        if pkg:
            print(f"    package: {pkg}")

        opts = ["[k] Kill process"]
        if pkg:
            opts.append(f"[p] Stop & purge '{pkg}'")
        opts.append("[s] Keep (required by README)")
        choice = ask("  Action (" + " | ".join(opts) + "): ", "s").lower()

        if choice == "k" and pid:
            run_cmd(["kill", "-9", pid])
            print(f"  [+] Killed PID {pid} ({pname}).")
            # Check if it came from cron so it doesn't respawn
            print("  Checking cron for this process/script...")
            subprocess.run(f'grep -rn "{pname}" /etc/cron* /var/spool/cron/crontabs 2>/dev/null || true', shell=True)
            fixed += 1
        elif choice == "p" and pkg:
            if ask_yn(f"  Stop service and purge package '{pkg}'?"):
                run_cmd(["systemctl", "disable", "--now", pname])
                run_cmd(["apt-get", "purge", "-y", pkg])
                run_cmd(["apt-get", "autoremove", "-y"])
                fixed += 1
    return fixed


def fix_empty_password(detail, backup_dir):
    user = detail.strip().split()[0]
    print(f"  Account '{user}' has an empty password.")
    choice = ask("  Choose: [l] Lock account (best for root) / [p] Set password / [s] Skip: ", "s").lower()
    if choice == "l":
        backup_file("/etc/shadow", backup_dir)
        run_cmd(["passwd", "-l", user])
        print(f"  [+] Locked account '{user}'.")
        return True
    elif choice == "p":
        backup_file("/etc/shadow", backup_dir)
        run_cmd(["passwd", user])
        return True
    return False


def fix_autologin(path_str, backup_dir):
    real_path, _ = strip_line_number(path_str)
    p = Path(real_path)
    if not p.is_file():
        print(f"  [!] File not found: {real_path}")
        return False
    backup_file(real_path, backup_dir)
    text = p.read_text(encoding="utf-8", errors="replace")
    new_text = re.sub(r"(?im)^([ \t]*autologin-user[ \t]*=)", r"# \1", text)
    new_text = re.sub(r"(?im)^([ \t]*(?:AutomaticLoginEnable|TimedLoginEnable|allow-guest)[ \t]*=[ \t]*)(true|1|yes)", r"\1false", new_text)
    p.write_text(new_text, encoding="utf-8")
    print(f"  [+] Disabled autologin/guest in {real_path}.")
    return True


def fix_firewall():
    if shutil.which("ufw") is None:
        if ask_yn("  ufw is not installed. Install ufw now?"):
            run_cmd(["apt-get", "update", "-qq"])
            run_cmd(["apt-get", "install", "-y", "ufw"])
        else:
            return False
    run_cmd(["ufw", "default", "deny", "incoming"])
    run_cmd(["ufw", "default", "allow", "outgoing"])
    ports = ask("  Allowed ports/services from README (space-separated, e.g. 'ftp ssh', or Enter for none): ", "")
    for port in ports.split():
        run_cmd(["ufw", "allow", port])
    run_cmd(["ufw", "logging", "on"])
    run_cmd(["ufw", "--force", "enable"])
    run_cmd(["ufw", "status"])
    return True


def fix_history_pam(backup_dir):
    p = Path("/etc/pam.d/common-password")
    a = Path("/etc/pam.d/common-auth")
    if not p.is_file():
        print("  [!] /etc/pam.d/common-password not found.")
        return False
    backup_file(str(p), backup_dir)
    if a.is_file():
        backup_file(str(a), backup_dir)
        a_txt = re.sub(r"[ \t]+nullok(_secure)?", "", a.read_text(encoding="utf-8", errors="replace"))
        a.write_text(a_txt, encoding="utf-8")

    lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    out = []
    for line in lines:
        line = re.sub(r"[ \t]+nullok(_secure)?", "", line)
        if "pam_unix.so" in line and not line.lstrip().startswith("#"):
            if "remember=" not in line:
                line += " remember=5"
            if "minlen=" not in line:
                line += " minlen=12"
        out.append(line)
    p.write_text("\n".join(out) + "\n", encoding="utf-8")
    print("  [+] Updated PAM: removed nullok, added remember=5 and minlen=12.")
    return True


def owning_package(path_str):
    if not Path(path_str).exists():
        return None
    res = subprocess.run(["dpkg", "-S", path_str], capture_output=True, text=True)
    if res.returncode == 0 and ":" in res.stdout:
        return res.stdout.split(":", 1)[0].strip()
    return None


def inspect_file(path_str, lineno=None):
    p = Path(path_str)
    if p.is_dir():
        run_cmd(["ls", "-la", path_str])
        return
    if not p.is_file():
        print(f"  [!] Path does not exist: {path_str}")
        return
    try:
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as e:
        print(f"  [!] Could not read {path_str}: {e}")
        return
    start = max(1, (lineno - 10) if lineno else 1)
    end = min(len(lines), (lineno + 15) if lineno else 40)
    print(f"  --- {path_str} (lines {start}-{end} of {len(lines)}) ---")
    for i in range(start, end + 1):
        marker = ">>" if lineno and i == lineno else "  "
        print(f"  {marker} {i:4d}: {lines[i-1]}")


def handle_finding(idx, total, row, backup_dir):
    level = row.get("level", "")
    rule = row.get("rule", "")
    path = row.get("path", "")
    detail = row.get("detail", "")
    real_path, lineno = strip_line_number(path)

    # Try to locate a real file path either in `path` or mentioned inside `detail`
    target_path = real_path if Path(real_path).exists() else None
    if not target_path:
        for cand in extract_paths(detail):
            c_clean, c_line = strip_line_number(cand)
            if Path(c_clean).exists():
                target_path = c_clean
                lineno = lineno or c_line
                break

    print("\n" + "-" * 64)
    print(f"[{idx}/{total}] [{level}] {rule}  |  {path}")
    print(f"Detail: {detail}")

    has_auto_fix = rule in ("EMPTY_PASSWORD", "AUTOLOGIN", "FIREWALL", "HISTORY", "LOCKOUT")
    pkg = owning_package(target_path) if target_path and rule in ("CAPABILITY", "PLAYBOOK", "SUID") else None
    if pkg:
        print(f"Owning package: {pkg}")

    while True:
        opts = []
        if has_auto_fix:
            opts.append("[f] Auto-fix")
        if target_path:
            opts.append("[i] Inspect")
            if Path(target_path).is_file():
                opts.append("[e] Edit (nano)")
                opts.append("[d] Delete")
        if pkg:
            opts.append(f"[p] Purge '{pkg}'")
        opts.append("[!] Run shell cmd")
        opts.append("[s] Skip")
        opts.append("[q] Quit")

        choice = ask("Action (" + " | ".join(opts) + "): ", "s").lower()

        if choice == "f" and has_auto_fix:
            if rule == "EMPTY_PASSWORD":
                return fix_empty_password(detail, backup_dir)
            if rule == "AUTOLOGIN":
                return fix_autologin(path, backup_dir)
            if rule == "FIREWALL":
                return fix_firewall()
            if rule == "HISTORY":
                return fix_history_pam(backup_dir)
            if rule == "LOCKOUT":
                return fix_lockout_pam(backup_dir)
        elif choice == "i" and target_path:
            inspect_file(target_path, lineno)
        elif choice == "e" and target_path and Path(target_path).is_file():
            backup_file(target_path, backup_dir)
            run_cmd(["nano", target_path])
            return True
        elif choice == "d" and target_path and Path(target_path).is_file():
            if ask_yn(f"  Really DELETE '{target_path}'? (A backup is saved first)"):
                backup_file(target_path, backup_dir)
                try:
                    os.remove(target_path)
                    print(f"  [+] Deleted {target_path}")
                    return True
                except OSError as e:
                    print(f"  [!] Failed to delete: {e}")
        elif choice == "p" and pkg:
            if ask_yn(f"  Purge package '{pkg}'? (Make sure it's not required by the README!)"):
                run_cmd(["apt-get", "purge", "-y", pkg])
                return True
        elif choice == "!":
            cmd = ask("  Shell command: ", "")
            if cmd:
                subprocess.run(cmd, shell=True)
        elif choice == "s":
            return False
        elif choice == "q":
            raise KeyboardInterrupt
        else:
            print("  Invalid choice, try again.")


def main():
    if os.geteuid() != 0:
        print("Please run as root: sudo python3 cp-fix.py")
        sys.exit(1)

    parser = argparse.ArgumentParser(description="Interactive fixer for cp-audit.sh findings.")
    parser.add_argument("--audit-script", default="./cp-audit.sh", help="Path to cp-audit.sh (default: ./cp-audit.sh)")
    parser.add_argument("--from", dest="from_json", help="Load an existing cp-audit.sh JSON report instead of running a new scan")
    parser.add_argument("--readme", help="Absolute path to README to pass to cp-audit.sh")
    parser.add_argument("--no-readme", action="store_true", help="Pass --no-readme to cp-audit.sh")
    parser.add_argument("--fast", action="store_true", help="Pass --fast to cp-audit.sh")
    parser.add_argument("--show-all", action="store_true", help="Include common Mint/Ubuntu false positives")
    args = parser.parse_args()

    ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    backup_dir = f"/root/cp-fix-backup-{ts}"
    os.makedirs(backup_dir, exist_ok=True)

    json_path = args.from_json
    if not json_path:
        if not Path(args.audit_script).is_file():
            print(f"Could not find {args.audit_script}. Download cp-audit.sh into this folder or pass --audit-script /path/to/cp-audit.sh")
            sys.exit(1)
        json_path = f"cp-audit-{ts}.json"
        cmd = ["sh", args.audit_script, "--json", json_path]
        if args.readme:
            cmd += ["--readme", args.readme]
        elif args.no_readme:
            cmd.append("--no-readme")
        if args.fast:
            cmd.append("--fast")
        print(f"Running: {' '.join(cmd)}")
        print("(This runs the full cp-audit scan so we have every finding to walk through...)")
        res = subprocess.run(cmd)
        if not Path(json_path).is_file():
            print(f"cp-audit.sh did not produce {json_path} (exit code {res.returncode}).")
            sys.exit(1)

    report = json.loads(Path(json_path).read_text(encoding="utf-8"))
    findings = report.get("findings", [])
    perm_plan = report.get("permission_plan", [])
    kernel_plan = report.get("optional_runtime_plan", [])

    print("\n============================================================")
    print(f"  cp-fix.py  |  Loaded: {json_path}")
    print(f"  Backups:   {backup_dir}")
    print("============================================================")

    fixed_count = 0
    fixed_count += apply_permission_plan(perm_plan, backup_dir)
    kernel_fixed = apply_kernel_plan(kernel_plan, backup_dir)
    fixed_count += kernel_fixed
    fixed_count += inspect_external_listeners(backup_dir)

    # Filter findings to actionable HIGH / REVIEW items (skipping KERNEL if already batch-fixed)
    queue = []
    skipped_fp = 0
    for row in findings:
        lvl = row.get("level", "")
        rule = row.get("rule", "")
        if lvl not in ("HIGH", "REVIEW"):
            continue
        if rule == "KERNEL" and kernel_fixed > 0:
            continue
        if not args.show_all and is_false_positive(row):
            skipped_fp += 1
            continue
        queue.append(row)

    # Sort HIGH before REVIEW
    queue.sort(key=lambda r: (0 if r.get("level") == "HIGH" else 1, r.get("rule", ""), r.get("path", "")))

    print(f"\nFound {len(queue)} actionable findings to review (filtered {skipped_fp} common false positives).")
    if not queue:
        print("Nothing left to review!")
        return

    try:
        for idx, row in enumerate(queue, 1):
            if handle_finding(idx, len(queue), row, backup_dir):
                fixed_count += 1
    except KeyboardInterrupt:
        print("\nStopped early by user.")

    print("\n============================================================")
    print(f"  Session complete! Actions taken: {fixed_count}")
    print(f"  Backups saved in: {backup_dir}")
    print("  To see what changed, run:")
    print(f"    sudo sh {args.audit_script} --all --compare {json_path}")
    print("============================================================")


if __name__ == "__main__":
    main()
