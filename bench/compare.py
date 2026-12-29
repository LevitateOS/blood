#!/usr/bin/env python3
"""Parity verification + Rust vs Blood performance comparison for the BLOODLOSS tools."""

import argparse
import base64
import hashlib
import json
import os
import pty
import resource
import select
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
RUST_DIR = os.environ.get("RUST_DIR", os.path.join(ROOT, "target", "release"))
BLOOD_DIR = os.environ.get("BLOOD_DIR", os.path.join(ROOT, ".artifacts", "blood"))
TOOLS = ["power", "guest", "levitate-release-key", "fstab", "iso"]
RUST_BIN = {
    "power": "rec-power",
    "guest": "recguest",
    "levitate-release-key": "levitate-release-key",
    "fstab": "recfstab",
    "iso": "reciso",
    "agent": "recagent",
    "agent-launcher": "recagent-launcher",
    "agent-start": "recagent-start",
    "agent-check": "recagent-check",
    "firewall": "recfirewall",
    "init": "recinit",
    "part": "recpart",
    "boot": "recboot",
    "init-boot": "recinit-boot",
    "strap": "recstrap",
    "chroot": "recchroot",
    "setup": "recsetup",
    "ab": "recab",
    "mcp": "recmcp",
    "install-split": "install-split",
    "update": "recupdate",
    "recipe": "recipe",
    "recipe-ginux-guard": "recipe-ginux-guard",
    "logind": "reclogind",
    "login-greeter": "reclogin-greeter",
    "login-page": "reclogin-page",
    "web": "recweb",
}
AGENT_BINS = ["agent", "agent-launcher", "agent-start", "agent-check"]
BOOT_BINS = ["boot", "init-boot"]
STRAP_BINS = ["strap", "chroot", "setup"]
RECIPE_BINS = ["recipe", "recipe-ginux-guard"]
LOGIN_BINS = ["logind", "login-greeter", "login-page"]
ALL_TOOLS = [*TOOLS, "agent", "firewall", "init", "part", "boot", "strap", "ab", "mcp", "install-split", "update", "recipe", "login", "web"]

EFI_BOOT = "/usr/lib/systemd/boot/efi/systemd-bootx64.efi"
EFI_STUB = "/usr/lib/systemd/boot/efi/linuxx64.efi.stub"


def get_peak_rss_kib(cmd):
    """Run cmd once and return (returncode, elapsed_ms, peak_rss_kib)."""
    if shutil.which("/usr/bin/time"):
        t0 = time.perf_counter_ns()
        p = subprocess.run(
            ["/usr/bin/time", "-f", "%M", *cmd],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        dt_ms = (time.perf_counter_ns() - t0) / 1e6
        lines = [l.strip() for l in p.stderr.splitlines() if l.strip()]
        rss = int(lines[-1]) if lines and lines[-1].isdigit() else 0
        return p.returncode, dt_ms, rss
    rss_wrap = os.environ.get("RSS_WRAP", "/tmp/blood-rss-wrap")
    if os.path.isfile(rss_wrap) and os.access(rss_wrap, os.X_OK):
        t0 = time.perf_counter_ns()
        p = subprocess.run(
            [rss_wrap, *cmd],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        dt_ms = (time.perf_counter_ns() - t0) / 1e6
        lines = [l.strip() for l in p.stderr.splitlines() if l.strip()]
        rss = int(lines[-1]) if lines and lines[-1].isdigit() else 0
        return p.returncode, dt_ms, rss
    t0 = time.perf_counter_ns()
    pid = os.fork()
    if pid == 0:
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, 1)
        os.dup2(devnull, 2)
        os.close(devnull)
        os.execvp(cmd[0], cmd)
    _, status, ru = os.wait4(pid, 0)
    dt_ms = (time.perf_counter_ns() - t0) / 1e6
    rc = os.waitstatus_to_exitcode(status)
    return rc, dt_ms, ru.ru_maxrss


def run_pty(cmd, pairs, timeout=45.0):
    """Drive a /dev/tty interactive process cleanly and return (rc, output_str)."""
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(cmd[0], cmd)
    out = bytearray()
    idx = 0
    exited = False
    status = 0
    deadline = time.time() + timeout
    while time.time() < deadline:
        r, _, _ = select.select([fd], [], [], 0.05)
        if r:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            out.extend(chunk)
            text = out.decode("utf-8", errors="replace")
            if idx < len(pairs) and pairs[idx][0] in text:
                time.sleep(0.03)
                os.write(fd, (pairs[idx][1] + "\n").encode())
                idx += 1
        wpid, st = os.waitpid(pid, os.WNOHANG)
        if wpid == pid:
            exited = True
            status = st
            try:
                while True:
                    c = os.read(fd, 4096)
                    if not c:
                        break
                    out.extend(c)
            except OSError:
                pass
            break
    if not exited:
        # Drain/reap cleanly if child already finished after EIO.
        deadline2 = time.time() + 2.0
        while time.time() < deadline2:
            wpid, st = os.waitpid(pid, os.WNOHANG)
            if wpid == pid:
                exited = True
                status = st
                break
            time.sleep(0.02)
        if not exited:
            os.kill(pid, 9)
            _, status = os.waitpid(pid, 0)
    os.close(fd)
    return os.waitstatus_to_exitcode(status), out.decode("utf-8", errors="replace")


def recv_line(conn):
    buf = bytearray()
    while True:
        b = conn.recv(1)
        if not b:
            return bytes(buf)
        buf.extend(b)
        if b == b"\n":
            return bytes(buf)


def pct(samples, p):
    s = sorted(samples)
    if not s:
        return 0.0
    k = (len(s) - 1) * (p / 100.0)
    f = int(k)
    c = min(f + 1, len(s) - 1)
    return s[f] + (s[c] - s[f]) * (k - f)


def time_cmd_runs(cmd, warmup=5, runs=100):
    for _ in range(warmup):
        subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    times = []
    for _ in range(runs):
        t0 = time.perf_counter_ns()
        subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        times.append((time.perf_counter_ns() - t0) / 1e6)
    return statistics.median(times), pct(times, 95)


REAL_KERNEL = os.environ.get(
    "REAL_KERNEL",
    os.path.join(ROOT, ".artifacts/kernel/acorn/current-bundle/staging/boot/vmlinuz"),
)


def make_synthetic_kernel(path, _size_bytes=0):
    shutil.copy2(REAL_KERNEL, path)


def run_agent_parity(work, record, eq_cli):
    ra_r, ra_b = os.path.join(RUST_DIR, "recagent"), os.path.join(BLOOD_DIR, "agent")
    rl_r, rl_b = os.path.join(RUST_DIR, "recagent-launcher"), os.path.join(BLOOD_DIR, "agent-launcher")
    rs_r, rs_b = os.path.join(RUST_DIR, "recagent-start"), os.path.join(BLOOD_DIR, "agent-start")
    rc_r, rc_b = os.path.join(RUST_DIR, "recagent-check"), os.path.join(BLOOD_DIR, "agent-check")

    import re as _re_ag
    def norm_agent(s):
        return _re_ag.sub(r'(?<![/\w])recagent(?!(?:\.conf|\.socket|\.service|-watch|-events|-stop|-rules))', 'agent', s)

    def norm_agent_bytes(b):
        return norm_agent(b.decode("utf-8", errors="replace")).encode("utf-8")

    # --version on all 4 binaries
    for name, r_bin, b_bin in [
        ("agent", ra_r, ra_b),
        ("agent-launcher", rl_r, rl_b),
        ("agent-start", rs_r, rs_b),
        ("agent-check", rc_r, rc_b),
    ]:
        eq_cli(f"{name} --version", [r_bin, "--version"], [b_bin, "--version"], norm_rust=norm_agent)

    # --help on agent
    eq_cli("agent --help", [ra_r, "--help"], [ra_b, "--help"], norm_rust=norm_agent)
    eq_cli("agent run --help", [ra_r, "run", "--help"], [ra_b, "run", "--help"], norm_rust=norm_agent)
    eq_cli("agent rules --help", [ra_r, "rules", "--help"], [ra_b, "rules", "--help"], norm_rust=norm_agent)
    eq_cli("agent bogus cmd", [ra_r, "boguscmd"], [ra_b, "boguscmd"], norm_rust=norm_agent)

    # agent-check
    for args in [["auth"], ["session"], ["opened"], ["closed"], [], ["bogus"]]:
        label = " ".join(args) if args else "(no arg)"
        r = subprocess.run([rc_r, *args], capture_output=True)
        b = subprocess.run([rc_b, *args], capture_output=True)
        record(r.returncode == b.returncode, f"agent-check {label}", f"rust={r.returncode} blood={b.returncode}")

    # agent-start
    eq_cli("agent-start --find sh", [rs_r, "--find", "sh"], [rs_b, "--find", "sh"], norm_rust=norm_agent)
    eq_cli("agent-start --find missing", [rs_r, "--find", "definitely-no-such-program-xyz"], [rs_b, "--find", "definitely-no-such-program-xyz"], norm_rust=norm_agent)
    eq_cli("agent-start invalid args", [rs_r, "a", "b"], [rs_b, "a", "b"], norm_rust=norm_agent)

    for label, env_extra, expect in [
        ("exited 42", {"EXIT_CODE": "exited", "EXIT_STATUS": "42"}, "42"),
        ("killed TERM", {"EXIT_CODE": "killed", "EXIT_STATUS": "TERM"}, "143"),
        ("dumped SEGV", {"EXIT_CODE": "dumped", "EXIT_STATUS": "SEGV"}, "139"),
    ]:
        fr, fb = f"{work}/end-r-{expect}", f"{work}/end-b-{expect}"
        env = {**os.environ, **env_extra}
        rr = subprocess.run([rs_r, "--ended", fr], env=env, capture_output=True)
        rb = subprocess.run([rs_b, "--ended", fb], env=env, capture_output=True)
        ok = (
            rr.returncode == rb.returncode == 0
            and os.path.exists(fr) and os.path.exists(fb)
            and open(fr).read() == expect
            and open(fb).read() == expect
        )
        record(ok, f"agent-start --ended ({label})", f"rust={rr.returncode} blood={rb.returncode}")

    # agent list
    eq_cli("agent list", [ra_r, "list"], [ra_b, "list"], norm_rust=norm_agent)
    eq_cli("agent list --json", [ra_r, "list", "--json"], [ra_b, "list", "--json"], norm_rust=norm_agent)
    eq_cli("agent list --all --json", [ra_r, "list", "--all", "--json"], [ra_b, "list", "--all", "--json"], norm_rust=norm_agent)

    # agent notice (isolated temp HOME)
    home_r, home_b = f"{work}/home-r", f"{work}/home-b"
    os.makedirs(home_r, exist_ok=True)
    os.makedirs(home_b, exist_ok=True)
    for label, args in [("notice", ["notice"]), ("notice --starts", ["notice", "--starts"])]:
        rr = subprocess.run([ra_r, *args], env={**os.environ, "HOME": home_r}, capture_output=True)
        rb = subprocess.run([ra_b, *args], env={**os.environ, "HOME": home_b}, capture_output=True)
        record(
            rr.returncode == rb.returncode and norm_agent_bytes(rr.stdout) == rb.stdout and norm_agent_bytes(rr.stderr) == rb.stderr,
            f"agent {label}",
            f"\n    rust  rc={rr.returncode} out={rr.stdout!r} err={rr.stderr!r}\n    blood rc={rb.returncode} out={rb.stdout!r} err={rb.stderr!r}",
        )

    # agent rules (non-root validation & absent watcher socket)
    for label, args in [
        ("rules list", ["rules", "list"]),
        ("rules list --json", ["rules", "list", "--json"]),
        ("rules add non-root", ["rules", "add", "test", "--event", "service_failed", "--agent", "claude"]),
        ("rules add non-root --json", ["rules", "add", "test", "--event", "service_failed", "--agent", "claude", "--json"]),
    ]:
        rr = subprocess.run([ra_r, *args], capture_output=True, text=True)
        rb = subprocess.run([ra_b, *args], capture_output=True, text=True)
        if "--json" in args:
            try:
                jr, jb = json.loads(rr.stdout), json.loads(rb.stdout)
                ok = rr.returncode == rb.returncode and jr.get("ok") == jb.get("ok") and ("text" in jr) == ("text" in jb)
            except Exception:
                ok = False
        else:
            ok = rr.returncode == rb.returncode and bool(rr.stderr) == bool(rb.stderr)
        record(ok, f"agent {label}", f"rust=({rr.returncode},{rr.stdout!r},{rr.stderr!r}) blood=({rb.returncode},{rb.stdout!r},{rb.stderr!r})")

    # agent stop/resume non-root errors
    eq_cli("agent stop --user root", [ra_r, "stop", "--user", "root"], [ra_b, "stop", "--user", "root"], norm_rust=norm_agent)
    eq_cli("agent resume", [ra_r, "resume"], [ra_b, "resume"], norm_rust=norm_agent)

    # agent run / open
    eq_cli("agent run (no arg)", [ra_r, "run"], [ra_b, "run"], norm_rust=norm_agent)
    rr_sock = subprocess.run([ra_r, "run", "true"], capture_output=True, text=True)
    rb_sock = subprocess.run([ra_b, "run", "true"], capture_output=True, text=True)
    record(
        rr_sock.returncode == rb_sock.returncode == 125 and bool(rr_sock.stderr) and bool(rb_sock.stderr),
        "agent run (no launcher socket)",
        f"rust=({rr_sock.returncode},{rr_sock.stderr!r}) blood=({rb_sock.returncode},{rb_sock.stderr!r})",
    )
    eq_cli("agent open (non-interactive fallback)", [ra_r, "open", "/bin/true"], [ra_b, "open", "/bin/true"], norm_rust=norm_agent)

    # agent-launcher
    eq_cli("agent-launcher invalid args", [rl_r, "a", "b"], [rl_b, "a", "b"], norm_rust=norm_agent)
    eq_cli("agent-launcher --yes non-root", [rl_r, "--yes", "0" * 32], [rl_b, "--yes", "0" * 32], norm_rust=norm_agent)


def run_agent_benchmarks(work, results, stripped_dir):
    print("\n=== AGENT BINARY SIZES ===")
    for name in AGENT_BINS:
        r_bin = os.path.join(RUST_DIR, RUST_BIN[name])
        b_bin = os.path.join(BLOOD_DIR, name)
        b_strip = os.path.join(stripped_dir, name)
        shutil.copy2(b_bin, b_strip)
        subprocess.run(["strip", b_strip], check=True)
        r_sz = os.path.getsize(r_bin)
        b_sz = os.path.getsize(b_bin)
        bs_sz = os.path.getsize(b_strip)
        results["binaries"][name] = {"rust_bytes": r_sz, "blood_raw_bytes": b_sz, "blood_stripped_bytes": bs_sz}
        print(f"  {name:22s} rust={r_sz/1024:7.1f} KiB | blood_raw={b_sz/1024:7.1f} KiB | blood_stripped={bs_sz/1024:7.1f} KiB")

    print("\n=== AGENT COLD STARTUP (--version, 100 runs) & PEAK RSS ===")
    for name in AGENT_BINS:
        r_bin = os.path.join(RUST_DIR, RUST_BIN[name])
        b_bin = os.path.join(BLOOD_DIR, name)
        rm, rp95 = time_cmd_runs([r_bin, "--version"], warmup=5, runs=100)
        bm, bp95 = time_cmd_runs([b_bin, "--version"], warmup=5, runs=100)
        _, _, r_rss = get_peak_rss_kib([r_bin, "--version"])
        _, _, b_rss = get_peak_rss_kib([b_bin, "--version"])
        results["startup"][name] = {
            "rust_median_ms": round(rm, 3), "rust_p95_ms": round(rp95, 3), "rust_rss_kib": r_rss,
            "blood_median_ms": round(bm, 3), "blood_p95_ms": round(bp95, 3), "blood_rss_kib": b_rss,
        }
        print(f"  {name:22s} rust={rm:.3f}ms (p95 {rp95:.3f}ms, {r_rss} KiB) | blood={bm:.3f}ms (p95 {bp95:.3f}ms, {b_rss} KiB)")

    print("\n=== AGENT WORKLOAD BENCHMARKS ===")
    for label, bin_name, args, runs in [
        ("agent_check_auth", "agent-check", ["auth"], 100),
        ("agent_check_session", "agent-check", ["session"], 100),
        ("agent_start_find_sh", "agent-start", ["--find", "sh"], 100),
        ("agent_start_find_missing", "agent-start", ["--find", "definitely-no-such-program-xyz"], 100),
        ("agent_list_json", "agent", ["list", "--json"], 50),
    ]:
        r_bin = os.path.join(RUST_DIR, RUST_BIN[bin_name])
        b_bin = os.path.join(BLOOD_DIR, bin_name)
        rm, rp95 = time_cmd_runs([r_bin, *args], warmup=5, runs=runs)
        bm, bp95 = time_cmd_runs([b_bin, *args], warmup=5, runs=runs)
        _, _, r_rss = get_peak_rss_kib([r_bin, *args])
        _, _, b_rss = get_peak_rss_kib([b_bin, *args])
        results["workloads"][label] = {
            "rust_median_ms": round(rm, 3), "rust_p95_ms": round(rp95, 3), "rust_rss_kib": r_rss,
            "blood_median_ms": round(bm, 3), "blood_p95_ms": round(bp95, 3), "blood_rss_kib": b_rss,
        }
        print(f"  {label:30s} ({runs:3d}x): rust={rm:.3f}ms ({r_rss} KiB) | blood={bm:.3f}ms ({b_rss} KiB)")


def make_firewall_env(base_dir, config_text, prefix="RECFIREWALL", filename="recfirewall.toml"):
    os.makedirs(base_dir, exist_ok=True)
    cfg = os.path.join(base_dir, filename)
    sdir = os.path.join(base_dir, "state")
    rdir = os.path.join(base_dir, "run")
    fetc = os.path.join(base_dir, "firewalld")
    os.makedirs(sdir, exist_ok=True)
    os.makedirs(rdir, exist_ok=True)
    if config_text is not None:
        with open(cfg, "w") as f:
            f.write(config_text)
    env = {
        **os.environ,
        f"{prefix}_CONFIG": cfg,
        f"{prefix}_STATE_DIR": sdir,
        f"{prefix}_RUN_DIR": rdir,
        f"{prefix}_FIREWALLD_ETC": fetc,
    }
    return env, cfg


def run_firewall_parity(work, record, eq_cli):
    rf_r = os.path.join(RUST_DIR, "recfirewall")
    rf_b = os.path.join(BLOOD_DIR, "firewall")

    def norm_fw(s):
        return s.replace("recfirewall.toml", "__RF_TOML__").replace("recfirewall", "firewall").replace("__RF_TOML__", "recfirewall.toml")

    def eq_env(name, args, env_r, env_b, as_json=False):
        r = subprocess.run([rf_r, *args], env=env_r, capture_output=True, text=True)
        b = subprocess.run([rf_b, *args], env=env_b, capture_output=True, text=True)
        dir_r = os.path.dirname(env_r["RECFIREWALL_CONFIG"])
        dir_b = os.path.dirname(env_b["RECFIREWALL_CONFIG"])
        norm_r = lambda s: norm_fw(s.replace(dir_r, "<TMP>"))
        norm_b = lambda s: s.replace(dir_b, "<TMP>")
        if as_json:
            try:
                jr = json.loads(norm_r(r.stdout)) if r.stdout.strip() else None
                jb = json.loads(norm_b(b.stdout)) if b.stdout.strip() else None
                ok = r.returncode == b.returncode and jr == jb and norm_r(r.stderr) == norm_b(b.stderr)
            except Exception as ex:
                ok = False
                detail = f"\n    json err: {ex}\n    rust  rc={r.returncode} out={r.stdout!r} err={r.stderr!r}\n    blood rc={b.returncode} out={b.stdout!r} err={b.stderr!r}"
                record(ok, name, detail)
                return
            detail = "" if ok else f"\n    rust  rc={r.returncode} json={json.dumps(jr, sort_keys=True)} err={r.stderr!r}\n    blood rc={b.returncode} json={json.dumps(jb, sort_keys=True)} err={b.stderr!r}"
            record(ok, name, detail)
        else:
            ok = r.returncode == b.returncode and norm_r(r.stdout) == norm_b(b.stdout) and norm_r(r.stderr) == norm_b(b.stderr)
            detail = "" if ok else f"\n    rust  rc={r.returncode} out={r.stdout!r} err={r.stderr!r}\n    blood rc={b.returncode} out={b.stdout!r} err={b.stderr!r}"
            record(ok, name, detail)

    # Help & version
    for label, args in [
        ("firewall --version", ["--version"]),
        ("firewall --help", ["--help"]),
        ("firewall state --help", ["state", "--help"]),
        ("firewall change --help", ["change", "--help"]),
        ("firewall check --help", ["check", "--help"]),
        ("firewall load --help", ["load", "--help"]),
    ]:
        eq_cli(label, [rf_r, *args], [rf_b, *args], norm_rust=norm_fw)

    shipped = (
        "# What may reach this computer. Everything not listed here is refused.\n"
        "# After an edit by hand: sudo recfirewall load\n\n"
        "[[open]]\n"
        'port = "22/tcp"\n'
        'from = "anywhere"\n'
        'why = "Sign in over SSH"\n\n'
        "[[open]]\n"
        'port = "5353/udp"\n'
        'from = "multicast"\n'
        'why = "Find printers and other devices (mDNS)"\n'
    )
    rich = (
        "# Header comment\n"
        "[[open]]\n"
        'port = "22/tcp"\n'
        'from = "anywhere"\n'
        'why = "SSH"\n\n'
        "[[open]]\n"
        'port = "8096/tcp"\n'
        'from = "private"\n'
        'why = "Jellyfin"\n'
        'by = "agent"\n'
        'since = "2026-12-01"\n\n'
        "[[open]]\n"
        'port = "5353/udp"\n'
        'from = "multicast"\n'
        'why = "mDNS"\n\n'
        "[[open]]\n"
        'port = "6000-6010/tcp"\n'
        'from = ["192.168.1.20", "10.8.0.0/24"]\n'
        'why = "Range test"\n'
    )

    env_ship_r, _ = make_firewall_env(f"{work}/fw-ship-r", shipped, "RECFIREWALL", "recfirewall.toml")
    env_ship_b, _ = make_firewall_env(f"{work}/fw-ship-b", shipped, "RECFIREWALL", "recfirewall.toml")
    env_empty_r, _ = make_firewall_env(f"{work}/fw-empty-r", "", "RECFIREWALL", "recfirewall.toml")
    env_empty_b, _ = make_firewall_env(f"{work}/fw-empty-b", "", "RECFIREWALL", "recfirewall.toml")
    env_miss_r, _ = make_firewall_env(f"{work}/fw-miss-r", None, "RECFIREWALL", "recfirewall.toml")
    env_miss_b, _ = make_firewall_env(f"{work}/fw-miss-b", None, "RECFIREWALL", "recfirewall.toml")
    env_rich_r, _ = make_firewall_env(f"{work}/fw-rich-r", rich, "RECFIREWALL", "recfirewall.toml")
    env_rich_b, _ = make_firewall_env(f"{work}/fw-rich-b", rich, "RECFIREWALL", "recfirewall.toml")

    # Unknown flag / subcommand
    for label, args, is_j in [
        ("firewall unknown flag", ["--bogus"], False),
        ("firewall unknown flag --json", ["--bogus", "--json"], True),
        ("firewall unknown cmd", ["boguscmd"], False),
        ("firewall unknown cmd --json", ["boguscmd", "--json"], True),
    ]:
        eq_env(label, args, env_ship_r, env_ship_b, as_json=is_j)

    # state & state --json across configs
    for label, er, eb in [
        ("shipped", env_ship_r, env_ship_b),
        ("empty", env_empty_r, env_empty_b),
        ("missing", env_miss_r, env_miss_b),
        ("rich", env_rich_r, env_rich_b),
    ]:
        eq_env(f"firewall state ({label})", ["state"], er, eb, as_json=False)
        eq_env(f"firewall state --json ({label})", ["state", "--json"], er, eb, as_json=True)

    # Invalid configs
    bad_configs = [
        ("syntax", "[[open]\nport = \"22/tcp\"\n"),
        ("bad_port", '[[open]]\nport = "99999/tcp"\nfrom = "anywhere"\nwhy = "bad"\n'),
        ("bad_cidr", '[[open]]\nport = "80/tcp"\nfrom = ["999.1.1.1"]\nwhy = "bad"\n'),
        ("multicast_tcp", '[[open]]\nport = "80/tcp"\nfrom = "multicast"\nwhy = "bad"\n'),
        ("unknown_field", '[[open]]\nport = "80/tcp"\nfrom = "anywhere"\nwhy = "ok"\nextra = "no"\n'),
    ]
    for tag, bad_txt in bad_configs:
        er, _ = make_firewall_env(f"{work}/fw-bad-{tag}-r", bad_txt, "RECFIREWALL", "recfirewall.toml")
        eb, _ = make_firewall_env(f"{work}/fw-bad-{tag}-b", bad_txt, "RECFIREWALL", "recfirewall.toml")
        eq_env(f"firewall state --json (bad: {tag})", ["state", "--json"], er, eb, as_json=True)

    inline_arr = 'open = [\n  { port = "8080/tcp", from = "private", why = "Web" },\n]\n'
    empty_arr = 'open = []\n'
    env_inline_r, _ = make_firewall_env(f"{work}/fw-inline-r", inline_arr, "RECFIREWALL", "recfirewall.toml")
    env_inline_b, _ = make_firewall_env(f"{work}/fw-inline-b", inline_arr, "RECFIREWALL", "recfirewall.toml")
    env_earr_r, _ = make_firewall_env(f"{work}/fw-earr-r", empty_arr, "RECFIREWALL", "recfirewall.toml")
    env_earr_b, _ = make_firewall_env(f"{work}/fw-earr-b", empty_arr, "RECFIREWALL", "recfirewall.toml")

    # change --preview & --preview --json
    change_cases = [
        ("open 8096 private", ["change", "open", "8096/tcp", "--from", "private", "--why", "Jellyfin", "--preview"], env_ship_r, env_ship_b),
        ("open 22 anywhere (unchanged)", ["change", "open", "22/tcp", "--from", "anywhere", "--why", "SSH", "--preview"], env_ship_r, env_ship_b),
        ("open range cidr list", ["change", "open", "6000-6010/tcp", "--from", "192.168.1.20,10.8.0.0/24", "--why", "range", "--by", "agent", "--preview"], env_ship_r, env_ship_b),
        ("close 22 (SSH warning)", ["change", "close", "22/tcp", "--preview"], env_ship_r, env_ship_b),
        ("close 6005 (part_of_opening)", ["change", "close", "6005/tcp", "--preview"], env_rich_r, env_rich_b),
        ("close 9999 (unchanged)", ["change", "close", "9999/tcp", "--preview"], env_ship_r, env_ship_b),
        ("close inline array 8080", ["change", "close", "8080/tcp", "--preview"], env_inline_r, env_inline_b),
        ("open empty array 8096", ["change", "open", "8096/tcp", "--from", "private", "--why", "Jellyfin", "--preview"], env_earr_r, env_earr_b),
        ("change (no action)", ["change"], env_ship_r, env_ship_b),
        ("change bogus", ["change", "bogus"], env_ship_r, env_ship_b),
        ("change open (no port)", ["change", "open"], env_ship_r, env_ship_b),
        ("change open (no from)", ["change", "open", "80/tcp"], env_ship_r, env_ship_b),
        ("change open (no why)", ["change", "open", "80/tcp", "--from", "private"], env_ship_r, env_ship_b),
        ("change open (multicast tcp)", ["change", "open", "80/tcp", "--from", "multicast", "--why", "x"], env_ship_r, env_ship_b),
        ("change close (with from)", ["change", "close", "22/tcp", "--from", "private"], env_ship_r, env_ship_b),
        ("change open real (needs_root)", ["change", "open", "8096/tcp", "--from", "private", "--why", "Jellyfin"], env_ship_r, env_ship_b),
    ]
    for label, args, er, eb in change_cases:
        eq_env(f"firewall {label}", args, er, eb, as_json=False)
        eq_env(f"firewall {label} --json", [*args, "--json"], er, eb, as_json=True)

    # check & check --json
    for label, args in [
        ("check 22/tcp", ["check", "22/tcp"]),
        ("check 22/tcp from lan", ["check", "22/tcp", "--from", "192.168.1.20"]),
        ("check 22/tcp from loopback", ["check", "22/tcp", "--from", "127.0.0.1"]),
        ("check 1/tcp", ["check", "1/tcp"]),
        ("check 6000-6010/tcp", ["check", "6000-6010/tcp"]),
        ("check bad ip", ["check", "22/tcp", "--from", "not-an-ip"]),
    ]:
        eq_env(f"firewall {label}", args, env_ship_r, env_ship_b, as_json=False)
        eq_env(f"firewall {label} --json", [*args, "--json"], env_ship_r, env_ship_b, as_json=True)

    # load / hold non-root
    eq_env("firewall load", ["load"], env_ship_r, env_ship_b, as_json=False)
    eq_env("firewall load --json", ["load", "--json"], env_ship_r, env_ship_b, as_json=True)
    eq_env("firewall hold", ["hold"], env_ship_r, env_ship_b, as_json=False)


def run_firewall_benchmarks(work, results, stripped_dir):
    r_bin = os.path.join(RUST_DIR, "recfirewall")
    b_bin = os.path.join(BLOOD_DIR, "firewall")
    b_strip = os.path.join(stripped_dir, "firewall")
    shutil.copy2(b_bin, b_strip)
    subprocess.run(["strip", b_strip], check=True)
    r_sz = os.path.getsize(r_bin)
    b_sz = os.path.getsize(b_bin)
    bs_sz = os.path.getsize(b_strip)
    results["binaries"]["firewall"] = {"rust_bytes": r_sz, "blood_raw_bytes": b_sz, "blood_stripped_bytes": bs_sz}
    print("\n=== FIREWALL BINARY SIZES ===")
    print(f"  {'firewall':22s} rust={r_sz/1024:7.1f} KiB | blood_raw={b_sz/1024:7.1f} KiB | blood_stripped={bs_sz/1024:7.1f} KiB")

    print("\n=== FIREWALL COLD STARTUP (--version, 100 runs) & PEAK RSS ===")
    rm, rp95 = time_cmd_runs([r_bin, "--version"], warmup=5, runs=100)
    bm, bp95 = time_cmd_runs([b_bin, "--version"], warmup=5, runs=100)
    _, _, r_rss = get_peak_rss_kib([r_bin, "--version"])
    _, _, b_rss = get_peak_rss_kib([b_bin, "--version"])
    results["startup"]["firewall"] = {
        "rust_median_ms": round(rm, 3), "rust_p95_ms": round(rp95, 3), "rust_rss_kib": r_rss,
        "blood_median_ms": round(bm, 3), "blood_p95_ms": round(bp95, 3), "blood_rss_kib": b_rss,
    }
    print(f"  {'firewall':22s} rust={rm:.3f}ms (p95 {rp95:.3f}ms, {r_rss} KiB) | blood={bm:.3f}ms (p95 {bp95:.3f}ms, {b_rss} KiB)")

    def time_env(cmd, env, warmup=5, runs=50):
        for _ in range(warmup):
            subprocess.run(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        times = []
        for _ in range(runs):
            t0 = time.perf_counter_ns()
            subprocess.run(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            times.append((time.perf_counter_ns() - t0) / 1e6)
        return statistics.median(times), pct(times, 95)

    shipped = (
        "[[open]]\n"
        'port = "22/tcp"\n'
        'from = "anywhere"\n'
        'why = "Sign in over SSH"\n\n'
        "[[open]]\n"
        'port = "5353/udp"\n'
        'from = "multicast"\n'
        'why = "Find printers and other devices (mDNS)"\n'
    )
    hundred = "".join(
        f'[[open]]\nport = "{20000 + i}/tcp"\nfrom = "private"\nwhy = "Service {i}"\n\n'
        for i in range(100)
    )
    env_ship_r, _ = make_firewall_env(f"{work}/fw-bench-ship-r", shipped, "RECFIREWALL", "recfirewall.toml")
    env_ship_b, _ = make_firewall_env(f"{work}/fw-bench-ship-b", shipped, "RECFIREWALL", "recfirewall.toml")
    env_100_r, _ = make_firewall_env(f"{work}/fw-bench-100-r", hundred, "RECFIREWALL", "recfirewall.toml")
    env_100_b, _ = make_firewall_env(f"{work}/fw-bench-100-b", hundred, "RECFIREWALL", "recfirewall.toml")

    print("\n=== FIREWALL WORKLOAD BENCHMARKS ===")
    for label, args, er, eb, runs in [
        ("firewall_state_shipped", ["state", "--json"], env_ship_r, env_ship_b, 50),
        ("firewall_change_preview_100", ["change", "open", "8096/tcp", "--from", "private", "--why", "Jellyfin", "--preview", "--json"], env_100_r, env_100_b, 50),
        ("firewall_check_8096", ["check", "8096/tcp", "--from", "192.168.1.20", "--json"], env_ship_r, env_ship_b, 50),
    ]:
        rm, rp95 = time_env([r_bin, *args], er, warmup=5, runs=runs)
        bm, bp95 = time_env([b_bin, *args], eb, warmup=5, runs=runs)
        results["workloads"][label] = {
            "rust_median_ms": round(rm, 3), "rust_p95_ms": round(rp95, 3),
            "blood_median_ms": round(bm, 3), "blood_p95_ms": round(bp95, 3),
        }
        print(f"  {label:32s} ({runs:3d}x): rust={rm:.3f}ms (p95 {rp95:.3f}ms) | blood={bm:.3f}ms (p95 {bp95:.3f}ms)")


def run_init_parity(work, record, eq_cli):
    import gzip, struct
    ri_r, ri_b = os.path.join(RUST_DIR, "recinit"), os.path.join(BLOOD_DIR, "init")
    norm = lambda s: s.replace("recinit", "init")
    for label, args in [
        ("init --version", ["--version"]),
        ("init --help", ["--help"]),
        ("init build-tiny --help", ["build-tiny", "--help"]),
        ("init build-install --help", ["build-install", "--help"]),
        ("init bogus", ["bogus"]),
    ]:
        r = subprocess.run([ri_r, *args], capture_output=True, text=True)
        b = subprocess.run([ri_b, *args], capture_output=True, text=True)
        if args == ["bogus"]:
            ok = r.returncode == b.returncode and bool(b.stderr)
        else:
            ok = r.returncode == b.returncode and norm(r.stdout) == b.stdout and norm(r.stderr) == b.stderr
        record(ok, label, "" if ok else f"\n    rust  rc={r.returncode} out={r.stdout!r} err={r.stderr!r}\n    blood rc={b.returncode} out={b.stdout!r} err={b.stderr!r}")

    # Real static busybox + minimal modules tree for rootless build-tiny parity
    bb = os.path.join(ROOT, ".artifacts", "tools", "busybox-static")
    if not os.path.exists(bb):
        bb = os.path.join(work, "busybox-stub")
        with open(bb, "wb") as f:
            f.write(b"\x7fELF" + b"\x00" * 60)
        os.chmod(bb, 0o755)
    mods = os.path.join(work, "mods", "6.12.0")
    os.makedirs(mods, exist_ok=True)
    for meta in ["modules.order", "modules.builtin.modinfo", "modules.dep"]:
        open(os.path.join(mods, meta), "w").close()
    builtin_mods = [
        "virtio", "virtio_ring", "virtio_pci", "scsi_mod", "cdrom", "sr_mod",
        "sd_mod", "virtio_scsi", "isofs", "libata", "libahci", "ahci",
        "virtio_blk", "loop", "overlay",
    ]
    with open(os.path.join(mods, "modules.builtin"), "w") as f:
        for m in builtin_mods:
            f.write(f"kernel/drivers/{m}.ko\n")

    def cpio_names(img_path):
        head = open(img_path, "rb").read(4)
        if head == b"\x28\xb5\x2f\xfd":
            raw = subprocess.check_output(["zstd", "-dc", img_path])
        else:
            raw = gzip.open(img_path, "rb").read()
        pos = 0
        names = []
        while pos + 110 <= len(raw) and raw[pos:pos + 6] == b"070701":
            namesize = int(raw[pos + 94:pos + 102], 16)
            filesize = int(raw[pos + 54:pos + 62], 16)
            name = raw[pos + 110:pos + 110 + namesize].rstrip(b"\x00").decode("utf-8", errors="replace")
            if name == "TRAILER!!!":
                break
            names.append(name)
            pos += 110 + namesize
            pos = (pos + 3) & ~3
            pos += filesize
            pos = (pos + 3) & ~3
        return sorted(names)

    out_r = os.path.join(work, "tiny-r.img")
    out_b = os.path.join(work, "tiny-b.img")
    args_r = ["build-tiny", "-q", "--modules-dir", mods, "--busybox", bb, "--iso-label", "TESTISO", "-o", out_r]
    args_b = ["build-tiny", "-q", "--modules-dir", mods, "--busybox", bb, "--iso-label", "TESTISO", "-o", out_b]
    rr = subprocess.run([ri_r, *args_r], capture_output=True, text=True)
    rb = subprocess.run([ri_b, *args_b], capture_output=True, text=True)
    if rr.returncode == 0 and rb.returncode == 0:
        nr, nb = cpio_names(out_r), cpio_names(out_b)
        record(nr == nb, f"init build-tiny CPIO entry parity ({len(nb)} entries)",
               "" if nr == nb else f"\n    only_rust={sorted(set(nr)-set(nb))}\n    only_blood={sorted(set(nb)-set(nr))}")
    else:
        record(False, "init build-tiny execution", f"rust=({rr.returncode},{rr.stderr!r}) blood=({rb.returncode},{rb.stderr!r})")


def run_part_parity(work, record, eq_cli):
    rp_r, rp_b = os.path.join(RUST_DIR, "recpart"), os.path.join(BLOOD_DIR, "part")
    norm = lambda s: s.replace("recpart", "part")
    for label, args in [
        ("part --version", ["--version"]),
        ("part --help", ["--help"]),
        ("part list-disks --json", ["list-disks", "--json"]),
        ("part inspect missing --json", ["inspect", "--disk", "/dev/definitely-no-such-disk-xyz", "--json"]),
        ("part plan missing --json", ["plan", "--disk", "/dev/definitely-no-such-disk-xyz", "--mode", "ab", "--json"]),
        ("part apply missing --json", ["apply", "--disk", "/dev/definitely-no-such-disk-xyz", "--mode", "ab", "--json"]),
        ("part bogus", ["bogus"]),
    ]:
        r = subprocess.run([rp_r, *args], capture_output=True, text=True)
        b = subprocess.run([rp_b, *args], capture_output=True, text=True)
        if "--json" in args:
            try:
                sr = norm(r.stdout if r.returncode == 0 else r.stderr)
                sb = b.stdout if b.returncode == 0 else b.stderr
                jr, jb = json.loads(sr), json.loads(sb)
                if r.returncode != 0:
                    ok = r.returncode == b.returncode and jr.get("code") == jb.get("code") and jr.get("schema_version") == jb.get("schema_version")
                else:
                    ok = r.returncode == b.returncode and jr == jb
            except Exception as ex:
                ok = False
                record(ok, label, f"\n    json err={ex}\n    rust=({r.returncode},{r.stdout!r},{r.stderr!r})\n    blood=({b.returncode},{b.stdout!r},{b.stderr!r})")
                continue
            record(ok, label, "" if ok else f"\n    rust  rc={r.returncode} json={jr}\n    blood rc={b.returncode} json={jb}")
        elif args == ["bogus"]:
            record(r.returncode == b.returncode and bool(b.stderr), label, f"rust={r.returncode} blood={b.returncode}")
        else:
            ok = r.returncode == b.returncode and norm(r.stdout) == b.stdout and norm(r.stderr) == b.stderr
            record(ok, label, "" if ok else f"\n    rust  rc={r.returncode} out={r.stdout!r} err={r.stderr!r}\n    blood rc={b.returncode} out={b.stdout!r} err={b.stderr!r}")

    # Regression: --layout - stdin (>4 KiB payload & multi-chunk pipe)
    big_layout = (" " * 5000) + '{"new_table":true,"actions":[]}\n'
    for ltag, payload in [("part --layout - (>4KiB)", big_layout.encode()), ("part --layout - (valid)", b'{"new_table":true,"actions":[]}\n')]:
        lr = subprocess.run([rp_r, "plan", "--disk", "/dev/definitely-no-such-disk-xyz", "--layout", "-", "--json"], input=payload, capture_output=True)
        lb = subprocess.run([rp_b, "plan", "--disk", "/dev/definitely-no-such-disk-xyz", "--layout", "-", "--json"], input=payload, capture_output=True)
        try:
            jr = json.loads(norm(lr.stderr.decode()))
            jb = json.loads(lb.stderr.decode())
            ok = lr.returncode == lb.returncode and jr.get("code") == jb.get("code")
        except Exception:
            ok = False
            jr, jb = lr.stderr, lb.stderr
        record(ok, ltag, "" if ok else f"rust=({lr.returncode},{jr}) blood=({lb.returncode},{jb})")


def run_boot_parity(work, record, eq_cli):
    rb_r, rb_b = os.path.join(RUST_DIR, "recboot"), os.path.join(BLOOD_DIR, "boot")
    ib_r, ib_b = os.path.join(RUST_DIR, "recinit-boot"), os.path.join(BLOOD_DIR, "init-boot")
    norm_b = lambda s: s.replace("recboot", "boot")
    norm_ib = lambda s: s.replace("recinit-boot", "init-boot")
    for label, args in [
        ("boot --version", ["--version"]),
        ("boot --help", ["--help"]),
        ("boot status", ["status"]),
        ("boot status --json", ["status", "--json"]),
        ("boot refresh --json", ["refresh", "--json"]),
        ("boot bogus", ["bogus"]),
    ]:
        r = subprocess.run([rb_r, *args], capture_output=True, text=True)
        b = subprocess.run([rb_b, *args], capture_output=True, text=True)
        if args == ["bogus"]:
            record(r.returncode == b.returncode and bool(b.stderr), label, f"rust={r.returncode} blood={b.returncode}")
        elif args[:2] == ["put-recipe", "--"]:
            record(r.returncode == b.returncode == 1 and bool(b.stderr), label, f"rust=({r.returncode},{r.stderr!r}) blood=({b.returncode},{b.stderr!r})")
        else:
            ok = r.returncode == b.returncode and norm_b(r.stdout) == b.stdout and norm_b(r.stderr) == b.stderr
            record(ok, label, "" if ok else f"\n    rust  rc={r.returncode} out={r.stdout!r} err={r.stderr!r}\n    blood rc={b.returncode} out={b.stdout!r} err={b.stderr!r}")
    for label, args in [
        ("init-boot --version", ["--version"]),
        ("init-boot --help", ["--help"]),
        ("init-boot (non-PID-1)", []),
    ]:
        r = subprocess.run([ib_r, *args], capture_output=True, text=True)
        b = subprocess.run([ib_b, *args], capture_output=True, text=True)
        ok = r.returncode == b.returncode and norm_ib(r.stdout) == b.stdout and norm_ib(r.stderr) == b.stderr
        record(ok, label, "" if ok else f"\n    rust  rc={r.returncode} out={r.stdout!r} err={r.stderr!r}\n    blood rc={b.returncode} out={b.stdout!r} err={b.stderr!r}")


def run_strap_parity(work, record, eq_cli):
    st_r, st_b = os.path.join(RUST_DIR, "recstrap"), os.path.join(BLOOD_DIR, "strap")
    ch_r, ch_b = os.path.join(RUST_DIR, "recchroot"), os.path.join(BLOOD_DIR, "chroot")
    se_r, se_b = os.path.join(RUST_DIR, "recsetup"), os.path.join(BLOOD_DIR, "setup")
    norm_s = lambda s: s.replace("recstrap", "strap").replace("recfstab", "fstab").replace("recsetup", "setup")
    norm_c = lambda s: s.replace("recchroot", "chroot")
    norm_e = lambda s: s.replace("recsetup", "setup")

    missing = "/tmp/definitely-no-such-dir-xyz"
    for label, r_bin, b_bin, args, norm_fn, is_json in [
        ("strap --version", st_r, st_b, ["--version"], norm_s, False),
        ("strap --help", st_r, st_b, ["--help"], norm_s, False),
        ("strap missing --check", st_r, st_b, [missing, "--check"], norm_s, False),
        ("strap missing --check --json", st_r, st_b, [missing, "--check", "--json"], norm_s, True),
        ("strap /etc/passwd --check --json", st_r, st_b, ["/etc/passwd", "--check", "--json"], norm_s, True),
        ("chroot --version", ch_r, ch_b, ["--version"], norm_c, False),
        ("chroot --help", ch_r, ch_b, ["--help"], norm_c, False),
        ("chroot (no arg)", ch_r, ch_b, [], norm_c, False),
        ("setup --version", se_r, se_b, ["--version"], norm_e, False),
        ("setup --help", se_r, se_b, ["--help"], norm_e, False),
        ("setup inspect missing --json", se_r, se_b, ["inspect", "--root", missing, "--json"], norm_e, True),
        ("setup inspect /etc/passwd --json", se_r, se_b, ["inspect", "--root", "/etc/passwd", "--json"], norm_e, True),
        ("setup plan missing --json", se_r, se_b, ["plan", "--root", missing, "--json"], norm_e, True),
        ("setup apply missing --json", se_r, se_b, ["apply", "--root", missing, "--json"], norm_e, True),
        ("setup help", se_r, se_b, ["help"], norm_e, False),
        ("chroot missing with --", ch_r, ch_b, [missing, "--", "true"], norm_c, False),
        ("chroot -- missing -- true", ch_r, ch_b, ["--", missing, "--", "true"], norm_c, False),
    ]:
        r = subprocess.run([r_bin, *args], capture_output=True, text=True)
        b = subprocess.run([b_bin, *args], capture_output=True, text=True)
        if is_json:
            try:
                sr = norm_fn(r.stdout if r.returncode == 0 else r.stderr)
                sb = b.stdout if b.returncode == 0 else b.stderr
                jr, jb = json.loads(sr), json.loads(sb)
                ok = r.returncode == b.returncode and jr.get("code") == jb.get("code") and jr.get("schema_version") == jb.get("schema_version")
            except Exception as ex:
                record(False, label, f"\n    json err={ex}\n    rust=({r.returncode},{r.stdout!r},{r.stderr!r})\n    blood=({b.returncode},{b.stdout!r},{b.stderr!r})")
                continue
            record(ok, label, "" if ok else f"\n    rust  rc={r.returncode} json={jr}\n    blood rc={b.returncode} json={jb}")
        elif args == []:
            record(r.returncode == b.returncode and bool(b.stderr), label, f"rust={r.returncode} blood={b.returncode}")
        else:
            ok = r.returncode == b.returncode and norm_fn(r.stdout) == b.stdout and norm_fn(r.stderr) == b.stderr
            record(ok, label, "" if ok else f"\n    rust  rc={r.returncode} out={r.stdout!r} err={r.stderr!r}\n    blood rc={b.returncode} out={b.stdout!r} err={b.stderr!r}")


def run_wave1_benchmarks(work, results, stripped_dir, selected):
    bins = []
    if "init" in selected:
        bins.append("init")
    if "part" in selected:
        bins.append("part")
    if "boot" in selected:
        bins.extend(BOOT_BINS)
    if "strap" in selected:
        bins.extend(STRAP_BINS)
    if not bins:
        return
    print("\n=== WAVE 1 BINARY SIZES ===")
    for name in bins:
        r_bin = os.path.join(RUST_DIR, RUST_BIN[name])
        b_bin = os.path.join(BLOOD_DIR, name)
        b_strip = os.path.join(stripped_dir, name)
        shutil.copy2(b_bin, b_strip)
        subprocess.run(["strip", b_strip], check=True)
        r_sz, b_sz, bs_sz = os.path.getsize(r_bin), os.path.getsize(b_bin), os.path.getsize(b_strip)
        results["binaries"][name] = {"rust_bytes": r_sz, "blood_raw_bytes": b_sz, "blood_stripped_bytes": bs_sz}
        print(f"  {name:22s} rust={r_sz/1024:7.1f} KiB | blood_raw={b_sz/1024:7.1f} KiB | blood_stripped={bs_sz/1024:7.1f} KiB")

    print("\n=== WAVE 1 COLD STARTUP (--version, 100 runs) ===")
    for name in bins:
        r_bin = os.path.join(RUST_DIR, RUST_BIN[name])
        b_bin = os.path.join(BLOOD_DIR, name)
        rm, rp95 = time_cmd_runs([r_bin, "--version"], warmup=5, runs=100)
        bm, bp95 = time_cmd_runs([b_bin, "--version"], warmup=5, runs=100)
        results["startup"][name] = {
            "rust_median_ms": round(rm, 3), "rust_p95_ms": round(rp95, 3),
            "blood_median_ms": round(bm, 3), "blood_p95_ms": round(bp95, 3),
        }
        print(f"  {name:22s} rust={rm:.3f}ms (p95 {rp95:.3f}ms) | blood={bm:.3f}ms (p95 {bp95:.3f}ms)")

    print("\n=== WAVE 1 WORKLOAD BENCHMARKS ===")
    if "init" in selected:
        bb = os.path.join(ROOT, ".artifacts", "tools", "busybox-static")
        if not os.path.exists(bb):
            bb = os.path.join(work, "busybox-stub")
        mods = os.path.join(work, "mods", "6.12.0")
        out_r, out_b = os.path.join(work, "b-tiny-r.img"), os.path.join(work, "b-tiny-b.img")
        rm, rp95 = time_cmd_runs([os.path.join(RUST_DIR, "recinit"), "build-tiny", "-q", "--modules-dir", mods, "--busybox", bb, "--iso-label", "TESTISO", "-o", out_r], warmup=3, runs=30)
        bm, bp95 = time_cmd_runs([os.path.join(BLOOD_DIR, "init"), "build-tiny", "-q", "--modules-dir", mods, "--busybox", bb, "--iso-label", "TESTISO", "-o", out_b], warmup=3, runs=30)
        results["workloads"]["init_build_tiny"] = {"rust_median_ms": round(rm, 3), "blood_median_ms": round(bm, 3)}
        print(f"  {'init_build_tiny':32s} ( 30x): rust={rm:.3f}ms (p95 {rp95:.3f}ms) | blood={bm:.3f}ms (p95 {bp95:.3f}ms)")
    if "part" in selected:
        rm, rp95 = time_cmd_runs([os.path.join(RUST_DIR, "recpart"), "list-disks", "--json"], warmup=5, runs=50)
        bm, bp95 = time_cmd_runs([os.path.join(BLOOD_DIR, "part"), "list-disks", "--json"], warmup=5, runs=50)
        results["workloads"]["part_list_disks_json"] = {"rust_median_ms": round(rm, 3), "blood_median_ms": round(bm, 3)}
        print(f"  {'part_list_disks_json':32s} ( 50x): rust={rm:.3f}ms (p95 {rp95:.3f}ms) | blood={bm:.3f}ms (p95 {bp95:.3f}ms)")
    if "boot" in selected:
        rm, rp95 = time_cmd_runs([os.path.join(RUST_DIR, "recboot"), "status"], warmup=5, runs=50)
        bm, bp95 = time_cmd_runs([os.path.join(BLOOD_DIR, "boot"), "status"], warmup=5, runs=50)
        results["workloads"]["boot_status"] = {"rust_median_ms": round(rm, 3), "blood_median_ms": round(bm, 3)}
        print(f"  {'boot_status':32s} ( 50x): rust={rm:.3f}ms (p95 {rp95:.3f}ms) | blood={bm:.3f}ms (p95 {bp95:.3f}ms)")
    if "strap" in selected:
        rm, rp95 = time_cmd_runs([os.path.join(RUST_DIR, "recsetup"), "inspect", "--root", "/tmp/definitely-no-such-dir-xyz", "--json"], warmup=5, runs=50)
        bm, bp95 = time_cmd_runs([os.path.join(BLOOD_DIR, "setup"), "inspect", "--root", "/tmp/definitely-no-such-dir-xyz", "--json"], warmup=5, runs=50)
        results["workloads"]["setup_inspect_missing_json"] = {"rust_median_ms": round(rm, 3), "blood_median_ms": round(bm, 3)}
        print(f"  {'setup_inspect_missing_json':32s} ( 50x): rust={rm:.3f}ms (p95 {rp95:.3f}ms) | blood={bm:.3f}ms (p95 {bp95:.3f}ms)")


def run_ab_parity(work, record, eq_cli):
    ra_r, ra_b = os.path.join(RUST_DIR, "recab"), os.path.join(BLOOD_DIR, "ab")
    norm = lambda s: (
        s.replace("/usr/lib/recab", "__RLIB__")
         .replace("/var/lib/recab", "__VLIB__")
         .replace("/run/recab", "__RRUN__")
         .replace("/run/lock/recab.lock", "__RLOCK__")
         .replace("recab", "ab")
         .replace("RECAB", "AB")
         .replace("__RLIB__", "/usr/lib/recab")
         .replace("__VLIB__", "/var/lib/recab")
         .replace("__RRUN__", "/run/recab")
         .replace("__RLOCK__", "/run/lock/recab.lock")
    )
    for label, args, as_json in [
        ("ab --version", ["--version"], False),
        ("ab --help", ["--help"], False),
        ("ab status --help", ["status", "--help"], False),
        ("ab copy --help", ["copy", "--help"], False),
        ("ab update --help", ["update", "--help"], False),
        ("ab status", ["status"], False),
        ("ab status --json", ["status", "--json"], True),
        ("ab changes --json", ["changes", "--json"], True),
        ("ab compare --json", ["compare", "--json"], True),
        ("ab bogus", ["bogus"], False),
    ]:
        r = subprocess.run([ra_r, *args], capture_output=True, text=True)
        b = subprocess.run([ra_b, *args], capture_output=True, text=True)
        if as_json:
            try:
                sr = norm(r.stdout if r.returncode == 0 else r.stderr)
                sb = b.stdout if b.returncode == 0 else b.stderr
                jr, jb = json.loads(sr), json.loads(sb)
                ok = r.returncode == b.returncode and jr == jb
            except Exception as ex:
                record(False, label, f"\n    json err={ex}\n    rust=({r.returncode},{r.stdout!r},{r.stderr!r})\n    blood=({b.returncode},{b.stdout!r},{b.stderr!r})")
                continue
            record(ok, label, "" if ok else f"\n    rust  rc={r.returncode} json={jr}\n    blood rc={b.returncode} json={jb}")
        elif args == ["bogus"]:
            record(r.returncode == b.returncode and bool(b.stderr), label, f"rust={r.returncode} blood={b.returncode}")
        elif "--help" in args:
            import re as _re
            r_flags = set(_re.findall(r'^\s+(?:-[a-zA-Z],\s*)?(--[a-z][a-z0-9-]*)', r.stdout, _re.M))
            b_flags = set(_re.findall(r'^\s+(?:-[a-zA-Z],\s*)?(--[a-z][a-z0-9-]*)', b.stdout, _re.M))
            ok = r.returncode == b.returncode == 0 and r_flags <= b_flags
            record(ok, label, "" if ok else f"missing_flags={sorted(r_flags-b_flags)}")
        else:
            ok = r.returncode == b.returncode and norm(r.stdout) == b.stdout and norm(r.stderr) == b.stderr
            record(ok, label, "" if ok else f"\n    rust  rc={r.returncode} out={r.stdout!r} err={r.stderr!r}\n    blood rc={b.returncode} out={b.stdout!r} err={b.stderr!r}")


def mcp_stdio_exchange(bin_path, requests):
    payload = "".join(json.dumps(r) + "\n" if not isinstance(r, str) else r for r in requests)
    p = subprocess.run([bin_path], input=payload, capture_output=True, text=True, timeout=15)
    lines = [l for l in p.stdout.splitlines() if l.strip()]
    return p.returncode, [json.loads(l) for l in lines], p.stderr


def run_mcp_parity(work, record, eq_cli):
    rm_r, rm_b = os.path.join(RUST_DIR, "recmcp"), os.path.join(BLOOD_DIR, "mcp")
    norm = lambda s: s.replace("recmcp", "mcp").replace("RECMCP", "MCP").replace("recagent", "agent")
    for label, args in [
        ("mcp --version", ["--version"]),
        ("mcp --help", ["--help"]),
        ("mcp allow --help", ["allow", "--help"]),
        ("mcp connect --help", ["connect", "--help"]),
        ("mcp bogus", ["bogus"]),
        ("mcp put-recipe --", ["put-recipe", "--", "foo", "bar"]),
    ]:
        r = subprocess.run([rm_r, *args], capture_output=True, text=True)
        b = subprocess.run([rm_b, *args], capture_output=True, text=True)
        if args == ["bogus"]:
            record(r.returncode == b.returncode and bool(b.stderr), label, f"rust={r.returncode} blood={b.returncode}")
        elif args[:2] == ["put-recipe", "--"]:
            record(r.returncode == b.returncode == 1 and bool(b.stderr), label, f"rust=({r.returncode},{r.stderr!r}) blood=({b.returncode},{b.stderr!r})")
        elif args in (["allow", "--help"], ["connect", "--help"]):
            import re as _re
            r_flags = set(_re.findall(r'^\s+(?:-[a-zA-Z],\s*)?(--[a-z][a-z0-9-]*)', r.stdout, _re.M))
            b_flags = set(_re.findall(r'^\s+(?:-[a-zA-Z],\s*)?(--[a-z][a-z0-9-]*)', b.stdout, _re.M))
            ok = r.returncode == b.returncode == 0 and r_flags <= b_flags
            record(ok, label, "" if ok else f"rc=({r.returncode},{b.returncode}) missing_flags={sorted(r_flags-b_flags)}")
        else:
            ok = r.returncode == b.returncode and norm(r.stdout) == b.stdout and norm(r.stderr) == b.stderr
            record(ok, label, "" if ok else f"\n    rust  rc={r.returncode} out={r.stdout!r} err={r.stderr!r}\n    blood rc={b.returncode} out={b.stdout!r} err={b.stderr!r}")

    reqs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "parity", "version": "1.0"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "no_such_tool_xyz", "arguments": {}}},
        "not valid json\n",
    ]
    r_rc, r_msgs, r_err = mcp_stdio_exchange(rm_r, reqs)
    b_rc, b_msgs, b_err = mcp_stdio_exchange(rm_b, reqs)
    record(r_rc == b_rc == 0 and len(r_msgs) == len(b_msgs) == 4,
           f"mcp stdio RPC framing ({len(b_msgs)} responses)",
           f"rust=({r_rc},{len(r_msgs)},{r_err!r}) blood=({b_rc},{len(b_msgs)},{b_err!r})")
    if len(r_msgs) == len(b_msgs) == 4:
        r_init, b_init = r_msgs[0].get("result", {}), b_msgs[0].get("result", {})
        record(
            r_init.get("protocolVersion") == b_init.get("protocolVersion")
            and r_init.get("serverInfo", {}).get("version") == b_init.get("serverInfo", {}).get("version")
            and b_init.get("serverInfo", {}).get("name") == "mcp",
            "mcp initialize parity",
            f"rust={r_init} blood={b_init}",
        )
        r_tools = [t["name"] for t in r_msgs[1].get("result", {}).get("tools", [])]
        b_tools = [t["name"] for t in b_msgs[1].get("result", {}).get("tools", [])]
        record(r_tools == b_tools, f"mcp tools/list parity ({len(b_tools)} tools)",
               "" if r_tools == b_tools else f"only_rust={sorted(set(r_tools)-set(b_tools))} only_blood={sorted(set(b_tools)-set(r_tools))}")
        r_unk = r_msgs[2]
        b_unk = b_msgs[2]
        record(
            ("error" in r_unk) == ("error" in b_unk) and ("result" in r_unk) == ("result" in b_unk),
            "mcp unknown tool call error shape",
            f"rust={r_unk} blood={b_unk}",
        )
        r_pe = r_msgs[3].get("error", {}).get("code")
        b_pe = b_msgs[3].get("error", {}).get("code")
        record(r_pe == b_pe == -32700, "mcp invalid JSON parse error (-32700)", f"rust={r_pe} blood={b_pe}")


def run_wave2_benchmarks(work, results, stripped_dir, selected):
    bins = [b for b in ["ab", "mcp"] if b in selected]
    if not bins:
        return
    print("\n=== WAVE 2 BINARY SIZES ===")
    for name in bins:
        r_bin = os.path.join(RUST_DIR, RUST_BIN[name])
        b_bin = os.path.join(BLOOD_DIR, name)
        b_strip = os.path.join(stripped_dir, name)
        shutil.copy2(b_bin, b_strip)
        subprocess.run(["strip", b_strip], check=True)
        r_sz, b_sz, bs_sz = os.path.getsize(r_bin), os.path.getsize(b_bin), os.path.getsize(b_strip)
        results["binaries"][name] = {"rust_bytes": r_sz, "blood_raw_bytes": b_sz, "blood_stripped_bytes": bs_sz}
        print(f"  {name:22s} rust={r_sz/1024:7.1f} KiB | blood_raw={b_sz/1024:7.1f} KiB | blood_stripped={bs_sz/1024:7.1f} KiB")

    print("\n=== WAVE 2 COLD STARTUP (--version, 100 runs) ===")
    for name in bins:
        r_bin = os.path.join(RUST_DIR, RUST_BIN[name])
        b_bin = os.path.join(BLOOD_DIR, name)
        rm, rp95 = time_cmd_runs([r_bin, "--version"], warmup=5, runs=100)
        bm, bp95 = time_cmd_runs([b_bin, "--version"], warmup=5, runs=100)
        results["startup"][name] = {
            "rust_median_ms": round(rm, 3), "rust_p95_ms": round(rp95, 3),
            "blood_median_ms": round(bm, 3), "blood_p95_ms": round(bp95, 3),
        }
        print(f"  {name:22s} rust={rm:.3f}ms (p95 {rp95:.3f}ms) | blood={bm:.3f}ms (p95 {bp95:.3f}ms)")

    print("\n=== WAVE 2 WORKLOAD BENCHMARKS ===")
    if "ab" in selected:
        rm, rp95 = time_cmd_runs([os.path.join(RUST_DIR, "recab"), "status", "--json"], warmup=5, runs=50)
        bm, bp95 = time_cmd_runs([os.path.join(BLOOD_DIR, "ab"), "status", "--json"], warmup=5, runs=50)
        results["workloads"]["ab_status_json"] = {"rust_median_ms": round(rm, 3), "blood_median_ms": round(bm, 3)}
        print(f"  {'ab_status_json':32s} ( 50x): rust={rm:.3f}ms (p95 {rp95:.3f}ms) | blood={bm:.3f}ms (p95 {bp95:.3f}ms)")
    if "mcp" in selected:
        payload = (
            '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"b","version":"1"}}}\n'
            '{"jsonrpc":"2.0","method":"notifications/initialized"}\n'
            '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}\n'
        )
        def bench_mcp(bp):
            for _ in range(5):
                subprocess.run([bp], input=payload, text=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            ts = []
            for _ in range(50):
                t0 = time.perf_counter_ns()
                subprocess.run([bp], input=payload, text=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                ts.append((time.perf_counter_ns() - t0) / 1e6)
            return statistics.median(ts), pct(ts, 95)
        rm, rp95 = bench_mcp(os.path.join(RUST_DIR, "recmcp"))
        bm, bp95 = bench_mcp(os.path.join(BLOOD_DIR, "mcp"))
        results["workloads"]["mcp_init_and_list_tools"] = {"rust_median_ms": round(rm, 3), "blood_median_ms": round(bm, 3)}
        print(f"  {'mcp_init_and_list_tools':32s} ( 50x): rust={rm:.3f}ms (p95 {rp95:.3f}ms) | blood={bm:.3f}ms (p95 {bp95:.3f}ms)")


def run_install_split_parity(work, record, eq_cli):
    is_r, is_b = os.path.join(RUST_DIR, "install-split"), os.path.join(BLOOD_DIR, "install-split")
    looks = [
        "--look", "surface=#14221A",
        "--look", "text=#F2EEE4",
        "--look", "text_muted=#9AA89D",
        "--look", "rule=#3A4B40",
        "--look", "warn=#F0B866",
    ]
    eq_cli("install-split --version", [is_r, "--version"], [is_b, "--version"])
    eq_cli("install-split --help", [is_r, "--help"], [is_b, "--help"])
    eq_cli("install-split no args", [is_r], [is_b])
    eq_cli("install-split unknown opt", [is_r, "--bogus"], [is_b, "--bogus"])
    eq_cli(
        "install-split missing --look role",
        [is_r, *looks[:-2], "--left", "sh", "--right", "sh"],
        [is_b, *looks[:-2], "--left", "sh", "--right", "sh"],
    )
    eq_cli(
        "install-split bad --look hex",
        [is_r, *looks[:-2], "--look", "warn=nope", "--left", "sh", "--right", "sh"],
        [is_b, *looks[:-2], "--look", "warn=nope", "--left", "sh", "--right", "sh"],
    )
    eq_cli(
        "install-split unknown --look role",
        [is_r, *looks, "--look", "bogus=#112233", "--left", "sh", "--right", "sh"],
        [is_b, *looks, "--look", "bogus=#112233", "--left", "sh", "--right", "sh"],
    )
    smoke_args = [*looks, "--smoke", "--left", "sh", "-c", "echo left-ok; sleep 10", "--right", "sh", "-c", "echo right-ok; sleep 10"]
    # Note: Rust/Blood --left / --right take one command or tokens; check exact CLI with simple 'sh'.
    smoke_simple = [*looks, "--smoke", "--left", "sh", "--right", "sh"]
    r_sm = subprocess.run([is_r, *smoke_simple], capture_output=True, text=True, timeout=25)
    b_sm = subprocess.run([is_b, *smoke_simple], capture_output=True, text=True, timeout=25)
    record(
        r_sm.returncode == b_sm.returncode == 0 and r_sm.stdout == b_sm.stdout,
        "install-split --smoke (non-tty 80x24)",
        f"rust=({r_sm.returncode},{r_sm.stdout!r},{r_sm.stderr!r}) blood=({b_sm.returncode},{b_sm.stdout!r},{b_sm.stderr!r})",
    )


def run_update_parity(work, record, eq_cli):
    import http.server
    import threading

    ru_r, ru_b = os.path.join(RUST_DIR, "recupdate"), os.path.join(BLOOD_DIR, "update")
    rk_r = os.path.join(RUST_DIR, "levitate-release-key")
    norm = lambda s: s.replace("recupdate", "update")
    import re as _re

    for label, args in [
        ("update --version", ["--version"]),
        ("update --help", ["--help"]),
        ("update check --help", ["check", "--help"]),
        ("update fetch --help", ["fetch", "--help"]),
        ("update fetch-parts --help", ["fetch-parts", "--help"]),
        ("update app-updates --help", ["app-updates", "--help"]),
        ("update notice --help", ["notice", "--help"]),
        ("update apply --help", ["apply", "--help"]),
        ("update bogus", ["bogus"]),
    ]:
        r = subprocess.run([ru_r, *args], capture_output=True, text=True)
        b = subprocess.run([ru_b, *args], capture_output=True, text=True)
        if args == ["--version"]:
            ok = r.returncode == b.returncode == 0 and norm(r.stdout) == b.stdout
            record(ok, label, f"rust={r.stdout!r} blood={b.stdout!r}")
        elif args == ["bogus"]:
            record(r.returncode == b.returncode and bool(b.stderr), label, f"rust={r.returncode} blood={b.returncode}")
        else:
            r_flags = set(_re.findall(r'^\s+(?:-[a-zA-Z],\s*)?(--[a-z][a-z0-9-]*)', r.stdout, _re.M))
            b_flags = set(_re.findall(r'^\s+(?:-[a-zA-Z],\s*)?(--[a-z][a-z0-9-]*)', b.stdout, _re.M))
            ok = r.returncode == b.returncode == 0 and r_flags <= b_flags
            record(ok, label, f"rc=({r.returncode},{b.returncode}) missing_flags={sorted(r_flags - b_flags)}")

    # Offline local HTTP + real Ed25519 trust checks (signed via Rust levitate-release-key).
    ud = f"{work}/update-fixture"
    srv_dir = f"{ud}/srv"
    keys_ok = f"{ud}/keys-ok"
    keys_empty = f"{ud}/keys-empty"
    os.makedirs(srv_dir, exist_ok=True)
    os.makedirs(keys_ok, exist_ok=True)
    os.makedirs(keys_empty, exist_ok=True)

    root_seed = bytes(range(32))
    rel_seed = bytes(range(32, 64))
    root_key = f"{ud}/root.key"
    rel_key = f"{ud}/rel.key"
    open(root_key, "w").write(base64.b64encode(root_seed).decode() + "\n")
    open(rel_key, "w").write(base64.b64encode(rel_seed).decode() + "\n")
    root_pub = subprocess.check_output([rk_r, "public", "--allow-plain-key", root_key], text=True).strip().splitlines()[-1].strip()
    rel_pub = subprocess.check_output([rk_r, "public", "--allow-plain-key", rel_key], text=True).strip().splitlines()[-1].strip()
    open(f"{keys_ok}/2026-12.root.pub", "w").write(root_pub + "\n")
    open(f"{keys_ok}/2026-12.pub", "w").write(rel_pub + "\n")

    host_os = "rocky"
    try:
        for line in open("/etc/os-release"):
            if line.startswith("ID="):
                host_os = line.split("=", 1)[1].strip().strip('"')
                break
    except OSError:
        pass
    rel_file = f"{ud}/release.json"
    open(rel_file, "w").write(json.dumps({
        "os": host_os,
        "version": "1.3",
        "serial": 5,
        "date": "2026-12-01",
    }))

    now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    exp_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 7 * 86400))
    dummy_arch = {"url": "https://example.invalid/a.tar.zst", "sha256": "0" * 64, "size": 123}
    channel_doc = {
        "schema": 1,
        "os": host_os,
        "version": "9.9",
        "serial": 99,
        "date": time.strftime("%Y-%m-%d", time.gmtime()),
        "notes": "https://levitateos.org/releases/levitateos/9.9",
        "base": dummy_arch,
        "boot": dummy_arch,
        "recipes": dummy_arch,
        "parts": [],
        "channel": {"issued": now_iso, "expires": exp_iso},
    }
    revoked_doc = {"kind": "revoked", "schema": 1, "serial": 1, "revoked": []}
    revoked_bad_doc = {"kind": "revoked", "schema": 1, "serial": 2, "revoked": [{"name": "2026-12", "key": rel_pub, "reason": "test"}]}
    open(f"{srv_dir}/channel.json", "w").write(json.dumps(channel_doc))
    subprocess.run([rk_r, "sign", "--allow-plain-key", rel_key, f"{srv_dir}/channel.json"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    open(f"{srv_dir}/revoked.json", "w").write(json.dumps(revoked_doc))
    subprocess.run([rk_r, "sign", "--allow-plain-key", root_key, f"{srv_dir}/revoked.json"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    open(f"{srv_dir}/revoked-withdrawn.json", "w").write(json.dumps(revoked_bad_doc))
    subprocess.run([rk_r, "sign", "--allow-plain-key", root_key, f"{srv_dir}/revoked-withdrawn.json"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    open(f"{srv_dir}/bad.sig", "w").write(base64.b64encode(b"\x00" * 64).decode() + "\n")
    # Bad-sig channel copy
    open(f"{srv_dir}/channel-badsig.json", "w").write(json.dumps(channel_doc))
    open(f"{srv_dir}/channel-badsig.json.sig", "w").write(base64.b64encode(b"\x00" * 64).decode() + "\n")

    class QuietHandler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *a, **kw):
            super().__init__(*a, directory=srv_dir, **kw)
        def log_message(self, fmt, *a):
            pass

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), QuietHandler)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    try:
        base_url = f"http://127.0.0.1:{port}"
        def run_check(bin_path, tag, keys_dir, ch_url, rev_url):
            st_dir = f"{ud}/state-{tag}"
            os.makedirs(st_dir, exist_ok=True)
            env = {
                **os.environ,
                "RECUPDATE_KEYS_DIR": keys_dir,
                "RECUPDATE_STATE_DIR": st_dir,
                "RECUPDATE_CHANNEL_URL": ch_url,
                "RECUPDATE_REVOCATION_URL": rev_url,
                "RECUPDATE_RELEASE_FILE": rel_file,
            }
            return subprocess.run([bin_path, "check", "--json"], capture_output=True, text=True, env=env, timeout=15)

        # 1. Valid signed channel + valid signed revoked.json
        rr = run_check(ru_r, "r-ok", keys_ok, f"{base_url}/channel.json", f"{base_url}/revoked.json")
        bb = run_check(ru_b, "b-ok", keys_ok, f"{base_url}/channel.json", f"{base_url}/revoked.json")
        if rr.returncode == bb.returncode == 0:
            jr, jb = json.loads(rr.stdout), json.loads(bb.stdout)
            ok = (
                jr.get("available") == jb.get("available")
                and jr.get("revocations") == jb.get("revocations")
                and jr.get("latest") == jb.get("latest")
                and jr.get("installed", {}).get("serial") == jb.get("installed", {}).get("serial")
            )
            record(ok, "update check --json (valid Ed25519 + revoked.json)", f"rust={jr} blood={jb}")
        else:
            record(False, "update check --json (valid Ed25519 + revoked.json)",
                   f"rust=({rr.returncode},{rr.stdout!r},{rr.stderr!r}) blood=({bb.returncode},{bb.stdout!r},{bb.stderr!r})")

        # 2. Empty keys dir must refuse
        rr = run_check(ru_r, "r-empty", keys_empty, f"{base_url}/channel.json", f"{base_url}/revoked.json")
        bb = run_check(ru_b, "b-empty", keys_empty, f"{base_url}/channel.json", f"{base_url}/revoked.json")
        record(rr.returncode != 0 and bb.returncode != 0, "update refuses empty keys dir",
               f"rust=({rr.returncode},{rr.stderr!r}) blood=({bb.returncode},{bb.stderr!r})")

        # 3. Bad signature must refuse
        rr = run_check(ru_r, "r-badsig", keys_ok, f"{base_url}/channel-badsig.json", f"{base_url}/revoked.json")
        bb = run_check(ru_b, "b-badsig", keys_ok, f"{base_url}/channel-badsig.json", f"{base_url}/revoked.json")
        record(rr.returncode != 0 and bb.returncode != 0, "update refuses bad Ed25519 signature",
               f"rust=({rr.returncode},{rr.stderr!r}) blood=({bb.returncode},{bb.stderr!r})")

        # 4. Revoked release key must refuse
        rr = run_check(ru_r, "r-rev", keys_ok, f"{base_url}/channel.json", f"{base_url}/revoked-withdrawn.json")
        bb = run_check(ru_b, "b-rev", keys_ok, f"{base_url}/channel.json", f"{base_url}/revoked-withdrawn.json")
        record(rr.returncode != 0 and bb.returncode != 0, "update refuses revoked release key",
               f"rust=({rr.returncode},{rr.stderr!r}) blood=({bb.returncode},{bb.stderr!r})")

        # 5. Missing revocation list (404) with root key present: check is BestEffort, so both report unchecked identically
        rr = run_check(ru_r, "r-404", keys_ok, f"{base_url}/channel.json", f"{base_url}/missing-revoked.json")
        bb = run_check(ru_b, "b-404", keys_ok, f"{base_url}/channel.json", f"{base_url}/missing-revoked.json")
        if rr.returncode == bb.returncode == 0:
            jr, jb = json.loads(rr.stdout), json.loads(bb.stdout)
            ok = jr.get("revocations") == jb.get("revocations") == "unchecked" and jr.get("latest") == jb.get("latest")
            record(ok, "update check --json reports unchecked on HTTP 404 revoked.json", f"rust={jr} blood={jb}")
        else:
            record(False, "update check --json reports unchecked on HTTP 404 revoked.json",
                   f"rust=({rr.returncode},{rr.stdout!r},{rr.stderr!r}) blood=({bb.returncode},{bb.stdout!r},{bb.stderr!r})")
    finally:
        httpd.shutdown()


def run_wave3_benchmarks(work, results, stripped_dir, selected):
    bins = [b for b in ["install-split", "update"] if b in selected]
    if not bins:
        return
    print("\n=== WAVE 3 BINARY SIZES ===")
    for name in bins:
        r_bin = os.path.join(RUST_DIR, RUST_BIN[name])
        b_bin = os.path.join(BLOOD_DIR, name)
        b_strip = os.path.join(stripped_dir, name)
        shutil.copy2(b_bin, b_strip)
        subprocess.run(["strip", b_strip], check=True)
        r_sz, b_sz, bs_sz = os.path.getsize(r_bin), os.path.getsize(b_bin), os.path.getsize(b_strip)
        results["binaries"][name] = {"rust_bytes": r_sz, "blood_raw_bytes": b_sz, "blood_stripped_bytes": bs_sz}
        print(f"  {name:22s} rust={r_sz/1024:7.1f} KiB | blood_raw={b_sz/1024:7.1f} KiB | blood_stripped={bs_sz/1024:7.1f} KiB")

    print("\n=== WAVE 3 COLD STARTUP (--version, 100 runs) ===")
    for name in bins:
        r_bin = os.path.join(RUST_DIR, RUST_BIN[name])
        b_bin = os.path.join(BLOOD_DIR, name)
        rm, rp95 = time_cmd_runs([r_bin, "--version"], warmup=5, runs=100)
        bm, bp95 = time_cmd_runs([b_bin, "--version"], warmup=5, runs=100)
        results["startup"][name] = {
            "rust_median_ms": round(rm, 3), "rust_p95_ms": round(rp95, 3),
            "blood_median_ms": round(bm, 3), "blood_p95_ms": round(bp95, 3),
        }
        print(f"  {name:22s} rust={rm:.3f}ms (p95 {rp95:.3f}ms) | blood={bm:.3f}ms (p95 {bp95:.3f}ms)")

    print("\n=== WAVE 3 WORKLOAD BENCHMARKS ===")
    if "install-split" in selected:
        args = [
            "--look", "surface=#14221A",
            "--look", "text=#F2EEE4",
            "--look", "text_muted=#9AA89D",
            "--look", "rule=#3A4B40",
            "--look", "warn=#F0B866",
            "--smoke", "--left", "sh", "--right", "sh",
        ]
        rm, rp95 = time_cmd_runs([os.path.join(RUST_DIR, "install-split"), *args], warmup=1, runs=10)
        bm, bp95 = time_cmd_runs([os.path.join(BLOOD_DIR, "install-split"), *args], warmup=1, runs=10)
        results["workloads"]["install_split_smoke"] = {"rust_median_ms": round(rm, 1), "blood_median_ms": round(bm, 1)}
        print(f"  {'install_split_smoke':32s} ( 10x): rust={rm:.1f}ms (p95 {rp95:.1f}ms) | blood={bm:.1f}ms (p95 {bp95:.1f}ms)")
    if "update" in selected:
        empty_keys = f"{work}/bench-empty-keys"
        os.makedirs(empty_keys, exist_ok=True)
        env = {**os.environ, "RECUPDATE_KEYS_DIR": empty_keys, "RECUPDATE_STATE_DIR": f"{work}/bench-state"}
        os.makedirs(env["RECUPDATE_STATE_DIR"], exist_ok=True)
        def bench_upd(bp):
            for _ in range(5):
                subprocess.run([bp, "check", "--json"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            ts = []
            for _ in range(50):
                t0 = time.perf_counter_ns()
                subprocess.run([bp, "check", "--json"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                ts.append((time.perf_counter_ns() - t0) / 1e6)
            return statistics.median(ts), pct(ts, 95)
        rm, rp95 = bench_upd(os.path.join(RUST_DIR, "recupdate"))
        bm, bp95 = bench_upd(os.path.join(BLOOD_DIR, "update"))
        results["workloads"]["update_check_empty_keys"] = {"rust_median_ms": round(rm, 3), "blood_median_ms": round(bm, 3)}
        print(f"  {'update_check_empty_keys':32s} ( 50x): rust={rm:.3f}ms (p95 {rp95:.3f}ms) | blood={bm:.3f}ms (p95 {bp95:.3f}ms)")


def run_software_parity(work, record, selected):
    import http.client, re
    if "recipe" in selected:
        rec_r = os.path.join(RUST_DIR, "recipe")
        rec_b = os.path.join(BLOOD_DIR, "recipe")
        rg_r = os.path.join(RUST_DIR, "recipe-ginux-guard")
        rg_b = os.path.join(BLOOD_DIR, "recipe-ginux-guard")
        for label, rb, bb in [("recipe --version", rec_r, rec_b), ("recipe-ginux-guard --version", rg_r, rg_b)]:
            rr = subprocess.run([rb, "--version"], capture_output=True, text=True)
            br = subprocess.run([bb, "--version"], capture_output=True, text=True)
            record(rr.returncode == br.returncode == 0 and bool(rr.stdout.strip()) and bool(br.stdout.strip()),
                   label, f"rust=({rr.returncode},{rr.stdout!r}) blood=({br.returncode},{br.stdout!r})")
        # 64 KiB hash check matches rust digests
        hf = f"{work}/recipe-hash-check.bin"
        open(hf, "wb").write(os.urandom(65536))
        hr = subprocess.run([rec_r, "hash", hf], capture_output=True, text=True)
        hb = subprocess.run([rec_b, "hash", hf], capture_output=True, text=True)
        record(hr.returncode == hb.returncode == 0 and hr.stdout.strip() == hb.stdout.strip(),
               "recipe hash 64KiB matches rust", f"rust={hr.stdout!r} blood={hb.stdout!r}")
    if "login" in selected:
        assets = os.path.join(ROOT, "tools", "reclogin", "assets", "levitateos")
        pg = ["--brand-dir", assets, "--html", f"{assets}/page/page.html", "--css", f"{assets}/page/page.css"]
        for name in LOGIN_BINS:
            r_path = os.path.join(RUST_DIR, RUST_BIN[name])
            br = subprocess.run([os.path.join(BLOOD_DIR, name), "--version"], capture_output=True, text=True)
            if os.path.isfile(r_path):
                rr = subprocess.run([r_path, "--version"], capture_output=True, text=True)
                record(rr.returncode == br.returncode == 0 and bool(br.stdout.strip()), f"{name} --version",
                       f"rust={rr.returncode} blood={br.returncode}")
            else:
                record(br.returncode == 0 and bool(br.stdout.strip()), f"{name} --version (blood only; rust unbuilt)",
                       f"blood={br.returncode}")
        lr = subprocess.run([os.path.join(RUST_DIR, "reclogin-page"), "check", *pg, "--json"], capture_output=True, text=True)
        lb = subprocess.run([os.path.join(BLOOD_DIR, "login-page"), "check", *pg, "--json"], capture_output=True, text=True)
        record(lr.returncode == lb.returncode == 0, "login-page check levitateos matches rust",
               f"rust={lr.returncode} blood={lb.returncode}")
    if "web" in selected:
        rr = subprocess.run([os.path.join(RUST_DIR, "recweb"), "--version"], capture_output=True, text=True)
        br = subprocess.run([os.path.join(BLOOD_DIR, "web"), "--version"], capture_output=True, text=True)
        record(rr.returncode == br.returncode == 0 and bool(br.stdout.strip()), "web --version",
               f"rust={rr.returncode} blood={br.returncode}")


def run_software_benchmarks(work, results, stripped_dir, selected):
    import http.client, re
    bins = []
    if "recipe" in selected:
        bins.extend(RECIPE_BINS)
    if "login" in selected:
        bins.extend(LOGIN_BINS)
    if "web" in selected:
        bins.append("web")
    if not bins:
        return
    print("\n=== SOFTWARE (RECIPE/LOGIN/WEB) BINARY SIZES ===")
    for name in bins:
        r_bin = os.path.join(RUST_DIR, RUST_BIN[name])
        b_bin = os.path.join(BLOOD_DIR, name)
        b_strip = os.path.join(stripped_dir, name)
        shutil.copy2(b_bin, b_strip)
        subprocess.run(["strip", b_strip], check=True)
        b_sz, bs_sz = os.path.getsize(b_bin), os.path.getsize(b_strip)
        if os.path.isfile(r_bin):
            r_sz = os.path.getsize(r_bin)
            results["binaries"][name] = {"rust_bytes": r_sz, "blood_raw_bytes": b_sz, "blood_stripped_bytes": bs_sz}
            print(f"  {name:22s} rust={r_sz/1024:7.1f} KiB | blood_raw={b_sz/1024:7.1f} KiB | blood_stripped={bs_sz/1024:7.1f} KiB")
        else:
            results["binaries"][name] = {"rust_bytes": None, "blood_raw_bytes": b_sz, "blood_stripped_bytes": bs_sz}
            print(f"  {name:22s} rust=(unbuilt)  | blood_raw={b_sz/1024:7.1f} KiB | blood_stripped={bs_sz/1024:7.1f} KiB")

    print("\n=== SOFTWARE COLD STARTUP (--version, 100 runs) & PEAK RSS ===")
    for name in bins:
        r_bin = os.path.join(RUST_DIR, RUST_BIN[name])
        b_bin = os.path.join(BLOOD_DIR, name)
        bm, bp95 = time_cmd_runs([b_bin, "--version"], warmup=5, runs=100)
        _, _, b_rss = get_peak_rss_kib([b_bin, "--version"])
        if os.path.isfile(r_bin):
            rm, rp95 = time_cmd_runs([r_bin, "--version"], warmup=5, runs=100)
            _, _, r_rss = get_peak_rss_kib([r_bin, "--version"])
            results["startup"][name] = {
                "rust_median_ms": round(rm, 3), "rust_p95_ms": round(rp95, 3), "rust_rss_kib": r_rss,
                "blood_median_ms": round(bm, 3), "blood_p95_ms": round(bp95, 3), "blood_rss_kib": b_rss,
            }
            print(f"  {name:22s} rust={rm:.3f}ms (p95 {rp95:.3f}ms, {r_rss} KiB) | blood={bm:.3f}ms (p95 {bp95:.3f}ms, {b_rss} KiB)")
        else:
            results["startup"][name] = {
                "rust_median_ms": None, "rust_p95_ms": None, "rust_rss_kib": None,
                "blood_median_ms": round(bm, 3), "blood_p95_ms": round(bp95, 3), "blood_rss_kib": b_rss,
            }
            print(f"  {name:22s} rust=(unbuilt)              | blood={bm:.3f}ms (p95 {bp95:.3f}ms, {b_rss} KiB)")

    print("\n=== SOFTWARE WORKLOAD BENCHMARKS ===")
    def time_env_rss(cmd, env, warmup=2, runs=15):
        for _ in range(warmup):
            subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        ts = []
        for _ in range(runs):
            t0 = time.perf_counter_ns()
            subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            ts.append((time.perf_counter_ns() - t0) / 1e6)
        rss = 0
        rss_cmd = None
        if shutil.which("/usr/bin/time"):
            rss_cmd = ["/usr/bin/time", "-f", "%M", *cmd]
        else:
            rw = os.environ.get("RSS_WRAP", "/tmp/blood-rss-wrap")
            if os.path.isfile(rw) and os.access(rw, os.X_OK):
                rss_cmd = [rw, *cmd]
        if rss_cmd:
            p = subprocess.run(rss_cmd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
            lines = [l.strip() for l in p.stderr.splitlines() if l.strip()]
            rss = int(lines[-1]) if lines and lines[-1].isdigit() else 0
        return statistics.median(ts), pct(ts, 95), rss

    def iso_env(tag):
        h = f"{work}/sw-home-{tag}"
        os.makedirs(h, exist_ok=True)
        return {**{k: v for k, v in os.environ.items() if not k.startswith("RECIPE")},
                "HOME": h, "XDG_STATE_HOME": h+"/s", "XDG_CONFIG_HOME": h+"/c",
                "XDG_DATA_HOME": h+"/d", "XDG_CACHE_HOME": h+"/k"}

    if "recipe" in selected:
        cat = ["-r", os.path.join(ROOT, "recipes")]
        big = f"{work}/recipe-big-64m.bin"
        with open(big, "wb") as f:
            blk = os.urandom(1 << 20)
            for _ in range(64):
                f.write(blk)
        er, eb = iso_env("rr"), iso_env("rb")
        for label, args, runs in [
            ("recipe_list_json", [*cat, "list", "--json"], 10),
            ("recipe_info_ripgrep", [*cat, "info", "ripgrep", "--json"], 30),
            ("recipe_installed_json", [*cat, "installed", "--json"], 30),
            ("recipe_hash_64m", ["hash", big], 10),
        ]:
            rm, rp95, rrss = time_env_rss([os.path.join(RUST_DIR, "recipe"), *args], er, warmup=2, runs=runs)
            bm, bp95, brss = time_env_rss([os.path.join(BLOOD_DIR, "recipe"), *args], eb, warmup=2, runs=runs)
            results["workloads"][label] = {
                "rust_median_ms": round(rm, 3), "rust_p95_ms": round(rp95, 3), "rust_rss_kib": rrss,
                "blood_median_ms": round(bm, 3), "blood_p95_ms": round(bp95, 3), "blood_rss_kib": brss,
            }
            print(f"  {label:30s} ({runs:2d}x): rust={rm:.3f}ms ({rrss} KiB) | blood={bm:.3f}ms ({brss} KiB)")

    if "login" in selected:
        assets = os.path.join(ROOT, "tools", "reclogin", "assets", "levitateos")
        pg = ["--brand-dir", assets, "--html", f"{assets}/page/page.html", "--css", f"{assets}/page/page.css"]
        er, eb = iso_env("lr"), iso_env("lb")
        for label, bin_name, args, runs in [
            ("login_check", "login-page", ["check", *pg], 10),
            ("login_preview_1080p", "login-page", ["preview", *pg, "--preset", "login", "--size", "1920x1080"], 6),
            ("login_guide", "login-page", ["guide"], 40),
            ("greeter_render_1080p", "login-greeter", ["--render-png", f"{work}/greeter-bench.png", "--brand-dir", assets, "--size", "1920x1080"], 6),
        ]:
            r_bin = os.path.join(RUST_DIR, RUST_BIN[bin_name])
            bm, bp95, brss = time_env_rss([os.path.join(BLOOD_DIR, bin_name), *args], eb, warmup=1, runs=runs)
            if os.path.isfile(r_bin):
                rm, rp95, rrss = time_env_rss([r_bin, *args], er, warmup=1, runs=runs)
                results["workloads"][label] = {
                    "rust_median_ms": round(rm, 3), "rust_p95_ms": round(rp95, 3), "rust_rss_kib": rrss,
                    "blood_median_ms": round(bm, 3), "blood_p95_ms": round(bp95, 3), "blood_rss_kib": brss,
                }
                print(f"  {label:30s} ({runs:2d}x): rust={rm:.3f}ms ({rrss} KiB) | blood={bm:.3f}ms ({brss} KiB)")
            else:
                results["workloads"][label] = {
                    "rust_median_ms": None, "rust_p95_ms": None, "rust_rss_kib": None,
                    "blood_median_ms": round(bm, 3), "blood_p95_ms": round(bp95, 3), "blood_rss_kib": brss,
                }
                print(f"  {label:30s} ({runs:2d}x): rust=(unbuilt)            | blood={bm:.3f}ms ({brss} KiB)")

    if "web" in selected:
        ports = {"R": 19391, "B": 19392}
        procs, conns, cks, logs = {}, {}, {}, {}
        try:
            for k, bp in [("R", os.path.join(RUST_DIR, "recweb")), ("B", os.path.join(BLOOD_DIR, "web"))]:
                lgp = f"{work}/web-{k}.log"
                lg = open(lgp, "w+")
                logs[k] = lg
                procs[k] = subprocess.Popen([bp, "--dev", "--bind", f"127.0.0.1:{ports[k]}"],
                                            env=iso_env(f"w{k}"), stdin=subprocess.DEVNULL, stdout=lg, stderr=lg)
                t0 = time.perf_counter()
                tok = None
                while time.perf_counter() - t0 < 10:
                    m = re.search(r"\?token=(\S+)", open(lgp).read())
                    if m:
                        tok = m.group(1)
                        break
                    if procs[k].poll() is not None:
                        break
                    time.sleep(0.005)
                if not tok:
                    print(f"  web {k} failed to start")
                    return
                c = http.client.HTTPConnection("127.0.0.1", ports[k], timeout=10)
                c.request("GET", f"/?token={tok}")
                r = c.getresponse(); r.read()
                cks[k] = (r.getheader("Set-Cookie") or "").split(";")[0]
                c.close()
                conns[k] = http.client.HTTPConnection("127.0.0.1", ports[k], timeout=10)

            def wget(k, u):
                t0 = time.perf_counter_ns()
                conns[k].request("GET", u, headers={"Cookie": cks[k]})
                r = conns[k].getresponse(); b = r.read()
                return (time.perf_counter_ns() - t0) / 1e6, r.status, len(b)

            _, _, _ = wget("R", "/roots")
            conns["R"].request("GET", "/roots", headers={"Cookie": cks["R"]})
            body = conns["R"].getresponse().read()
            m_css = re.search(rb'href="([^"]*\.css[^"]*)"', body)
            css = m_css.group(1).decode() if m_css else "/ui/style.css"
            for u, runs in [("/ui/ping", 500), (css, 300), ("/firewall", 15), ("/roots", 8), ("/logs", 15), ("/storage", 5), ("/network", 5), ("/services", 5)]:
                T = {"R": [], "B": []}
                try:
                    for k in "RB":
                        for _ in range(2): wget(k, u)
                    for i in range(runs):
                        for k in ("RB" if i % 2 else "BR"):
                            ms, _, _ = wget(k, u)
                            T[k].append(ms)
                    rm, bm = statistics.median(T["R"]), statistics.median(T["B"])
                    lbl = f"web_{u.strip('/').replace('/', '_') or 'root'}"
                    results["workloads"][lbl] = {"rust_median_ms": round(rm, 3), "blood_median_ms": round(bm, 3)}
                    print(f"  {lbl:30s} ({runs:3d}x): rust={rm:.3f}ms | blood={bm:.3f}ms")
                except Exception as ex:
                    print(f"  web {u} error: {ex!r}")
            def rss_tree(pid):
                kids = [pid] + [int(x) for x in subprocess.run(["pgrep", "-P", str(pid)], capture_output=True, text=True).stdout.split()]
                tot = 0
                for q in kids:
                    try:
                        tot += sum(int(l.split()[1]) for l in open(f"/proc/{q}/status") if l.startswith("VmRSS:"))
                    except OSError:
                        pass
                return tot
            rrss, brss = rss_tree(procs["R"].pid), rss_tree(procs["B"].pid)
            results["workloads"]["web_rss_kib"] = {"rust_rss_kib": rrss, "blood_rss_kib": brss}
            print(f"  {'web_rss_kib':30s}: rust={rrss} KiB | blood={brss} KiB")
        finally:
            for c in conns.values():
                try: c.close()
                except Exception: pass
            for p in procs.values():
                p.terminate()
                try: p.wait(timeout=3)
                except Exception: p.kill()
            for lg in logs.values():
                lg.close()


def run_parity(work, selected):
    passed = 0
    failed = 0

    def record(ok, name, detail=""):
        nonlocal passed, failed
        if ok:
            passed += 1
            print(f"  [PASS] {name}")
        else:
            failed += 1
            print(f"  [FAIL] {name} {detail}")

    def eq_cli(name, r_cmd, b_cmd, norm_rust=None):
        r = subprocess.run(r_cmd, capture_output=True)
        b = subprocess.run(b_cmd, capture_output=True)
        r_out = r.stdout
        r_err = r.stderr
        if norm_rust is not None:
            r_out = norm_rust(r_out.decode("utf-8", errors="replace")).encode("utf-8")
            r_err = norm_rust(r_err.decode("utf-8", errors="replace")).encode("utf-8")
        ok = r.returncode == b.returncode and r_out == b.stdout and r_err == b.stderr
        record(
            ok,
            name,
            "" if ok else f"\n    rust  rc={r.returncode} out={r_out!r} err={r_err!r}\n    blood rc={b.returncode} out={b.stdout!r} err={b.stderr!r}",
        )

    print("=== PARITY CHECKS ===")

    if "power" in selected:
        # 1. power (Rust: rec-power)
        rp_r, rp_b = os.path.join(RUST_DIR, "rec-power"), os.path.join(BLOOD_DIR, "power")
        norm_pw = lambda s: s.replace("rec-power", "power")
        os.makedirs(f"{work}/sym/r", exist_ok=True)
        os.makedirs(f"{work}/sym/b", exist_ok=True)
        for alias in ["poweroff", "reboot", "halt", "shutdown"]:
            for side, src in [("r", rp_r), ("b", rp_b)]:
                dst = f"{work}/sym/{side}/{alias}"
                if not os.path.exists(dst):
                    os.symlink(src, dst)
        eq_cli("power --version", [rp_r, "--version"], [rp_b, "--version"], norm_rust=norm_pw)
        eq_cli("power --help", [rp_r, "--help"], [rp_b, "--help"], norm_rust=norm_pw)
        eq_cli("power no-action", [rp_r], [rp_b], norm_rust=norm_pw)
        eq_cli("power -fnp", [rp_r, "-fnp"], [rp_b, "-fnp"], norm_rust=norm_pw)
        eq_cli("power -z", [rp_r, "-z"], [rp_b, "-z"], norm_rust=norm_pw)
        eq_cli("power -d abc", [rp_r, "--reboot", "-d", "abc"], [rp_b, "--reboot", "-d", "abc"], norm_rust=norm_pw)
        eq_cli("power -d5", [rp_r, "--reboot", "-d5"], [rp_b, "--reboot", "-d5"], norm_rust=norm_pw)
        eq_cli("poweroff --help", [f"{work}/sym/r/poweroff", "--help"], [f"{work}/sym/b/poweroff", "--help"], norm_rust=norm_pw)
        eq_cli("shutdown --help", [f"{work}/sym/r/shutdown", "--help"], [f"{work}/sym/b/shutdown", "--help"], norm_rust=norm_pw)
        eq_cli("shutdown -r +5 bye", [f"{work}/sym/r/shutdown", "-r", "+5", "bye"], [f"{work}/sym/b/shutdown", "-r", "+5", "bye"], norm_rust=norm_pw)
        eq_cli("shutdown bad time", [f"{work}/sym/r/shutdown", "12:00"], [f"{work}/sym/b/shutdown", "12:00"], norm_rust=norm_pw)
        eq_cli("shutdown bad flag", [f"{work}/sym/r/shutdown", "-c"], [f"{work}/sym/b/shutdown", "-c"], norm_rust=norm_pw)

    if "guest" in selected:
        # 2. guest (Rust: recguest)
        rg_r, rg_b = os.path.join(RUST_DIR, "recguest"), os.path.join(BLOOD_DIR, "guest")
        norm_g = lambda s: s.replace("recguest", "guest")
        eq_cli("guest --version", [rg_r, "--version"], [rg_b, "--version"], norm_rust=norm_g)
        eq_cli("guest --help", [rg_r, "--help"], [rg_b, "--help"], norm_rust=norm_g)
        eq_cli("guest --bogus", [rg_r, "--bogus"], [rg_b, "--bogus"], norm_rust=norm_g)
        eq_cli("guest --port", [rg_r, "--port"], [rg_b, "--port"], norm_rust=norm_g)
        eq_cli("guest default port missing", [rg_r], [rg_b], norm_rust=norm_g)

        def qmp_seq(bin_path, tag):
            sp = f"{work}/ga-{tag}.sock"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(sp)
            srv.listen(1)
            proc = subprocess.Popen([bin_path, "--port", sp, "--dry-run-shutdown"], stderr=subprocess.PIPE)
            conn, _ = srv.accept()
            reqs = [
                b'junk\xff{"execute":"guest-ping"}\n',
                b'{"execute":"guest-sync","arguments":{"id":42}}\n',
                b'{"execute":"guest-sync-delimited","arguments":{"id":99}}\n',
                b'{"execute":"guest-info"}\n',
                b'{"execute":"guest-shutdown","arguments":{"mode":"powerdown"}}\n',
                b'{"execute":"guest-shutdown","arguments":{"mode":"reboot"}}\n',
                b'{"execute":"guest-exec"}\n',
                b'not json\n',
                b'{"foo":1}\n',
                b'\xff\xfe invalid utf8\n',
                b'{"execute":"guest-ping"} trailing\n',
                b'{"execute":"guest-ping",}\n',
                b'{"execute":"guest-ping","x":bad}\n',
                b'{"execute":123}\n',
            ]
            replies = []
            for req in reqs:
                conn.sendall(req)
                if b"powerdown" in req:
                    continue
                replies.append(recv_line(conn))
            conn.close()
            srv.close()
            proc.wait(timeout=5)
            return replies, proc.returncode, proc.stderr.read()

        rr, rrc, rerr = qmp_seq(rg_r, "r")
        br, brc, berr = qmp_seq(rg_b, "b")
        qmp_ok = rrc == brc == 0 and rerr.replace(b"recguest", b"guest") == berr and len(rr) == len(br)
        for i, (x, y) in enumerate(zip(rr, br)):
            if i < 4:
                if x.startswith(b"\xff") != y.startswith(b"\xff"):
                    qmp_ok = False
                if json.loads(x.lstrip(b"\xff").decode()) != json.loads(y.lstrip(b"\xff").decode()):
                    qmp_ok = False
            else:
                if json.loads(x.decode())["error"]["class"] != json.loads(y.decode())["error"]["class"]:
                    qmp_ok = False
        record(qmp_ok, "recguest QMP Unix socket protocol (8 frames + 0xFF sentinel + dry-run shutdown)")

    if "levitate-release-key" in selected:
        # 3. release-key
        rk_r = os.path.join(RUST_DIR, "levitate-release-key")
        rk_b = os.path.join(BLOOD_DIR, "levitate-release-key")
        eq_cli("release-key no args", [rk_r], [rk_b])
        eq_cli("release-key --help", [rk_r, "--help"], [rk_b, "--help"])
        eq_cli("release-key bad cmd", [rk_r, "bogus"], [rk_b, "bogus"])

        seed_b64 = base64.b64encode(bytes(range(32))).decode()
        plain_key = f"{work}/test.key"
        with open(plain_key, "w") as f:
            f.write(seed_b64 + "\n")
        pr = subprocess.run([rk_r, "public", "--allow-plain-key", plain_key], capture_output=True, text=True)
        pb = subprocess.run([rk_b, "public", "--allow-plain-key", plain_key], capture_output=True, text=True)
        record(pr.returncode == pb.returncode == 0 and pr.stdout == pb.stdout, "release-key public")
        pub_file = f"{work}/test.pub"
        with open(pub_file, "w") as f:
            f.write(pr.stdout)
        ppr = subprocess.run([rk_r, "paper", "--allow-plain-key", plain_key], capture_output=True, text=True)
        ppb = subprocess.run([rk_b, "paper", "--allow-plain-key", plain_key], capture_output=True, text=True)
        record(ppr.returncode == ppb.returncode == 0 and ppr.stdout == ppb.stdout, "release-key paper")

        dr = f"{work}/sig-r.bin"
        db = f"{work}/sig-b.bin"
        payload = b"blood-os-interop-check" * 200
        open(dr, "wb").write(payload)
        open(db, "wb").write(payload)
        subprocess.run([rk_r, "sign", "--allow-plain-key", plain_key, dr], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run([rk_b, "sign", "--allow-plain-key", plain_key, db], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        vr_b = subprocess.run([rk_b, "verify", dr, pub_file], capture_output=True, text=True)
        vb_r = subprocess.run([rk_r, "verify", db, pub_file], capture_output=True, text=True)
        record(vr_b.returncode == 0 and vb_r.returncode == 0 and open(dr + ".sig").read() == open(db + ".sig").read(),
               "release-key Ed25519 cross-tool sign/verify (deterministic sig match)")

        pw = "correct-horse-battery-staple"
        age_r, age_b = f"{work}/k-r.age", f"{work}/k-b.age"
        rc1, _ = run_pty([rk_r, "encrypt", plain_key, "--out", age_r, "--name", "k"], [("New passphrase", pw), ("again:", pw)])
        rc2, o2 = run_pty([rk_b, "public", age_r], [("Passphrase for", pw)])
        record(rc1 == 0 and rc2 == 0 and pr.stdout.strip() in o2, "release-key age Rust->Blood decrypt")
        rc3, _ = run_pty([rk_b, "encrypt", plain_key, "--out", age_b, "--name", "k"], [("New passphrase", pw), ("again:", pw)])
        rc4, o4 = run_pty([rk_r, "public", age_b], [("Passphrase for", pw)])
        record(rc3 == 0 and rc4 == 0 and pr.stdout.strip() in o4, "release-key age Blood->Rust decrypt")

        # token-encrypt + token (non-tty pipe check)
        tok_b = f"{work}/tok-b.age"
        tok_val = "ghp_ExampleBloodInteropToken123456"
        rc5, _ = run_pty([rk_b, "token-encrypt", "--out", tok_b], [("GitHub token", tok_val), ("New passphrase", pw), ("again:", pw)])
        rc6, o6 = run_pty([rk_r, "token", tok_b], [("Passphrase for", pw)])
        # rust token refuses tty on stdout!
        record(rc5 == 0 and rc6 == 1 and "never prints it on a terminal" in o6, "release-key token refuses tty stdout")
        rc7, o7 = run_pty([rk_b, "token", tok_b], [("Passphrase for", pw)])
        record(rc7 == 1 and "never prints it on a terminal" in o7, "release-key blood token refuses tty stdout")

    if "fstab" in selected:
        # 4. fstab (Rust: recfstab)
        rf_r, rf_b = os.path.join(RUST_DIR, "recfstab"), os.path.join(BLOOD_DIR, "fstab")
        for label, args in [
            ("fstab --version", ["--version"]),
            ("fstab /", ["/"]),
            ("fstab / --json", ["/", "--json"]),
            ("fstab / -U", ["/", "-U"]),
            ("fstab /nonexistent", ["/definitely-not-here-xyz"]),
            ("fstab /nonexistent --json", ["/definitely-not-here-xyz", "--json"]),
            ("fstab /etc/passwd", ["/etc/passwd"]),
        ]:
            r = subprocess.run([rf_r, *args], capture_output=True, text=True)
            b = subprocess.run([rf_b, *args], capture_output=True, text=True)
            if "--json" in args:
                sr = r.stdout if r.returncode == 0 else r.stderr
                sb = b.stdout if b.returncode == 0 else b.stderr
                ok = r.returncode == b.returncode and json.loads(sr) == json.loads(sb)
            else:
                ok = (
                    r.returncode == b.returncode
                    and r.stdout.replace("recfstab", "fstab") == b.stdout
                    and r.stderr.replace("recfstab", "fstab") == b.stderr
                )
            record(ok, label)

    if "iso" in selected:
        # 5. iso (Rust: reciso)
        ri_r, ri_b = os.path.join(RUST_DIR, "reciso"), os.path.join(BLOOD_DIR, "iso")
        eq_cli("iso --version", [ri_r, "--version"], [ri_b, "--version"], norm_rust=lambda s: s.replace("reciso", "iso"))

        kern = f"{work}/vmlinuz"
        initrd = f"{work}/initramfs.img"
        rootfs = f"{work}/rootfs.erofs"
        extra = f"{work}/hello.txt"
        make_synthetic_kernel(kern, 512 * 1024)
        open(initrd, "wb").write(b"INITRD" * 16384)
        open(rootfs, "wb").write(b"EROFS" * 1024 * 1024)
        open(extra, "w").write("extra-file-content\n")

        iso_r = f"{work}/rust.iso"
        iso_b = f"{work}/blood.iso"
        iso_args_common = [
            "-k", kern, "-i", initrd, "-r", rootfs, "-l", "BLOODTEST",
            "--build-uki", "Normal::blood-live.efi",
            "--build-uki", "Emergency:emergency:blood-emergency.efi",
            "--extra-file", f"{extra}:boot/hello.txt",
            "--os-name", "BloodOS", "--os-id", "bloodos", "--os-version", "0.1",
            "--systemd-boot", EFI_BOOT, "--uki-stub", EFI_STUB, "-q",
        ]
        rr_iso = subprocess.run([ri_r, *iso_args_common, "-o", iso_r], capture_output=True, text=True)
        rb_iso = subprocess.run([ri_b, *iso_args_common, "-o", iso_b], capture_output=True, text=True)
        if rr_iso.returncode == 0 and rb_iso.returncode == 0:
            lr = sorted(subprocess.check_output(["xorriso", "-indev", iso_r, "-find"], stderr=subprocess.DEVNULL, text=True).splitlines())
            lb = sorted(subprocess.check_output(["xorriso", "-indev", iso_b, "-find"], stderr=subprocess.DEVNULL, text=True).splitlines())
            record(lr == lb, f"reciso ISO tree parity ({len(lb)} entries)")

            # Check .sha512 validity
            sha_line = open(f"{work}/blood.sha512").read().strip()
            actual_sha = hashlib.sha256()
            h512 = hashlib.sha512()
            with open(iso_b, "rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h512.update(chunk)
            record(sha_line == f"{h512.hexdigest()}  blood.iso", "reciso .sha512 matches ISO")

            # Extract loader.conf and entries and compare byte-for-byte
            ext_r = f"{work}/ext-r"
            ext_b = f"{work}/ext-b"
            os.makedirs(ext_r, exist_ok=True)
            os.makedirs(ext_b, exist_ok=True)
            for iso_p, dst in [(iso_r, ext_r), (iso_b, ext_b)]:
                subprocess.run(["xorriso", "-osirrox", "on", "-indev", iso_p, "-extract", "/loader", f"{dst}/loader"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
            same_loader = True
            for rel in ["loader.conf", "entries/blood-live.conf", "entries/blood-live-safe.conf", "entries/blood-emergency.conf"]:
                if open(f"{ext_r}/loader/{rel}").read() != open(f"{ext_b}/loader/{rel}").read():
                    same_loader = False
            safe_conf = open(f"{ext_b}/loader/entries/blood-live-safe.conf").read()
            has_live_dir = any("EFI/live" in e for e in lb)
            record(same_loader and has_live_dir and "root=LABEL=" in safe_conf and "nomodeset" in safe_conf,
                   "reciso loader.conf & entries/*.conf byte-identical (EFI/live + safe cmdline)")

            # --no-checksum removes stale .sha512
            rb_nc = subprocess.run([ri_b, *iso_args_common, "--no-checksum", "-o", iso_b], capture_output=True, text=True)
            record(rb_nc.returncode == 0 and not os.path.exists(f"{work}/blood.sha512"), "reciso --no-checksum removes stale .sha512")
        else:
            record(False, "reciso end-to-end ISO build", f"rust rc={rr_iso.returncode} {rr_iso.stderr!r} blood rc={rb_iso.returncode} {rb_iso.stderr!r}")

    if "agent" in selected:
        run_agent_parity(work, record, eq_cli)

    if "firewall" in selected:
        run_firewall_parity(work, record, eq_cli)

    if "init" in selected:
        run_init_parity(work, record, eq_cli)

    if "part" in selected:
        run_part_parity(work, record, eq_cli)

    if "boot" in selected:
        run_boot_parity(work, record, eq_cli)

    if "strap" in selected:
        run_strap_parity(work, record, eq_cli)

    if "ab" in selected:
        run_ab_parity(work, record, eq_cli)

    if "mcp" in selected:
        run_mcp_parity(work, record, eq_cli)

    if "install-split" in selected:
        run_install_split_parity(work, record, eq_cli)

    if "update" in selected:
        run_update_parity(work, record, eq_cli)

    run_software_parity(work, record, selected)

    print(f"Parity total: {passed} passed, {failed} failed\n")
    return passed, failed


def run_benchmarks(work, selected):
    results = {"binaries": {}, "startup": {}, "workloads": {}}
    stripped_dir = f"{work}/stripped"
    os.makedirs(stripped_dir, exist_ok=True)
    bench_tools = [t for t in TOOLS if t in selected]

    if bench_tools:
        print("=== BINARY SIZES ===")
    for t in bench_tools:
        r_bin = os.path.join(RUST_DIR, RUST_BIN[t])
        b_bin = os.path.join(BLOOD_DIR, t)
        b_strip = os.path.join(stripped_dir, t)
        shutil.copy2(b_bin, b_strip)
        subprocess.run(["strip", b_strip], check=True)
        r_sz = os.path.getsize(r_bin)
        b_sz = os.path.getsize(b_bin)
        bs_sz = os.path.getsize(b_strip)
        results["binaries"][t] = {"rust_bytes": r_sz, "blood_raw_bytes": b_sz, "blood_stripped_bytes": bs_sz}
        print(f"  {t:22s} rust={r_sz/1024:7.1f} KiB | blood_raw={b_sz/1024:7.1f} KiB | blood_stripped={bs_sz/1024:7.1f} KiB")

    if bench_tools:
        print("\n=== COLD STARTUP (--version, 100 runs) & PEAK RSS ===")
    for t in bench_tools:
        r_bin = os.path.join(RUST_DIR, RUST_BIN[t])
        b_bin = os.path.join(BLOOD_DIR, t)
        rm, rp95 = time_cmd_runs([r_bin, "--version"], warmup=5, runs=100)
        bm, bp95 = time_cmd_runs([b_bin, "--version"], warmup=5, runs=100)
        _, _, r_rss = get_peak_rss_kib([r_bin, "--version"])
        _, _, b_rss = get_peak_rss_kib([b_bin, "--version"])
        results["startup"][t] = {
            "rust_median_ms": round(rm, 3), "rust_p95_ms": round(rp95, 3), "rust_rss_kib": r_rss,
            "blood_median_ms": round(bm, 3), "blood_p95_ms": round(bp95, 3), "blood_rss_kib": b_rss,
        }
        print(f"  {t:22s} rust={rm:.3f}ms (p95 {rp95:.3f}ms, {r_rss} KiB) | blood={bm:.3f}ms (p95 {bp95:.3f}ms, {b_rss} KiB)")

    print("\n=== WORKLOAD BENCHMARKS ===")

    if "power" in selected:
        # 1. power: symlink shutdown -r +5
        rp_r_sym = f"{work}/sym/r/shutdown"
        rp_b_sym = f"{work}/sym/b/shutdown"
        rm, rp95 = time_cmd_runs([rp_r_sym, "-r", "+5", "maint"], warmup=5, runs=100)
        bm, bp95 = time_cmd_runs([rp_b_sym, "-r", "+5", "maint"], warmup=5, runs=100)
        results["workloads"]["power_shutdown_dispatch"] = {
            "rust_median_ms": round(rm, 3), "rust_p95_ms": round(rp95, 3),
            "blood_median_ms": round(bm, 3), "blood_p95_ms": round(bp95, 3),
        }
        print(f"  power shutdown -r +5 (100x): rust={rm:.3f}ms | blood={bm:.3f}ms")

    if "guest" in selected:
        # 2. recguest: 20,000 sequential QMP requests over Unix socket
        N_REQ = 20000
        qmp_reqs = [
            b'{"execute":"guest-ping"}\n',
            b'{"execute":"guest-sync","arguments":{"id":123456}}\n',
            b'{"execute":"guest-sync-delimited","arguments":{"id":789012}}\n',
            b'{"execute":"guest-info"}\n',
        ]

        def bench_qmp(bin_path, tag):
            sp = f"{work}/bench-ga-{tag}.sock"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(sp)
            srv.listen(1)
            proc = subprocess.Popen([bin_path, "--port", sp], stderr=subprocess.DEVNULL)
            conn, _ = srv.accept()
            # warmup
            for i in range(200):
                conn.sendall(qmp_reqs[i & 3])
                recv_line(conn)
            lats = []
            t_start = time.perf_counter_ns()
            for i in range(N_REQ):
                t0 = time.perf_counter_ns()
                conn.sendall(qmp_reqs[i & 3])
                recv_line(conn)
                lats.append((time.perf_counter_ns() - t0) / 1e3)  # microseconds
            total_s = (time.perf_counter_ns() - t_start) / 1e9
            rss = 0
            try:
                with open(f"/proc/{proc.pid}/status") as sf:
                    for line in sf:
                        if line.startswith("VmHWM:"):
                            rss = int(line.split()[1])
            except OSError:
                pass
            conn.close()
            srv.close()
            proc.wait(timeout=5)
            return {
                "total_s": round(total_s, 4),
                "req_per_sec": round(N_REQ / total_s, 0),
                "mean_us": round(statistics.mean(lats), 2),
                "p99_us": round(pct(lats, 99), 2),
                "peak_rss_kib": rss,
            }

        qr = bench_qmp(os.path.join(RUST_DIR, "recguest"), "r")
        qb = bench_qmp(os.path.join(BLOOD_DIR, "guest"), "b")
        results["workloads"]["guest_qmp_20k"] = {"rust": qr, "blood": qb}
        print(f"  guest QMP 20k reqs: rust={qr['req_per_sec']:.0f} req/s (mean {qr['mean_us']}us, p99 {qr['p99_us']}us, {qr['peak_rss_kib']} KiB) | blood={qb['req_per_sec']:.0f} req/s (mean {qb['mean_us']}us, p99 {qb['p99_us']}us, {qb['peak_rss_kib']} KiB)")

    if "levitate-release-key" in selected:
        # 3. release-key: 64 MiB sign & verify, 1 MiB verify 30x, age scrypt N=2^18 encrypt/decrypt
        rk_r = os.path.join(RUST_DIR, "levitate-release-key")
        rk_b = os.path.join(BLOOD_DIR, "levitate-release-key")
        plain_key = f"{work}/test.key"
        pub_file = f"{work}/test.pub"
        big_file = f"{work}/big-64m.bin"
        with open(big_file, "wb") as f:
            block = os.urandom(1 << 20)
            for _ in range(64):
                f.write(block)
        med_file = f"{work}/med-1m.bin"
        with open(med_file, "wb") as f:
            f.write(os.urandom(1 << 20))
        subprocess.run([rk_r, "sign", "--allow-plain-key", plain_key, med_file], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        rs64, _ = time_cmd_runs([rk_r, "sign", "--allow-plain-key", plain_key, big_file], warmup=1, runs=3)
        bs64, _ = time_cmd_runs([rk_b, "sign", "--allow-plain-key", plain_key, big_file], warmup=1, runs=3)
        rv64, _ = time_cmd_runs([rk_r, "verify", big_file, pub_file], warmup=1, runs=3)
        bv64, _ = time_cmd_runs([rk_b, "verify", big_file, pub_file], warmup=1, runs=3)
        rv1, _ = time_cmd_runs([rk_r, "verify", med_file, pub_file], warmup=2, runs=30)
        bv1, _ = time_cmd_runs([rk_b, "verify", med_file, pub_file], warmup=2, runs=30)
        _, _, rs64_rss = get_peak_rss_kib([rk_r, "sign", "--allow-plain-key", plain_key, big_file])
        _, _, bs64_rss = get_peak_rss_kib([rk_b, "sign", "--allow-plain-key", plain_key, big_file])
        results["workloads"]["release_key_sign_64m"] = {"rust_ms": round(rs64, 2), "blood_ms": round(bs64, 2), "rust_rss_kib": rs64_rss, "blood_rss_kib": bs64_rss}
        results["workloads"]["release_key_verify_64m"] = {"rust_ms": round(rv64, 2), "blood_ms": round(bv64, 2)}
        results["workloads"]["release_key_verify_1m"] = {"rust_ms": round(rv1, 2), "blood_ms": round(bv1, 2)}
        print(f"  release-key sign 64 MiB:   rust={rs64:.1f}ms ({rs64_rss} KiB) | blood={bs64:.1f}ms ({bs64_rss} KiB)")
        print(f"  release-key verify 64 MiB: rust={rv64:.1f}ms | blood={bv64:.1f}ms")
        print(f"  release-key verify 1 MiB:  rust={rv1:.2f}ms | blood={bv1:.2f}ms")

        # age scrypt N=2^18 encrypt + decrypt
        pw = "correct-horse-battery-staple"
        enc_r_t, enc_b_t, dec_r_t, dec_b_t = [], [], [], []
        for i in range(3):
            out_r = f"{work}/bench-r-{i}.age"
            out_b = f"{work}/bench-b-{i}.age"
            t0 = time.perf_counter()
            rc, _ = run_pty([rk_r, "encrypt", plain_key, "--out", out_r, "--name", "b"], [("New passphrase", pw), ("again:", pw)])
            assert rc == 0
            enc_r_t.append(time.perf_counter() - t0)
            t0 = time.perf_counter()
            rc, _ = run_pty([rk_b, "encrypt", plain_key, "--out", out_b, "--name", "b"], [("New passphrase", pw), ("again:", pw)])
            assert rc == 0
            enc_b_t.append(time.perf_counter() - t0)
            t0 = time.perf_counter()
            rc, _ = run_pty([rk_r, "public", out_r], [("Passphrase for", pw)])
            assert rc == 0
            dec_r_t.append(time.perf_counter() - t0)
            t0 = time.perf_counter()
            rc, _ = run_pty([rk_b, "public", out_b], [("Passphrase for", pw)])
            assert rc == 0
            dec_b_t.append(time.perf_counter() - t0)
        results["workloads"]["release_key_age_scrypt_18"] = {
            "rust_encrypt_s": round(statistics.median(enc_r_t), 3),
            "blood_encrypt_s": round(statistics.median(enc_b_t), 3),
            "rust_decrypt_s": round(statistics.median(dec_r_t), 3),
            "blood_decrypt_s": round(statistics.median(dec_b_t), 3),
        }
        print(f"  release-key age encrypt (N=2^18): rust={statistics.median(enc_r_t):.3f}s | blood={statistics.median(enc_b_t):.3f}s")
        print(f"  release-key age decrypt (N=2^18): rust={statistics.median(dec_r_t):.3f}s | blood={statistics.median(dec_b_t):.3f}s")

    if "fstab" in selected:
        # 4. fstab live run on /
        rf_r, rf_b = os.path.join(RUST_DIR, "recfstab"), os.path.join(BLOOD_DIR, "fstab")
        rf_rm, _ = time_cmd_runs([rf_r, "/"], warmup=2, runs=20)
        rf_bm, _ = time_cmd_runs([rf_b, "/"], warmup=2, runs=20)
        rf_rjm, _ = time_cmd_runs([rf_r, "/", "--json"], warmup=2, runs=20)
        rf_bjm, _ = time_cmd_runs([rf_b, "/", "--json"], warmup=2, runs=20)
        _, _, rf_rrss = get_peak_rss_kib([rf_r, "/"])
        _, _, rf_brss = get_peak_rss_kib([rf_b, "/"])
        results["workloads"]["fstab_live_root"] = {
            "rust_plain_ms": round(rf_rm, 2), "blood_plain_ms": round(rf_bm, 2),
            "rust_json_ms": round(rf_rjm, 2), "blood_json_ms": round(rf_bjm, 2),
            "rust_rss_kib": rf_rrss, "blood_rss_kib": rf_brss,
        }
        print(f"  fstab / plain (20x): rust={rf_rm:.2f}ms ({rf_rrss} KiB) | blood={rf_bm:.2f}ms ({rf_brss} KiB)")
        print(f"  fstab / --json (20x): rust={rf_rjm:.2f}ms | blood={rf_bjm:.2f}ms")

    if "iso" in selected:
        # 5. iso: 32 MiB rootfs + 2 parallel UKIs + os-release + .sha512
        ri_r, ri_b = os.path.join(RUST_DIR, "reciso"), os.path.join(BLOOD_DIR, "iso")
        kern32 = f"{work}/vmlinuz-b"
        initrd32 = f"{work}/initrd-b.img"
        rootfs32 = f"{work}/rootfs-32m.erofs"
        make_synthetic_kernel(kern32, 2 * 1024 * 1024)
        open(initrd32, "wb").write(b"INITRD" * 256 * 1024)
        with open(rootfs32, "wb") as f:
            block = os.urandom(1 << 20)
            for _ in range(32):
                f.write(block)
        iso_args = [
            "-k", kern32, "-i", initrd32, "-r", rootfs32, "-l", "BENCHISO",
            "--build-uki", "Normal::bench-live.efi",
            "--build-uki", "Emergency:emergency:bench-emergency.efi",
            "--os-name", "BloodOS", "--os-id", "bloodos", "--os-version", "0.1",
            "--systemd-boot", EFI_BOOT, "--uki-stub", EFI_STUB, "-q",
        ]
        ri_rt, ri_bt = [], []
        ri_rrss, ri_brss = 0, 0
        for i in range(3):
            _, dt, rss = get_peak_rss_kib([ri_r, *iso_args, "-o", f"{work}/br-{i}.iso"])
            ri_rt.append(dt / 1000.0)
            ri_rrss = max(ri_rrss, rss)
            _, dt, rss = get_peak_rss_kib([ri_b, *iso_args, "-o", f"{work}/bb-{i}.iso"])
            ri_bt.append(dt / 1000.0)
            ri_brss = max(ri_brss, rss)
        results["workloads"]["reciso_32m_2uki"] = {
            "rust_median_s": round(statistics.median(ri_rt), 3),
            "blood_median_s": round(statistics.median(ri_bt), 3),
            "rust_rss_kib": ri_rrss,
            "blood_rss_kib": ri_brss,
        }
        print(f"  reciso 32 MiB + 2 UKIs (3x): rust={statistics.median(ri_rt):.3f}s ({ri_rrss} KiB) | blood={statistics.median(ri_bt):.3f}s ({ri_brss} KiB)")

    if "agent" in selected:
        run_agent_benchmarks(work, results, stripped_dir)

    if "firewall" in selected:
        run_firewall_benchmarks(work, results, stripped_dir)

    run_wave1_benchmarks(work, results, stripped_dir, selected)

    run_wave2_benchmarks(work, results, stripped_dir, selected)

    run_wave3_benchmarks(work, results, stripped_dir, selected)

    run_software_benchmarks(work, results, stripped_dir, selected)

    return results


def main():
    parser = argparse.ArgumentParser(description="Parity + Rust vs Blood benchmarks")
    parser.add_argument("--only", help="Comma-separated list of tools to run", default="")
    parser.add_argument("--allow-fail", action="store_true", help="Proceed to benchmarks even if parity checks fail (e.g. upstream version drift)")
    args = parser.parse_args()
    if args.only:
        selected = {t.strip() for t in args.only.split(",") if t.strip()}
    else:
        selected = set(ALL_TOOLS)
    with tempfile.TemporaryDirectory(prefix="blood-bench-") as work:
        passed, failed = run_parity(work, selected)
        if failed > 0 and not args.allow_fail:
            print(f"Aborting benchmark: {failed} parity check(s) failed.")
            sys.exit(1)
        results = run_benchmarks(work, selected)
        results["parity"] = {"passed": passed, "failed": failed}
        out_path = "/tmp/blood-bench-results.json"
        with open(out_path, "w") as f:
            json.dump(results, f, indent=2)
        print(f"\nSaved raw results to {out_path}")


if __name__ == "__main__":
    main()
