# Blood OS: Tool Rewrites & Rust vs Blood Performance Comparison

Rewrite of 7 standalone tool packages (10 binaries total) from `tools/` in **Blood `v0.0.25`** (this repository) with full CLI, protocol, cryptographic, and exit-code parity against the existing Rust release builds (`target/release/`), followed by end-to-end parity verification and performance benchmarking.

> **Important caveat (Blood v0.0.25 pre-alpha):** Blood's maintainers mark the compiler as early pre-alpha with unaudited cryptography (`std.crypto`) and known ownership-checker gaps. These Blood binaries (compiled to `.artifacts/blood/`) are for evaluation and benchmarking only — they do not replace the Rust tools shipped in LevitateOS/EmberOS/AcornOS releases.
>
> **Do not use `release-key` until audited:** `release-key/` is retained strictly for parity checks and benchmarking. Do **not** use it for real keys, tokens, or release signatures until Blood's `std.crypto` (`ed25519`, `sha256`, `scrypt`, `hkdf`, `hmac`, `chacha20_poly1305`) passes an independent security audit.

## 1. Rewritten Tools

| Tool (Blood ← Rust) | Rust source | Blood source | LOC (Rust → Blood) | Scope |
|---|---|---|---|---|
| `power` ← `rec-power` | `tools/recboot/src/bin/rec_power.rs` | `power/` | 241 → 359 | OpenRC fast `poweroff`/`reboot`/`halt`/`shutdown` helper (`argv[0]` symlink dispatch via `/proc/self/cmdline`, `fork`/`setsid`/`flock`/`sync`/`reboot`) |
| `guest` ← `recguest` | `tools/recguest/src/main.rs` | `guest/` | 265 → 298 | QEMU guest agent (QMP JSON-RPC over Unix socket or virtio-serial, `0xFF` sentinel flush & delimited sync, 5-command allowlist) |
| `levitate-release-key` | `tools/release-key/src/main.rs` | `release-key/` | 709 → 1,148 | Offline Ed25519 signer/verifier + full `age-encryption.org/v1` scrypt (`N=2^18`) + HKDF-SHA256 + HMAC-SHA256 + ChaCha20-Poly1305 STREAM, `prctl(PR_SET_DUMPABLE, 0)`, `/dev/tty` echo-off `termios` prompts, `getrandom` (**do not use until audited**) |
| `fstab` ← `recfstab` | `tools/recstrap/src/{bin/recfstab,fstab,output,error}.rs` + `target-root` subset | `fstab/` | ~1,400 → 1,012 | `/proc/self/mountinfo` parser, `swapon`/`lsblk`/`blkid` + LUKS sysfs backing detection, ESP `umask=0077`, octal escape/unescape, `--write`/`--replace` durable atomic write, `E0NN` exit codes, JSON schema v1 |
| `iso` ← `reciso` (+ `recuki`) | `tools/reciso/src/*` + `tools/recuki/src/lib.rs` | `iso/` | 1,166 → ~1,070 | Multi-UKI UEFI ISO builder (parallel `ukify` via `std.sys.spawn_io`, PE section reader, `systemd-sbsign`/`sbsign` signer, FAT16 `efiboot.img` via `mkfs.fat`/`mmd`/`mcopy`, `xorriso`, `.sha512`) |
| `agent` ← `recagent` (4 binaries) | `tools/recagent/src/*.rs` (27 files) | `agent/` (`*.blood` + `sys_shim.c`) | 6,803 → 6,847 + 880 C shim | AI mark launcher, PAM check helper, mark starter, rule watcher (`poll` + `fork`), systemd/OpenRC/container service runner, PTY relay, Landlock v6 / seccomp BPF / cgroup BPF loopback walls (`sys_shim.c` mirrors Rust's `libc` crate) |
| `firewall` ← `recfirewall` | `tools/recfirewall/src/*.rs` + `src/firewalld/*.rs` | `firewall/` (`*.blood` + `sys_shim.c`) | 7,383 → 7,530 + 752 C shim | nftables firewall manager (`state`, `change`, `check`, `load`, `hold`), line-aware TOML parser, netlink table lock & `v6only` dump, socket inspection, `unshare` nft validation, firewalld XML/zone/policy/service migration (264 known services, 12 stock zones) |

Total: **~18,260 lines** of Blood + **1,632 lines** of thin Linux syscall C shims (`agent/sys_shim.c` 880 + `firewall/sys_shim.c` 752).

> **Note on naming:** All `rec*` prefixes have been removed from the Blood rewrites (`power`, `guest`, `fstab`, `iso`, `agent`, `agent-launcher`, `agent-start`, `agent-check`, `firewall`, including runtime paths `/run/agent`, `/var/lib/agent`, `/etc/firewall.toml`, env vars `FIREWALL_*`/`AGENT_WINDOW`, unit names, nftables table `firewall`, and wire magic `agentv01`). External LevitateOS tools not yet rewritten (`recab`, `recmcp`, `recstrap`, `Recipe`) and firewalld's stock `"recweb"` catalog entry retain their existing names.

## 2. Environment & Toolchain

- **CPU:** Intel Xeon E3-1230 v5 @ 3.40 GHz (Skylake, x86_64 AVX2)
- **OS / libc / Clang:** Linux x86_64, glibc 2.39, Clang 22.1.8
- **Rust baseline:** workspace `release` profile (`opt-level = 3`, `lto = true`, `strip = true`), built with `cargo build --release -p recboot --bin rec-power -p recguest --bin recguest -p release-key --bin levitate-release-key -p recstrap --bin recfstab -p reciso --bin reciso` (52.42 s)
- **Blood:** `blood 0.0.25` (store vintage `#e480e909`), default native release build (`blood build <entry> -o ../.artifacts/blood/<bin>`)
- **Harness:** [`bench/compare.py`](../bench/compare.py) (raw output saved to `/tmp/blood-bench-results.json`)
- **Note on load:** Initial tables for the first 5 tools come from an uncontended run of `bench/compare.py`. The `recagent` run and `reciso` follow-up (`spawn_io` fix) ran while other system builds were active on the host (load average ~11–18), so `reciso` multi-second I/O timings showed heavy variance (Rust ranged 1.871 s–21.784 s across invocations; Blood ran 2.939 s in an earlier post-fix run and 18.096 s–68.652 s under heavy contention). Re-run `python3 bench/compare.py --only reciso` when the host is idle for final steady-state `reciso` numbers.

## 3. Parity Verification

**142 / 142 automated parity checks passed, 0 failed:**

- `rec-power` (12/12): `--version`, `--help`, no action, `-fnp`, `-z`, `-d abc`, `-d5`, symlinked `poweroff --help`, `shutdown --help`, `shutdown -r +5 bye`, `shutdown 12:00`, `shutdown -c` — byte-for-byte identical stdout, stderr, and exit codes.
- `recguest` (6/6): `--version`, `--help`, `--bogus`, `--port`, missing default port, plus 8-frame QMP Unix socket session (`0xFF` input flush, `guest-ping`, `guest-sync`, `guest-sync-delimited` leading `0xFF`, `guest-info`, `guest-shutdown --dry-run-shutdown`, unknown mode, `guest-exec` refusal, invalid JSON, missing `execute`).
- `levitate-release-key` (10/10): no args, `--help`, bad command, plain-key refusal, `public`, `paper`, deterministic Ed25519 cross-tool sign/verify (Rust ↔ Blood, identical `.sig` bytes), **`age-encryption.org/v1` scrypt (`N=2^18`) cross-tool encrypt/decrypt both ways** (Rust → Blood and Blood → Rust via PTY `/dev/tty`), `token-encrypt` + `token` tty-stdout refusal on both Rust and Blood.
- `recfstab` (7/7): `--version`, `/`, `/ --json`, `/ -U`, `/nonexistent`, `/nonexistent --json`, `/etc/passwd` — exact exit codes (`0`, `1`, `2`, `27`) and identical JSON error payloads.
- `reciso` (5/5): `--version`, full end-to-end 2-UKI UEFI ISO build against `.artifacts/kernel/acorn/current-bundle/staging/boot/vmlinuz` and `/usr/lib/systemd/boot/efi/{systemd-bootx64.efi,linuxx64.efi.stub}` — identical `xorriso -find` tree (21 entries), byte-identical `loader.conf` and `entries/*.conf`, valid `.sha512` matching ISO digest, and `--no-checksum` removing stale `.sha512`.
- `recagent` (36/36): `--version` on all 4 binaries, `--help` / `run --help` / `rules --help` / bogus command, `recagent-check` (`auth`, `session`, `opened`, `closed`, missing/bogus arg), `recagent-start` (`--find sh`, `--find missing`, invalid args, `--ended` for `exited 42` / `killed TERM` / `dumped SEGV`), `recagent list` / `--json` / `--all --json`, `recagent notice` / `--starts`, `recagent rules list` / `--json` / non-root `add` validation (plain & `--json`), `recagent stop --user root`, `recagent resume`, `recagent run` (no arg & no socket), `recagent open` (non-interactive fallback), `recagent-launcher` (invalid args, non-root `--yes`).
- `recfirewall` (66/66): `--version`, `--help` (`state`, `change`, `check`, `load`), unknown flag / unknown subcommand (plain & `--json`), `state` & `state --json` on shipped, empty, missing, rich (`private`, `anywhere`, `multicast`, CIDR list, port range, `by`, `since`), and 5 invalid configs (syntax, bad port, bad CIDR, multicast-on-tcp, unknown field), `change --preview` & `--preview --json` (`open 8096 private`, `open 22 anywhere` unchanged, `open` range + CIDR list + `--by`, `close 22` SSH warning, `close 6005` `part_of_opening`, `close 9999` unchanged, 7 missing/wrong arg cases, non-root `needs_root`), `check` & `check --json` (`22/tcp`, lan, loopback, `1/tcp`, `6000-6010/tcp`, invalid IP), `load` / `load --json` (`needs_root`), `hold` (`needs_root`).

## 4. Binary Sizes

| Tool | Rust (LTO + stripped) | Blood (raw) | Blood (after `strip`) | Delta (stripped) |
|---|---:|---:|---:|---:|
| `rec-power` | 347.6 KiB | 555.1 KiB | 554.8 KiB | +59.6% |
| `recguest` | 432.3 KiB | 619.1 KiB | 618.8 KiB | +43.1% |
| `levitate-release-key` | 1,086.0 KiB | 743.1 KiB | 742.8 KiB | **-31.6%** |
| `recfstab` | 859.5 KiB | 707.1 KiB | 706.8 KiB | **-17.8%** |
| `reciso` | 946.0 KiB | 795.1 KiB | 794.8 KiB | **-16.0%** |
| `recagent` | 774.0 KiB | 935.2 KiB | 934.9 KiB | +20.8% |
| `recagent-launcher` | 1,330.3 KiB | 1,203.2 KiB | 1,202.9 KiB | **-9.6%** |
| `recagent-start` | 432.8 KiB | 403.2 KiB | 402.9 KiB | **-6.9%** |
| `recagent-check` | 615.6 KiB | 703.2 KiB | 702.9 KiB | +14.2% |
| `recfirewall` | 2,117.3 KiB | 1,295.2 KiB | 1,294.9 KiB | **-38.8%** |

Blood ships binaries effectively pre-stripped (~0.3 KiB stripped delta). Dropping `std.tasks.PoolTasks` in `reciso` (switching to `std.sys.spawn_io`) shrank `reciso` by another 40 KiB (835.1 → 795.1 KiB). On `levitate-release-key`, `recfstab`, `reciso`, `recagent-launcher`, `recagent-start`, and `recfirewall`, Blood is **7%–39% smaller** than Rust LTO+stripped.

## 5. Build Times & Cold CLI Startup

### Build times (from clean Blood compile)

| Tool | Blood `blood build` wall time |
|---|---:|
| `rec-power` | 13.38 s |
| `recguest` | 4.51 s |
| `levitate-release-key` | 12.74 s |
| `recfstab` | 13.09 s |
| `reciso` (post-fix `spawn_io`) | 7.2 s |
| `recagent` (all 4 binaries, `--release`) | ~127 s |
| `recfirewall` (`--release`, full clean build) | 26 s |
| **First 5 Rust baselines (`cargo build --release`)** | **52.42 s** |
| **Rust `recagent` (all 4 binaries, `--release`)** | **22.60 s** |
| **Rust `recfirewall` (`cargo build --release -p recfirewall`)** | **44.01 s** |

Total Blood wall time across the first 5 sequential builds was ~54.1 s (comparable to Rust's single parallel workspace invocation). `recfirewall` built in **26 s** vs Rust's **44.01 s** (~1.7x faster clean compile). Full `blood check` across all 7 packages (including all 29 `recagent/` files and 22 `recfirewall/` files) passes cleanly (`ok: check`).

### Cold startup (`--version`, 100 runs after 5 warmups)

| Tool | Rust median (p95) | Blood median (p95) |
|---|---:|---:|
| `rec-power` | 1.906 ms (3.019 ms) | 2.000 ms (3.043 ms) |
| `recguest` | 1.987 ms (3.012 ms) | **1.481 ms** (2.852 ms) |
| `levitate-release-key` | 2.026 ms (3.103 ms) | **1.842 ms** (2.875 ms) |
| `recfstab` | 1.946 ms (3.188 ms) | 1.973 ms (3.073 ms) |
| `reciso` (post-fix) | 0.869 ms (1.037 ms) | **0.742 ms** (0.919 ms) |
| `recagent` | 0.836 ms (1.020 ms) | **0.766 ms** (0.929 ms) |
| `recagent-launcher` | 0.813 ms (0.966 ms) | **0.732 ms** (0.828 ms) |
| `recagent-start` | 0.777 ms (0.962 ms) | **0.683 ms** (0.839 ms) |
| `recagent-check` | 0.804 ms (1.034 ms) | **0.713 ms** (0.875 ms) |
| `recfirewall` | 1.862 ms (2.926 ms) | **1.785 ms** (2.909 ms) |

Startup latency is tied or slightly favors Blood (faster by ~0.07–0.13 ms across all 6 newly measured binaries).

## 6. Real Workload Benchmarks

| Workload | Rust | Blood | Comparison |
|---|---:|---:|---|
| `rec-power`: symlink `shutdown -r +5 maint` (100x, median) | 1.971 ms (p95 2.952 ms) | **1.747 ms** (p95 2.965 ms) | Blood **1.13x faster** |
| `recguest`: 20,000 sequential QMP reqs over Unix socket | 4,225 req/s (mean 235.67 µs, p99 929.75 µs, **1,968 KiB** VmHWM) | **4,270 req/s** (mean 233.16 µs, p99 913.60 µs, **1,876 KiB** VmHWM) | Blood **1.01x faster**, **4.7% lower RSS** |
| `levitate-release-key`: `sign` 64 MiB (3x, median) | 1,109.40 ms (68,224 KiB*) | **693.83 ms** (67,664 KiB*) | Blood **1.60x faster**, ~same RSS |
| `levitate-release-key`: `verify` 64 MiB (3x, median) | 832.60 ms | **516.87 ms** | Blood **1.61x faster** |
| `levitate-release-key`: `verify` 1 MiB (30x, median) | 14.43 ms | **9.46 ms** | Blood **1.53x faster** |
| `levitate-release-key`: `age` encrypt (`scrypt N=2^18`, 3x, median) | **1.116 s** | 1.185 s | Rust **1.06x faster** |
| `levitate-release-key`: `age` decrypt (`scrypt N=2^18`, 3x, median) | **1.050 s** | 1.139 s | Rust **1.08x faster** |
| `recfstab`: live `/` plain (20x, median) | **48.48 ms** (16,844 KiB*) | 50.99 ms (16,844 KiB*) | Rust **1.05x faster** (dominated by `swapon`/`lsblk`/`blkid` subprocesses) |
| `recfstab`: live `/` `--json` (20x, median) | **47.90 ms** | 48.87 ms | Roughly tied (+2.0%) |
| `reciso`: 32 MiB rootfs + 2 parallel UKIs + `.sha512` (pre-fix `par_map`) | **2.307 s** | 4.568 s | Rust **1.98x faster** |
| `reciso`: 32 MiB rootfs + 2 parallel UKIs + `.sha512` (post-fix `spawn_io`) | 1.871 s–21.784 s† | 2.939 s (calm) / 18.096 s† | Peak RSS **110,364 KiB** (Rust) vs **110,524 KiB** (Blood); re-run idle for final steady-state timing |
| `recagent-check auth` (100x, median) | 0.816 ms | **0.754 ms** | Blood **1.08x faster** |
| `recagent-check session` (100x, median) | 0.821 ms | **0.750 ms** | Blood **1.09x faster** |
| `recagent-start --find sh` (100x, median) | **0.833 ms** | 0.856 ms | Rust **1.03x faster** |
| `recagent-start --find missing` (100x, median) | 0.846 ms | **0.845 ms** | Tied |
| `recagent list --json` (50x, median) | **5.264 ms** | 5.755 ms | Rust **1.09x faster** |
| `recfirewall state --json` shipped (50x, median) | 40.239 ms (p95 43.265 ms) | **38.053 ms** (p95 41.820 ms) | Blood **1.06x faster** |
| `recfirewall change --preview --json` 100 openings (50x, median) | 40.810 ms (p95 43.339 ms) | **38.679 ms** (p95 43.766 ms) | Blood **1.06x faster** |
| `recfirewall check 8096/tcp --from 192.168.1.20 --json` (50x, median) | 39.515 ms (p95 42.592 ms) | **37.941 ms** (p95 42.768 ms) | Blood **1.04x faster** |

*\*`os.wait4()` `ru_maxrss` measured via Python `os.fork()` + `os.execvp()` (because `/usr/bin/time` is not installed). On Linux, `ru_maxrss` after `fork()` inherits the parent Python process's RSS (`~13–15 MiB`), so only larger workload RSS figures (`reciso` ~110 MiB, `release-key` 64 MiB ~68 MiB, `recfstab` ~16.8 MiB) and `recguest`'s `/proc/<pid>/status` `VmHWM` (`1,968` vs `1,876 KiB`) reflect the child binary's true peak RSS.*
*†Measured while other heavy builds (`levitate-gate-r`, `ginux-runtime`, load average 11–18) were running on the host.*

### Key Takeaways

1. **Blood matches or beats Rust in startup, daemon, and CPU-bound workloads:** `recguest` matched throughput and used **92 KiB less peak RSS** over 20k live QMP requests, `levitate-release-key` was **1.53x–1.61x faster** at Ed25519 + SHA-256 signing/verifying (though **do not use it** until `std.crypto` is audited), and all 4 `recagent` binaries plus `reciso` had **0.07–0.13 ms faster** cold startup than Rust.
2. **Binary sizes favor Blood on larger tools:** Blood has a slightly larger fixed runtime than Rust for tiny single-file tools (`rec-power`, `recguest`), but was **7%–39% smaller** than LTO+stripped Rust on `levitate-release-key`, `recfstab`, `reciso`, `recagent-launcher`, `recagent-start`, and `recfirewall` (`1,294.9 KiB` vs `2,117.3 KiB`).
3. **`reciso` parallel UKI fix:** Replacing `std.tasks.par_map` (and removing `.Scheduler` cap) with non-blocking `std.sys.spawn_io` + `Vec.drain_with` shrank `reciso` by **40 KiB** (`835.1 → 795.1 KiB`) and cut the calm 2-UKI build time from **4.568 s to 2.939 s** (1.35 s UKI phase, 0.06 s EFI image, 1.21 s `xorriso`, 0.32 s `sha512sum`). An idle re-run of `python3 bench/compare.py --only reciso` is needed to compare steady-state timing against Rust without concurrent host load.
4. **`recagent` and `recfirewall` show Blood handles real systems-programming complexity:** `recagent` (4 binaries, `sys_shim.c` 880 lines) covers `SCM_RIGHTS`, `SO_PEERCRED`/`SO_PEERPIDFD`, `pidfd_*`, PTYs, `termios`, `signalfd`, `poll`, `open_tree`/`move_mount`/`mount_setattr`, Landlock v6, seccomp BPF, and cgroup BPF loopback blocking. `recfirewall` (`sys_shim.c` 752 lines) covers netlink table locking & `v6only` socket dumping, `unshare` nft validation, `/proc/net` listening-socket inspection, line-aware TOML parsing, and full firewalld XML/zone/policy/service migration — compiling in **26 s** (vs Rust **44.01 s**) and running **1.04x–1.06x faster** across `state`, `change --preview`, and `check`.
5. **Notable Blood `v0.0.25` ergonomic/correctness details encountered:**
   - `std.os.args()[0]` is the first *argument*, not `argv[0]`; `rec-power` reads `/proc/self/cmdline` up to the first NUL byte for symlink dispatch (`poweroff`/`reboot`/`halt`/`shutdown`).
   - `std.sys.Host` may only be provided inside `pub fn main() -> u8` of a lowercase namespace (`<ns>.main`), so multi-binary packages use thin 8-line entry files (`entry_check.blood`, `entry_start.blood`, `entry_launcher.blood`).
   - `std.crypto` already includes Ed25519, SHA-256/512, scrypt, HKDF-SHA256, HMAC-SHA256, and ChaCha20-Poly1305, making a ~250-line byte-compatible `age-encryption.org/v1` implementation straightforward (**unaudited**).
   - `std.os.unix_connect` is built in, simplifying `recguest`.
   - `std.sys.Fs` has `stat_follow_os(OsPath)` (not `stat_follow(str)`) and `make_dir_all` (not `mkdir_all`).
   - `std.json.Cursor` iterates arrays via `.index(i)` until catch (no `.array_len()`).
   - `std.bytes.of_str(s)` returns `Vec<u8>` directly (not `Bytes`).
   - `catch` arms with multiple statements require `{ ... }`, and catch-all arms over multiple error types cannot inspect fields directly.
   - Zero `test "..."` blocks are present in this repository, respecting the workspace rule in `AGENTS.md`.
