# BLOODLOSS: Tool Rewrites & Rust vs Blood Performance Comparison

This repository holds **18 BLOODLOSS tool packages (27 binaries)** ported from `tools/` and `distro/builder/` in **Blood `v0.0.25`**. Sections 1–6 cover the initial **15 standalone tool packages (21 binaries, 230/230 automated parity checks)** against earlier Rust release builds (`target/release/`). Section 7 adds installed-LevitateOS measurements (`i5-1240P`). Section 8 records the **2026-12-29 full 18-package (27-binary) Xeon re-benchmark** after replacing all `std.crypto`/`std.hash` with system OpenSSL `libcrypto.so.3` (plus streaming pure-C BLAKE3 in `recipe`), porting `login 0.7.0`, and finishing `recipe 0.5.1` (including single-pass streaming `recipe hash`). See [`parity.md`](parity.md) for the per-tool status matrix.

> **Important caveat (Blood v0.0.25 pre-alpha):** Blood's maintainers mark the compiler as early pre-alpha with known ownership-checker gaps. All cryptographic primitives across the Blood packages have been moved off `std.crypto`/`std.hash` to system OpenSSL `libcrypto.so.3` via lazy `dlopen()` (plus spec-exact pure-C BLAKE3 in `recipe/sys_shim.c`). These Blood binaries (compiled to `.artifacts/blood/`) are used by BLOODLOSS (`blood_tools = true`) and do not replace the Rust tools shipped in LevitateOS/EmberOS/AcornOS releases.
>
> **Do not use `release-key` for real release keys:** `release-key/` now calls OpenSSL `libcrypto.so.3` and passes cross-tool parity checks, but it is retained strictly for parity checks and benchmarking. Do **not** use it for real keys, tokens, or release signatures until Blood's ownership checker is audited and immutable `str` temporaries can be zeroized in place.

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
| `init` ← `recinit` | `tools/recinit/src/**` | `init/` (`*.blood` + `sys_shim.c`) | 3,211 → 4,501* + 146 C shim | Rootless initramfs builder (`build-tiny`, `build-install`), newc CPIO, `dlopen` `libzstd.so.1`/`libz.so.1` + OpenSSL SHA-256, ELF dep collector, microcode concatenation (*includes 1,280 LOC verbatim embedded init templates) |
| `part` ← `recpart` | `tools/recpart/src/*.rs` | `part/` (`*.blood` + `sys_shim.c`) | 6,554 → 7,784 + 669 C shim | Disk inspection, layout planning (`--mode ab` / `--layout`), LUKS/argon2id + parallel `mkfs` via non-blocking `poll()` pool (`list-disks`, `inspect`, `plan`, `apply`) |
| `boot` ← `recboot` (2 bins) | `tools/recboot/src/**` (excl. `rec_power.rs`) | `boot/` (`*.blood` + `sys_shim.c`) | 4,532 → 5,028 + 789 C shim | ESP/systemd-boot manager (`status`, `refresh`), PE `.sdmagic`, efivarfs/Secure Boot, plus PID 1 `init-boot` with multi-console LUKS prompt & native `switch_root` |
| `strap` ← `recstrap` (3 bins) | `tools/recstrap/src/**` (excl. `recfstab.rs`) | `strap/` (`*.blood` + `sys_shim.c`) | 6,483 → 7,193 + 1,424 C shim | EROFS rootfs extractor (8-worker pthread pool), bind-mounted `chroot`, and system configurator (`setup`: `inspect`, `plan`, `apply`, `x11-keyboard`) with durable `apply.json` progress |
| `ab` ← `recab` | `tools/recab/src/**` | `ab/` (`*.blood` + `sys_shim.c`) | 17,947 → 18,896 + 2,227 C shim | A/B root partition & update manager (`status`, `copy`, `update`, `changes`, `compare`, `check`, `verify`, `take`, etc.) with pure Blood state/ledger/plan logic (uses `/var/lib/ab`, `/run/ab`, `usr/lib/ab`; single-threaded inventory/sync; `ext_init.blood` copy fallback) |
| `mcp` ← `recmcp` | `tools/recmcp/src/**` (`--features system`) | `mcp/` (`*.blood` + `sys_shim.c`) | 31,706 → 22,189 + 1,391 C shim | Stdio JSON-RPC 2.0 MCP server (`allow`, `connect`, all **26 base tools** + conditional `login_page_*` and `kde_*` tools) with OpenSSL HMAC-SHA256/SHA-256 (single-threaded stdio loop, `events/stream` returns `-32601`) |
| `install-split` ← `install-split-pane` | `distro/builder/install-split-pane/src/**` | `install-split/` (`*.blood` + `sys_shim.c`) | 1,076 → 3,372 + 465 C shim | Live-ISO split-pane terminal host (`--look`, `--smoke`, PTY multiplexing, VT100/ANSI emulator, combining/ZWJ clusters, OSC 52 passthrough, truecolor dimming, diffing `Renderer`, `POLLOUT` write queue, `SIGWINCH`) |
| `update` ← `recupdate` | `tools/recupdate/src/**` | `update/` (`*.blood` + `sys_shim.c`) | 6,163 → 8,205 + 1,144 C shim | Signed release checker/downloader/updater (all 8 subcommands, OpenSSL Ed25519 + revocation union, `channel-seen.json`, `curl -q --proto/--proto-redir` + manual 5-hop HTTPS-latched redirect loop, `RENAME_EXCHANGE`, `efivarfs` check) |

Total: **97,764 lines** of Blood + **10,869 lines** of thin Linux syscall C shims.

> **Note on naming & runtime contracts:** Blood package directories and `.artifacts/blood/*` binary names omit the `rec*` prefix (`power`, `guest`, `fstab`, `iso`, `agent`, `agent-launcher`, `agent-start`, `agent-check`, `firewall`, `ab`, `mcp`, `init`, `part`, `boot`, `init-boot`, `strap`, `chroot`, `setup`, `install-split`, `update`). Runtime filesystem, lock, IPC, unit, env, table, and wire contracts have been aligned to canonical `rec*` names (`/run/rec-power.pid`, `/run/recpart`, `/var/lib/recsetup/apply.json`, `/usr/sbin/recinit-boot` + `RECINIT_*` with `INIT_BOOT_*` fallback, `/usr/lib/recab`, `/var/lib/recab`, `/run/recab`, `/run/lock/recab.lock`, `RECAB_LOCK_FD`, `/run/recagent`, `/var/lib/recagent`, `RECAGENT_WINDOW`, `org.levitateos.recagent.start`, `recagnt1`, `recagent.socket`, `agent.slice`/`agentlook.slice`, `/etc/recfirewall.toml`, `/var/lib/recfirewall`, `/run/recfirewall`, `RECFIREWALL_*`, nft table `recfirewall`, `/run/recmcp.lock`, `RECMCP_*`, `ui://recmcp/app`) so Blood binaries interoperate cleanly with canonical `rec*` tools and units. Note `blood/mcp/` still keeps its own internal state paths (`/var/lib/mcp*`, `/var/log/mcp.log`, `/run/mcp-allow.lock`, `/run/mcp-record.lock`).

## 2. Environment & Toolchain

- **CPU:** Intel Xeon E3-1230 v5 @ 3.40 GHz (Skylake, x86_64 AVX2)
- **OS / libc / Clang:** Linux x86_64, glibc 2.39, Clang 22.1.8
- **Rust baseline:** workspace `release` profile (`opt-level = 3`, `lto = true`, `strip = true`), built with `cargo build --release -p recboot --bin rec-power -p recguest --bin recguest -p release-key --bin levitate-release-key -p recstrap --bin recfstab -p reciso --bin reciso` (52.42 s)
- **Blood:** `blood 0.0.25` (store vintage `#e480e909`), default native release build (`blood build <entry> -o ../.artifacts/blood/<bin>`)
- **Harness:** [`bench/compare.py`](../bench/compare.py) (raw output saved to `/tmp/blood-bench-results.json`)
- **Note on load:** Initial tables for the first 5 tools come from an uncontended run of `bench/compare.py`. The `recagent` run and `reciso` follow-up (`spawn_io` fix) ran while other system builds were active on the host (load average ~11–18), so `reciso` multi-second I/O timings showed heavy variance (Rust ranged 1.871 s–21.784 s across invocations; Blood ran 2.939 s in an earlier post-fix run and 18.096 s–68.652 s under heavy contention). Re-run `python3 bench/compare.py --only reciso` when the host is idle for final steady-state `reciso` numbers.

## 3. Parity Verification

**230 / 230 automated parity checks passed, 0 failed:**

- `rec-power` (12/12): `--version`, `--help`, no action, `-fnp`, `-z`, `-d abc`, `-d5`, symlinked `poweroff --help`, `shutdown --help`, `shutdown -r +5 bye`, `shutdown 12:00`, `shutdown -c` — byte-for-byte identical stdout, stderr, and exit codes.
- `recguest` (6/6): `--version`, `--help`, `--bogus`, `--port`, missing default port, plus 11-frame QMP Unix socket session (`0xFF` input flush, `guest-ping`, `guest-sync`, `guest-sync-delimited` leading `0xFF`, `guest-info`, `guest-shutdown --dry-run-shutdown`, unknown mode, `guest-exec` refusal, invalid JSON, trailing comma, invalid uninspected field, non-string `"execute"`, missing `execute`).
- `levitate-release-key` (10/10): no args, `--help`, bad command, plain-key refusal, `public`, `paper`, deterministic Ed25519 cross-tool sign/verify (Rust ↔ Blood, identical `.sig` bytes), **`age-encryption.org/v1` scrypt (`N=2^18`) cross-tool encrypt/decrypt both ways** (Rust → Blood and Blood → Rust via PTY `/dev/tty`), `token-encrypt` + `token` tty-stdout refusal on both Rust and Blood.
- `recfstab` (7/7): `--version`, `/`, `/ --json`, `/ -U`, `/nonexistent`, `/nonexistent --json`, `/etc/passwd` — exact exit codes (`0`, `1`, `2`, `27`) and identical JSON error payloads.
- `reciso` (5/5): `--version`, full end-to-end 2-UKI UEFI ISO build against `.artifacts/kernel/acorn/current-bundle/staging/boot/vmlinuz` and `/usr/lib/systemd/boot/efi/{systemd-bootx64.efi,linuxx64.efi.stub}` — identical `xorriso -find` tree (21 entries), byte-identical `loader.conf` and `entries/*.conf`, valid `.sha512` matching ISO digest, and `--no-checksum` removing stale `.sha512`.
- `recagent` (36/36): `--version` on all 4 binaries, `--help` / `run --help` / `rules --help` / bogus command, `recagent-check` (`auth`, `session`, `opened`, `closed`, missing/bogus arg), `recagent-start` (`--find sh`, `--find missing`, invalid args, `--ended` for `exited 42` / `killed TERM` / `dumped SEGV`), `recagent list` / `--json` / `--all --json`, `recagent notice` / `--starts`, `recagent rules list` / `--json` / non-root `add` validation (plain & `--json`), `recagent stop --user root`, `recagent resume`, `recagent run` (no arg & no socket), `recagent open` (non-interactive fallback), `recagent-launcher` (invalid args, non-root `--yes`).
- `recfirewall` (70/70): `--version`, `--help` (`state`, `change`, `check`, `load`), unknown flag / unknown subcommand (plain & `--json`), `state` & `state --json` on shipped, empty, missing, rich (`private`, `anywhere`, `multicast`, CIDR list, port range, `by`, `since`), and 5 invalid configs (syntax, bad port, bad CIDR, multicast-on-tcp, unknown field), `change --preview` & `--preview --json` (`open 8096 private`, `open 22 anywhere` unchanged, `open` range + CIDR list + `--by`, `close 22` SSH warning, `close 6005` `part_of_opening`, `close 9999` unchanged, inline `open = [{ ... }]` close, empty `open = []` open, 7 missing/wrong arg cases, non-root `needs_root`), `check` & `check --json` (`22/tcp`, lan, loopback, `1/tcp`, `6000-6010/tcp`, invalid IP), `load` / `load --json` (`needs_root`), `hold` (`needs_root`).
- **Wave 1 installer/boot stack (40/40):**
  - `init` (6/6): `--version`, `--help`, `build-tiny --help`, `build-install --help`, bogus subcommand, plus full rootless `build-tiny` against `.artifacts/tools/busybox-static` producing identical **418-entry** Zstd CPIO archives.
  - `part` (9/9): `--version`, `--help`, `list-disks --json` (exact match across all 17 host block devices), `inspect`/`plan`/`apply` missing-disk `--json` error schemas, bogus subcommand, `--layout -` stdin (`>4 KiB` payload & valid JSON).
  - `boot` + `init-boot` (9/9): `boot` (`--version`, `--help`, `status`, `status --json`, `refresh --json`, bogus), `init-boot` (`--version`, `--help`, non-PID-1 refusal).
  - `strap` + `chroot` + `setup` (17/17): `--version`, `--help`, `strap` missing/`/etc/passwd` `--check` (plain & `--json`), `chroot` missing arg, `<dir> -- <cmd>`, & `-- <dir> -- <cmd>`, `setup` `help`, `inspect`/`plan`/`apply` missing & `/etc/passwd` `--json` error schemas.
- **Wave 2 A/B & MCP stack (20/20):**
  - `ab` (10/10): `--version`, `--help`, `status --help`, `copy --help`, `update --help`, `status`, `status --json`, `changes --json`, `compare --json`, bogus subcommand.
  - `mcp` (11/11): `--version`, `--help`, `allow --help`, `connect --help`, bogus subcommand, `put-recipe --`, stdio RPC framing (4 responses), `initialize` parity, `tools/list` parity (all **26 tools** identical), unknown tool call error shape, invalid JSON parse error (`-32700`).
- **Wave 3 installer UI & updater (22/22):**
  - `install-split` (8/8): `--version`, `--help`, no args, unknown option, missing `--look` role, bad `--look` hex, unknown `--look` role, `--smoke` live non-tty 80×24 PTY check (`split-smoke:ok`).
  - `update` (14/14): `--version`, `--help`, `check`/`fetch`/`fetch-parts`/`app-updates`/`notice`/`apply` `--help` (incl. global flags), bogus subcommand, real Ed25519 + `revoked.json` local HTTP `check --json` (valid signed manifest, empty keys dir refusal, bad Ed25519 signature refusal, revoked release key refusal, HTTP 404 `revoked.json` `unchecked` parity).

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
| `firewall` | 2,117.3 KiB | 1,295.2 KiB | 1,294.9 KiB | **-38.8%** |
| `init` | 2,170.7 KiB | 1,291.2 KiB | 1,290.9 KiB | **-40.5%** |
| `part` | 1,702.1 KiB | 1,027.2 KiB | 1,026.9 KiB | **-39.7%** |
| `boot` | 986.3 KiB | 595.2 KiB | 594.9 KiB | **-39.7%** |
| `init-boot` | 543.3 KiB | 539.2 KiB | 538.9 KiB | **-0.8%** |
| `strap` | 927.2 KiB | 463.2 KiB | 462.9 KiB | **-50.1%** |
| `chroot` | 768.5 KiB | 363.2 KiB | 362.9 KiB | **-52.8%** |
| `setup` | 1,573.9 KiB | 927.2 KiB | 926.9 KiB | **-41.1%** |
| `ab` | 4,342.8 KiB | 2,271.2 KiB | 2,270.9 KiB | **-47.7%** |
| `mcp` | 4,429.8 KiB | 2,979.2 KiB | 2,978.9 KiB | **-32.8%** |
| `install-split` | 868.4 KiB | 411.2 KiB | 410.9 KiB | **-52.7%** |
| `update` | 4,515.3 KiB | 1,307.2 KiB | 1,306.9 KiB | **-71.1%** |

Blood ships binaries effectively pre-stripped (~0.3 KiB stripped delta). Dropping `std.tasks.PoolTasks` in `reciso` (switching to `std.sys.spawn_io`) shrank `reciso` by another 40 KiB (835.1 → 795.1 KiB). Across **all 7 Wave 1 binaries**, Blood totals **5,204.3 KiB** vs Rust LTO+stripped **8,672.0 KiB** (**-40.0% smaller**, up to **-52.8%** on `chroot`). Across **Wave 2 (`ab` + `mcp`, post-audit)**, Blood totals **5,249.8 KiB** vs Rust LTO+stripped **8,772.6 KiB** (**-40.1% smaller**). Across **Wave 3 (`install-split` + `update`)**, Blood totals **1,717.8 KiB** vs Rust **5,383.7 KiB** (**-68.1% smaller**, up to **-71.1%** on `update`).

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
| `firewall` (`--release`, full clean build) | 26 s |
| **Wave 1 (`init`, `part`, `boot`, `init-boot`, `strap`, `chroot`, `setup`)** | **24 s** (7+4+3+3+2+2+3 s) |
| **Wave 2 (`ab`, `mcp`)** | **40 s** (18+22 s) |
| **Wave 3 (`install-split`, `update`)** | **11.99 s** (3.63+8.36 s) |
| **First 5 Rust baselines (`cargo build --release`)** | **52.42 s** |
| **Rust `recagent` (all 4 binaries, `--release`)** | **22.60 s** |
| **Rust `recfirewall` (`cargo build --release -p recfirewall`)** | **44.01 s** |
| **Rust Wave 1 (`cargo build --release -p recinit -p recpart -p recboot -p recstrap`)** | **38.61 s** |
| **Rust Wave 2 (`cargo build --release -p recab` + `recmcp --features system`)** | **2m 38s** (1m 14s + 1m 24s) |
| **Rust Wave 3 (`cargo build --release -p install-split-pane` + `recupdate`)** | **1m 36s** (37.28+58.71 s) |

Total Blood wall time across the first 5 sequential builds was ~54.1 s (comparable to Rust's single parallel workspace invocation). `firewall` built in **26 s** vs Rust's **44.01 s** (~1.7x faster), **all 7 Wave 1 binaries built sequentially in 24 s** vs Rust's **38.61 s** (~1.6x faster), **Wave 2 (`ab` + `mcp`) built in 40 s** vs Rust's **2m 38s** (~3.95x faster), and **Wave 3 (`install-split` + `update`) built in 11.99 s** vs Rust's **1m 36s** (**8.0x faster**). Full `blood check` across all 15 packages passes cleanly (`ok: check`).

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
| `firewall` | 1.862 ms (2.926 ms) | **1.785 ms** (2.909 ms) |
| `init` | 0.902 ms (1.122 ms) | **0.737 ms** (0.903 ms) |
| `part` | 0.951 ms (1.145 ms) | **0.704 ms** (0.813 ms) |
| `boot` | 0.816 ms (1.035 ms) | **0.665 ms** (0.818 ms) |
| `init-boot` | **0.652 ms** (0.761 ms) | 0.670 ms (0.849 ms) |
| `strap` | 0.857 ms (1.061 ms) | **0.682 ms** (0.831 ms) |
| `chroot` | 0.795 ms (1.055 ms) | **0.683 ms** (0.850 ms) |
| `setup` | 0.921 ms (1.179 ms) | **0.705 ms** (0.916 ms) |
| `ab` | 0.997 ms (1.249 ms) | **0.757 ms** (0.971 ms) |
| `mcp` | 1.043 ms (1.414 ms) | **0.717 ms** (0.921 ms) |
| `install-split` | 0.793 ms (1.014 ms) | **0.680 ms** (0.827 ms) |
| `update` | 0.969 ms (1.144 ms) | **0.699 ms** (0.796 ms) |

Startup latency favors Blood on 6 of 7 Wave 1 binaries (up to **1.35x faster** on `part`: `0.704 ms` vs `0.951 ms`), both Wave 2 binaries (**1.32x faster** on `ab`, **1.45x faster** on `mcp`), and both Wave 3 binaries (**1.17x faster** on `install-split`, **1.39x faster** on `update`).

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
| `init build-tiny` (real `busybox-static`, Zstd CPIO, 30x) | **40.130 ms** (p95 48.401 ms) | 42.339 ms (p95 56.140 ms) | Rust **1.05x faster** |
| `part list-disks --json` (17 disks, 50x) | **104.545 ms** (p95 111.203 ms) | 110.547 ms (p95 119.474 ms) | Rust **1.06x faster** |
| `boot status` (50x) | **3.937 ms** (p95 4.636 ms) | 4.470 ms (p95 4.824 ms) | Rust **1.14x faster** |
| `setup inspect --root <missing> --json` (50x) | 0.950 ms (p95 1.122 ms) | **0.772 ms** (p95 1.044 ms) | Blood **1.23x faster** |
| `ab status --json` (50x, median) | 1.110 ms (p95 1.355 ms) | **0.982 ms** (p95 1.166 ms) | Blood **1.13x faster** |
| `mcp` `initialize` + `tools/list` (26 tools, 50x, median, post-audit) | 6.790 ms (p95 9.932 ms) | **5.653 ms** (p95 6.924 ms) | Blood **1.20x faster** (was 10.356 ms pre-audit) |
| `install-split --smoke` (10x, median) | 605.5 ms (p95 606.1 ms) | **505.9 ms** (p95 507.5 ms) | Blood **1.20x faster** |
| `update check --json` empty keys (50x, median) | 1.738 ms (p95 2.396 ms) | **1.285 ms** (p95 1.839 ms) | Blood **1.35x faster** |

*\*`os.wait4()` `ru_maxrss` measured via Python `os.fork()` + `os.execvp()` (because `/usr/bin/time` is not installed). On Linux, `ru_maxrss` after `fork()` inherits the parent Python process's RSS (`~13–15 MiB`), so only larger workload RSS figures (`reciso` ~110 MiB, `release-key` 64 MiB ~68 MiB, `recfstab` ~16.8 MiB) and `recguest`'s `/proc/<pid>/status` `VmHWM` (`1,968` vs `1,876 KiB`) reflect the child binary's true peak RSS.*
*†Measured while other heavy builds (`levitate-gate-r`, `ginux-runtime`, load average 11–18) were running on the host.*

### Key Takeaways

1. **Blood matches or beats Rust in startup, daemon, and CPU-bound workloads:** `recguest` matched throughput and used **92 KiB less peak RSS** over 20k live QMP requests, `levitate-release-key` was **1.53x–1.61x faster** at Ed25519 + SHA-256 signing/verifying (though **do not use it** for real keys; see Section 8), and all 4 `recagent` binaries plus `reciso` had **0.07–0.13 ms faster** cold startup than Rust.
2. **Binary sizes favor Blood on larger tools:** Blood has a slightly larger fixed runtime than Rust for tiny single-file tools (`rec-power`, `recguest`), but was **7%–39% smaller** than LTO+stripped Rust on `levitate-release-key`, `recfstab`, `reciso`, `recagent-launcher`, `recagent-start`, and `recfirewall` (`1,294.9 KiB` vs `2,117.3 KiB`).
3. **`reciso` parallel UKI fix:** Replacing `std.tasks.par_map` (and removing `.Scheduler` cap) with non-blocking `std.sys.spawn_io` + `Vec.drain_with` shrank `reciso` by **40 KiB** (`835.1 → 795.1 KiB`) and cut the calm 2-UKI build time from **4.568 s to 2.939 s** (1.35 s UKI phase, 0.06 s EFI image, 1.21 s `xorriso`, 0.32 s `sha512sum`). An idle re-run of `python3 bench/compare.py --only reciso` is needed to compare steady-state timing against Rust without concurrent host load.
4. **`recagent` and `recfirewall` show Blood handles real systems-programming complexity:** `recagent` (4 binaries, `sys_shim.c` 880 lines) covers `SCM_RIGHTS`, `SO_PEERCRED`/`SO_PEERPIDFD`, `pidfd_*`, PTYs, `termios`, `signalfd`, `poll`, `open_tree`/`move_mount`/`mount_setattr`, Landlock v6, seccomp BPF, and cgroup BPF loopback blocking. `recfirewall` (`sys_shim.c` 752 lines) covers netlink table locking & `v6only` socket dumping, `unshare` nft validation, `/proc/net` listening-socket inspection, line-aware TOML parsing, and full firewalld XML/zone/policy/service migration — compiling in **26 s** (vs Rust **44.01 s**) and running **1.04x–1.06x faster** across `state`, `change --preview`, and `check`.
5. **Notable Blood `v0.0.25` ergonomic/correctness details encountered:**
   - `std.os.args()[0]` is the first *argument*, not `argv[0]`; `rec-power` reads `/proc/self/cmdline` up to the first NUL byte for symlink dispatch (`poweroff`/`reboot`/`halt`/`shutdown`).
   - `std.sys.Host` may only be provided inside `pub fn main() -> u8` of a lowercase namespace (`<ns>.main`), so multi-binary packages use thin 8-line entry files (`entry_check.blood`, `entry_start.blood`, `entry_launcher.blood`).
   - Originally prototyped with `std.crypto`; all packages have since migrated to system OpenSSL `libcrypto.so.3` via lazy `dlopen()` (plus pure-C streaming BLAKE3 in `recipe/sys_shim.c`).
   - `std.os.unix_connect` is built in, simplifying `recguest`.
   - `std.sys.Fs` has `stat_follow_os(OsPath)` (not `stat_follow(str)`) and `make_dir_all` (not `mkdir_all`).
   - `std.json.Cursor` iterates arrays via `.index(i)` until catch (no `.array_len()`).
   - `std.bytes.of_str(s)` returns `Vec<u8>` directly (not `Bytes`).
   - `catch` arms with multiple statements require `{ ... }`, and catch-all arms over multiple error types cannot inspect fields directly.
   - Zero `test "..."` blocks are present in this repository, respecting the workspace rule in `AGENTS.md`.

### Post-Audit Parity & Performance Fixes (All 11 Packages)

A full code-level audit against `tools/rec*` HEAD closed the following gaps (rebuilt across all 17 binaries in 67 s, `186 / 186` parity passed):
- **`iso`**: `UKI_EFI_DIR` → `EFI/live`; Safe Graphics & normal entries keep full `options <cmdline>`; Secure Boot signs `BOOTX64.EFI` via `/usr/lib/systemd/systemd-sbsign`; `ukify` passes `--config=/dev/null` and `--signtool=systemd-sbsign --sign-kernel`; `stage_file` calls `Fs.resolve` before `link(2)` and unlinks before `--extra-file` copy; stale `.sha512` removed before `rename`; `mkdtemp` work dir; removed dropped `--live-payload-layout`; added `--flag=value` and combined short flags.
- **`fstab`**: bind-mount detection/emission (field 3 of `mountinfo`, plain-mode warnings); path-prefix O(N) overmount hiding; escaped `options`; `blkid` `device_of` swap conflict detection; `backing_info` single-pass lookup (failing `E027` on missing `slaves/`); propagated `fsync`/`chmod`/`unlink`/`open` errors; `u32` `unescape_octal`; `"run strap"` wording; combined short flags & `--`.
- **`guest`, `power`, `release-key`**: lossy UTF-8 + `EINTR` retries + strict trailing-garbage rejection + reused 4 KiB buffer in `guest`; `EINTR`-safe `u64` delay sleep + UTF-8 flag error in `power`; `defer close` + `EINTR` retries + trailing-slash basename + leading-zero `log_n` rejection in `release-key` (migrated to OpenSSL `libcrypto.so.3` in Section 8; still **DO NOT USE** for real keys).
- **`init` ↔ `boot`**: aligned handoff to `/usr/sbin/init-boot` and all 37 `INIT_BOOT_*` env vars; parallelized `loadkeys` across CPU cores with `std.Map`/`std.Set` dedup; replaced byte-by-byte copies with `push_bytes` and eliminated full-archive clones; added `fsync` on tailored ESP writes & `mkostemp`; validated zstd streams frame-by-frame (note: `std.compress.gzip.decompress` consumes the whole slice without reporting trailing bytes); inherited host `PATH` for `readelf`; fixed `init-boot` multi-console LUKS fault hang, `O_CLOEXEC` exec-error pipes, persistent `/dev/kmsg` fd across `switch_root`, dynamic `rb_run_cmd` buffers, `unescape_octal`, `dm/name` fallback, `env_str` empty-string preservation, and `boot help` exit codes.
- **`part` & `strap`**: dynamic `rp_read_stdin_all` fixing `--layout -` multi-chunk/>4 KiB stdin; dynamic heap subprocess capture + RFC 3629 lossy UTF-8 + strict RFC 8259 `jval_parse` in both; `chroot <dir> -- <cmd>` separator fix + direct `chroot(2)`/`execvp` eliminating self-recursion; `setup help` & `x11-keyboard --help`; batched `archive_locales()` from ~3,000–5,000 `pread` calls down to **3**; removed O(N²) cloning & 50 ms non-`--json` tail sleep; aligned `/run/part` and `/usr/lib/setup` (with `/usr/lib/recsetup` fallback); fixed `mount_holding`, `unescape_octal`, `sync_dir`, and `remove_if_symlink`.
- **`firewall`**: fixed `a1[16]` stack overflow in `rf_unshare_nft_expected_dyn`; dynamic heap buffers for `nft`, `v6only_set`, `own_addresses`, and `fwd_interfaces`; `service.lock` `0644 → 0600`; inline-table array `file_with`/`file_without` + comment ownership + invalid UTF-8 line reporting; `xt` target `REJECT`; `hold_ensure_running` wait + non-fatal `state_dir`; `done_path` before `left_path`; `fwd_ssh_ports()` + non-root SSH preview warning; full rich-rule tie-breaking key; sorted `JVal.Obj` keys + cached comparator keys; sorted binary search in `sockets.blood`.
- **`agent`**: fixed inverted `ra_tty_take_raw` check + `c_oflag` preservation; `--unit` `log_fd` passing + `PR_SET_PDEATHSIG`; `SHUT_WR` + `\n`-terminated server reads fixing 5 s hangs on `agent rules` / `sudo agent stop`; `ways_out()` seccomp BPF + `IPAddressDeny=multicast` + complete `look_check()` + fail-closed `unit.blood` pipe EOF + container decoy `another_process` + JSON AST `strip_refresh_tokens_json` with `fstat` + OpenRC `look` detection + `walls_build` error propagation; BSD `flock` for `recab.lock`; `next_number()` write-under-lock; PTY `POLLHUP`/`EIO`/`EAGAIN` & launcher wait-loop spin fixes; `serve.blood` `!open_s` & graceful shutdown; `watch.blood` re-checks/dedup/`MOST_RULES`/non-root `drop_gid`/streaming `watch_journal`; dynamic `read_environ` & `groups_of`; `ledger.blood` `Triggers=` & UID-reuse protection; `record`/`notice` `changed` field & trailing-`\n` append; `ra_spawn_packed` fd-collision-safe `dup2`.

### Post-Audit Parity & Performance Fixes (Wave 2 + Wave 3)

A second 4-way code-level audit across `ab`, `mcp`, `install-split`, and `update` closed the following gaps (42 / 42 parity passed, Blood won 8 / 8 Wave 2+3 benchmarks):
- **`ab`**: kept `verified` hash cache across `sync_apply` → `sync_verify` (removed `mut x.clone()`) and fixed stale `CopyMerge.saved`; guarded `exec_pipe[1] == 9` and built `envp` pre-fork with `execvpe`; multiplexed non-blocking `in_pipe[1]` + `SIGPIPE` suppression + `g_stopped` re-check in `rab_exec_capture_dyn`; propagated vfat post-rename `open`/`fsync` errors; mapped invalid UTF-8 to `EBADMSG` for `err_is_damaged`; unlinked `.ab-copy` on failure; unmounted `OTHER_MOUNT` on error; fixed `efibootmgr` BootOrder tracking & `EFIVARFS_MAGIC` check; fixed `rab_fchmod_path_nofollow` TOCTOU; added `explicit_bzero` passphrase zeroization & file wiping; switched `rab_copy_file_fd` to `copy_file_range(2)` + 256 KiB fallback, added stack xattr fast paths (4 KiB/512 B) + `ERANGE` retry, `memchr` line cursor, and double-fork `rab_syncfs_child`; fixed `--take` exit code 2, omitted `"plan": null`, strict JSON types, UTF-8 char-boundary checks, `strip_prefix("./")`, and `tar_parse_octal` overflow/checksum.
- **`mcp`**: fixed `grant_give` mode `0o600 → 0o644` and `mcp allow <invalid>` silent `Prepare` fallback; ported full `limits_service` checks (`not_the_callers`, `others`, `also`, `DropInPaths`); `system.restart` now replies before sleeping and re-checks grant + `limits_restart()`; re-checks grant after `helper_save_settings`; `run_detach` creates `<dir>/control` socket, keeps stdin open for `--stop-on-stdin-close`, and streams `output.jsonl` incrementally; `systemd-run` detaches after first line; added `--until-removed`/`--account` flags and conflict checks; switched temp files to `mkostemp`; fixed `become_account` caps-drop order (before `setresuid`); persisted `line_looked`/`line_too_long` and fixed framing/capability parity; emitted `root_fell_back` with freshness check; eliminated per-object `Set<str>` allocation in `jval_write_compact`, 3× module cloning in `web_document`, and ~30× repeated init/admin/hostname/os-release probes — cutting `mcp_init_and_list_tools` from **10.356 ms → 5.653 ms** (**1.20× faster than Rust**).
- **`install-split`**: added per-pane `POLLOUT` outbound PTY write queue (no `EAGAIN` drops); capped `pane_drain_output` at 64 KiB / 8 reads per tick; added combining/ZWJ tail map; fixed SGR `38:2:0:...` colorspace & trailing subparam skipping; ignored `SIGPIPE`, added `SIGTERM`/`SIGINT`/`SIGHUP` exit flag, and restored termios before leaving alt screen; eliminated per-byte allocation in `osc_scan_feed`; implemented diffing `Renderer` with reusable buffer; clipped key bar to `<35` cols; cleared orphaned wide-char halves on resize/ED/EL/DCH/ICH; bounded `STATE_STR` + `CAN`/`SUB` abort; checked `is_unpack_argv` NUL termination; added `is_waitpid_timeout` (100 ms); handled 1-row terminals, BCE wide-pair fill, Unicode whitespace, and `ATTR_DIM` double-dimming.
- **`update`**: added `curl -q` + `--proto`/`--proto-redir` (`=https` for HTTPS, rejecting non-HTTP schemes); added concurrent `poll(2)` stderr draining in `RuStream` (fixes >64 KiB deadlock); fixed tar `size + 511u64` and `tar_parse_pax_kv` overflows + separated PAX `'g'` from `'x'`; checked `curl` exit code before non-2xx `status_opt` (preserving `notice --retry` exit 75); bounded non-UTF-8 HTTP header reads; wired `ru_is_efivarfs` into `efi_can_write`; killed `curl` immediately on write failure; rejected wrong JSON types; fixed `store_app_updates` interior NUL silent OK; added global flags to all 8 subcommand `--help` pages; flushed stdio before `_exit(75)`; supported uncompressed `070701` cpio in `check_luks_unlock_initramfs`; replaced 1 ms sleep-polling with `poll(2)`, added read cursor + 32 KiB buffer in `ru_stream_read_line`, bumped buffers to 1 MiB/256 KiB, and removed redundant `--from` SHA-256 pass.

### Full Parity & Rust Backport Pass (2026-12-28 — All 15 Blood Packages + 3 Rust Backports)

All three Blood fix waves (A, B, C) and three Rust performance backports (`install-split-pane`, `recmcp`, `recfirewall`) landed together, rebuilt cleanly across all 21 Blood binaries (`ok: check`, zero `-lzstd`/`-lz`/`-lcurl` link flags), and passed **230 / 230** parity checks:

- **Blood Wave A-1 (`power`, `guest`, `fstab`, `iso`, `release-key`, `install-split`)**: `/run/rec-power.pid` + inherited stdio for `/sbin/openrc shutdown` and `poweroff`; `guest` `0.3.2` coalesced single-write QMP responses + full `Doc.parse_bytes` validation + `missing "execute"` + debug-quoted errors; `fstab` `0.3.3` `fchmod`, `E001` on `Denied`/`NotDir`, RFC 3629 lossy unescape, numeric `mountinfo` checks; `iso` `stdout: .Null` + per-UKI stderr scratch file (no pipe stall), Secure Boot check before banner, lossy `read_cmdline`; `release-key` `ead14ee` `O_EXCL`+`fsync`+`sync_dir`+error `unlink`, key/buffer zeroization defers, upfront RFC 8032 Ed25519 pubkey validation, Unicode whitespace (**still DO NOT USE**); `install-split` `\x1b[?1049l\x1b[?25h` restore order, bracketed-paste & CSI u/modifyOtherKeys scanner, `Enter`-only restart, `ATTR_HAS_TAIL` (`u16` attrs).
- **Blood Wave A-2 (`init`, `part`, `boot`, `strap`, `firewall`)**: `init` `push_bytes` cursor copy, `dlopen("libzstd.so.1")` streaming CPIO/tailor/module decompression with level 3, `dlopen("libz.so.1")` strict gzip trailing-byte rejection, `/usr/sbin/recinit-boot` + `RECINIT_*`, `ROOTFS_SEARCH_PATHS`; `part` `0.3.2` `waitpid` `EINTR` retry, removed bogus `0x858443d1`, `/run/recpart`; `boot` per-line `/dev/kmsg` open/write/close (`c0d70ec`), `RECINIT_*`+`INIT_BOOT_*` read/strip, `EINTR` retries, closed-stdio `/dev/null` guard; `strap` `0.3.3` `copy_file_range(2)` fast path + lazy 1 MiB fallback (`c7d05c7`), `NULL` checks, `errpipe` `EINTR`, `chroot -- <dir> -- <cmd>`, dynamic password stdin, `var/lib/recsetup` & `/run/recpart`; `firewall` `EINTR`/`SIGPIPE` fixes, `fwd_move_settings()` always writing wait file, `save_report`/`rf_fcntl_setlk_open`/`rf_notify_systemd` error handling, `activates: null` fallback, `c0bb70d` AcornOS log hint, grouped stay-closed ports, canonical `recfirewall` paths/env/table, cached `Paths`, and `openat`/`readlinkat` + conditional netlink socket scan.
- **Blood Wave B-1 (`ab`)**: canonical `recab` contract paths; `fw_cannot_name` 16-byte GUID + LBA check; vfat-safe optional `fchmod`; full `init_tailor_initramfs_for_host`; eliminated recursive `boundaries`/`known` clones and `Synchronization`/`r_folders`/`o_folders` loop clones; O(N log N) `sort_by`; 16-worker `rab_hash_batch_parallel` (`SEEK_DATA`/`SEEK_HOLE`, `openat2`, inline FIPS-180-4 SHA-256) and 8-worker `rab_copy_fresh_parallel` (`copy_file_range` + single-pass SHA-256); `dlopen("libzstd.so.1")` streaming `unpack_boot` and `base.blood`.
- **Blood Wave B-2 (`update`)**: automatic download retry/resume (`c1fa39c`: `PAUSES=[1,2,4,8]`, `size/20` progress reset, persistent incremental `(hashed_len, Sha256)` state); 1 MiB prefix hash; `memfd_create` `-D /proc/self/fd/3` curl headers; vfat-safe optional `ru_fchmod`; `"recab update"` fix; `tailor_initramfs_for_host`; 3-way parallel `fetch-parts`; `dlopen("libzstd.so.1")` streaming tar+zstd for `parts.blood` and `boot.blood`; `ru_copy_file_fd` (`copy_file_range`).
- **Blood Wave C-1 (`mcp`)**: `put-recipe --` fix; `UnitFiles::read` + selective `services.states` (`6ba99d6`/`d86ec9d`) + `restarts_of`/`descriptions_of`/`listener_unit`; `before_line()` binary search (`5097970`); `logs.read` `read_to` + `cursor_moment` (`17ddeb0`); exact cut markers, symmetric `OUTPUT_LIMIT`+`SPARE`, 64 KiB/4 MiB chunking, `SIGTERM`→5s→`SIGKILL`+2s `DRAIN`, `128+sig` exit codes, `END_ROOM=4096` (`9257454`/`4aa2f43`/`a566208`); `grant` caching; wired `progressToken` + cooperative stdin polling (`notifications/cancelled`, `stop_run`, `tasks/cancel`); lazy `web_document`; `inotify` + `journalctl --follow` events; `helper_spare_root`/`only_roots_recipes`/`recipe_rests`/`along_on_openrc`/`After::Wait`; Codex `switch_codex_on`; canonical `recmcp` lock/env/URI contracts.
- **Blood Wave C-2 (`agent`)**: canonical `recagent` paths (fixing `--may look` `/run/agent` vs `/run/recagent` collision, keeping `recagnt1` wire magic and `agent.slice`/`agentlook.slice`); non-systemd `watch_tell` `CLONE_NEWNS` RO root + capability drop + `groups_of` for `events`; `0.6.1` full 64-hex OpenRC cron SHA-256 (`bd15e17`); `SIGCONT` `saved_tty` fix + `POLLOUT` TTY writes; strict `events.blood` JSON + `rules.blood` NUL check + `SCM_RIGHTS` fd leak fixes; monotonic deadlines in `launcher`/`unit`/`serve`; `ledger`/`stop`/`settings`/`launch`/`walls`/`power`/`record`/`look` error propagation & UTF-8 preservation; OpenRC `/dev/log`, `list` `.end` mtime, graceful `serve_end`, `client`/`notice` parity, full `watch.blood` `"do"` schema + `600s` idle + 64-slot `poll`; 1-byte `ra_pread_last_byte`; cached `ra_detect_system()`.
- **Rust Backports (`install-split-pane`, `recmcp`, `recfirewall`)**: `install-split-pane` single-thread `libc::poll` + `O_NONBLOCK` PTYs, capped 64 KiB drain, `POLLOUT` write queue, direct `Buffer` rendering, zero-alloc `OscScan`, exact `run_smoke` deadline, 100 ms reap, signal cleanup, and `SIGKILL` stop (bypassing `portable-pty`'s 50 ms/pane sleep) — **`605.5 ms → 505.6 ms`**; `recmcp` compile-time `build.rs` pre-bundled `default_pages.html` — `initialize + tools/list` **`6.790 ms → 3.707 ms`** (`view` byte-identical); `recfirewall` `openat`+`readlinkat` stack-buffer socket scan, early exit, and conditional netlink `SOCK_DIAG` — `state --json` **`40.239 ms → 23.970 ms`**.
- **Bidirectional Security & Cross-Pollination Pass (2026-12-28 — all 15 Blood packages & all 14 Rust repos, 230 / 230 parity passed):**
  - **Both Blood & Rust hardened:** `rec-power` resets `SIGHUP`/`SIGTERM`/`SIGINT` to `SIG_DFL` before `exec`ing `/sbin/openrc shutdown` + `O_NOFOLLOW` PID file; `guest` 64 KiB QMP line cap, `/sbin/poweroff`, `O_NOCTTY`, strict string `mode`; `release-key` random `O_EXCL` temp, 1 MiB meta-file cap, `0700` parent dir & `write_new` cleanup, duplicate-flag/`--` rejection; `fstab`/`target-root` in-root symlink clamping for `os_release`, random `O_EXCL|O_NOFOLLOW` `write_durable`/`copy_durable`, comment/fstype escaping, `--` before `<device>`, `backing_info()` single-canonicalize backport; `iso`/`recuki` UKI filename traversal & loader/`os-release` injection guards, random `O_EXCL|O_NOFOLLOW` `.sha512`, `--`/`--flag=value`, private `work_dir` scratch dirs; `install-split` strict OSC 52 allowlist (blocks `?` clipboard read & C1 escapes), 1 MiB `pending_out` cap, `kill(-pid)`, Rust `Drop for Process` & dirty cache, Blood signal-restore order; `init` `modules.dep` traversal & `--`, `tailor` `TRAILER!!!` `size==0`/allowlist/atomic `O_EXCL`/512 MiB cap, Rust `cpio` `copied==filesize` + `sync_all()` (`init_build_tiny` now tied: `79.6 ms` Blood vs `80.7 ms` Rust); `part` volatile key/passphrase zeroization, `/run/recpart` `0700` root non-symlink + `on_memory_fs`, `0600` `O_EXCL` swapfile, checked `u64` layout math, `--`, Rust 4096 B `/dev/tty` cap; `boot` `init_resolves` shell-injection fix (`sh -c 'test -x "$1"' _ "$init"`), `0600` `/etc/shadow` + error propagation, efivarfs `O_NOFOLLOW`/`fstatfs`/`EINTR`, `SIGKILL` lingering `cryptsetup`, Rust PID 1 stdio `/dev/null` guard & 64-bit `f_type`; `strap` `var/lib/recsetup` alignment, password/request caps + zeroization, `HostScratch`/EROFS symlink-safe `fchmod`, Rust `Session::bind_file` `O_EXCL`, `copy_file_range` rewind, pipe-deadlock fix; `agent` Blood `rules.sock` OOB crash, signed `drop_uid >= 0` bypass, `u64 → u32` UID wrap, fork FD/zombie leaks & `flock` alignment, both `CapInh`+`SECBIT_NOROOT`, post-drop `chdir(home)`, non-systemd multicast/seccomp `personality` walls, `~/.ssh` `lstat`, Rust `wire.rs` `CMSG_NXTHDR` + 8 MiB cap + `<= 1` fd & `watch.rs` 64-client cap; `firewall` `CapEff` check in `follows_variables`, `O_NOFOLLOW`+`fchmod 0600` locks, `0o666`-masked random `O_EXCL` writes, XML 4 MiB cap & `>` stop, Blood TOML surrogate/control checks & pgid kill & monotonic timeouts, Rust `v6_only` `length >= 5`, `openat`-pinned `/proc/<pid>`, XML `<!-->`/`<?>`, `::ffff:127.0.0.1`; `ab` Blood `openat2` fallback traversal, `sync_copy_fresh_file` UAF, efivarfs `O_TRUNC`/`.sdmagic`, streaming tar copy, both 512 MiB `unpack_boot` cap, passphrase zeroization, `O_NOFOLLOW` `fchmod`, Rust `TempSecret` zero-wipe, 512 MiB manifest cap, `strip_prefix("./")`, xattr `ERANGE` loop; `update` Blood tar checksum/PAX/overflow/`--max-redirs 5`/pgid, both `0600` lock files (no `0755` dir `flock`), decompression caps, random `O_EXCL` atomics, absolute `which()`, Rust HTTPS→HTTP redirect-downgrade block; `mcp` Blood `any_below()`, full `/etc` `settings-reset`, `After::Wait` `alarm(0)`, `connect` hardening, `sys_shim` UB/`chdir`/NUL/`PR_SET_KEEPCAPS`, both `SO_PEERCRED` on `control` socket, `0600` `recupdate-apply.lock`, held `recab.lock` via `RECAB_LOCK_FD=9`, Rust `messages.rs` `poll < 0` + `fchown`/`fchmod`/random `O_EXCL`, `grant.rs` `fchmod 0600`, `account.rs` `CapBnd == 0`.

### Latest Idle Benchmark Highlights (2026-12-28, Post-Fix, Raw: `/tmp/blood-bench-results.json`)

| Workload | Rust (post-backport) | Blood (post-fix) | Winner |
|---|---:|---:|---|
| `guest_qmp_20k` | 5,380 req/s (185.31 µs) | **5,684 req/s (175.48 µs)** | Blood **1.06×** |
| `release_key_sign_64m` | 592.90 ms | **390.57 ms** | Blood **1.52×** (*DO NOT USE*) |
| `release_key_verify_64m` | 429.54 ms | **286.65 ms** | Blood **1.50×** (*DO NOT USE*) |
| `release_key_verify_1m` | 8.22 ms | **5.81 ms** | Blood **1.41×** (*DO NOT USE*) |
| `reciso_32m_2uki` (idle) | 2.007 s (110,496 KiB) | **1.997 s** (110,504 KiB) | Blood (tied, **-0.5%**) |
| `agent_list_json` | 5.927 ms | **5.880 ms** | Blood (tied) |
| `firewall_state_shipped` | **23.970 ms** | 25.006 ms | Rust **1.04×** (both cut from ~38–40 ms) |
| `firewall_change_preview_100` | **24.670 ms** | 25.091 ms | Rust **1.02×** |
| `firewall_check_8096` | **23.816 ms** | 24.968 ms | Rust **1.05×** |
| `init_build_tiny` | **37.186 ms** | 63.207 ms | Rust **1.70×** (Blood now uses `libzstd` level 3) |
| `part_list_disks_json` | **107.331 ms** | 110.626 ms | Rust **1.03×** |
| `boot_status` | **4.393 ms** | 4.993 ms | Rust **1.14×** |
| `setup_inspect_missing_json` | 1.113 ms | **1.042 ms** | Blood **1.07×** |
| `ab_status_json` | 1.275 ms | **1.222 ms** | Blood **1.04×** |
| `mcp_init_and_list_tools` | 3.707 ms | **3.401 ms** | Blood **1.09×** (both cut from ~5.7–7.5 ms) |
| `install_split_smoke` | **505.6 ms** | 506.4 ms | Tied (Rust cut from 605.5 ms) |
| `update_check_empty_keys` | 1.229 ms | **1.216 ms** | Tied |

### Historical Caveats at 2026-12-28 (Superseded by Section 8)
- At 2026-12-28 `release-key`, `update`, and `mcp` still used Blood's `std.crypto`. As of 2026-12-29 (Section 8), **zero** Blood packages call `std.crypto` or `std.hash` — all use system OpenSSL `libcrypto.so.3` via lazy `dlopen()` (plus spec-exact pure-C streaming BLAKE3 in `recipe/sys_shim.c`).
- `release-key` remains **DO NOT USE** for real keys because `Copy` stack arrays `[u8; 32]`/`[u8; 16]` and immutable `str` temporaries cannot all be zeroized in Blood `v0.0.25` and the ownership checker is unaudited (`COMMIT` remains `"blood-v0.0.25"`).
- `update` uses system `curl` for HTTPS/TLS and `dlopen("libzstd.so.1")` for streaming zstd; if `libzstd.so.1` is absent, fallback uses `EncodeOptions.standard()`.
- `mcp` keeps internal state paths under `/var/lib/mcp*` / `/var/log/mcp.log` / `/run/mcp-{allow,record}.lock`, and uses cooperative single-threaded `in_fd` polling (Blood `v0.0.25` stdlib has no OS threads, so `events/stream` validates event names and returns `-32601` pointing to `events/list` / `mcp events`).
- `init` uses `dlopen("libz.so.1")` for strict gzip trailing-byte rejection; without `libz.so.1`, fallback `std.compress.gzip.decompress` cannot report trailing bytes.
- `boot`: `init-boot` links dynamically against glibc (not static musl like Rust) and uses standard `main` rather than `#![no_main]` + `catch_unwind`. AcornOS uses musl, so AcornOS promotion stays on `Backend::Rust` until Blood supports static/musl linking.
- Root-only live hardware paths (destructive `part apply`, real `nft` apply/hold, PID 1 `init-boot` `switch_root`, live `agent run`/`look` walls, `setup apply`, live A/B `sync`/`tailor_initramfs_for_host`/vfat ESP, live `update` resume & 3-way `fetch-parts`, live systemd `services.states`, interactive `install-split` PTY) are compile-verified and smoke-checked only — not executed as root or in a VM.

## 7. On an Installed LevitateOS Computer (2026-12-28)

Commit `b7913dc` against the Rust programs of the same day, on LevitateOS with an A/B installation: Intel Core
i5-1240P, fast cores only, as an ordinary user, with `bench/on_levitateos.py`, in two rounds (signing, keys and `guest` answers in one). Medians; Rust and Blood take turns.
Differences under 3% count as the same.

| Job | Rust | Blood | Result |
|---|---:|---:|---|
| `ab status --json` | 27.3 ms | 27.3 ms | the same; 18 MiB against 29 MiB of memory (at `57a0030`); same output |
| `init build-tiny` | **13.6 ms** | 18.3 ms | Rust **1.35×** |
| `mcp` start and list its tools | 2.26 ms | **1.87 ms** | Blood **1.21×** |
| `release-key` sign 64 MiB | 237 ms | **221 ms** | Blood **1.07×** (DO NOT USE) |
| `release-key` verify 64 MiB | 149 ms | **140 ms** | Blood **1.06×** (DO NOT USE) |
| `release-key` verify 1 MiB | 3.00 ms | 2.93 ms | the same (DO NOT USE) |
| `guest`, 20,000 answers | 119 ms | **109 ms** | Blood **1.09×** |
| `release-key` encrypt / decrypt a key | 449 / 446 ms | 441 / 439 ms | the same |
| `firewall state` / `change --preview` / `check` | 9.6 / 10.0 / 9.6 ms | 9.5 / **9.5** / 9.5 ms | the same, but for the preview: Blood **1.05×** |
| `agent list` | 2.00 ms | 1.97 ms | the same (second round; the first was unquiet) |
| `agent-start --find sh` | 0.38 ms | 0.37 ms | the same |
| `part list-disks` | 2.8 ms | 2.8 ms | the same |

The processor has SHA instructions, which the Xeon of section 6 has not: that is why signing differs less here.
Not measured: `fstab /` and `boot status` (they need root there), `iso` (its tools are not installed),
`power` (it could restart the computer), and `update check` (it waits for the network).

`ab status` took 342 ms and 112 MiB at `57a0030`, 12 times as long as in Rust. It built every value of both roots'
receipts (13.6 MB each, nearly all of it file lists) for three strings per package. It now reads past what it does not
need, as the Rust tool does; the part that skips is C (`rab_json_skip`). `ab changes`, `ab compare` and `ab copy` need the
file lists, still build all of it, and were not measured here.

Start with `--version`, 200 runs in each of two rounds, in ms:

| Program | Rust | Blood | Blood faster by |
|---|---:|---:|---:|
| `guest` | 0.347 | 0.309 | 1.11× / 1.13× |
| `levitate-release-key` | 0.402 | 0.325 | 1.23× / 1.25× |
| `fstab` | 0.436 | 0.344 | 1.25× / 1.29× |
| `iso` | 0.522 | 0.422 | 1.22× / 1.26× |
| `agent` | 0.395 | 0.352 | 1.13× / 1.12× |
| `agent-launcher` | 0.400 | 0.354 | 1.11× / 1.15× |
| `agent-start` | 0.387 | 0.346 | 1.13× / 1.10× |
| `agent-check` | 0.359 | 0.319 | 1.16× / 1.09× |
| `firewall` | 0.485 | 0.372 | 1.32× / 1.29× |
| `init` | 0.465 | 0.359 | 1.30× / 1.29× |
| `part` | 0.453 | 0.316 | 1.45× / 1.43× |
| `boot` | 0.413 | 0.317 | 1.32× / 1.29× |
| `init-boot` | 0.291 | 0.299 | 0.99× / 0.95× |
| `strap` | 0.413 | 0.322 | 1.30× / 1.26× |
| `chroot` | 0.351 | 0.312 | 1.13× / 1.12× |
| `setup` | 0.477 | 0.353 | 1.31× / 1.40× |
| `ab` | 0.607 | 0.425 | 1.41× / 1.44× |
| `mcp` | 0.538 | 0.397 | 1.30× / 1.44× |
| `install-split` | 0.386 | 0.301 | 1.23× / 1.33× |
| `update` | 0.497 | 0.351 | 1.45× / 1.39× |
| `power` | 0.359 | 0.310 | 1.16× / 1.16× |

Sizes at `b7913dc`, stripped, in KiB:

| Program | Rust | Blood | Blood against Rust |
|---|---:|---:|---:|
| `update` | 4,546 | 1,527 | -66% |
| `install-split` | 788 | 415 | -47% |
| `strap` | 898 | 483 | -46% |
| `ab` | 4,400 | 2,459 | -44% |
| `setup` | 1,572 | 931 | -41% |
| `part` | 1,667 | 999 | -40% |
| `boot` | 946 | 583 | -38% |
| `init` | 2,188 | 1,359 | -38% |
| `firewall` | 2,057 | 1,371 | -33% |
| `mcp` | 5,225 | 3,875 | -26% |
| `levitate-release-key` | 1,038 | 779 | -25% |
| `power` | 348 | 267 | -23% |
| `fstab` | 832 | 731 | -12% |
| `iso` | 922 | 843 | -9% |
| `chroot` | 410 | 375 | -9% |
| `init-boot` | 542 | 547 | +1% |
| `agent-launcher` | 1,314 | 1,395 | +6% |
| `agent-start` | 430 | 463 | +8% |
| `agent-check` | 630 | 739 | +17% |
| `agent` | 761 | 983 | +29% |
| `guest` | 431 | 759 | +76% |

### `recipe`, `login` and `web` on the same computer (2026-12-28)

`web` at commit `b7913dc`, `recipe` and `login` at `6fdef11` (they have not changed since), against the Rust programs of the same day (`recipe` 0.5.1, `reclogin` 0.5.0, `recweb` 0.6.0), with
`bench/on_levitateos_software.py`. `recipe` and `recweb` are workspace release builds; the three `reclogin` programs are the
published build `login-screen-b77a22bfea21c698`. Medians; Rust and Blood take turns. Differences under 3% count as the same.

| Job | Rust | Blood | Result |
|---|---:|---:|---|
| `recipe list --json`, 88 recipes | 25.5 ms | **8.3 ms** | Blood **3.1×**; Blood leaves out `source`, `hidden` and `not_runnable_override`, and has not all of `runs_here` |
| `recipe info ripgrep --json` | 1.90 ms | **0.62 ms** | Blood **3.1×**; same answer but for `network_note` |
| `recipe installed --json` | 1.45 ms | **0.53 ms** | Blood **2.8×**; an empty store |
| `recipe hash`, 64 MiB | **147 ms** | 172 ms | Rust **1.17×** |
| `login-page check` | **3.0 ms** | 4.6 ms | Rust **1.55×** |
| `login-page preview`, 1920x1080 | **136 ms** | 349 ms | Rust **2.6×**, and it draws the page in more detail |
| `web` `/installed` | 1.43 s | **0.78 s** | Blood **1.8×** |
| `web` `/browse` | 1.43 s | **0.71 s** | Blood **2.0×** |
| `web` `/storage` | 1.09 s | **0.64 s** | Blood **1.7×** |
| `web` `/roots` | 51 ms | **27 ms** | Blood **1.9×** |
| `web` `/logs` | 53 ms | **18 ms** | Blood **3.0×** (2.4× to 3.4×) |
| `web` `/services` | 0.65 s | **0.58 s** | Blood **1.1×** |
| `web` `/network` | 1.09 s | **1.00 s** | Blood **1.08×** |
| `web` `/sources` | 0.57 s | 0.58 s | the same |
| `web` `/firewall` | **0.23 ms** | 0.64 ms | Rust **2.7×** |

Every `web` page had the same length in both. They ran with `--dev`, with the computer's own `recipe` 0.4.1, so signing in
and TLS are not in it. Memory of `web` after the heavy pages: 15.1 MiB in Rust, 15.3 in Blood.

| Program | Size, Rust | Size, Blood | Start, Rust | Start, Blood |
|---|---:|---:|---:|---:|
| `recipe` | 12,927 KiB | 1,087 KiB | 1.29 ms | 0.47 ms |
| `recipe-ginux-guard` | 695 KiB | 495 KiB | 0.38 ms | 0.32 ms |
| `logind` | 2,670 KiB | 587 KiB | 0.78 ms | 0.58 ms |
| `login-greeter` | 6,686 KiB | 939 KiB | 1.25 ms | 0.51 ms |
| `login-page` | 6,646 KiB | 1,087 KiB | 0.63 ms | 0.49 ms |
| `web` | 5,513 KiB | 3,391 KiB | 0.63 ms | 0.46 ms |

*(Note: in 2026-12-28 `recipe` did not yet run a recipe's own steps. As of 2026-12-29 in Section 8, `blood/recipe` implements the full Rhai evaluator, Ginux worker, RPM/DEB/APK extractors, sources/updates, `--system` A/B journal/recovery, per-system `SOURCES`, and single-pass streaming `hash`.)* The login programs draw with the system's Cairo and Pango in Blood; in Rust the drawing is inside the program. The 684.6 ms for `recipe list` in `recipe/README.md` was Rust 0.4.0 on another computer.

## 8. Full 18-Package (27-Binary) Re-Benchmark on Xeon (2026-12-29)

Measured on `levitate-dev` (Xeon E3-1230 v5) via `bench/compare.py` against
Rust release binaries built from today's tree (`reclogind` and
`reclogin-greeter` could not link on `levitate-dev` due to missing `-lpam` /
`-linput` devel packages; Blood's `login` loads them lazily with `dlopen()`).
Peak RSS is true Linux kernel `ru_maxrss` via a minimal `fork`+`execvp`+`wait4`
C wrapper (no inherited Python RSS).

Parity: **233 / 238** passed. All 5 diffs are concurrent upstream Rust bumps
landed after those Blood ports: `recmcp 0.10.0` (`3f7a099`: `--version`,
`initialize`, `tools/list` adding `logs_change`) and `recupdate 0.5.0`
(`76d1aac`: `--version`, `check --help` adding `--offline`).

### Binary Sizes (stripped, KiB) & Cold Startup (`--version`, 100x)

| Binary | Rust KiB | Blood KiB | Rust ms (RSS KiB) | Blood ms (RSS KiB) |
| --- | ---: | ---: | ---: | ---: |
| `power` | 348.1 | **266.8** | 0.948 (1,628) | **0.852** (1,552) |
| `guest` | **430.9** | 758.8 | 0.935 (1,868) | **0.837** (1,992) |
| `levitate-release-key` | 1,038.3 | **458.9** | 0.979 (2,224) | **0.829** (1,832) |
| `fstab` | 832.5 | **730.8** | 0.996 (2,384) | **0.835** (2,140) |
| `iso` | 922.7 | **842.8** | 1.013 (2,532) | **0.860** (2,184) |
| `agent` | **761.3** | 982.9 | 0.967 (2,104) | **0.887** (2,300) |
| `agent-launcher` | **1,319.1** | 1,374.9 | 0.957 (2,032) | **0.867** (2,352) |
| `agent-start` | **430.3** | 466.9 | 0.932 (1,720) | **0.855** (1,940) |
| `agent-check` | **630.3** | 714.9 | 0.943 (1,816) | **0.859** (2,120) |
| `firewall` | 2,058.5 | **1,370.9** | 1.052 (2,892) | **0.856** (2,000) |
| `init` | 2,188.1 | **1,358.9** | 1.026 | **0.875** |
| `part` | 1,667.4 | **1,002.9** | 1.045 | **0.837** |
| `boot` | 946.7 | **554.9** | 0.989 | **0.838** |
| `init-boot` | **541.8** | 546.9 | **0.837** | 0.849 |
| `strap` | 898.2 | **482.9** | 0.993 | **0.845** |
| `chroot` | 410.1 | **378.9** | 0.940 | **0.828** |
| `setup` | 1,571.9 | **934.9** | 1.077 | **0.863** |
| `ab` | 4,457.6 | **2,494.9** | 1.175 | **0.888** |
| `mcp` | 5,666.6 | **3,850.9** | 1.124 | **0.896** |
| `install-split` | 787.8 | **414.9** | 0.972 | **0.842** |
| `update` | 4,459.3 | **1,378.9** | 1.106 | **0.866** |
| `recipe` (streaming) | 12,973.0 | **1,574.9** | 2.614 (5,984) | **0.760** (2,228) |
| `recipe-ginux-guard` | 695.0 | **502.9** | 1.420 (1,880) | **1.012** (1,740) |
| `logind` | unbuilt | 634.9 | unbuilt | 0.973 (2,368) |
| `login-greeter` | unbuilt | 1,142.9 | unbuilt | 0.956 (2,120) |
| `login-page` | 6,331.2 | **1,274.9** | 1.182 (2,812) | **0.949** (2,552) |
| `web` | 5,522.6 | **3,418.9** | 1.080 (3,228) | **0.877** (1,956) |

### Workload Benchmarks (2026-12-29)

| Workload | Rust | Blood |
| --- | ---: | ---: |
| `power shutdown -r +5` (100x) | 0.941 ms | **0.851 ms** |
| `guest QMP 20k reqs` | **6,104 req/s** (1,976 KiB) | 6,100 req/s (2,108 KiB) |
| `release-key sign 64 MiB` (*do not use*) | 616.6 ms (67,936 KiB) | **380.3 ms** (71,484 KiB) |
| `release-key verify 64 MiB` (*do not use*) | 449.1 ms | **271.9 ms** |
| `release-key verify 1 MiB` (*do not use*) | 8.30 ms | **7.74 ms** |
| `release-key age encrypt (N=2^18)` (*do not use*) | **0.727 s** | 0.814 s |
| `release-key age decrypt (N=2^18)` (*do not use*) | **0.677 s** | 0.774 s |
| `fstab / plain` (20x) | 28.68 ms (3,592 KiB) | **28.55 ms** (3,576 KiB) |
| `fstab / --json` (20x) | **28.55 ms** | 28.65 ms |
| `reciso 32 MiB + 2 UKIs` (3x) | 1.980 s (110,352 KiB) | 1.980 s (110,464 KiB) |
| `agent_check_auth` (100x) | 0.975 ms (1,972 KiB) | **0.889 ms** (2,180 KiB) |
| `agent_check_session` (100x) | 0.961 ms (1,984 KiB) | **0.907 ms** (2,008 KiB) |
| `agent_start_find_sh` (100x) | 0.964 ms (1,952 KiB) | **0.960 ms** (2,012 KiB) |
| `agent_start_find_missing` (100x) | **0.963 ms** (1,992 KiB) | 0.981 ms (1,972 KiB) |
| `agent_list_json` (50x) | 5.187 ms (6,920 KiB) | **5.150 ms** (7,052 KiB) |
| `firewall_state_shipped` (50x) | 25.502 ms | **25.232 ms** |
| `firewall_change_preview_100` (50x) | 26.151 ms | **25.325 ms** |
| `firewall_check_8096` (50x) | 25.413 ms | **25.142 ms** |
| `init_build_tiny` (30x) | 79.623 ms | **75.802 ms** |
| `part_list_disks_json` (50x) | **107.252 ms** | 109.296 ms |
| `boot_status` (50x) | **4.312 ms** | 4.783 ms |
| `setup_inspect_missing_json` (50x) | 1.121 ms | **0.944 ms** |
| `ab_status_json` (50x) | 1.249 ms | **1.116 ms** |
| `mcp_init_and_list_tools` (50x) | 3.859 ms | **3.461 ms** |
| `install_split_smoke` (10x) | **505.5 ms** | 506.8 ms |
| `update_check_empty_keys` (50x) | 1.245 ms | **1.083 ms** |
| `recipe_list_json` (10x, streaming build) | 52.368 ms (13,668 KiB) | **22.500 ms (9,180 KiB)** |
| `recipe_info_ripgrep` (30x, streaming build) | 4.102 ms (8,964 KiB) | **2.968 ms (6,428 KiB)** |
| `recipe_installed_json` (30x, streaming build) | 2.810 ms (7,016 KiB) | **0.968 ms (2,716 KiB)** |
| **`recipe_hash_64m` (10x, streaming build)** | 463.104 ms (7,876 KiB) | **418.469 ms (6,292 KiB)** |
| `login_check` (10x, `0.7.0`) | **13.982 ms** (5,272 KiB) | 21.569 ms (**3,016 KiB**) |
| `login_preview_1080p` (6x, `0.7.0`) | **383.743 ms** (58,636 KiB) | 689.947 ms (**48,940 KiB**) |
| `login_guide` (40x, `0.7.0`) | 1.425 ms (3,852 KiB) | **1.192 ms (2,700 KiB)** |
| `greeter_render_1080p` (6x, `0.7.0`) | unbuilt | 549.511 ms (49,380 KiB) |
| `web_ui_ping` (500x) | **0.141 ms** | 0.159 ms |
| `web_style.css` (300x) | 0.209 ms | **0.197 ms** |
| `web_firewall` (15x) | **0.936 ms** | 1.456 ms |
| `web_roots` (8x) | **6.294 ms** | 7.082 ms |
| `web_logs` (15x) | **29.755 ms** | 33.111 ms |
| `web_storage` (5x) | **0.716 ms** | 1.848 ms |
| `web_network` (5x) | 636.423 ms | **582.474 ms** |
| `web_services` (5x) | 1,627.963 ms | **1,616.396 ms** |
| `web_rss_kib` | 11,804 KiB | **9,888 KiB** |

Switching `blood/recipe` `hash` from whole-file read to single-pass 64 KiB
streaming (`rr_hash_file_all` / `rr_sha256_file` in `recipe/sys_shim.c`) cut
`recipe_hash_64m` peak RSS from **71,672 KiB → 6,292 KiB** (20% less memory
and 9.6% faster than Rust's 7,876 KiB / 463.104 ms).

