# BloodLoss tools

The tools inside [BloodLoss](https://levitateos.org/bloodloss/), a Linux distribution where your own AI agent looks after the system, and a change that breaks it has a way back. All of them are written in [Blood](https://blood-lang.org).

**[Get BloodLoss](https://levitateos.org/bloodloss/)** · [Download LevitateOS](https://levitateos.org/download/), the system it is based on · [See the desktop](https://levitateos.org/bloodloss/desktop/) · [All the tools](https://levitateos.org/bloodloss/tools/) · [Watch the teaser](https://levitateos.org/bloodloss/#teaser)

[![The BloodLoss desktop: a pair of lungs drawn in dots, and a panel with a red pulse line](docs/images/desktop.webp)](https://levitateos.org/bloodloss/desktop/)

- **Your agent is the maintainer.** It writes a short recipe, you read it, and [`recipe`](recipe/) installs the program. A download that doesn't match its checksum is refused.
- **Break one, boot the other.** The root is there twice, as A and B. Your agent changes one while you use the other, and [`ab`](ab/) takes you back to the one that worked.
- **Your agent asks, you answer.** [`mcp`](mcp/) connects the agent you already use, such as Claude Code, Codex or OpenCode, and shows you what it would do first.
- **Keep the off switch.** [`agent`](agent/) starts your agent as root, records every start, and stops them all with one command.

This repository is the collection of tools: 18 packages and 27 programs, ported from [LevitateOS](https://github.com/LevitateOS/LevitateOS) and [compared with the Rust versions](docs/perf-comparison.md). These are the tools you get in [BloodLoss](https://levitateos.org/bloodloss/). To try one tool, [build it yourself](#build).

BloodLoss is not made by, or affiliated with, the makers of Blood.

## Packages

| Package | Binary | Purpose |
|---|---|---|
| `power/` | `power` | OpenRC fast `poweroff`/`reboot`/`halt`/`shutdown` helper (`argv[0]` symlink dispatch via `/proc/self/cmdline`, `fork`/`setsid`/`flock`/`sync`/`reboot`) |
| `guest/` | `guest` | QEMU guest agent (QMP JSON-RPC over Unix socket or virtio-serial, `0xFF` sentinel framing, 5-command allowlist) |
| `release-key/` | `levitate-release-key` | Offline Ed25519 signer/verifier + `age-encryption.org/v1` (`scrypt N=2^18`, HKDF-SHA256, HMAC-SHA256, ChaCha20-Poly1305 STREAM), `prctl(PR_SET_DUMPABLE, 0)`, `/dev/tty` echo-off `termios` prompts |
| `fstab/` | `fstab` | Generates `/etc/fstab` from `/proc/self/mountinfo`, `swapon`, `lsblk`, `blkid`, and LUKS sysfs, with `--write`/`--replace`, `--json`, and `E0NN` exit codes |
| `iso/` | `iso` | Multi-UKI UEFI ISO builder (`uki.blood`, parallel `ukify` via `std.sys.spawn_io`, PE section reader, `systemd-sbsign`/`sbsign`, FAT16 `efiboot.img`, `xorriso`, `.sha512`) |
| `agent/` | `agent`, `agent-launcher`, `agent-start`, `agent-check` | AI mark launcher, PAM check helper, mark starter, rule watcher (`poll` + `fork`), PTY relay, Landlock v6 / seccomp BPF / cgroup BPF loopback walls (with thin Linux syscall shim `sys_shim.c`) |
| `firewall/` | `firewall` | nftables firewall manager (`state`, `change`, `check`, `load`, `hold`), line-aware TOML parser, netlink table lock & `v6only` dump, socket inspection, `unshare` nft validation, firewalld XML/zone/policy/service migration (264 known services), thin C shim `sys_shim.c` |
| `init/` | `init` | Rootless initramfs builder (`build-tiny`, `build-install`), newc CPIO, pure Blood `std.compress.{gzip,zstd}` + `std.crypto.Sha256`, ELF dep collector, microcode concatenation, embedded init templates, thin C shim `sys_shim.c` |
| `part/` | `part` | Disk inspection, layout planning (`--mode ab` / `--layout`), LUKS/argon2id + parallel mkfs execution via non-blocking `poll()` pool (`list-disks`, `inspect`, `plan`, `apply`), thin C shim `sys_shim.c` |
| `boot/` | `boot`, `init-boot` | ESP/systemd-boot manager (`status`, `refresh`), PE `.sdmagic`, efivarfs/Secure Boot, plus PID 1 installed initramfs runner (`init-boot`) with multi-console LUKS prompt & native `switch_root`, thin C shim `sys_shim.c` |
| `strap/` | `strap`, `chroot`, `setup` | EROFS rootfs extractor (8-worker pthread pool), bind-mounted `chroot`, and system configurator (`inspect`, `plan`, `apply`, `x11-keyboard`) with durable `apply.json` progress, thin C shim `sys_shim.c` |
| `ab/` | `ab` | A/B root image & update manager (`status`, `copy`, `update`, `changes`, `compare`, `check`, `verify`, `take`, etc.) with parallel inventory/copy, `dlopen("libzstd.so.1")` streaming zstd, host initramfs tailoring, and canonical `recab` contract paths, thin C shim `sys_shim.c` |
| `mcp/` | `mcp` | Stdio JSON-RPC 2.0 MCP server (`0.9.0`, `allow`, `connect`, 26 base + 5 conditional `login_page_*` + 11 conditional `kde_*` tools) with inline image `Reply` blocks, `services.states` fast path, `before_line()` binary search, `logs.read` cursor, run cut markers/chunking/signaling, `inotify`+`journalctl --follow` events, lazy `ui://recmcp/app`, `std.crypto` HMAC-SHA256/SHA-256 (**pre-alpha unaudited crypto caveat**), thin C shim `sys_shim.c` |
| `install-split/` | `install-split` | Live-ISO split-pane terminal host (`--look`, `--smoke`, PTY multiplexing, VT100/ANSI emulator, combining/ZWJ clusters with `ATTR_HAS_TAIL`, bracketed paste + CSI u host-key handling, OSC 52 passthrough, truecolor dimming, frame diffing, `POLLOUT` write queue, `SIGWINCH`), thin C shim `sys_shim.c` |
| `update/` | `update` | Signed release checker/downloader/updater (8 subcommands, Ed25519 + revocation union, auto-resume on cut downloads, `memfd` curl headers, 3-way parallel `fetch-parts`, `dlopen("libzstd.so.1")` streaming tar+zstd, host initramfs tailoring, `RENAME_EXCHANGE`, `efivarfs` check) — **uses pre-alpha unaudited `std.crypto` for Ed25519/SHA-256** |
| `recipe/` | `recipe`, `recipe-ginux-guard` | Package manager port (`0.5.1`): full `recipe-ginux-guard` parity, Rhai static declaration parser & `NAME.pins` reader, `hash`/`list`/`info`/`validate`/`inspect`/`diff`/`explain`/`state`/`installed`/`history`/`storage`/`updates`/`snapshot`, host-mode download/SHA-256/extract/store/remove/cleanup, `runtime status|remove|stage|fetch` (full Rhai eval, `--__recipe-worker`, RPM/DEB, and `--system` journal deferred; see `recipe/README.md`) — **uses pre-alpha unaudited `std.crypto`/`std.hash`** |
| `login/` | `logind`, `login-greeter`, `login-page` | Display manager & Agent Pages port (`0.5.0`, from `tools/reclogin` `b352643`): VT7/KMS/libinput/xkbcommon/PAM/login1 D-Bus/guest cleanup via `dlopen` shims in `sys_shim.c`, Landlock/netns/caps/seccomp walls, Agent Page Standard `0.1` validator, atomic edits, H16 drawn-page verifier, 13-state preview PNG renderer, versioned storage, and standalone stdio MCP (live VT7/PAM/D-Bus/guest paths unverified; **uses pre-alpha unaudited `std.crypto.sha256`**) |
| `web/` | `web` | HTMX-native server-rendered web console port (`0.6.0`, from `tools/recweb` `5188b96`): single-threaded non-blocking `poll()` HTTP/1.1 + HTTPS server (`dlopen("libssl.so.3")`/`libcrypto.so.3` TLS 1.3 + self-signed EC P-256 cert generation), 16 embedded static assets (`FNV-1a` ETag / `304`), session cookies & `Host`/`Origin` CSRF checks, `su` PAM sign-in, detached `run` + SSE live streams + finished-run `run.follow` output & `run_said` caching, RFC 6455 WebSocket PTY terminal, `recmcp` ops dispatch (`RECWEB_*`), thin C shim `sys_shim.c` (live `su`/`sudo` PAM escalation and root `/var/lib/recweb` TLS paths unverified) |

## Build

Requires Blood `v0.0.25` (`clang` 16+ and glibc 2.27+ on Linux x86_64):

```sh
blood check
mkdir -p .artifacts/blood
blood build power.main --release -o .artifacts/blood/power
blood build guest.main --release -o .artifacts/blood/guest
blood build release_key.main --release -o .artifacts/blood/levitate-release-key
blood build fstab.main --release -o .artifacts/blood/fstab
blood build iso.main --release -o .artifacts/blood/iso
blood build agent.main --release -o .artifacts/blood/agent
blood build agent_launcher.main --release -o .artifacts/blood/agent-launcher
blood build agent_start.main --release -o .artifacts/blood/agent-start
blood build agent_check.main --release -o .artifacts/blood/agent-check
blood build firewall.main --release -o .artifacts/blood/firewall
blood build init.main --release -o .artifacts/blood/init
blood build part.main --release -o .artifacts/blood/part
blood build boot.main --release -o .artifacts/blood/boot
blood build init_boot.main --release -o .artifacts/blood/init-boot
blood build strap.main --release -o .artifacts/blood/strap
blood build chroot.main --release -o .artifacts/blood/chroot
blood build setup.main --release -o .artifacts/blood/setup
blood build ab.main --release -o .artifacts/blood/ab
blood build mcp.main --release -o .artifacts/blood/mcp
blood build install_split.main --release -o .artifacts/blood/install-split
blood build update.main --release -o .artifacts/blood/update
blood build recipe.main --release -o .artifacts/blood/recipe
blood build recipe_guard.main --release -o .artifacts/blood/recipe-ginux-guard
blood build logind.main --release -o .artifacts/blood/logind
blood build login_greeter.main --release -o .artifacts/blood/login-greeter
blood build login_page.main --release -o .artifacts/blood/login-page
blood build web.main --release -o .artifacts/blood/web
```

## Parity & Benchmarks

When checked out as the `blood/` submodule inside `LevitateOS`, run:

```sh
python3 bench/compare.py
# or limit to specific packages:
python3 bench/compare.py --only init,part,boot,strap
```

Standalone, point the harness at your Rust binaries, Blood binaries, and a PE kernel image with:

```sh
RUST_DIR=/path/to/rust/release \
BLOOD_DIR=/path/to/blood/bins \
REAL_KERNEL=/path/to/vmlinuz \
python3 bench/compare.py
```

See [docs/perf-comparison.md](docs/perf-comparison.md) for the full 230/230 parity checklist and Rust vs Blood benchmark results.

## Prebuilt Publishing & Promotion

Unpromoted Blood ports are wired into the LevitateOS builder under the `blood` prebuilt family (`LevitateOS/prebuilt` releases `blood-<key16>`, archive `blood-<name>.tar.gz`), built through `distro/builder/os-recipes/blood-tool.rhai` and `blood-toolchain.rhai` (`BLOOD_CPU=generic`) with canonical `rec*` binary names inside each archive:

```sh
cargo xtask prebuilt list
cargo xtask prebuilt key blood ab
cargo xtask prebuilt build blood ab
cargo xtask prebuilt get blood ab
cargo xtask prebuilt publish blood ab
```

Current `blood` family names (12 of 12 `TOOLS`): `part`, `strap` (bundles `strap/` + `fstab/`), `ab`, `boot` (bundles `boot/` + `power/`), `guest`, `update`, `mcp`, `firewall`, `agent`, `recipe`, `install-split`, and `web`. `release-key` is intentionally excluded (see the warning below).

When a Blood port is proven ready to replace its Rust counterpart, flipping its `backend` from `Backend::Rust` to `Backend::Blood` in `distro/builder/src/recipe/tools.rs` compiles and publishes it under `tools/<rec*>` for LevitateOS, EmberOS, AcornOS (once Blood supports static musl), and BloodLoss alike, and automatically retires its `blood/<name>` entry.

## Before you rely on these tools

Blood `v0.0.25` is early pre-alpha, with unaudited cryptography (`std.crypto`) and known ownership-checker gaps. LevitateOS, EmberOS and AcornOS ship the Rust tools.

### Do not use `release-key` yet

`release-key/` (`levitate-release-key`) is kept in this repository for parity and benchmarking **only**. **Do not use it to generate, store, encrypt, sign, or verify real release keys** until Blood's `std.crypto` primitives (`ed25519`, `sha256`, `scrypt`, `hkdf`, `hmac`, `chacha20_poly1305`) pass an independent security audit and Blood's ownership checker reaches audited stability. Use the Rust `tools/release-key` binary instead.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT) at your option.
