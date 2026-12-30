# BLOODLOSS tools

The system tools and desktop look of [BLOODLOSS](https://levitateos.org/bloodloss/),
a Linux distribution based on [LevitateOS](https://github.com/LevitateOS/LevitateOS)
where your own AI agent looks after the system, and a change that breaks it has
a way back. All of them are written in [Blood](https://blood-lang.org) `v0.0.25`.

**[Get BLOODLOSS](https://levitateos.org/bloodloss/)** · [Download LevitateOS](https://levitateos.org/download/), the system it is based on · [See the desktop](https://levitateos.org/bloodloss/desktop/) · [All the tools](https://levitateos.org/bloodloss/tools/) · [Watch the teaser](https://levitateos.org/bloodloss/#teaser)

[![The BLOODLOSS desktop: a pair of lungs drawn in dots, and a panel with a red pulse line](docs/images/desktop.webp)](https://levitateos.org/bloodloss/desktop/)

- **Your agent is the maintainer.** It writes a short recipe, you read it, and [`recipe`](recipe/README.md) installs the program. A download that does not match its checksum is refused. Apps you install for yourself live in your own store in your home folder and need neither the other root nor a restart.
- **Break one, boot the other.** Only the root filesystem exists twice, as A and B. Your agent changes the one that is not running while you use the other, and [`ab`](ab/) (`recab`) takes you back to the one that worked. `/etc` and home folders are shared, so going back does not undo a mistake there.
- **Your agent asks, you answer.** [`mcp`](mcp/) connects the agent you already use, such as Claude Code, Codex, or OpenCode, and shows you what it would do first.
- **Keep the off switch.** [`agent`](agent/) starts your agent with root after one password prompt, records every start, and stops them all with one command.

This repository holds 18 Blood tool packages (27 binaries) plus the BLOODLOSS
Plasma 6 desktop look, ported from
[LevitateOS](https://github.com/LevitateOS/LevitateOS) and
[compared with the Rust versions](docs/perf-comparison.md). A tool replaces
its Rust counterpart only when it matches behavior, measures better, and
survives real use. To try one tool, [build it yourself](#get-and-build-it).

*BLOODLOSS is not made by, or affiliated with, the makers of Blood.*

## Before you rely on these tools

Blood `v0.0.25` is early pre-alpha software with known ownership-checker gaps.
Cryptographic digests, HMAC, Ed25519, scrypt, and ChaCha20-Poly1305 are
delegated at runtime to the system OpenSSL library (`libcrypto.so.3` via lazy
`dlopen`, fallback `libcrypto.so`; `recipe` uses a spec-exact pure-C BLAKE3
implementation because OpenSSL 3.5 has no BLAKE3). None of the Blood packages
call Blood's `std.crypto` or `std.hash`.

See [`docs/parity.md`](docs/parity.md) for the per-tool feature, security,
benchmark, and verification matrix.

### Do not use `release-key` for real release keys

`release-key/` (`levitate-release-key`) uses OpenSSL `libcrypto.so.3` and
passes cross-tool Ed25519 and `age` roundtrip tests against Rust, but it is
kept strictly for parity checks and benchmarking. **Do not use it to generate,
store, encrypt, sign, or verify real release keys** until Blood's ownership
checker reaches audited stability and immutable `str` temporaries can be
zeroized in place. Use the Rust `tools/release-key` binary instead.

## What is in this repository

18 Blood tool packages (27 binaries), plus the BLOODLOSS Plasma 6 desktop look:

| Path | Binaries | Version | Rust counterpart | What it does |
| --- | --- | --- | --- | --- |
| [`ab/`](ab/) | `ab` | `0.6.0` | `recab` (`0.6.0`) | Two-root A/B partition and update manager so an AI's root changes can be undone |
| `agent/` | `agent`, `agent-launcher`, `agent-start`, `agent-check` | `0.6.1` | `recagent` | Run an AI agent in a mark with one password prompt, list/stop/resume it, rule watcher, and PAM check helper |
| `boot/` | `boot`, `init-boot` | `0.3.3` | `recboot` | systemd-boot ESP manager (`boot`) and PID 1 installed initramfs runner (`init-boot`) |
| `firewall/` | `firewall` | `0.1.0` | `recfirewall` | nftables firewall configured by one TOML file, with firewalld migration |
| `fstab/` | `fstab` | `0.3.3` | `recfstab` | Generates `/etc/fstab` from live mounts, `swapon`, `lsblk`, `blkid`, and LUKS sysfs |
| `guest/` | `guest` | `0.3.2` | `recguest` | QEMU guest agent over Unix socket or virtio-serial |
| `init/` | `init` | `0.3.1` | `recinit` | Rootless initramfs builder (`build-tiny`, `build-install`) |
| `install-split/` | `install-split` | `0.1.0` | `install-split-pane` | Live-ISO split-pane terminal host |
| `iso/` | `iso` | `0.3.0` | `reciso`, `recuki` | Multi-UKI UEFI ISO builder |
| [`login/`](login/README.md) | `logind`, `login-greeter`, `login-page` | `0.7.0` | `reclogin` (`0.7.0`) | KMS/DRM display manager, Agent Page Standard `0.1` validator/renderer/MCP (tables, folds, animations, RTL/CJK/emoji), and BLOODLOSS login screen (`assets/bloodloss/`) |
| `mcp/` | `mcp` | `0.12.0` | `recmcp` (`0.12.0`) | Stdio JSON-RPC 2.0 MCP server (27 base + conditional `login_page_*` and `kde_*` tools; see [docs/parity.md](docs/parity.md)) |
| `part/` | `part` | `0.3.2` | `recpart` | Disk inspection, A/B layout planning, LUKS, and parallel `mkfs` |
| `power/` | `power` | `0.3.3` | `rec-power` | OpenRC fast `poweroff`/`reboot`/`halt`/`shutdown` helper |
| [`recipe/`](recipe/README.md) | `recipe`, `recipe-ginux-guard` | `0.5.1` | `levitate-recipe` (`0.5.1`) | Full Recipe package manager (Rhai evaluation, Ginux worker, RPM/DEB extraction, sources/updates, `--system` A/B journal/recovery, per-system `SOURCES`) and `recipe-ginux-guard` |
| `release-key/` | `levitate-release-key` | `0.3.0` | `release-key` | Offline Ed25519 + `age` key tool backed by OpenSSL `libcrypto.so.3` (**parity/benchmarking only — do not use for real keys**) |
| `strap/` | `strap`, `chroot`, `setup` | `0.3.4` | `recstrap` (0.3.3) | EROFS rootfs extractor, bind-mounted `chroot`, and system configurator |
| `update/` | `update` | `0.5.0` | `recupdate` (`0.5.0`) | Signed release checker, downloader, `fetch-parts`, and single-root updater (OpenSSL Ed25519/SHA-256 + manual HTTPS-latched redirect loop) |
| [`web/`](web/README.md) | `web` | `0.9.0` | `recweb` (`0.9.0`) | HTMX-native server-rendered web console with TLS, SSE runs, and WebSocket terminal |
| [`desktop/`](desktop/README.md) | — | — | — | The BLOODLOSS look for KDE Plasma 6 (theme, lock screen, welcome/leave screens, icons, wallpapers, Konsole, fontconfig) |

Also at the root:

- [`docs/parity.md`](docs/parity.md) — per-tool parity, Rust history (`git log -p`) security/speed mapping, fresh benchmarks, and verification status.
- [`docs/how-it-works.md`](docs/how-it-works.md) — workspace architecture, `sys_shim.c` FFI boundary, lazy `dlopen` libraries, canonical `rec*` contracts, and promotion pipeline.
- [`docs/perf-comparison.md`](docs/perf-comparison.md) — parity checks and Rust-vs-Blood measurements.
- `bench/` — `compare.py`, `on_levitateos.py`, and `on_levitateos_software.py`.
- `scripts/` — `check.sh` and `build.sh`.

## Get and build it

You need **Linux x86_64**, **Blood `v0.0.25`** (the tools target this exact
version), **`clang` 16+**, and **glibc 2.27+**. No `-devel` headers are
required to compile: optional and desktop libraries are loaded lazily at
runtime with `dlopen()` (see [docs/how-it-works.md](docs/how-it-works.md)).

Quick start (builds and runs `fstab`, which only reads your mounts):

```sh
git clone https://github.com/LevitateOS/bloodloss
cd bloodloss
blood check
mkdir -p .artifacts/blood
blood build fstab.main --release -o .artifacts/blood/fstab
.artifacts/blood/fstab /
```

Using the helper scripts (they pick up `$BLOOD`, `blood` on `PATH`, or
`~/.blood/toolchains/v0.0.25/blood`):

```sh
# Check all 18 packages, workspace.blood, and Python scripts
./scripts/check.sh

# Build all 27 binaries into .artifacts/blood/ and verify --version on each
./scripts/build.sh

# Build only selected packages or binaries
./scripts/build.sh fstab web

# Smoke-check --version on all already-built binaries
./scripts/check.sh --smoke
```

Set `BLOOD_OUT=/path/to/dir` to write binaries somewhere other than
`.artifacts/blood`.

## Benchmarks and parity

See [docs/perf-comparison.md](docs/perf-comparison.md) for the recorded
Rust-vs-Blood measurements: Sections 1–6 cover the initial 15 packages (21
binaries, 230/230 automated parity checks on Xeon), and Section 7 covers an
installed LevitateOS laptop (`i5-1240P`) for all 21 initial binaries plus
`recipe`, `login`, and `web`.

When checked out as the `blood/` submodule inside `LevitateOS`:

```sh
python3 bench/compare.py
python3 bench/compare.py --only init,part,boot,strap
```

Standalone, point the harness at your Rust binaries, Blood binaries, and a PE
kernel image:

```sh
RUST_DIR=/path/to/rust/release \
BLOOD_DIR=/path/to/blood/bins \
REAL_KERNEL=/path/to/vmlinuz \
python3 bench/compare.py
```

`bench/on_levitateos.py` and `bench/on_levitateos_software.py` reproduce the
installed-system measurements in Section 7; each file's docstring describes the
folder layout it expects.

## Prebuilt publishing and promotion

Unpromoted Blood ports are wired into the `LevitateOS` builder under the
`blood` prebuilt family (`Family::Blood`, archive `blood-<name>.tar.gz` in
`LevitateOS/prebuilt`), compiled via `distro/builder/os-recipes/blood-tool.rhai`
and `blood-toolchain.rhai` with `BLOOD_CPU=generic` and canonical `rec*` binary
names inside each archive:

```sh
cargo xtask prebuilt list
cargo xtask prebuilt key blood ab
cargo xtask prebuilt build blood ab
cargo xtask prebuilt get blood ab
cargo xtask prebuilt publish blood ab
```

All 17 shippable packages are wired into the `LevitateOS` builder: 12 `TOOLS`
entries under `Family::Blood` (`part`, `strap` [bundling `strap/` + `fstab/`],
`ab`, `boot` [bundling `boot/` + `power/`], `guest`, `update`, `mcp`,
`firewall`, `agent`, `recipe`, `install-split`, and `web`), plus standalone
`init`, `iso`, `login`, and `desktop` (`blood_desktop.rs` / `login_screen.rs` /
`BLOOD_STANDALONE`). `release-key` is intentionally excluded.

A Blood port replaces its Rust tool only after four stages:

1. Matching behavior, commands, answers, and errors.
2. Measuring better (smaller, faster, or both).
3. Surviving real use on a real disk, real boot, and failure cases.
4. Flipping its `backend` from `Backend::Rust` to `Backend::Blood` in
   `distro/builder/src/recipe/tools.rs`, which publishes it under the
   canonical `tools/<rec*>` prebuilt and retires its `blood/<name>` entry.

## Status and limits

- **Pre-alpha compiler and crypto:** Blood `v0.0.25` is early pre-alpha.
  All cryptographic primitives (digests, HMAC, Ed25519, scrypt, ChaCha20-Poly1305,
  `OPENSSL_cleanse`, `CRYPTO_memcmp`) call system OpenSSL `libcrypto.so.3` via
  lazy `dlopen()` (plus spec-exact pure-C BLAKE3 in `recipe/sys_shim.c`). Zero
  packages call `std.crypto` or `std.hash`. `Copy` stack arrays and immutable
  `str` temporaries cannot all be zeroized in place.
- **`recipe/`:** full Rhai evaluation, Ginux worker, native RPM/DEB extraction,
  remote source registries, `--system` A/B journal/recovery, and per-system
  `SOURCES` selection (`os`/`systems`/`HOST_OS_ID`) are implemented; see
  [recipe/README.md](recipe/README.md) and [docs/parity.md](docs/parity.md).
  Rust `tools/recipe/` and `recipes/` do not yet have per-system `SOURCES`
  because they are frozen during a release.
- **Upstream concurrent bumps:** `tools/recab` `0.6.0` (exact `copy`, `merge`),
  `tools/recmcp` `0.12.0` and `tools/recweb` `0.9.0` are ported here; see
  [docs/parity.md](docs/parity.md). `update` now carries `recupdate 0.5.0`
  and `edb51dd`.
- **`login/` and `web/`:** `login` is at `0.7.0` (`fc1ede5` + `5bc4fc4`) and
  `web` is at `0.9.0`. Live VT7/KMS/libinput/PAM/login1/guest cleanup and root
  TLS/PAM console checks are tracked in [docs/parity.md](docs/parity.md).
- **`mcp/`:** keeps internal state paths under `/var/lib/mcp*`,
  `/var/log/mcp.log`, and `/run/mcp-{allow,record}.lock`, and uses
  single-threaded cooperative polling (`events/stream` returns `-32601`).
- **Dynamic glibc only:** Blood `v0.0.25` links dynamically against glibc;
  tools requiring static musl binaries (such as `init-boot` on AcornOS) stay
  on `Backend::Rust` until Blood supports static musl linking.
- **Root-only and destructive paths:** live `part apply`, `nft` apply/hold,
  PID 1 `init-boot` `switch_root`, `agent` walls, `setup apply`, A/B sync, and
  `update apply` have not been run in a VM or on a live root filesystem as part
  of this port.

## Security

See [SECURITY.md](SECURITY.md) for scope, the pre-alpha cryptography warning,
and how to report a vulnerability privately.

## Licence

Project-owned code and original art are dual-licensed under either
[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.

Third-party components, KDE Plasma 6 shell derivatives (`desktop/shell/`,
`GPL-2.0-or-later` / `LGPL-2.0-or-later`), SIL OFL 1.1 fonts (`JetBrains Mono`,
`Inter`, `Playfair`-derived faces, `Noto Sans`, `Noto Sans Mono`), embedded web
assets (`htmx.org`, `htmx-ext-sse`, `@xterm/xterm`, `@xterm/addon-fit`), and
firewalld port-table attribution are listed in
[THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md).
