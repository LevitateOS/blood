# How `LevitateOS/bloodloss` works

This document describes the layout, FFI boundary, runtime library loading,
canonical runtime contracts, security caveats, and publishing pipeline for
the BLOODLOSS tools in this repository.

## Workspace layout

```text
workspace.blood         # lists all 18 Blood packages (27 binaries)
<package>/
  package.blood         # manifest: name, entry, version, caps, ffi
  *.blood               # Blood source modules
  sys_shim.c            # optional thin Linux syscall/ABI + dlopen shim
  README.md             # package-specific details (recipe/, login/, web/)
desktop/                # BLOODLOSS KDE Plasma 6 look, icons, shell, wallpapers
bench/                  # parity & Rust-vs-Blood benchmark harnesses
docs/                   # how-it-works.md and perf-comparison.md
scripts/                # check.sh and build.sh entry points
```

Three packages produce multiple binaries from a single `package.blood` by
passing different entry symbols to `blood build`:

| Package | Entries → binaries |
| --- | --- |
| `agent/` | `agent.main` → `agent`, `agent_launcher.main` → `agent-launcher`, `agent_start.main` → `agent-start`, `agent_check.main` → `agent-check` |
| `boot/` | `boot.main` → `boot`, `init_boot.main` → `init-boot` |
| `strap/` | `strap.main` → `strap`, `chroot.main` → `chroot`, `setup.main` → `setup` |
| `recipe/` | `recipe.main` → `recipe`, `recipe_guard.main` → `recipe-ginux-guard` |
| `login/` | `logind.main` → `logind`, `login_greeter.main` → `login-greeter`, `login_page.main` → `login-page` |

The remaining 13 packages each build one binary.

## Thin `sys_shim.c` FFI boundary

Where Blood `v0.0.25`'s standard library does not expose a Linux syscall,
`ioctl`, netlink message, `termios`, Landlock/seccomp/cgroup BPF call, or
`pthread` helper directly, a package includes a package-local `sys_shim.c`.
This layer plays the role of Rust's `libc` crate:

- ABI struct layout translation, errno forwarding, and raw syscall wrappers;
- privilege-drop `fork` / `setgroups` / `setresgid` / `setresuid` helpers;
- minimal hot-path C helpers where needed (for example `rab_json_skip` in
  `ab/sys_shim.c`, avoiding full DOM allocation for receipt metadata);
- lazy `dlopen()` resolution for optional or desktop shared libraries.

Business logic, CLI parsing, protocol formatting, state transitions, and policy
live in Blood code.

## Lazy runtime libraries (`dlopen`)

No `-devel` headers are required to build any package in this repository.
Shared system libraries are resolved lazily at runtime through `dlopen()` in
`sys_shim.c`:

| Package | Library | Purpose |
| --- | --- | --- |
| `ab`, `update`, `recipe` | `libzstd.so.1` | Streaming zstd compression/decompression (with fallback where noted in package docs) |
| `init` | `libz.so.1` | Strict gzip trailing-byte rejection (falls back to `std.compress.gzip` without it) |
| `web` | `libssl.so.3`, `libcrypto.so.3` | TLS 1.3 server listener and self-signed EC P-256 certificate generation |
| `login` | `libpam.so.0` | PAM authentication, expired password change, session open/close (`logind --session-worker`) |
| `login` | `libdbus-1.so.3` | `org.freedesktop.login1` (systemd-logind / elogind) session and power calls |
| `login` | `libdrm.so.2` | KMS connectors, EDID, CRTC, dumb buffers, page flip, DPMS, cursor |
| `login` | `libinput.so.10` | Path-backend keyboard, pointer, touch, and lid input |
| `login` | `libxkbcommon.so.0` | Keymap compilation, keysym/UTF-8 translation, modifiers, OSK levels |
| `login` | `libcairo.so.2`, `libpango-1.0.so.0`, `libpangocairo-1.0.so.0`, `libfontconfig.so.1`, `librsvg-2.so.2`, `libgobject-2.0.so.0` | 2D surfaces, PNG decode/encode, brand font registration, text shaping, inline SVG rasterization |

## Naming and canonical `rec*` runtime contracts

Blood package directories and local build artifacts omit the `rec*` prefix
(`ab`, `agent`, `boot`, `firewall`, `fstab`, `guest`, `init`, `init-boot`,
`login-*`, `mcp`, `part`, `power`, `setup`, `strap`, `update`, `web`). The
pre-existing exceptions are `levitate-release-key`, `recipe`,
`recipe-ginux-guard`, and `install-split`, which already had non-`rec*` names.

To stay interoperable with canonical `rec*` tools, systemd units, OpenRC
scripts, sudo/PAM rules, and polkit policies, runtime contracts use the
canonical `rec*` names:

- `power`: `/run/rec-power.pid`
- `part`: `/run/recpart`
- `strap` / `setup`: `/var/lib/recsetup/apply.json`
- `boot` / `init-boot`: `/usr/sbin/recinit-boot`, `RECINIT_*` (with `INIT_BOOT_*` fallback)
- `ab`: `/usr/lib/recab`, `/var/lib/recab`, `/run/recab`, `/run/lock/recab.lock`, `RECAB_LOCK_FD`
- `agent`: `/run/recagent`, `/var/lib/recagent`, `RECAGENT_WINDOW`, `org.levitateos.recagent.start`, `recagnt1`, `recagent.socket`, `agent.slice`, `agentlook.slice`
- `firewall`: `/etc/recfirewall.toml`, `/var/lib/recfirewall`, `/run/recfirewall`, `RECFIREWALL_*`, nftables table `inet recfirewall`
- `mcp`: `/run/recmcp.lock`, `RECMCP_*`, `ui://recmcp/app` (known exception: `blood/mcp/` still uses internal state paths `/var/lib/mcp*`, `/var/log/mcp.log`, and `/run/mcp-{allow,record}.lock`)
- `web`: `RECWEB_*`, `/var/lib/recweb`, `/var/lib/recmcp-runs`

## Security boundaries and pre-alpha caveats

- **Sandboxing and privilege separation:** `agent`, `login`, `recipe`, and
  `web` keep the same privilege boundaries as their Rust counterparts where
  implemented (Landlock ABI 1–6, seccomp BPF, cgroup BPF loopback walls,
  network namespaces, `prctl(PR_SET_DUMPABLE, 0)`, `O_NOFOLLOW`, `close_range`,
  and privilege-dropped workers).
- **Unaudited cryptography:** Blood `v0.0.25` is early pre-alpha and its
  `std.crypto` / `std.hash` implementations are unaudited. `release-key/` must
  not be used for real keys or signatures. `update/`, `mcp/`, `recipe/`, and
  `login/` also call `std.crypto` or `std.hash`.
- **Zeroization caveat:** `Copy` stack arrays (`[u8; 32]`, `[u8; 16]`) and
  immutable `str` temporaries cannot all be zeroized in place under Blood
  `v0.0.25`.
- **Dynamic glibc vs static musl:** Blood `v0.0.25` links dynamically against
  glibc on Linux x86_64. Tools that must be static musl binaries (including
  `init-boot` on AcornOS) remain on `Backend::Rust` until Blood supports static
  musl linking.
- **Unverified hardware/root paths:** Non-root CLI, format, validation, and
  benchmark paths are tested directly; live root/VT7/PAM/D-Bus/KMS/nftables
  execution still requires running on an installed system or VM.

## Prebuilt publishing and promotion

Unpromoted Blood ports are built in the `LevitateOS` superproject under the
`blood` prebuilt family (`Family::Blood`, archive `blood-<name>.tar.gz` in
`LevitateOS/prebuilt`) using `distro/builder/os-recipes/blood-tool.rhai` and
`blood-toolchain.rhai` (`BLOOD_CPU=generic`). Inside each prebuilt archive,
binaries are installed under their canonical `rec*` names (for example
`ab.main` → `recab`, `web.main` → `recweb`).

Twelve `TOOLS` entries are currently wired in `distro/builder/src/recipe/tools.rs`:
`part`, `strap` (bundles `strap/` + `fstab/`), `ab`, `boot` (bundles `boot/` +
`power/`), `guest`, `update`, `mcp`, `firewall`, `agent`, `recipe`,
`install-split`, and `web`. `release-key` is intentionally excluded. `init`,
`iso`, `login`, and `desktop` are not wired into `Family::Blood` yet.

A Blood port replaces its Rust counterpart only after it passes four stages:

1. Behavioral, CLI, JSON schema, and exit-code parity.
2. Measurements showing it is smaller, faster, or both.
3. Real-world use on a real disk, real boot, and failure cases.
4. Flipping `backend` from `Backend::Rust` to `Backend::Blood` in
   `distro/builder/src/recipe/tools.rs`, which publishes it under the
   canonical `tools/<rec*>` prebuilt for LevitateOS, EmberOS, AcornOS (once
   static musl is supported), and BLOODLOSS, and retires its `blood/<name>`
   entry.
