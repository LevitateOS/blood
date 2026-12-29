# `blood/web` (port of `tools/recweb` 0.7.0)

Blood `v0.0.25` port of `tools/recweb` (`0.7.0`, commit `f59bf90`): an
HTMX-native server-rendered web console for BLOODLOSS (managing software with
Recipe, two-root A/B updates with `ab`/`recab`, single-root updates with
`update`/`recupdate`, services, logs, disks, network, firewall, and a browser
terminal).

## Build

Requires Blood `v0.0.25`, `clang` 16+, and glibc 2.27+ on Linux x86_64. No
`-devel` headers are required: TLS uses `dlopen("libssl.so.3")` and
`dlopen("libcrypto.so.3")` at runtime.

```sh
./scripts/build.sh web
# or directly from blood/web:
blood build web.main --release -o ../.artifacts/blood/web
```

`web --version` prints `web 0.7.0`.

## Running in development (`--dev`)

Run on loopback without signing in or touching system services by pointing
`RECWEB_*` variables at stand-in or local binaries:

```sh
.artifacts/blood/web --dev --bind 127.0.0.1:9090
```

It listens on loopback plain HTTP only and prints a one-time URL carrying a
random session token. `--dev` refuses non-loopback addresses and refuses to run
as root.

## Architecture

- `main.blood` — CLI (`web [--bind ADDR] [--idle-exit-secs N] [--dev]`, `session [--root] [--dev]`, `run`).
- `sys_shim.c` / `sys.blood` — thin Linux syscall/ABI shim plus lazy `dlopen` bindings for OpenSSL 3 (`libssl.so.3`, `libcrypto.so.3`) for TLS 1.3 and self-signed EC P-256 certificate generation.
- `server.blood`, `server_router.blood`, `http.blood`, `tls.blood`, `ws.blood` — single-threaded non-blocking `poll()` HTTP/1.1 + HTTPS server, CSRF `Host`/`Origin` checks, cookie sessions, SSE live streams, and RFC 6455 WebSocket PTY terminal.
- `session.blood`, `run.blood`, `wire.blood` — per-user/root helper protocol, detached run folders, `run.follow` output, and `run_said` caching.
- `ops.blood`, `ops_recipe.blood`, `ops_recab.blood`, `ops_firewalld.blood`, `ops_system.blood`, `disks.blood`, `host.blood`, `openrc.blood`, `syslog.blood`, `compat.blood` — operation dispatch matching `recmcp`/`recweb`.
- `html.blood`, `ui_*.blood` — XSS-safe HTML escaping and server-rendered pages/fragments.
- `assets_data.h`, `assets_bloodloss.h`, `bloodloss/` — embedded static assets with `FNV-1a` ETags and `304 Not Modified` support.

## BLOODLOSS theme assets

The editable BLOODLOSS console theme files live in `bloodloss/` (`bloodloss.css`,
`drop.webp`, `fonts/`). After editing them — or the art/fonts in
`../login/assets/bloodloss/` or `../desktop/color-schemes/Blood.colors` —
regenerate `assets_bloodloss.h`, `bloodloss/fonts/`, and
`../mcp/web_bloodloss.blood` (requires `fonttools` and `brotli`):

```sh
python3 web/bloodloss/make_assets.py
```

`assets_data.h` embeds third-party libraries and fonts copied from
`tools/recweb/web/` (`htmx.org`, `htmx-ext-sse`, `@xterm/xterm`,
`@xterm/addon-fit`, `Noto Sans`, `Noto Sans Mono`). See
[../THIRD-PARTY-LICENSES.md](../THIRD-PARTY-LICENSES.md) for versions and
licences.

## Known gaps / unverified paths

- Ported from `tools/recweb` `0.7.0` (`f59bf90`), consuming `ab`/`recab` `0.5.0`'s
  `booted_state` and `other_state` (see `tools/recab/docs/states.md`).
- Live `su` / `sudo` PAM escalation and root `/var/lib/recweb` TLS certificate
  paths have **not** been tested on an installed system.
- Local benchmarks in [../docs/perf-comparison.md](../docs/perf-comparison.md)
  (Section 7) ran with `--dev` against the installed `recipe` 0.4.1, without
  TLS or sign-in.
