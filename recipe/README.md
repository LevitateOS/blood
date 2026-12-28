# `blood/recipe` (`recipe`, `recipe-ginux-guard`)

Blood `v0.0.25` port of `tools/recipe` (`levitate-recipe` `0.5.1`).

> **Pre-alpha caveat:** Uses Blood's unaudited `std.crypto` (`sha256`, `sha512`) and `std.hash` (`blake3`). Intended for parity evaluation and benchmarking; `distro/builder/src/recipe/tools.rs` remains on `Backend::Rust`.

## Modules

| File | Responsibility |
|---|---|
| `package.blood` | Manifest (`name: "recipe"`, `version: "0.5.1"`, `entry: "recipe.main"`, `rr_*` symbols) |
| `entry_guard.blood` | `recipe_guard.main` entry point for `recipe-ginux-guard` |
| `sys_shim.c` | Thin Linux syscall/ABI shim (`rr_*`): dynamic heap buffers, `stat`/`lstat`/`fstat`/`statvfs`, `open` (`O_NOFOLLOW`), `flock`, `readlink`, `realpath`, `listdir`, `isatty`, `getrandom`, `getpwnam`, `rr_harden_process` (`close_range`, signal reset, `umask`, `rlimit`), `rr_read_as_caller_dyn` (fork + `setgroups(0, NULL)` + `setresgid`/`setresuid`), `rr_exec_clean_replace` / `rr_exec_clean_wait_fwd` (cleared env + signal forwarding), `rr_exec_capture_dyn`, optional `dlopen("libzstd.so.1")` probe |
| `sys.blood` | `RecipeSys` extern service + path, JSON, hex, env, and subprocess wrappers |
| `crypto.blood` | `sha256`, `sha512`, `blake3` via Blood `std.crypto` / `std.hash` |
| `toml.blood` | Strict TOML parser (tables, dotted keys, inline tables, strings, integers, booleans, arrays, duplicate-key rejection) |
| `guard.blood` | Full port of `src/bin/recipe-ginux-guard.rs` (`--version`, `--check-config [--image-allowlist LIST] FILE`, protocol 1, fixed roots, verb/name/bound/path validation, privilege-dropped config read, trusted allowlist chain check, `/proc/<pid>` owner verification, `prune --keep`, root-only staging, signal forwarding, exact `InstanceConfig::render` layout) |
| `pins.blood` | `NAME.pins` parser (`version V`, `[LIBC FORMAT]` / `[OS_ID LIBC FORMAT]`, validation, duplicate-URL check, section selection) |
| `rhai.blood` | Rhai lexer, static declaration extractor (`RECIPE_API`, `NEEDS`, `ABOUT`, `PACKAGE`, `SOURCES`, `FILES`, `PACKAGES`, `ACCOUNTS`, `UPSTREAM`, `RERUN`, `deps`, `build_deps`, `import`, `//! extends:`, `fn` metadata, program-helper scan) |
| `decl.blood` | `Declaration`, `Needs`, `approval` digest, `state_key`, catalog JSON (`list --json`, `info --json`), `is_module`, `network_note`, `approve_parse`/`approve_check`, topological dep resolution |
| `acquire.blood` | Source acquisition (`curl` with retry/timeout/max-filesize, `git clone`/`checkout`), SHA-256 verification, safe `tar.*`/`zip` extraction with path-traversal refusal, `FILES` placement |
| `store.blood` | User `PackageStore` (`.installed.json` schema 1/2, `package-generations/<id>`, atomic `profile` symlink swap, `bin/` links, history log, `keep` flags, 7-kind `storage`, `cleanup`) |
| `ginux.blood` | Gone-env-var refusal (`GINUX_BIN`, `GINUX_ROOT`, etc.), `runtime status|remove|stage|fetch` with embedded `profile.sh`, `environment.conf`, and `sudoers-recipe-ginux` |
| `cli.blood` | CLI flag parsing, size parser, and help text matching `src/bin/recipe/cli.rs` |
| `main.blood` | `recipe.main` dispatch and JSON/text output formatting |

## Build

```sh
blood check
blood build recipe.main --release -o .artifacts/blood/recipe
blood build recipe_guard.main --release -o .artifacts/blood/recipe-ginux-guard
```

Binary sizes: `recipe` 1.1 MiB (vs 13.7 MiB Rust release), `recipe-ginux-guard` 492 KiB (vs 744 KiB Rust release).

## Verified Parity

Tested against `target/release/recipe` and `target/release/recipe-ginux-guard` (note: pre-existing Rust binaries in `target/release/` were built at `0.4.0` before `kernel` backend support landed in `0.5.1`):

- `hash` (`sha256`, `sha512`, `blake3`): exact digest match on `README.md`; Blood strips ANSI when piped (matching `0.5.1`).
- `list --json` across all 88 catalog recipes in `recipes/`: 0 problems, 88/88 exact match on `name`, `version`, `sha256`, `steps`, `functions`, `deps`, `build_deps`, `needs` (including sorted `network` and `runtime: "minimal"`), `about`, `runs_in`, and `upstream`.
  - Cold wall time for `list --json` (88 recipes): **19.9 ms** (Blood, single-threaded) vs **684.6 ms** (Rust, 8-thread pool).
- `info --json` (`ripgrep`, `btop`, `firefox`, `cmake`, `python`): exact `approval` digest and top-level key parity.
- `state`, `installed`, `history`, `storage`, `updates` JSON shapes: exact exit-code and top-level key parity.
- Host-mode end-to-end (`file://` tarball): `install` -> execute installed binary -> `installed` -> `state` -> `history` -> SHA-256 mismatch refused -> `--approve` mismatch refused -> `remove` -> `cleanup`.
- `runtime status` gone-env-var refusal (`GINUX_BIN`) and `runtime stage` (sudoers, `profile.sh`, `environment.conf`, `runtime-images`, `official` catalog).
- `recipe-ginux-guard`: exact exit codes and byte-identical stderr messages on no args, bad protocol, bad state root, disallowed verb (`import-image`), bad instance name, valid `stop` non-root (77), `--check-config` valid/invalid (`ptrace-native`, `shared`, unsorted ports 65), untrusted allowlist refusal (65), plus `0.5.1` `kernel` backend and `work_overcommit` support.

## Deferred in First Pass

Commands requiring deferred features fail with explicit errors rather than silent stubs:

- Full imperative Rhai evaluation (`fn build`, `fn configure`, `fn verify`, `fn latest`, closures with captures, custom operators, dynamic `FnPtr`, `eval`, nested module scopes).
- Ginux in-domain worker IPC (`--__recipe-worker` and coordinator launch/extract loop).
- Native RPM/DEB archive extraction for `PACKAGES` group recipes.
- Remote recipe source registry & refresh (`source`, `refresh`, `index`, `updates --upstream`, `update`).
- `--system` A/B journal & recovery (`apply-release`, `record-base`, `check-libraries`, `release-state`, `recover`, `repair-modes`, `replay`).
- Remote OCI image download in `runtime fetch` (local `RECIPE_IMAGE_LAYOUT` import works).
- Per-package `on_disk` / `programs` attribution inside `storage --json` and `hidden` PATH shadowing notices inside `installed --json`.
