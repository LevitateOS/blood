# `blood/recipe` (`recipe`, `recipe-ginux-guard`)

Blood `v0.0.25` port of `tools/recipe` (`levitate-recipe` `0.6.0`).

> **Note:** Intended for parity evaluation and benchmarking; `distro/builder/src/recipe/tools.rs` remains on `Backend::Rust`. SHA-256 and SHA-512 use system OpenSSL `libcrypto` via lazy `dlopen`, and BLAKE3 uses a spec-exact pure C implementation in `sys_shim.c`.

## Modules

| File | Responsibility |
|---|---|
| `package.blood` | Manifest (`name: "recipe"`, `version: "0.6.3"`, `entry: "recipe.main"`, `rr_*` symbols) |
| `entry_guard.blood` | `recipe_guard.main` entry point for `recipe-ginux-guard` |
| `sys_shim.c` | Thin Linux syscall/ABI shim (`rr_*`): dynamic heap buffers, `stat`/`lstat`/`fstat`/`statvfs`, `open` (`O_NOFOLLOW`), `flock`, `readlink`, `realpath`, `listdir`, `isatty`, `getrandom`, `getpwnam`, `rr_harden_process` (`close_range`, signal reset, `umask`, `rlimit`), `rr_read_as_caller_dyn` (fork + `setgroups(0, NULL)` + `setresgid`/`setresuid`), `rr_exec_clean_replace` / `rr_exec_clean_wait_fwd` (cleared env + signal forwarding), `rr_exec_capture_dyn`, optional `dlopen("libzstd.so.1")` probe |
| `sys.blood` | `RecipeSys` extern service + path, JSON, hex, env, and subprocess wrappers |
| `crypto.blood` | `sha256`, `sha512` (system OpenSSL `libcrypto` via `dlopen`), and `blake3` (pure C in `sys_shim.c`) |
| `toml.blood` | Strict TOML parser (tables, dotted keys, inline tables, strings, integers, booleans, arrays, duplicate-key rejection) |
| `guard.blood` | Full port of `src/bin/recipe-ginux-guard.rs` (`0.6.0`: `--version`, `--check-config [--image-allowlist LIST] FILE`, protocol 1, fixed roots enforced by the guard itself, verb/name/bound/path validation, privilege-dropped config read, trusted allowlist chain check, `/proc/<pid>` owner verification, `prune --keep`, root-only staging, signal forwarding, exact `InstanceConfig::render` layout) |
| `pins.blood` | `NAME.pins` parser (`version V`, `[LIBC FORMAT]` / `[OS_ID LIBC FORMAT]`, validation, duplicate-URL check, section selection) |
| `rhai.blood` | Rhai lexer, static declaration extractor (`RECIPE_API`, `NEEDS`, `ABOUT`, `PACKAGE`, `SOURCES`, `FILES`, `PACKAGES`, `ACCOUNTS`, `UPSTREAM`, `RERUN`, `deps`, `build_deps`, `import`, `//! extends:`, `fn` metadata, program-helper scan) |
| `decl.blood` | `Declaration`, `Needs`, `approval` digest, `state_key`, catalog JSON (`list --json`, `info --json`), `is_module`, `network_note`, `approve_parse`/`approve_check`, topological dep resolution |
| `acquire.blood` | Source acquisition (`curl` with retry/timeout/max-filesize, `git clone`/`checkout`), SHA-256 verification, safe `tar.*`/`zip` extraction with path-traversal refusal, `FILES` placement |
| `store.blood` | User `PackageStore` (`.installed.json` schema 1/2, `package-generations/<id>`, atomic `profile` symlink swap, `bin/` links, history log, `keep` flags, 7-kind `storage`, `cleanup`) |
| `ginux.blood` | Gone-env-var refusal (`GINUX_BIN`, `GINUX_ROOT`, etc.), `runtime status|remove|stage|fetch` with embedded `profile.sh`, `environment.conf`, and the 0.6.0 `sudoers-recipe-ginux` rule naming `recipe-ginux-guard --protocol 1 *` (the guard enforces the fixed roots) |
| `cli.blood` | CLI flag parsing (including `--skip-revocation-check`, `--trust-revoked-key`), size parser, and help text |
| `main.blood` | `recipe.main` dispatch (including `--system installed/state/updates/history/refresh`, `notify-user`, exit 75 for unreachable program-update looks) and JSON/text output formatting |

## Build

```sh
blood check
blood build recipe.main --release -o .artifacts/blood/recipe
blood build recipe_guard.main --release -o .artifacts/blood/recipe-ginux-guard
```

Binary sizes: `recipe` 1.1 MiB (vs 13.7 MiB Rust release), `recipe-ginux-guard` 492 KiB (vs 744 KiB Rust release).

## Verified Parity (0.6.0)

Compared against `target/debug/recipe` (`recipe 0.6.0`):

- `testing/install-tests` `channel-trust trust --recipe <Blood recipe> --recupdate target/debug/recupdate`: all host cases passed: channel trust (17), states (4), and signed program updates (19/19), including signed fetch/list proof, revocation and overrides, lower-number refusal, wrong system/kind/serial/unknown key, expiry warning, changed recipe checksum, 64 KiB/1 MiB bounds, exit 75 and `--skip-revocation-check`, explicit file origin refusal, own-program self-update start check, `apply-release` keeping/dropping newer signed updates, 1.3 kept-update migration, A/B other-root checks, and `notify-user`.
- `record-base` on a scratch tree with `own-programs.json` produced JSON identical to Rust `record-base`'s schema-2 receipt (base identity fields and compact `file_records` records including shared-path encoding and extras).
- `refresh system`, `notify-user`, `--trust-revoked-key`, `--skip-revocation-check`, `installed --json`, `updates --json`, `release-state --json`, `state`, `apply-release`, and `recover` were compared on scratch roots only (never this computer's root).

## Verified Parity

Earlier 0.5.1 checks against `target/release/recipe` and `target/release/recipe-ginux-guard` (pre-existing Rust binaries in `target/release/` were built at `0.4.0`):

- `hash` (`sha256`, `sha512`, `blake3`): exact digest match on `README.md`; Blood strips ANSI when piped (matching `0.5.1`).
- `list --json` across all 88 catalog recipes in `recipes/`: 0 problems, 88/88 exact match on `name`, `version`, `sha256`, `steps`, `functions`, `deps`, `build_deps`, `needs` (including sorted `network` and `runtime: "minimal"`), `about`, `runs_in`, and `upstream`.
  - Cold wall time for `list --json` (88 recipes): **19.9 ms** (Blood, single-threaded) vs **684.6 ms** (Rust, 8-thread pool).
- `info --json` (`ripgrep`, `btop`, `firefox`, `cmake`, `python`): exact `approval` digest and top-level key parity.
- `state`, `installed`, `history`, `storage`, `updates` JSON shapes: exact exit-code and top-level key parity.
- Host-mode end-to-end (`file://` tarball): `install` -> execute installed binary -> `installed` -> `state` -> `history` -> SHA-256 mismatch refused -> `--approve` mismatch refused -> `remove` -> `cleanup`.
- `runtime status` gone-env-var refusal (`GINUX_BIN`) and `runtime stage` (sudoers, `profile.sh`, `environment.conf`, `runtime-images`, `levitate` catalog).
- `recipe-ginux-guard`: exact exit codes and byte-identical stderr messages on no args, bad protocol, bad state root, disallowed verb (`import-image`), bad instance name, valid `stop` non-root (77), `--check-config` valid/invalid (`ptrace-native`, `shared`, unsorted ports 65), untrusted allowlist refusal (65), plus `0.5.1` `kernel` backend and `work_overcommit` support.

## New Modules (Full Parity Pass)

| File | Responsibility |
|---|---|
| `rhai_eval.blood` | Flat arena-indexed Rhai parser and tree-walking evaluator (`let`/`const`, control flow, arrays/maps/ranges, closures with value capture, `.map`/`.filter`/etc., `str`/`Array`/`Map`/`int` methods, `import ".." as alias`, `//! extends: ..`) |
| `carry.blood` | `carry_libraries` and `carry_link_flags`: a package's own loader and libraries, ELF rewriting and the closure check; same bytes as the Rust helper |
| `helpers.blood` | Host-mode path confinement (`Read`/`Look`/`Write`/`Entry`, symlink escape & `..` refusal), globbing, all pure recipe helpers, and gated `PROGRAM_HELPERS` |
| `pkg_extract.blood` | Native RPM (lead + sig/main headers + CPIO `newc` with hardlink sets and preserved `mtime`), DEB (`ar` + `data.tar.*`), and APK extractors |
| `groups.blood` | Package groups: fetches the pinned RPMs (cache, address, mirrors), unpacks them into one tree and keeps each path's owner, mode and capabilities beside it |
| `publication.blood` | Export archive validator & safe extractor enforcing Linux path limits (4096-byte path, 255-byte component; GNU longname/longlink & PAX headers) |
| `worker.blood` | Running a recipe in Ginux: `run_in_ginux` (build dependencies, downloads, files, network names, then `import`, `inject`, `start`, `extract`, `delete` through the guard) and the worker inside (`--__recipe-worker`) |
| `sources.blood` | Source registry (`source list|add|remove`, `refresh`, `index`, `SOURCE:NAME` resolution) |
| `updates.blood` | Local & `--upstream` update checks (`fn latest()` / GitHub) and `recipe update` |
| `system.blood` | `--system` commands (`install`, `update`, `remove`, `installed`, `state`, `updates`, `history`, `record-base`, `release-state`, `check-libraries`, `recover`, `repair-modes`, `apply-release`, `replay`), schema-2 receipt with compact `file_records`, own-program split/merge, recab/ab locking and root resolution, release base application, and icon-cache timestamp refresh |
| `own_programs.blood` | `usr/lib/recipe/own-programs.json` parser and the base/package split and merge rules (`own_show`, `own_give_back`, `own_write_prepare`, `own_return_to_base`, `own_return_updates_of_1_3`) |
| `program_updates.blood` | Signed program updates: Ed25519 trust and revocation rules, `var/lib/recipe/signed/<number>/` lists, `refresh system`, `notify-user`, kept-list offers/proofs, and release/update resolution helpers |

## Runtime-Verified Locally vs Not Yet Run on an Installed System

**Verified locally (2026-12-29):**
- Imperative Rhai evaluator & host-confined helpers (7/7: `build`/`verify`, `import`, `//! extends:`, closures, `switch`, `try`/`catch`, path-confinement refusals, `list --json` 88/88 0 problems).
- Native RPM/DEB extraction (3/3: synthetic `.deb` extract+install with fixed `strip` default, synthetic `.rpm` with preserved `mtime=1700000000` and symlink, traversal refusal).
- Worker & publication (5/5: `--__recipe-worker --host` `build` and `latest`, fake-guard `run_ginux_operation` accepting a 260-char nested path while refusing a 260-char component and `..`).
- Sources & updates (9/9: `source add`/`list`/`remove`, `index`, `refresh`, `SOURCE:NAME`, `updates --upstream` via `fn latest()`, `update` `1.0.0` → `1.1.0`).

**Not yet run on an installed system:**
- Live BLOODLOSS install/default-set installation and A/B `--system` writes against `/run/recab/other`.
- Journaled `apply-release` recovery after a real power cut, account remapping/xattr preservation, effects recipe execution, and an ELF `DT_NEEDED` check (current `check-libraries` uses host `ldd` as an approximation).
- Live Ginux domain execution through the real `recipe-ginux-guard` (0.6.0) and runtime image.
- Remote OCI image download in `runtime fetch` (`RECIPE_RUNTIME_IMAGE_URL`).
