# Security policy

This repository holds the BLOODLOSS system tools and desktop theme
([https://github.com/LevitateOS/bloodloss](https://github.com/LevitateOS/bloodloss)),
written in Blood `v0.0.25` for evaluation, parity verification, and
benchmarking alongside the Rust tools in
[LevitateOS](https://github.com/LevitateOS/LevitateOS).

## Supported versions

Only the tip of `main` is maintained. Fixes land directly on `main`; older
commits receive no backports.

## Scope

In scope:

- the 18 Blood tool packages and their entry points in this repository;
- the thin Linux syscall/ABI C shims (`*/sys_shim.c`);
- the Plasma 6 desktop packages in `desktop/`;
- embedded web assets and build/generator scripts in `web/`, `login/`,
  `desktop/`, `bench/`, and `scripts/`.

Out of scope:

- vulnerabilities in the Blood compiler, toolchain, or standard library itself
  — report those upstream to [anomalyco/blood](https://github.com/anomalyco/blood);
- vulnerabilities in third-party runtime libraries loaded through `dlopen()` or
  in embedded third-party JavaScript/CSS/font assets — report those to their
  respective maintainers.

## Pre-alpha and cryptography warning

Blood `v0.0.25` is early pre-alpha software with known ownership-checker gaps.
All Blood packages have removed Blood's `std.crypto` and `std.hash` and any
hand-rolled SHA-256: digests, HMAC, Ed25519, scrypt, ChaCha20-Poly1305,
constant-time comparison (`CRYPTO_memcmp`), and memory cleansing
(`OPENSSL_cleanse`) call the system OpenSSL library (`libcrypto.so.3` via lazy
`dlopen()`, fallback `libcrypto.so`).

- **Do not use `release-key/` (`levitate-release-key`) for real keys, tokens,
  or release signatures** until Blood's ownership checker reaches audited
  stability and immutable `str` temporaries can be zeroized in place. Use the
  Rust `tools/release-key` binary instead.
- Packages calling system OpenSSL `libcrypto.so.3` via `sys_shim.c`:
  - `update/` (`EVP_Digest*`, `Ed25519` verify, `OPENSSL_cleanse`)
  - `ab/` (`EVP_Digest*` SHA-256, including internal C workers)
  - `recipe/` (`EVP_Digest*` SHA-256/SHA-512; pure-C spec-exact streaming
    BLAKE3 because OpenSSL 3.5 does not ship BLAKE3)
  - `mcp/` (`EVP_Digest*` SHA-256, HMAC-SHA256, `CRYPTO_memcmp`, `OPENSSL_cleanse`)
  - `web/` (`libssl.so.3` / `libcrypto.so.3` TLS, SHA-256, `OPENSSL_cleanse`)
  - `login/` (`EVP_Digest*` SHA-256 for Agent Page content digests, `OPENSSL_cleanse`)
  - `agent/`, `boot/`, `init/` (`EVP_Digest*` SHA-256)
  - `release-key/` (`EVP_Digest*`, `Ed25519`, HMAC-SHA256, `EVP_PBE_scrypt`,
    ChaCha20-Poly1305, `RAND_bytes`, `OPENSSL_cleanse`)
  - `part/`, `strap/` (`OPENSSL_cleanse`, fallback `explicit_bzero`)
- Known limitation in Blood `v0.0.25`: `Copy` stack arrays (`[u8; 32]`,
  `[u8; 16]`) and immutable `str` temporaries cannot all be reliably zeroized
  in place after use.

BLOODLOSS `1.4` ships the Blood tools (excluding `release-key`). LevitateOS,
EmberOS, and AcornOS ship the Rust tools until each port is promoted to
`Backend::Blood`. See [docs/parity.md](docs/parity.md).

## Reporting a vulnerability

Report vulnerabilities privately through GitHub's private vulnerability
reporting for `LevitateOS/LevitateOS`: open the **Security** tab of
[https://github.com/LevitateOS/LevitateOS](https://github.com/LevitateOS/LevitateOS)
and choose **Report a vulnerability**
([https://github.com/LevitateOS/LevitateOS/security/advisories/new](https://github.com/LevitateOS/LevitateOS/security/advisories/new)).
This requires a GitHub account. State clearly that the report is about
`LevitateOS/bloodloss` (BLOODLOSS) and name the tool package or binary.

Please do not open a public issue or discussion for a security problem; report
it privately first.

Include:

- the tool name and version (for example `ab --version` or `web --version`);
- the git commit of this repository (`git rev-parse HEAD`);
- the Blood compiler version (`blood --version`);
- your Linux distribution, kernel version, and glibc version;
- what you did, what you expected, what happened, and the smallest steps that
  reproduce the problem;
- for sandbox, privilege-drop, or wall issues (`agent`, `login`, `recipe`,
  `firewall`, `web`), whether it ran as root, as a normal user, or inside a
  container or namespace.

We read every report and usually respond within a few days. We make no promise
about how long a fix takes.
