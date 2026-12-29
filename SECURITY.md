# Security policy

This repository holds the BloodLoss system tools and desktop theme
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

Blood `v0.0.25` is early pre-alpha software with known ownership-checker gaps
and unaudited standard-library cryptography (`std.crypto` and `std.hash`).

- **Do not use `release-key/` (`levitate-release-key`) for real keys, tokens,
  or release signatures** until Blood's `std.crypto` (`ed25519`, `sha256`,
  `scrypt`, `hkdf`, `hmac`, `chacha20_poly1305`) passes an independent security
  audit and Blood's ownership checker reaches audited stability. Use the Rust
  `tools/release-key` binary instead.
- Other packages that call Blood's unaudited `std.crypto` or `std.hash` are:
  - `update/` (`ed25519`, `sha256`)
  - `mcp/` (`hmac-sha256`, `sha256`)
  - `recipe/` (`sha256`, `sha512`, `blake3`)
  - `login/` (`sha256` for Agent Page content digests)
- Known limitation in Blood `v0.0.25`: `Copy` stack arrays (`[u8; 32]`,
  `[u8; 16]`) and immutable `str` temporaries cannot all be reliably zeroized
  in place after use.

These ports are for evaluation, parity testing, and benchmarking and do not
replace the Rust tools shipped in LevitateOS, EmberOS, or AcornOS releases.

## Reporting a vulnerability

Report vulnerabilities privately through GitHub's private vulnerability
reporting for `LevitateOS/LevitateOS`: open the **Security** tab of
[https://github.com/LevitateOS/LevitateOS](https://github.com/LevitateOS/LevitateOS)
and choose **Report a vulnerability**
([https://github.com/LevitateOS/LevitateOS/security/advisories/new](https://github.com/LevitateOS/LevitateOS/security/advisories/new)).
This requires a GitHub account. State clearly that the report is about
`LevitateOS/bloodloss` (BloodLoss) and name the tool package or binary.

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
