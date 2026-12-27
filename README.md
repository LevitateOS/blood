# Blood OS Tools (`LevitateOS/blood`)

Ports of 7 standalone tool packages (10 binaries) from [LevitateOS](https://github.com/LevitateOS/LevitateOS) written in **Blood `v0.0.25`**, with full CLI, protocol, cryptographic, and exit-code parity verification plus a Rust vs Blood performance comparison.

> **Pre-alpha caveat:** Blood `v0.0.25` is early pre-alpha with unaudited cryptography (`std.crypto`) and known ownership-checker gaps. These ports are for evaluation and benchmarking and do not replace the Rust tools shipped in LevitateOS, EmberOS, or AcornOS releases.

## Do Not Use `release-key` Yet

`release-key/` (`levitate-release-key`) is kept in this repository for parity and benchmarking **only**. **Do not use it to generate, store, encrypt, sign, or verify real release keys** until Blood's `std.crypto` primitives (`ed25519`, `sha256`, `scrypt`, `hkdf`, `hmac`, `chacha20_poly1305`) pass an independent security audit and Blood's ownership checker reaches audited stability. Use the Rust `tools/release-key` binary instead.

## Packages

| Package | Binary | Purpose |
|---|---|---|
| `rec-power/` | `rec-power` | OpenRC fast `poweroff`/`reboot`/`halt`/`shutdown` helper (`argv[0]` symlink dispatch via `/proc/self/cmdline`, `fork`/`setsid`/`flock`/`sync`/`reboot`) |
| `recguest/` | `recguest` | QEMU guest agent (QMP JSON-RPC over Unix socket or virtio-serial, `0xFF` sentinel framing, 5-command allowlist) |
| `release-key/` | `levitate-release-key` | Offline Ed25519 signer/verifier + `age-encryption.org/v1` (`scrypt N=2^18`, HKDF-SHA256, HMAC-SHA256, ChaCha20-Poly1305 STREAM), `prctl(PR_SET_DUMPABLE, 0)`, `/dev/tty` echo-off `termios` prompts |
| `recfstab/` | `recfstab` | Generates `/etc/fstab` from `/proc/self/mountinfo`, `swapon`, `lsblk`, `blkid`, and LUKS sysfs, with `--write`/`--replace`, `--json`, and `E0NN` exit codes |
| `reciso/` | `reciso` | Multi-UKI UEFI ISO builder (`recuki`, parallel `ukify` via `std.sys.spawn_io`, PE section reader, `systemd-sbsign`/`sbsign`, FAT16 `efiboot.img`, `xorriso`, `.sha512`) |
| `recagent/` | `recagent`, `recagent-launcher`, `recagent-start`, `recagent-check` | AI mark launcher, PAM check helper, mark starter, rule watcher (`poll` + `fork`), PTY relay, Landlock v6 / seccomp BPF / cgroup BPF loopback walls (with thin Linux syscall shim `sys_shim.c`) |
| `recfirewall/` | `recfirewall` | nftables firewall manager (`state`, `change`, `check`, `load`, `hold`), line-aware TOML parser, netlink table lock & `v6only` dump, socket inspection, `unshare` nft validation, firewalld XML/zone/policy/service migration (264 known services), thin C shim `sys_shim.c` |

## Build

Requires Blood `v0.0.25` (`clang` 16+ and glibc 2.27+ on Linux x86_64):

```sh
blood check
mkdir -p .artifacts/blood
blood build rec_power.main --release -o .artifacts/blood/rec-power
blood build recguest.main --release -o .artifacts/blood/recguest
blood build release_key.main --release -o .artifacts/blood/levitate-release-key
blood build recfstab.main --release -o .artifacts/blood/recfstab
blood build reciso.main --release -o .artifacts/blood/reciso
blood build recagent.main --release -o .artifacts/blood/recagent
blood build recagent_launcher.main --release -o .artifacts/blood/recagent-launcher
blood build recagent_start.main --release -o .artifacts/blood/recagent-start
blood build recagent_check.main --release -o .artifacts/blood/recagent-check
blood build recfirewall.main --release -o .artifacts/blood/recfirewall
```

## Parity & Benchmarks

When checked out as the `blood/` submodule inside `LevitateOS`, run:

```sh
python3 bench/compare.py
# or limit to specific packages:
python3 bench/compare.py --only reciso,recagent,recfirewall
```

Standalone, point the harness at your Rust binaries, Blood binaries, and a PE kernel image with:

```sh
RUST_DIR=/path/to/rust/release \
BLOOD_DIR=/path/to/blood/bins \
REAL_KERNEL=/path/to/vmlinuz \
python3 bench/compare.py
```

See [docs/perf-comparison.md](docs/perf-comparison.md) for the full 142/142 parity checklist and Rust vs Blood benchmark results.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT) at your option.
