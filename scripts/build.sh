#!/bin/sh
# Build all (or selected) BloodLoss binaries in release mode and check --version.
# Usage:
#   ./scripts/build.sh              # builds all 27 binaries into .artifacts/blood
#   ./scripts/build.sh fstab web    # builds matching package or binary names
# Env:
#   BLOOD=/path/to/blood            # override Blood v0.0.25 binary
#   BLOOD_OUT=/path/to/out          # override output dir (default: .artifacts/blood)
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$ROOT"

resolve_blood() {
    if [ -n "${BLOOD:-}" ] && [ -x "$BLOOD" ]; then
        printf '%s\n' "$BLOOD"
        return 0
    fi
    if command -v blood >/dev/null 2>&1; then
        command -v blood
        return 0
    fi
    default="$HOME/.blood/toolchains/v0.0.25/blood"
    if [ -x "$default" ]; then
        printf '%s\n' "$default"
        return 0
    fi
    echo "build.sh: Blood v0.0.25 compiler not found." >&2
    echo "Install it (or set BLOOD=/path/to/blood) from https://github.com/anomalyco/blood/releases/tag/v0.0.25" >&2
    exit 1
}

# Authoritative table: <package>:<entry>:<binary>
TARGETS='
power:power.main:power
guest:guest.main:guest
release-key:release_key.main:levitate-release-key
fstab:fstab.main:fstab
iso:iso.main:iso
agent:agent.main:agent
agent:agent_launcher.main:agent-launcher
agent:agent_start.main:agent-start
agent:agent_check.main:agent-check
firewall:firewall.main:firewall
init:init.main:init
part:part.main:part
boot:boot.main:boot
boot:init_boot.main:init-boot
strap:strap.main:strap
strap:chroot.main:chroot
strap:setup.main:setup
ab:ab.main:ab
mcp:mcp.main:mcp
install-split:install_split.main:install-split
update:update.main:update
recipe:recipe.main:recipe
recipe:recipe_guard.main:recipe-ginux-guard
login:logind.main:logind
login:login_greeter.main:login-greeter
login:login_page.main:login-page
web:web.main:web
'

if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
    echo "Usage: $0 [package-or-binary ...]"
    exit 0
fi

BLOOD_BIN="$(resolve_blood)"
OUT="${BLOOD_OUT:-.artifacts/blood}"
mkdir -p "$OUT"

matches_request() {
    pkg="$1"
    bin="$2"
    if [ "$#" -eq 2 ]; then
        return 0
    fi
    shift 2
    for want in "$@"; do
        if [ "$want" = "$pkg" ] || [ "$want" = "$bin" ]; then
            return 0
        fi
    done
    return 1
}

built=0
for spec in $TARGETS; do
    IFS=: read -r pkg entry bin <<EOF
$spec
EOF
    if ! matches_request "$pkg" "$bin" "$@"; then
        continue
    fi
    echo "==> building $bin ($entry)"
    "$BLOOD_BIN" build "$entry" --release -o "$OUT/$bin"
    ver="$("$OUT/$bin" --version 2>&1)" || {
        echo "build.sh: $OUT/$bin --version failed: $ver" >&2
        exit 1
    }
    if [ -z "$ver" ]; then
        echo "build.sh: $OUT/$bin --version printed empty output" >&2
        exit 1
    fi
    printf '    %s\n' "$ver"
    built=$((built + 1))
done

if [ "$built" -eq 0 ]; then
    echo "build.sh: no matching targets for: $*" >&2
    exit 2
fi
echo "ok: built $built binary(ies) into $OUT"
