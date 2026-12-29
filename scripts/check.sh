#!/bin/sh
# Quick checks for LevitateOS/bloodloss:
#   - runs `blood check` across all 18 packages in workspace.blood
#   - verifies every workspace member has a package.blood manifest
#   - syntax-checks Python helper scripts without leaving __pycache__
#   - with --smoke, runs --version on every built binary in $BLOOD_OUT (.artifacts/blood)
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$ROOT"

SMOKE=0
for arg in "$@"; do
    case "$arg" in
        --smoke) SMOKE=1 ;;
        -h|--help)
            echo "Usage: $0 [--smoke]"
            exit 0
            ;;
        *)
            echo "check.sh: unknown argument: $arg" >&2
            exit 2
            ;;
    esac
done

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
    echo "check.sh: Blood v0.0.25 compiler not found." >&2
    echo "Install it (or set BLOOD=/path/to/blood) from https://github.com/anomalyco/blood/releases/tag/v0.0.25" >&2
    exit 1
}

BLOOD_BIN="$(resolve_blood)"
"$BLOOD_BIN" --version
"$BLOOD_BIN" check

# Ensure every member listed in workspace.blood has a package.blood.
python3 - <<'PY'
import re, sys
from pathlib import Path

ws = Path("workspace.blood").read_text(encoding="utf-8")
m = re.search(r"members\s*:\s*\[([^\]]+)\]", ws)
if not m:
    sys.exit("check.sh: could not parse members in workspace.blood")
members = re.findall(r'"([^"]+)"', m.group(1))
missing = [d for d in members if not (Path(d) / "package.blood").is_file()]
if missing:
    sys.exit(f"check.sh: workspace members missing package.blood: {', '.join(missing)}")
print(f"ok: workspace.blood ({len(members)} packages)")
PY

PYTHONDONTWRITEBYTECODE=1 python3 -m py_compile \
    bench/compare.py \
    bench/on_levitateos.py \
    bench/on_levitateos_software.py \
    desktop/make-title-font.py \
    web/bloodloss/make_assets.py
echo "ok: python syntax"

if [ "$SMOKE" -eq 1 ]; then
    OUT="${BLOOD_OUT:-.artifacts/blood}"
    if [ ! -d "$OUT" ]; then
        echo "check.sh: output directory '$OUT' does not exist" >&2
        exit 1
    fi
    count=0
    for bin in \
        power guest levitate-release-key fstab iso \
        agent agent-launcher agent-start agent-check \
        firewall init part boot init-boot \
        strap chroot setup ab mcp install-split update \
        recipe recipe-ginux-guard logind login-greeter login-page web; do
        path="$OUT/$bin"
        if [ ! -x "$path" ]; then
            echo "check.sh: missing binary $path" >&2
            exit 1
        fi
        out="$("$path" --version 2>&1)" || {
            echo "check.sh: $path --version exited non-zero: $out" >&2
            exit 1
        }
        if [ -z "$out" ]; then
            echo "check.sh: $path --version printed empty output" >&2
            exit 1
        fi
        count=$((count + 1))
    done
    echo "ok: --version smoke ($count binaries)"
fi
