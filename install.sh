#!/usr/bin/env bash
# Explicit user-level installation. No assessments are run.
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
python=${OTSAFE_PYTHON:-python3}
data=${OTSAFE_DATA_DIR:-${XDG_DATA_HOME:-"$HOME/.local/share"}/otsafe}
bin=${OTSAFE_BIN_DIR:-"$HOME/.local/bin"}
offline=false
extra='[tui]'
while (($#)); do
    case "$1" in
        --offline) offline=true ;;
        --cli-only) extra="" ;;
        --tui) extra='[tui]' ;;
        --help) printf 'Usage: %s [--offline] [--tui|--cli-only]\n' "$0"; exit 0 ;;
        *) printf 'Unknown option: %s\n' "$1" >&2; exit 2 ;;
    esac
    shift
done

command -v "$python" >/dev/null || { printf 'Python missing. On Debian 13 install python3 and python3-venv via your system administrator.\n' >&2; exit 1; }
"$python" -c 'import platform,sys; sys.exit(0 if sys.version_info[:2] in {(3,11),(3,12),(3,13)} and platform.system()=="Linux" and platform.machine() in {"x86_64","aarch64"} else 1)' ||
    { printf 'Linux x86_64/AArch64 and Python 3.11, 3.12 or 3.13 are required.\n' >&2; exit 1; }

mkdir -p -- "$data/versions" "$bin"
data=$(cd -- "$data" && pwd -P)
bin=$(cd -- "$bin" && pwd -P)
entry="$bin/otsafe"
if [[ -e "$entry" || -L "$entry" ]]; then
    old=$(readlink -f -- "$entry" || true)
    case "$old" in
        "$data/versions/"*/bin/otsafe) ;;
        *) printf 'Existing otsafe command is not managed by this installer.\n' >&2; exit 1 ;;
    esac
fi

if "$offline" && [[ ! -f "$root/wheels/SHA256SUMS" ]]; then
    printf 'Offline installation requires the release bundle with its wheelhouse.\n' >&2
    exit 1
fi
if [[ -f "$root/wheels/SHA256SUMS" ]]; then
    (cd -- "$root/wheels" && sha256sum --quiet --check SHA256SUMS)
fi

version=$(mktemp -d "$data/versions/rc16.XXXXXXXX")
cleanup() {
    if [[ -n "$version" && $(readlink -- "$entry" 2>/dev/null || true) != "$version/bin/otsafe" ]]; then
        rm -rf -- "$version"
    fi
}
trap cleanup EXIT
touch "$version/.otsafe-managed"
if ! "$python" -m venv "$version"; then
    printf 'Could not create a private venv. On Debian 13 ask your administrator to run: sudo apt install python3-venv\n' >&2
    exit 1
fi
if [[ -f "$root/wheels/SHA256SUMS" ]]; then
    "$version/bin/python" -m pip --disable-pip-version-check --no-input install --no-index --only-binary=:all: \
        --find-links "$root/wheels" -c "$root/release-constraints.txt" "ot-safe-assessment-agent$extra==2.0.0rc16"
else
    "$version/bin/python" -m pip --disable-pip-version-check --no-input install \
        -c "$root/release-constraints.txt" "$root$extra"
fi
"$version/bin/python" -I -m src.dependencies "$data"
"$version/bin/python" -m pip --disable-pip-version-check check
"$version/bin/otsafe" --help >/dev/null
"$python" - "$entry" "$version/bin/otsafe" "$data/versions" <<'PY'
import os
from pathlib import Path
import sys
import uuid

destination, executable, managed = map(Path, sys.argv[1:])
temporary = destination.with_name(".otsafe-" + uuid.uuid4().hex)
try:
    temporary.symlink_to(executable)
    if os.path.lexists(destination):
        old = destination.resolve()
        if not destination.is_symlink() or not old.is_relative_to(managed) or not (
            old.parent.parent / ".otsafe-managed"
        ).is_file():
            raise SystemExit("Existing command is not managed by this installer.")
        (executable.parent.parent / ".otsafe-previous").symlink_to(old)
    os.replace(temporary, destination)
finally:
    temporary.unlink(missing_ok=True)
PY
version=""
printf 'OT Safe installed: %s\n' "$entry"
printf 'Add this directory to PATH if needed: %s\n' "$bin"
