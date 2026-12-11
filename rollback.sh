#!/usr/bin/env bash
# Switch to the previous managed installation, preserving the operator data.
set -euo pipefail
data=${OTSAFE_DATA_DIR:-${XDG_DATA_HOME:-"$HOME/.local/share"}/otsafe}
bin=${OTSAFE_BIN_DIR:-"$HOME/.local/bin"}
"${OTSAFE_PYTHON:-python3}" - "$bin/otsafe" "$data/versions" <<'PY'
from pathlib import Path
from uuid import uuid4
import fcntl
import os
import subprocess
import sys

entry, versions = map(Path, sys.argv[1:])
versions = versions.resolve()
if not versions.is_dir():
    raise SystemExit("No active managed installation.")
lock = os.open(versions.parent / ".update.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
try:
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    raise SystemExit("Another update or rollback is already running.") from None

def managed(executable):
    return (executable.is_file() and executable.name == "otsafe" and executable.parent.name == "bin"
            and executable.parent.parent.parent == versions
            and (executable.parent.parent / ".otsafe-managed").is_file())

current = entry.resolve()
if not entry.is_symlink() or not managed(current):
    raise SystemExit("No active managed installation.")
previous = (current.parent.parent / ".otsafe-previous").resolve()
if not managed(previous) or previous == current:
    raise SystemExit("No previous managed installation.")
subprocess.run([str(current.with_name("python")), "-I", "-c",
                "from pathlib import Path; import sys; from src.dependencies import restore_cached; "
                "restore_cached(Path(sys.argv[1]), Path(sys.argv[2]))", str(versions.parent),
                str(previous.with_name("python"))], check=True)
subprocess.run([str(previous), "--help"], check=True, stdout=subprocess.DEVNULL)
temp = entry.with_name(".otsafe-rollback-" + uuid4().hex)
try:
    temp.symlink_to(previous)
    temp.replace(entry)
finally:
    temp.unlink(missing_ok=True)
print("Previous version restored. Operator data preserved.")
PY
