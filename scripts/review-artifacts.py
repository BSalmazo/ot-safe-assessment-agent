"""Reject unexpected archive content and common credential formats, without logging values."""
import hashlib
from io import BytesIO
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tarfile
import zipfile

ROOT = Path(sys.argv[1])
REV = sys.argv[2]
TRACKED = set(subprocess.check_output(["git", "ls-tree", "-r", "--name-only", REV], text=True).splitlines())
RULES = tuple(map(re.compile, (
    rb"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----",
    rb"gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}",
    rb"sk-(?:proj-)?[A-Za-z0-9_-]{35,}|(?:AKIA|ASIA)[A-Z0-9]{16}",
    rb"https?://[^\s/@:]+:[^\s/@]+@[^\s/]+",
)))
FORBIDDEN = {".git", ".env", ".venv", "__pycache__", "reports", "research-cache", "sessions.sqlite3"}


def scan(name, content):
    path = PurePosixPath(name)
    if path.is_absolute() or FORBIDDEN.intersection(path.parts) or ".." in path.parts:
        raise ValueError(f"Forbidden archive path: {name}")
    if any(rule.search(content) for rule in RULES):
        raise ValueError(f"Potential secret in {name}")


def check_source(name, content):
    if name not in TRACKED or subprocess.check_output(["git", "show", f"{REV}:{name}"]) != content:
        raise ValueError(f"File differs from reviewed source: {name}")


def scan_wheel(content, first_party):
    with zipfile.ZipFile(BytesIO(content)) as wheel:
        for name in wheel.namelist():
            if name.endswith("/"):
                continue
            data = wheel.read(name)
            scan(name, data)
            if first_party and name.startswith("src/"):
                check_source(name, data)


original = next(ROOT.glob("ot_safe_assessment_agent-*.whl")).read_bytes()
scan_wheel(original, True)
for archive in sorted(ROOT.glob("*.tar.gz")):
    with tarfile.open(archive) as tar:
        seen = {}
        for member in tar:
            if member.isdir():
                continue
            if not member.isfile():
                raise ValueError(f"Unexpected member type in {archive.name}")
            name = member.name.split("/", 1)[1]
            data = tar.extractfile(member).read()
            if name in seen:
                raise ValueError(f"Duplicate member: {name}")
            seen[name] = hashlib.sha256(data).hexdigest()
            if name.endswith(".whl"):
                ours = PurePosixPath(name).name.startswith("ot_safe_assessment_agent-")
                if ours and data != original:
                    raise ValueError("Bundle wheel differs from standalone wheel")
                scan_wheel(data, ours)
            else:
                scan(name, data)
                source = name.removeprefix("examples/")
                if source in TRACKED or source.startswith(("src/", "data/", "config/")):
                    check_source(source, data)
            if name == "wheels/SHA256SUMS":
                inner = data.decode()
        if archive.name.startswith("otsafe-"):
            expected = {"wheels/" + name: checksum for checksum, name in (line.split() for line in inner.splitlines())}
            if expected != {name: checksum for name, checksum in seen.items() if name.endswith(".whl")}:
                raise ValueError("Wheelhouse manifest mismatch")
    print(f"{archive.name}: {len(seen)} reviewed entries")
for document in ROOT.glob("*.md"):
    scan(document.name, document.read_bytes())
