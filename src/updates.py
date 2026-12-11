"""Authenticated-origin public release discovery and managed user-level updates."""
from contextlib import contextmanager, closing
from dataclasses import dataclass
from hashlib import sha256
from importlib.metadata import PackageNotFoundError, version
from json import loads
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
from time import monotonic
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
import fcntl
import hmac
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
from uuid import uuid4


REPOSITORY = "BSalmazo/ot-safe-assessment-agent"
REPOSITORY_ID = "1238894995"
PUBLIC_RELEASES = f"https://github.com/{REPOSITORY}/releases"
API = f"https://api.github.com/repos/{REPOSITORY}/releases?per_page=30"
_RELEASE_TAG = re.compile(r"v([0-9]{1,6})\.([0-9]{1,6})\.([0-9]{1,6})(?:-rc\.([0-9]{1,6}))?")
_INSTALLED_VERSION = re.compile(r"([0-9]{1,6})\.([0-9]{1,6})\.([0-9]{1,6})(?:rc([0-9]{1,6}))?")
_MANIFEST_LINE = re.compile(r"([0-9a-f]{64}) [ *]([a-zA-Z0-9_.-]{1,160})")
_ASSET_PATH = re.compile(rf"/{re.escape(REPOSITORY)}/releases/download/v[0-9][0-9.rc-]*/[a-zA-Z0-9_.-]+")
_CDN_PATH = re.compile(
    rf"/github-production-release-asset(?:-[0-9a-f]+)?/{REPOSITORY_ID}/"
    r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}"
)
MAX_BUNDLE = 128 * 1024**2
MAX_EXPANDED = 512 * 1024**2


class UpdateError(ValueError):
    pass


@dataclass(frozen=True)
class Release:
    tag: str
    notes: str
    size: int = 0
    digest: str | None = None
    manifest_digest: str | None = None

    @property
    def bundle(self):
        return f"otsafe-{self.tag[1:]}-linux-offline.tar.gz"

    @property
    def download(self):
        return f"{PUBLIC_RELEASES}/download/{self.tag}"


def _version_key(match):
    major, minor, patch, candidate = match.groups()
    return int(major), int(minor), int(patch), candidate is None, int(candidate or 0)


def installed_version() -> str:
    try:
        return version("ot-safe-assessment-agent")
    except PackageNotFoundError:
        return "development checkout"


def default_channel(installed: str) -> str:
    match = _INSTALLED_VERSION.fullmatch(installed)
    return "prerelease" if match and match.group(4) else "stable"


def compatibility():
    if platform.system() != "Linux" or platform.machine().lower() not in {"aarch64", "arm64", "x86_64", "amd64"}:
        raise UpdateError("The offline bundle requires Linux AArch64 or x86_64.")
    if sys.implementation.name != "cpython" or sys.version_info[:2] not in {(3, 11), (3, 12), (3, 13)}:
        raise UpdateError("The offline bundle requires CPython 3.11, 3.12 or 3.13.")
    library, release = platform.libc_ver()
    if library != "glibc" or not re.fullmatch(r"[0-9]+\.[0-9]+", release) or tuple(map(int, release.split("."))) < (2, 17):
        raise UpdateError("The Linux bundle requires glibc 2.17 or newer.")
    return f"{platform.machine()} · Python {platform.python_version()} · glibc {release}"


def _release_asset(url, *, redirect=False):
    parsed = urlsplit(url)
    if parsed.scheme != "https" or parsed.username or parsed.password or parsed.port is not None or parsed.fragment:
        return False
    if parsed.netloc == "github.com":
        return not parsed.query and bool(_ASSET_PATH.fullmatch(parsed.path))
    return redirect and parsed.netloc in {
        "release-assets.githubusercontent.com", "objects.githubusercontent.com",
    } and bool(_CDN_PATH.fullmatch(parsed.path))


class _ReleaseRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not _release_asset(req.full_url, redirect=True) or not _release_asset(newurl, redirect=True):
            raise UpdateError("GitHub redirected to an unexpected download location.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open(url):
    if url != API and not _release_asset(url):
        raise UpdateError("Unexpected release origin.")
    response = build_opener(_ReleaseRedirects()).open(Request(url, headers={"User-Agent": "otsafe-updates"}), timeout=12)
    destination = response.geturl()
    if (url == API and destination != API) or (url != API and not _release_asset(destination, redirect=True)):
        response.close()
        raise UpdateError("Unexpected release response origin.")
    return response


def _get(url, limit):
    with _open(url) as response:
        payload = response.read(limit + 1)
    if len(payload) > limit:
        raise UpdateError("GitHub release response exceeds the size limit.")
    return payload


def check_release(installed: str, channel: str | None = None) -> Release | None:
    channel = channel or default_channel(installed)
    if channel not in {"stable", "prerelease"}:
        raise UpdateError("Choose the stable or prerelease channel.")
    local = _INSTALLED_VERSION.fullmatch(installed)
    rows = loads(_get(API, 1_048_576))
    if not isinstance(rows, list) or len(rows) > 30:
        raise UpdateError("Invalid GitHub release list.")
    candidates = []
    for row in rows:
        try:
            tag = row["tag_name"]
            match = _RELEASE_TAG.fullmatch(tag)
            if not match or row["draft"] is not False or row["prerelease"] is not bool(match.group(4)):
                continue
            if (channel == "stable" and row["prerelease"]) or (local and _version_key(match) <= _version_key(local)):
                continue
            release = Release(tag, (row["body"] or "")[:8_000])
            assets = row["assets"]
            if not isinstance(assets, list):
                continue
            selected = {}
            for asset in assets:
                name = asset["name"]
                if name in {release.bundle, "SHA256SUMS"}:
                    if name in selected or asset.get("browser_download_url") != f"{release.download}/{name}":
                        raise UpdateError("Release asset metadata has an unexpected origin or duplicate name.")
                    selected[name] = asset
            metadata = selected.get(release.bundle)
            if metadata is None or "SHA256SUMS" not in selected:
                continue
            size, digest = metadata["size"], metadata["digest"]
            manifest = selected["SHA256SUMS"]
            if type(size) is not int or not 1 <= size <= MAX_BUNDLE:
                raise UpdateError("Invalid bundle size in release metadata.")
            if type(manifest["size"]) is not int or not 1 <= manifest["size"] <= 16_384:
                raise UpdateError("Invalid manifest size in release metadata.")
            if not all(isinstance(value, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", value)
                       for value in (digest, manifest["digest"])):
                raise UpdateError("GitHub release metadata is missing an asset digest.")
            candidates.append((_version_key(match), Release(tag, release.notes, size, digest, manifest["digest"])))
        except (ValueError, KeyError, TypeError):
            raise UpdateError("Invalid release metadata for a supported tag.") from None
    return max(candidates, key=lambda item: item[0])[1] if candidates else None


def _digest(release):
    if not _RELEASE_TAG.fullmatch(release.tag):
        raise UpdateError("Invalid release tag.")
    raw = _get(f"{release.download}/SHA256SUMS", 16_384)
    if release.manifest_digest and not hmac.compare_digest(release.manifest_digest, f"sha256:{sha256(raw).hexdigest()}"):
        raise UpdateError("The SHA-256 manifest disagrees with GitHub release metadata.")
    checksums = {}
    for line in raw.decode("ascii").splitlines():
        match = _MANIFEST_LINE.fullmatch(line)
        if not match or match[2] in checksums or match[2] in {".", ".."}:
            raise UpdateError("Invalid SHA-256 manifest.")
        checksums[match[2]] = match[1]
    result = checksums.get(release.bundle)
    if not result or (release.digest and not hmac.compare_digest(release.digest, f"sha256:{result}")):
        raise UpdateError("Release manifest is missing the bundle digest or disagrees with GitHub.")
    return result


def _download(release, path, digest, progress):
    if not 1 <= release.size <= MAX_BUNDLE:
        raise UpdateError("Invalid released bundle size.")
    hasher = sha256()
    received = 0
    deadline = monotonic() + 180
    url = f"{release.download}/{release.bundle}"
    with _open(url) as response, path.open("xb") as file:
        while chunk := response.read(64 * 1024):
            if monotonic() >= deadline:
                raise UpdateError("The release download exceeded its time limit.")
            received += len(chunk)
            if received > release.size:
                raise UpdateError("Downloaded bundle exceeds its declared size.")
            file.write(chunk)
            hasher.update(chunk)
            progress(received, release.size)
    if received != release.size:
        raise UpdateError("Bundle download was incomplete.")
    if not hmac.compare_digest(hasher.hexdigest(), digest):
        raise UpdateError("Bundle SHA-256 does not match the release manifest.")


def _extract(archive, directory, root):
    seen = set()
    expanded = 0
    with tarfile.open(archive, "r:gz") as source:
        for index, member in enumerate(source):
            path = PurePosixPath(member.name)
            if (index >= 3000 or not path.parts or path.parts[0] != root or path.is_absolute()
                    or ".." in path.parts or path in seen or "\\" in member.name
                    or any(ord(char) < 32 for char in member.name)
                    or not (member.isdir() or member.isfile()) or getattr(member, "sparse", None)):
                raise UpdateError("Unsafe member in the release archive.")
            seen.add(path)
            destination = directory.joinpath(*path.parts)
            if member.isdir():
                destination.mkdir(mode=0o700, parents=True, exist_ok=True)
                continue
            expanded += member.size
            if member.size < 0 or expanded > MAX_EXPANDED:
                raise UpdateError("Expanded release archive exceeds the size limit.")
            destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with closing(source.extractfile(member)) as file, destination.open("xb") as target:
                shutil.copyfileobj(file, target, 64 * 1024)
    return directory / root


@dataclass(frozen=True)
class Installation:
    entry: Path
    versions: Path

    @classmethod
    def current(cls):
        home = Path.home()
        data = Path(os.environ.get("OTSAFE_DATA_DIR") or Path(os.environ.get("XDG_DATA_HOME", home / ".local/share")) / "otsafe")
        binary = Path(os.environ.get("OTSAFE_BIN_DIR", home / ".local/bin"))
        return cls(binary.resolve() / "otsafe", (data / "versions").resolve())

    def managed(self, candidate):
        try:
            version_dir = candidate.parent.parent
            marker = (version_dir / ".otsafe-managed").lstat()
            return (candidate.name == "otsafe" and candidate.parent.name == "bin"
                    and version_dir.parent == self.versions and candidate.resolve() == candidate
                    and stat.S_ISREG(marker.st_mode) and candidate.is_file()
                    and version_dir.stat().st_uid == os.getuid())
        except OSError:
            return False

    def active(self):
        current = self.entry.resolve()
        if not self.entry.is_symlink() or not self.managed(current):
            raise UpdateError("No active managed installation. Install the offline bundle first.")
        return current

    @contextmanager
    def lock(self):
        self.active()
        fd = os.open(self.versions.parent / ".update.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "rb") as file:
            try:
                fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise UpdateError("Another update or rollback is already running.") from None
            yield

    def switch(self, target):
        link = self.entry.with_name(".otsafe-switch-" + uuid4().hex)
        try:
            link.symlink_to(target)
            link.replace(self.entry)
        finally:
            link.unlink(missing_ok=True)

    def has_previous(self):
        try:
            current = self.active()
            link = current.parent.parent / ".otsafe-previous"
            previous = link.resolve()
            return link.is_symlink() and previous != current and self.managed(previous)
        except (UpdateError, OSError, RuntimeError):
            return False


def _run(arguments, env=None, cwd=None):
    subprocess.run(arguments, env=env, cwd=cwd, stdin=subprocess.DEVNULL,
                   capture_output=True, check=True, timeout=180)


def _smoke(executable, tag):
    _run([str(executable.with_name("python")), "-I", str(executable), "--help"])
    if tag is not None:
        match = _RELEASE_TAG.fullmatch(tag)
        major, minor, patch, candidate = match.groups()
        expected = f"{major}.{minor}.{patch}" + (f"rc{candidate}" if candidate else "")
        _run([str(executable.with_name("python")), "-I", "-c",
              "from importlib.metadata import version; import sys; "
              "sys.exit(version('ot-safe-assessment-agent') != sys.argv[1])", expected])


def _installed_metadata(executable):
    interpreter = executable.with_name("python")
    result = subprocess.run(
        [str(interpreter), "-I", "-c",
         "from importlib.metadata import version; from importlib.util import find_spec; "
         "print(version('ot-safe-assessment-agent')); print(int(find_spec('textual') is not None))"],
        stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=15, text=True,
    )
    old_version, textual = result.stdout.splitlines()
    current = _INSTALLED_VERSION.fullmatch(old_version)
    if current is None or textual not in {"0", "1"}:
        raise UpdateError("Invalid active installation metadata.")
    return current, textual == "1"


def install_release(release, installation=None, *, progress=lambda received, total: None, phase=lambda message: None):
    compatibility()
    candidate = _RELEASE_TAG.fullmatch(release.tag)
    if candidate is None or not 1 <= release.size <= MAX_BUNDLE:
        raise UpdateError("Invalid release metadata.")
    installation = installation or Installation.current()
    with installation.lock():
        old = installation.active()
        try:
            current, has_tui = _installed_metadata(old)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            raise UpdateError("Could not verify the current installation.") from error
        if _version_key(candidate) <= _version_key(current):
            raise UpdateError("The requested release is no longer newer than the active installation.")
        if shutil.disk_usage(installation.versions).free < MAX_EXPANDED + 3 * release.size:
            raise UpdateError("Insufficient free space for the staged update.")
        with TemporaryDirectory(prefix=".update-", dir=installation.versions.parent) as temp:
            stage = Path(temp)
            archive = stage / release.bundle
            phase("Verifying release manifest…")
            digest = _digest(release)
            phase("Downloading verified release…")
            _download(release, archive, digest, progress)
            phase("Extracting verified bundle…")
            bundle = _extract(archive, stage, release.bundle.removesuffix(".tar.gz"))
            if not (bundle / "install.sh").is_file() or not (bundle / "wheels/SHA256SUMS").is_file():
                raise UpdateError("Offline bundle is missing installation files.")
            environment = {key: value for key, value in os.environ.items()
                           if not key.startswith(("PIP_", "PYTHON")) and key not in {"BASH_ENV", "ENV"}}
            environment.update({
                "OTSAFE_PYTHON": sys._base_executable,
                "OTSAFE_DATA_DIR": str(installation.versions.parent),
                "OTSAFE_BIN_DIR": str(installation.entry.parent),
                "PIP_CONFIG_FILE": os.devnull,
            })
            mode = "--tui" if has_tui else "--cli-only"
            phase("Installing and checking the new version…")
            try:
                _run(["/bin/bash", str(bundle / "install.sh"), "--offline", mode], env=environment, cwd=bundle)
                new = installation.active()
                if new == old or (new.parent.parent / ".otsafe-previous").resolve() != old:
                    raise UpdateError("Installer did not activate an installation with a valid rollback link.")
                _smoke(new, release.tag)
            except (UpdateError, OSError, subprocess.SubprocessError, RuntimeError, KeyboardInterrupt) as error:
                if installation.entry.resolve() != old:
                    installation.switch(old)
                raise UpdateError("Installation failed. The previous executable is active.") from error
    return new


def rollback(installation=None):
    installation = installation or Installation.current()
    with installation.lock():
        current = installation.active()
        if not installation.has_previous():
            raise UpdateError("No previous managed installation is available.")
        previous = (current.parent.parent / ".otsafe-previous").resolve()
        try:
            from .dependencies import restore_cached

            restore_cached(installation.versions.parent, previous.with_name("python"), emit=lambda _: None)
            _smoke(previous, None)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            raise UpdateError("The previous installation failed its smoke check.") from error
        installation.switch(previous)
    return previous
