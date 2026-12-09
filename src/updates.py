"""Optional, explicitly initiated access to official public release metadata and digests."""
from dataclasses import dataclass
from importlib.metadata import PackageNotFoundError, version
from json import loads
import re
from urllib.request import Request, urlopen


REPOSITORY = "BSalmazo/ot-safe-assessment-agent"
PUBLIC_RELEASES = f"https://github.com/{REPOSITORY}/releases"
_RELEASE_TAG = re.compile(r"v(\d+)\.(\d+)\.(\d+)(?:-rc\.(\d+))?")
_INSTALLED_VERSION = re.compile(r"(\d+)\.(\d+)\.(\d+)(?:rc(\d+))?")


@dataclass(frozen=True)
class Release:
    tag: str
    notes: str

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


def _get(url, limit):
    request = Request(url, headers={"User-Agent": "otsafe-updates"})
    with urlopen(request, timeout=8) as response:
        payload = response.read(limit + 1)
    if len(payload) > limit:
        raise ValueError("GitHub release response exceeds the size limit.")
    return payload


def check_release(installed: str) -> Release | None:
    local = _INSTALLED_VERSION.fullmatch(installed)
    rows = loads(_get(f"https://api.github.com/repos/{REPOSITORY}/releases?per_page=30", 524_288))
    candidates = []
    for row in rows:
        tag = row["tag_name"]
        match = _RELEASE_TAG.fullmatch(tag)
        if not match or row["draft"] or (local and _version_key(match) <= _version_key(local)):
            continue
        if local and local.group(4) is None and row["prerelease"]:
            continue
        required = {f"otsafe-{tag[1:]}-linux-offline.tar.gz", "SHA256SUMS"}
        if required <= {asset["name"] for asset in row["assets"]}:
            candidates.append((_version_key(match), Release(tag, (row["body"] or "")[:8_000])))
    return max(candidates, key=lambda candidate: candidate[0])[1] if candidates else None


def verified_upgrade_command(release: Release) -> str:
    """Get the official digest and build a command that fails closed before extraction."""
    if not _RELEASE_TAG.fullmatch(release.tag):
        raise ValueError("Invalid release tag.")
    checksums = _get(f"{release.download}/SHA256SUMS", 16_384).decode("ascii")
    matches = [
        match.group(1) for line in checksums.splitlines()
        if (match := re.fullmatch(r"([0-9a-f]{64}) [ *]" + re.escape(release.bundle), line))
    ]
    if len(matches) != 1:
        raise ValueError("The release does not provide a unique SHA-256 digest for its bundle.")
    directory = release.bundle.removesuffix(".tar.gz")
    return (
        'tmp=$(mktemp -d) && (cd "$tmp" && '
        f"curl -q --no-netrc -fsSLo {release.bundle} {release.download}/{release.bundle} && "
        f"printf '%s\\n' '{matches[0]}  {release.bundle}' | sha256sum --strict -c - && "
        f"tar -xzf {release.bundle} && ./{directory}/install.sh --offline --tui)"
    )
