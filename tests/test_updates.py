import hashlib
from io import BytesIO
import json
from pathlib import Path
import subprocess
import tarfile
from types import SimpleNamespace
from urllib.error import URLError

import pytest

from src import updates

TAG = "v2.0.0-rc.5"
BUNDLE = updates.Release(TAG, "").bundle


def release_row(tag, *, draft=False, prerelease=True, origin=None):
    release = updates.Release(tag, "")
    return {
        "tag_name": tag, "draft": draft, "prerelease": prerelease, "body": "Public release notes",
        "assets": [{"name": name, "size": 42, "digest": "sha256:" + "0" * 64, "browser_download_url": f"{origin or release.download}/{name}"}
                   for name in (release.bundle, "SHA256SUMS")],
    }


def test_release_channels_no_newer_version_and_malformed_origin(monkeypatch):
    items = [release_row("v2.0.0-rc.6", draft=True), release_row(TAG),
             release_row("v1.9.9", prerelease=False)]
    monkeypatch.setattr(updates, "_get", lambda *args: json.dumps(items).encode())
    assert updates.check_release("2.0.0rc4").tag == TAG
    assert updates.check_release("2.0.0rc5") is None
    assert updates.check_release("1.0.0", "stable").tag == "v1.9.9"
    assert updates.check_release("1.0.0", "prerelease").tag == TAG
    items[1] = release_row(TAG, origin="https://updates.example.test")
    with pytest.raises(updates.UpdateError):
        updates.check_release("2.0.0rc4")
    with pytest.raises(URLError):
        monkeypatch.setattr(updates, "_get", lambda *args: (_ for _ in ()).throw(URLError("offline")))
        updates.check_release("2.0.0rc4")


def test_only_github_asset_origin_accepts_redirects():
    assert updates._release_asset(f"https://github.com/{updates.REPOSITORY}/releases/download/{TAG}/{BUNDLE}")
    assert updates._release_asset(
        "https://release-assets.githubusercontent.com/github-production-release-asset/1238894995/5d868955-db58-4fc9-a5fa-e2c8bed07d2e", redirect=True,
    )
    for rejected in (
        "https://release-assets.githubusercontent.com.example.test/github-production-release-asset-2e65be/example",
        "https://github.com/other/project/releases/download/v2.0.0-rc.5/fixture",
        "https://release-assets.githubusercontent.com/github-production-release-asset/123/5d868955-db58-4fc9-a5fa-e2c8bed07d2e",
        "http://github.com/BSalmazo/ot-safe-assessment-agent/releases/download/v2.0.0-rc.5/fixture",
        "https://user@release-assets.githubusercontent.com/github-production-release-asset-test",
    ):
        assert not updates._release_asset(rejected, redirect=True)


def installation(tmp_path):
    versions = tmp_path / "versions"
    active = versions / "previous" / "bin" / "otsafe"
    active.parent.mkdir(parents=True)
    (active.parent.parent / ".otsafe-managed").touch()
    active.write_text("managed fixture")
    entry = tmp_path / "otsafe"
    entry.symlink_to(active)
    return updates.Installation(entry, versions), active


def archive_bytes(bad=None):
    archive = BytesIO()
    root = BUNDLE.removesuffix(".tar.gz")
    with tarfile.open(fileobj=archive, mode="w:gz") as tar:
        for name, body in (("install.sh", b"fixture"), ("wheels/SHA256SUMS", b"fixture")):
            item = tarfile.TarInfo(f"{root}/{name}")
            item.size = len(body)
            tar.addfile(item, BytesIO(body))
        if bad:
            item = tarfile.TarInfo(f"{root}/../escape" if bad == "traversal" else f"{root}/symlink")
            if bad == "symlink":
                item.type = tarfile.SYMTYPE
                item.linkname = "/tmp"
            tar.addfile(item)
    return archive.getvalue()


def setup_update(monkeypatch, content, *, manifest=None, delivered=None):
    digest = hashlib.sha256(content).hexdigest()
    monkeypatch.setattr(updates, "compatibility", lambda: "compatible test platform")
    monkeypatch.setattr(updates, "_installed_metadata",
                        lambda old: (updates._INSTALLED_VERSION.fullmatch("2.0.0rc4"), True))
    monkeypatch.setattr(updates, "_get", lambda *args: (manifest or f"{digest}  {BUNDLE}\n").encode())
    monkeypatch.setattr(updates, "_open", lambda *args: BytesIO(content if delivered is None else delivered))
    return updates.Release(TAG, "Test release", len(content), f"sha256:{digest}")


@pytest.mark.parametrize("error,match", [
    ("checksum", "SHA-256"), ("incomplete", "incomplete"), ("traversal", "Unsafe member"),
    ("symlink", "Unsafe member"), ("manifest", "manifest"), ("disk", "Insufficient free space"),
    ("offline", "network unavailable"),
])
def test_preinstallation_failures_keep_current_version(tmp_path, monkeypatch, error, match):
    managed, active = installation(tmp_path)
    content = archive_bytes(error if error in {"traversal", "symlink"} else None)
    if error == "checksum":
        delivered = b"x" * len(content)
    elif error == "incomplete":
        delivered = content[:-3]
    else:
        delivered = None
    release = setup_update(monkeypatch, content, manifest="bad line" if error == "manifest" else None,
                           delivered=delivered)
    monkeypatch.setattr(updates, "_run", lambda *args, **kwargs: pytest.fail("unverified execution"))
    if error == "disk":
        monkeypatch.setattr(updates.shutil, "disk_usage", lambda *args: SimpleNamespace(free=0))
    if error == "offline":
        def offline(_):
            raise URLError("network unavailable")
        monkeypatch.setattr(updates, "_open", offline)
    with pytest.raises((updates.UpdateError, URLError), match=match):
        updates.install_release(release, managed)
    assert managed.active() == active
    assert not list(tmp_path.glob(".update-*"))
    assert not (tmp_path / "escape").exists()


@pytest.mark.parametrize("failure", [False, True])
def test_activation_recovery_rollback_and_operator_data(tmp_path, monkeypatch, failure):
    managed, active = installation(tmp_path)
    release = setup_update(monkeypatch, archive_bytes())
    operator_data = tmp_path / "config"
    operator_data.mkdir()
    for path in ("config.json", "sessions.sqlite3", "report.json"):
        (operator_data / path).write_text(path)

    def simulate_installer(args, env=None, cwd=None):
        assert Path(args[1]).is_file() and cwd == Path(args[1]).parent and args[-2:] == ["--offline", "--tui"]
        new = managed.versions / "candidate" / "bin" / "otsafe"
        new.parent.mkdir(parents=True)
        new.touch()
        (new.parent.parent / ".otsafe-managed").touch()
        (new.parent.parent / ".otsafe-previous").symlink_to(active)
        managed.switch(new)

    def smoke(selected, tag):
        if failure:
            raise subprocess.CalledProcessError(1, ["smoke"])
        assert selected.is_file() and tag in {TAG, None}

    monkeypatch.setattr(updates, "_run", simulate_installer)
    monkeypatch.setattr(updates, "_smoke", smoke)
    progress = []
    if failure:
        with pytest.raises(updates.UpdateError, match="previous executable"):
            updates.install_release(release, managed)
    else:
        result = updates.install_release(release, managed, progress=lambda a, b: progress.append((a, b)))
        assert success_progress(progress, release.size) and result == managed.active()
        assert updates.rollback(managed) == active
    assert managed.active() == active
    assert all(path.read_text() == path.name for path in operator_data.iterdir())
    assert not list(tmp_path.glob(".update-*"))


def success_progress(progress, size):
    return progress and progress[-1] == (size, size)


def test_update_and_rollback_share_nonblocking_lock(tmp_path):
    managed, active = installation(tmp_path)
    with managed.lock(), pytest.raises(updates.UpdateError, match="already running"):
        updates.rollback(managed)
    assert managed.active() == active


def test_platform_and_python_checks(monkeypatch):
    monkeypatch.setattr(updates.platform, "machine", lambda: "riscv64")
    with pytest.raises(updates.UpdateError, match="AArch64"):
        updates.compatibility()
    monkeypatch.setattr(updates.platform, "machine", lambda: "aarch64")
    monkeypatch.setattr(updates.sys, "version_info", (3, 10))
    with pytest.raises(updates.UpdateError, match="CPython"):
        updates.compatibility()


def test_update_rejects_replaced_manifest_even_if_archive_checksum_is_unchanged(monkeypatch):
    manifest = f"{'a' * 64}  {BUNDLE}\n".encode()
    release = updates.Release(TAG, "Test", 10, "sha256:" + "a" * 64,
                              "sha256:" + hashlib.sha256(manifest).hexdigest())
    monkeypatch.setattr(updates, "_get", lambda *args: manifest + b"\n")
    with pytest.raises(updates.UpdateError, match="manifest disagrees"):
        updates._digest(release)
