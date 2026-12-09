import json

import pytest

from src import updates


def test_selects_public_release_and_builds_digest_gated_upgrade(monkeypatch):
    def asset(tag):
        return f"otsafe-{tag[1:]}-linux-offline.tar.gz"

    def release(tag, *, draft=False, prerelease=True):
        return {"tag_name": tag, "draft": draft, "prerelease": prerelease, "body": "Public release notes",
                "assets": [{"name": asset(tag)}, {"name": "SHA256SUMS"}]}

    def github(url, limit):
        if url.endswith("/SHA256SUMS"):
            return ("a" * 64 + "  " + asset("v2.0.0-rc.3") + "\n").encode()
        assert url.startswith("https://api.github.com/")
        return json.dumps([release("v2.0.0-rc.4", draft=True), release("v2.0.0-rc.3"),
                           release("v2.0.0-rc.2"), release("v0.1.0", prerelease=False)]).encode()

    monkeypatch.setattr(updates, "_get", github)
    result = updates.check_release("2.0.0rc2")
    assert result.tag == "v2.0.0-rc.3"
    assert result.notes == "Public release notes"
    assert updates.check_release("2.0.0rc3") is None
    assert updates.check_release("0.1.0") is None
    command = updates.verified_upgrade_command(result)
    assert "a" * 64 in command
    assert "sha256sum --strict -c - && tar -xzf" in command
    assert command.endswith("install.sh --offline --tui)")
    monkeypatch.setattr(updates, "_get", lambda *args: b"bad manifest")
    with pytest.raises(ValueError, match="unique SHA-256"):
        updates.verified_upgrade_command(result)
