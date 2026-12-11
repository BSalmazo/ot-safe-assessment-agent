from pathlib import Path
from unittest.mock import patch

import pytest

from src import dependencies
from src.assessment_plan import propose
from src.target_models import Mode


def test_package_selection_cannot_start_without_separate_approval():
    with patch.object(dependencies, "_run") as process:
        with pytest.raises(dependencies.DependencyError, match="Explicit approval"):
            dependencies.install(("pymodbus",))
        with pytest.raises(dependencies.DependencyError, match="separate approval"):
            dependencies.install(("nmap",), approved=True)
        with pytest.raises(dependencies.DependencyError, match="Choose only"):
            dependencies.select("selected", ("unreviewed-package",))
    process.assert_not_called()


def test_cache_refuses_wheels_that_no_longer_match_the_reviewed_files(tmp_path, monkeypatch):
    monkeypatch.setattr(dependencies, "_cache", lambda _: tmp_path)
    generation = "a" * 32
    wheelhouse = tmp_path / generation
    wheelhouse.mkdir()
    wheel = wheelhouse / "safe_package-1-py3-none-any.whl"
    wheel.write_bytes(b"approved package fixture")
    dependencies.atomic_write_json(tmp_path / "current.json", {
        "generation": generation, "packages": ["pymodbus"], "wheels": {wheel.name: dependencies._hash(wheel)},
    })
    with patch.object(dependencies, "_install_wheels") as installer:
        dependencies.restore_cached(tmp_path, Path("/private/bin/python"), emit=lambda _: None)
        assert installer.call_count == 1
        wheel.write_bytes(b"changed")
        with pytest.raises(dependencies.DependencyError, match="hashes"):
            dependencies.restore_cached(tmp_path, Path("/private/bin/python"), emit=lambda _: None)
        assert installer.call_count == 1


def test_full_scope_previews_only_exact_ip_evidence(tmp_path):
    target = "192.0.2.61"
    empty = propose(target, Mode.FULL, workspace=tmp_path)
    assert not empty.request.live and not empty.summary["acquisition"]["current_acquisition_available"]
    assert "Assessment unavailable" in empty.summary["coverage_preview"]
    evidence = tmp_path / "evidence" / target
    evidence.mkdir(parents=True)
    (evidence / "review.xml").write_text("<not opened at scope review>")
    ready = propose(target, Mode.FULL, workspace=tmp_path)
    assert ready.summary["acquisition"]["approved_files_present"]
    other = propose("192.0.2.62", Mode.FULL, workspace=tmp_path)
    assert not other.summary["acquisition"]["approved_files_present"]
    active = propose("127.0.0.1", Mode.FULL, port=443, workspace=tmp_path)
    assert active.summary["tcp_ports"] == [443] and not active.request.approved
