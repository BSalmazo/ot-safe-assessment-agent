"""Verify passive intake authorization and identifier-only public research."""
from datetime import UTC, datetime
from dataclasses import replace
import json
from pathlib import Path

import pytest

from src.operator_cli import main
from src.research_connectors import ResearchEngine
from src.target_assessment import assess_target
from src.target_models import Mode
from src.assessment_plan import propose
from src.monitor_acquisition import CaptureReceipt
from src.operator_config import AcquisitionSource


def test_passive_approval_and_remote_coverage(tmp_path, monkeypatch, capsys):
    target = "192.0.2.61"
    plan = propose(target, Mode.FULL)
    assert plan.summary["tcp_ports"] == []

    def forbidden(*args, **kwargs):
        raise AssertionError("Denied scope attempted evidence intake or a connection")

    with monkeypatch.context() as patch:
        patch.setattr("src.target_assessment.inbox_evidence", forbidden)
        patch.setattr("src.target_assessment.observe_tcp", forbidden)
        result = assess_target(plan.request, output_dir=tmp_path, evidence_workspace=tmp_path)
        assert not result.authorized
    monkeypatch.setattr("src.target_assessment.observe_tcp", forbidden)
    args = ["--config", str(tmp_path / "config.json"), target, "--approve", "--format", "json"]
    assert main(args) == 1
    view = json.loads(capsys.readouterr().out)
    assert view["reason"] == "no_scoped_observations"
    assert view["assessment_state"]["coverage"]["services"] == []
    assert view["assessment_state"]["coverage"]["managed_inventory"]["local_listeners"] == "not_local_loopback"


def test_official_research_uses_only_correlated_public_identifier(tmp_path, monkeypatch, capsys):
    target, identifier = "192.0.2.72", "CVE-2099-11111"
    observed_at = datetime.now(UTC).isoformat()
    identity = {"manufacturer": "Example Controls", "hardware_model": "EC 100", "firmware": "1.0"}
    inbox = tmp_path / "evidence" / target
    inbox.mkdir(parents=True)
    (inbox / "engineering.json").write_text(json.dumps({
        "schema_version": 1, "target": target, "records": [
            {"fields": identity, "reference": "controlled-lab", "source": "imported", "observed_at": observed_at},
        ],
    }))

    def document(status):
        return {
            "dataType": "CVE_RECORD", "dataVersion": "5.1",
            "cveMetadata": {"cveId": identifier, "state": "PUBLISHED"},
            "containers": {"cna": {"affected": [{"vendor": identity["manufacturer"], "product": identity["hardware_model"],
                                                "versions": [{"version": "1.0", "status": status}]}]}},
        }

    (inbox / "candidate.json").write_text(json.dumps(document("affected")))
    requests = []

    def fake_fetch(url):
        requests.append(url)
        return json.dumps(document("unaffected")).encode()

    monkeypatch.setattr("src.target_assessment.ResearchEngine", lambda path: ResearchEngine(path, fetch=fake_fetch))
    args = ["--config", str(tmp_path / "config.json"), target, "--approve", "--format", "json"]
    assert main(args) == 0
    locally_reviewed = json.loads(capsys.readouterr().out)
    assert locally_reviewed["identification"]["operational"]["cve_records"][0]["disposition"] == "potentially_applicable"
    assert not requests

    assert main(args + ["--advisories-online"]) == 0
    refreshed = json.loads(capsys.readouterr().out)
    assert requests == [f"https://cveawg.mitre.org/api/cve/{identifier}"]
    record, = refreshed["identification"]["operational"]["cve_records"]
    assert record["disposition"] == "excluded_version"
    assert record["comparison_origin"] == "official_public_record"
    assert not refreshed["observations"]


def test_managed_inventory_keeps_valid_receipts_across_both_sources(tmp_path, monkeypatch, capsys):
    target = "192.0.2.61"
    monkeypatch.setattr("src.managed_inventory.MONITOR_WINDOW", 0)
    monkeypatch.setattr("src.target_assessment.observe_tcp",
                        lambda *args, **kwargs: pytest.fail("Passive intake initiated a connection"))
    for root in ("evidence", "monitoring"):
        (tmp_path / root / target).mkdir(parents=True)
    for index in range(14):
        source = tmp_path / ("monitoring" if index % 2 else "evidence") / target / f"{index}.xml"
        ports = "".join(f'<port protocol="tcp" portid="{port}"><state state="open"/></port>'
                        for port in range(20000 + 10 * index, 20010 + 10 * index))
        source.write_text(f'<nmaprun><host><address addr="{target}" addrtype="ipv4"/>'
                          f'<ports>{ports}</ports></host></nmaprun>')
    (tmp_path / "monitoring" / target / "broken.xml").write_text("<nmaprun>")
    (tmp_path / "evidence" / target / "other.json").write_text(json.dumps({
        "schema_version": 1, "target": "192.0.2.62", "records": [],
    }))
    assert main(["--config", str(tmp_path / "config.json"), target, "--approve", "--format", "json"]) == 0
    result = json.loads(capsys.readouterr().out)
    state = result["assessment_state"]["coverage"]
    assert state["managed_inventory"]["inbox"] == "partial"
    assert state["managed_inventory"]["rejected_files"] == 2
    assert {row["port"] for row in state["services"]} == set(range(20000, 20140))
    assert all(row["classification"] == "unidentified" for row in state["services"])


def test_managed_monitor_scope_and_registered_opc_ua_diagnostic(tmp_path, monkeypatch, capsys):
    target = "192.0.2.61"
    diagnostic = Path(__file__).resolve().parents[1] / "data/identification_fixtures/device.nodeset2.xml"
    cfg = str(tmp_path / "config.json")
    assert main(["--config", cfg, "config", "source", target, "--interface", "mirror0",
                 "--diagnostic", str(diagnostic)]) == 0
    assert main(["--config", cfg, "config", "init"]) == 0
    assert set(json.loads(Path(cfg).read_text())) == {"schema_version", "targets", "preferences"}
    capsys.readouterr()
    args = ["--config", cfg, target, "--format", "json"]
    attempts = []

    def observe(address, interface, **kwargs):
        attempts.append((str(address), interface))
        return CaptureReceipt("no_visible_packets")

    monkeypatch.setattr("src.target_assessment.capture_passively", observe)
    assert main(args + ["--review"]) == 0
    preview = json.loads(capsys.readouterr().out)
    assert preview["monitor_interface"] == "mirror0" and preview["tcp_ports"] == []
    assert preview["diagnostic_source"] and not attempts
    assert main(args) == 3 and not attempts
    capsys.readouterr()

    plan = propose(target, Mode.FULL, sources={target: AcquisitionSource("mirror0")})
    approved = plan.authorize(True)
    inline = approved.inline_policy
    wide = replace(approved, inline_policy={**inline, "scope": {**inline["scope"], "allowed_subnets": ["192.0.2.0/24"]}})
    assert not assess_target(wide, output_dir=tmp_path, evidence_workspace=tmp_path).authorized and not attempts

    assert main(args + ["--approve"]) == 0
    result = json.loads(capsys.readouterr().out)
    fields = result["industrial"]["fields"]
    assert fields["manufacturer"]["value"] == "Siemens"
    assert fields["software_version"]["value"] == "5.1.0"
    assert fields["firmware"]["value"] is None
    assert attempts == [(target, "mirror0")] and not result["observations"]
    receipt, = result["identification"]["operational"]["sources"]
    assert receipt["association"] == "operator_bound"
    assert receipt["adapter"] == "registered_engineering_export"
    assert "SYNTHETIC_IGNORED_SERIAL" not in repr(result)


@pytest.mark.parametrize("method", [Mode.PASSIVE, Mode.LAB])
def test_passive_methods_do_not_grant_active_authority(tmp_path, method):
    with pytest.raises(ValueError, match="passive|fixed TCP port list"):
        propose("127.0.0.1", method, port=102)
    active = propose("127.0.0.1", Mode.QUICK, port=102).authorize(True)
    result = assess_target(replace(active, mode=method), output_dir=tmp_path)
    assert not result.authorized and result.run.reason == "method_is_passive"


def test_full_distinguishes_new_and_earlier_approved_inventory(tmp_path, capsys):
    target = "192.0.2.61"
    args = ["--config", str(tmp_path / "config.json"), target, "--mode", "full", "--format", "json"]

    def write_inventory(path, port):
        path.write_text(f'<nmaprun><host><address addr="{target}" addrtype="ipv4"/><ports>'
                        f'<port protocol="tcp" portid="{port}"><state state="open"/></port>'
                        '</ports></host></nmaprun>')

    prior = tmp_path / "prior.xml"
    write_inventory(prior, 502)
    assert main(args + ["--offline", "--evidence", str(prior)]) == 0
    before = json.loads(capsys.readouterr().out)
    directory = tmp_path / "evidence" / target
    directory.mkdir(parents=True)
    write_inventory(directory / "new.xml", 443)
    assert main(args + ["--approve"]) == 0
    coverage = json.loads(capsys.readouterr().out)["assessment_state"]["coverage"]
    assert [row["port"] for row in coverage["services"]] == [443]
    assert coverage["earlier_inventory"]["session"] == before["run_id"]
    assert [row["port"] for row in coverage["earlier_inventory"]["services"]] == [502]


def test_lab_discovery_requires_exact_scope_approval_and_loopback_only(tmp_path, monkeypatch):
    plan = propose("127.0.0.1", Mode.LAB)
    assert len(plan.summary["tcp_ports"]) > 1
    with pytest.raises(ValueError, match="loopback"):
        propose("192.0.2.61", Mode.LAB)
    monkeypatch.setattr("src.target_assessment.observe_tcp",
                        lambda *args, **kwargs: pytest.fail("A denied request initiated TCP"))
    assert not assess_target(plan.request, output_dir=tmp_path).authorized
    approved = plan.authorize(True)
    monkeypatch.setattr("src.target_assessment.isolated_namespace", lambda: False)
    denied = assess_target(approved, output_dir=tmp_path)
    assert denied.run.reason == "lab_requires_loopback_only_namespace"
    monkeypatch.setattr("src.target_assessment.isolated_namespace", lambda: True)
    inline = approved.inline_policy
    wide = replace(approved, inline_policy={**inline, "scope": {**inline["scope"], "allowed_subnets": ["127.0.0.0/8"]}})
    assert not assess_target(wide, output_dir=tmp_path).authorized
