"""Direct file intake and linked assessment regressions with local fixtures."""
from hashlib import sha256
from pathlib import Path
from ipaddress import ip_address
import json
import os
import shutil
import socket
import subprocess

import pytest

from src.equipment_validation import compare_engineering_reference
from src.evidence_intake import IntakeError, read_selected
from src.operator_cli import main
from src.operator_config import load_config
from src.sessions import SessionStore

FIXTURES = Path(__file__).resolve().parents[1] / "data/inventory_fixtures"
TARGET = ip_address("127.0.0.1")


def forbid_network(*args, **kwargs):
    pytest.fail("Offline attachment attempted target communication")


def test_direct_recognition_deduplication_grouping_and_addresses(tmp_path):
    duplicate = tmp_path / "copy.unknown"
    duplicate.write_bytes((FIXTURES / "tshark.json").read_bytes())
    paths = (FIXTURES / "tshark.json", duplicate, FIXTURES / "tshark-ek.json",
             FIXTURES / "zeek.json", FIXTURES / "suricata.json", FIXTURES / "synthetic.pcap")
    result = read_selected(paths, TARGET)
    assert result.data["duplicate_files_skipped"] == 1
    assert {row["format"] for row in result.data["sources"]} == {"tshark", "zeek", "suricata", "pcap"}
    assert {row["acquisition"] for row in result.data["sources"]} == {"selected-traffic"}
    assert result.data["sources"][0]["sha256"] == sha256(duplicate.read_bytes()).hexdigest()
    assert result.data["sources"][0]["association"] == "address_matched"
    assert result.data["sources"][0]["first_observed"]
    assert {row["application"] for row in result.data["protocols"]} == {"http", "s7comm", "mqtt", "modbus_tcp"}
    assert "192.0.2.77" not in repr(result)
    with pytest.raises(ValueError):
        read_selected(paths, ip_address("192.0.2.24"))


def test_asset_csv_aliases_preserve_undated_and_exclude_unrecognized_columns(tmp_path):
    asset = tmp_path / "inventory.csv"
    asset.write_text("IP Address,Manufacturer,Device Model,Firmware Version,Serial Number\n"
                     "127.0.0.1,Example Vendor,Model X,3.2,never-retained\n"
                     "192.0.2.24,Other Vendor,Other Model,1.0,another-secret\n")
    result = read_selected((asset,), TARGET)
    evidence = result.identity["firmware"]
    assert evidence["value"] == "3.2" and evidence["quality"] == "undated"
    assert evidence["observations"][0]["reference"] == "acquisition/1"
    assert result.data["sources"][0]["acquired_at"] is None
    assert all(value not in repr(result) for value in ("never-retained", "another-secret", "Other Vendor"))


def test_recognize_standard_zeek_tab_log(tmp_path):
    zeek = tmp_path / "conn.log"
    zeek.write_text(r"#separator \x09" + "\n#path\tconn\n"
                    "#fields\tts\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\n"
                    "1710000000.1\t192.0.2.1\t49152\t127.0.0.1\t502\ttcp\tmodbus\n")
    result = read_selected((zeek,), TARGET)
    assert result.data["protocols"][0]["application"] == "modbus_tcp"
    assert result.data["sources"][0]["format"] == "zeek"


def test_scope_and_reference_comparison_preserve_conflict_independently(tmp_path):
    asset = tmp_path / "asset.csv"
    asset.write_text("ip_address,manufacturer,product_family,cpu_model,firmware\n"
                     "127.0.0.1,Example,Family A,CPU A,1.2\n")
    other = tmp_path / "other.csv"
    other.write_text("ip_address,cpu_model\n127.0.0.1,CPU B\n")
    reference = tmp_path / "official.csv"
    reference.write_text("ip_address,manufacturer,product_family,cpu_model,firmware,hardware_revision\n"
                         "127.0.0.1,Example,Family B,CPU A,V1.2.0,Rev B\n")
    result = read_selected((asset, other), TARGET)
    comparison = compare_engineering_reference(reference, TARGET, result)
    assert comparison["physical_interoperability"] == "unverified"
    assert comparison["counts"] == {"correct": 2, "incorrect": 1, "missing": 1, "conflicting": 1,
                                    "reference_missing": 4}
    assert result.identity["product_family"]["value"] == "Family A"
    with pytest.raises(ValueError, match="separate"):
        compare_engineering_reference(asset, TARGET, result)


def test_cli_attaches_selected_files_to_existing_exact_target(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(socket.socket, "connect", forbid_network)
    monkeypatch.setattr(socket, "getaddrinfo", forbid_network)
    config_path = tmp_path / "config.json"
    assert main(["--config", str(config_path), str(TARGET), "--offline", "--pcap",
                 str(FIXTURES / "synthetic.pcap"), "--pcap-synthetic", "--format", "json"]) == 0
    parent = json.loads(capsys.readouterr().out)["run_id"]
    args = ["--config", str(config_path), str(TARGET), "--offline", "--evidence",
            str(FIXTURES / "tshark.json"), "--link-session", parent, "--format", "json"]
    assert main(args) == 0
    child = json.loads(capsys.readouterr().out)
    store = SessionStore(load_config(config_path, allow_missing=True).sessions_path)
    assert store.get(child["run_id"])["parent"] == parent
    assert store.get(parent)["result"]["origin"] == "simulated"
    assert child["observations"] == [] and child["confirmed_findings"] == []
    wrong = args[:]
    wrong[2] = "192.0.2.25"
    assert main(wrong) != 0
    assert len(store.list()) == 2


def test_explicit_pcapng_requires_fixed_offline_analyzer(tmp_path):
    from src.capture_import import TSHARK
    editcap = shutil.which("editcap")
    if not TSHARK.is_file() or not editcap:
        if os.environ.get("OTSAFE_REQUIRE_TSHARK") == "1":
            pytest.fail("System TShark and editcap are required for native capture validation")
        pytest.skip("Optional distro TShark and editcap are unavailable")
    capture = tmp_path / "archive.bin"
    subprocess.run([editcap, "-F", "pcapng", str(FIXTURES / "synthetic.pcap"), str(capture)],
                   check=True, timeout=5)
    result = read_selected((capture,), TARGET, simulated=True)
    receipt, = result.data["sources"]
    assert receipt["format"] == "pcapng" and receipt["converted_format"] == "tshark"
    assert receipt["sha256"] == sha256(capture.read_bytes()).hexdigest()
    assert len(result.data["simulated_protocols"]) == 4 and not result.data["protocols"]


def test_terminal_attaches_through_primary_file_workspace(tmp_path):
    import asyncio

    pytest.importorskip("textual")
    from src.tui import OperatorApp

    async def workflow():
        app = OperatorApp(tmp_path / "config.json")
        async with app.run_test(size=(125, 38)) as pilot:
            app.action_screen_tab("new")
            app.query_one("#target-ip").value = str(TARGET)
            app.query_one("#industrial-offline").value = True
            app.choose_local_file()
            await pilot.pause()
            assert app.screen.query_one("#evidence-file-tree")
            app.screen.dismiss(FIXTURES / "synthetic.pcap")
            await pilot.pause()
            app.review_scope()
            app.start_assessment()
            for _ in range(50):
                if app.last_result:
                    break
                await pilot.pause(.05)
            assert app.last_result is not None
            first = app.last_result.run.run_id
            app.attach_evidence()
            app.query_one("#selected-evidence").load_text(str(FIXTURES / "tshark.json"))
            app.review_scope()
            app.start_assessment()
            for _ in range(50):
                if app.last_result:
                    break
                await pilot.pause(.05)
            assert app.last_result is not None
            assert app.last_result.observations == ()
            assert app._store().get(app.last_result.run.run_id)["parent"] == first

    asyncio.run(workflow())
