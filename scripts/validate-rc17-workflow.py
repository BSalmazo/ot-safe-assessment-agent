"""Installed acceptance with authorized loopback fixtures and official CVE Services."""
import argparse
from datetime import UTC, datetime
import json
from pathlib import Path
import runpy
import socket
from subprocess import run
from tempfile import TemporaryDirectory

from src.industrial_lab import _frame, _read_frame


def cli(entry, root, *args, expected=0):
    response = run([entry, "--config", str(root / "config.json"), *args], cwd=root,
                   capture_output=True, text=True, timeout=30)
    assert response.returncode == expected, response.stdout + response.stderr
    return json.loads(response.stdout)


def lab(entry, screenshots=None):
    fixture = runpy.run_path(str(Path(__file__).with_name("validate-lab-discovery.py")))
    replay = runpy.run_path(str(Path(__file__).with_name("validate-ip-first.py")))
    target = fixture["TARGET"]
    with TemporaryDirectory() as working, fixture["laboratory"]():
        root = Path(working)
        evidence = root / "evidence" / target
        evidence.mkdir(parents=True)
        request = _frame(1, 1, bytes.fromhex("2b0e0100"))
        with socket.create_connection((target, 502), timeout=1) as client:
            peer_port = client.getsockname()[1]
            client.sendall(request)
            with client.makefile("rb") as stream:
                response = _read_frame(stream)
        capture = evidence / "approved-loopback.pcap"
        capture.write_bytes(replay["recorded_exchange"](peer_port, 502, request, response, datetime.now(UTC)))
        run(["/usr/bin/editcap", "-F", "pcapng", capture, evidence / "approved-loopback.pcapng"], check=True)
        scope = cli(entry, root, target, "--mode", "lab", "--review", "--format", "json")
        assert scope["ready"] and scope["correlate_local"]
        result = cli(entry, root, target, "--mode", "lab", "--approve", "--format", "json")
        state = result["assessment_state"]
        coverage = state["coverage"]
        assert coverage["lab_discovery"]["attempted"] == 8
        service = next(item for item in coverage["services"] if item["port"] == 502 and item["transport"] == "tcp")
        assert any(row["state"] == "open" and row["basis"] == "nmap_connect" for row in service["states"])
        assert any(row["application"] == "modbus_tcp" and row["basis"] == "recorded_exchange"
                   for row in service["candidates"])
        assert any(row["name"] == "modbus_device_identification" for row in service["modules"])
        assert any(row["tool"] == "TShark" and row["status"] == "completed" for row in state["operations"])
        assert result["industrial"]["fields"]["firmware"]["value"] is None
        assert result["confirmed_findings"] == []
        print("Installed isolated Nmap: 8 exact-profile TCP results; 502/TCP joins a recorded Modbus exchange and TShark decode.")
        print("Modbus Device Identification review selected automatically. Firmware remains unknown.")
        approved_files = tuple((path.name, path.read_bytes()) for path in sorted(evidence.iterdir()))
    if screenshots:
        fixture["screenshots"](screenshots, approved_files)


def research(entry):
    target = "192.0.2.61"  # Documentary fixture. The command sends no packets to this address.
    identifier = "CVE-2022-38465"
    with TemporaryDirectory() as working:
        root = Path(working)
        unavailable = cli(entry, root, target, "--mode", "full", "--review", "--format", "json")
        assert not unavailable["ready"]
        result = cli(entry, root, target, "--mode", "full", "--approve", "--format", "json", expected=3)
        assert result["status"] == "unavailable" and not result["observations"]
        assert not (root / "sessions.sqlite3").exists()
        print("Coverage unavailable before execution; no session or target connection was created.")

        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(1)
            port = listener.getsockname()[1]
            single = cli(entry, root, "127.0.0.1", "--tcp-port", str(port),
                         "--mode", "full", "--approve", "--format", "json")
            assert single["assessment_state"]["coverage"]["current_tcp"] == [{"port": port, "state": "open"}]
            with listener.accept()[0] as peer:
                peer.settimeout(1)
                assert peer.recv(1) == b""
        print("One separately approved loopback TCP connection completed with zero payload.")

        # Authorized documentary fixture. It contains no CVE ID or advisory file.
        inbox = root / "evidence" / target
        inbox.mkdir(parents=True)
        evidence = inbox / "engineering.json"
        for firmware, source, disposition in (("4.4.0", "online", "potentially_applicable"),
                                              ("4.5.0", "cached", "excluded_version")):
            evidence.write_text(json.dumps({
                "schema_version": 1, "target": target,
                "records": [{"fields": {"manufacturer": "Siemens", "product_family": "SIMATIC S7-1200",
                                        "firmware": firmware},
                             "reference": "controlled-review-fixture", "source": "imported",
                             "observed_at": datetime.now(UTC).isoformat()}],
            }))
            assert identifier not in evidence.read_text()
            options = ("--advisories-online",) if source == "online" else ()
            result = cli(entry, root, target, "--mode", "full", "--approve", "--format", "json", *options)
            state = result["assessment_state"]
            review = state["coverage"]["public_research"]
            assert review == {"identifier": identifier, "availability": source, "compared": True}
            advisory, = result["identification"]["operational"]["cve_records"]
            assert advisory["disposition"] == disposition and advisory["comparison_origin"] == "official_public_record"
            assert not result["confirmed_findings"] and not result["observations"]
            print(f"{identifier} selected from published product identity; {source} comparison: {disposition}.")
        report = Path(result["report_path"])
        assert identifier in report.read_text()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("entry", type=Path)
    parser.add_argument("mode", choices=("lab", "research"))
    parser.add_argument("--screenshots", type=Path)
    args = parser.parse_args()
    if args.mode == "lab":
        lab(str(args.entry.absolute()), args.screenshots)
    else:
        research(str(args.entry.absolute()))
