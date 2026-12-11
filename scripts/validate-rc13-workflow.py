"""Verify the installed CLI's evidence boundaries and published advisory correlation."""
from datetime import UTC, datetime
import json
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory

TARGET = "192.0.2.61"
IDENTIFIER = "CVE-2022-38465"
PRODUCT = "SIMATIC S7-1200 CPU family (incl. SIPLUS variants)"


def main(entry, official):
    with TemporaryDirectory() as work:
        root = Path(work)
        config = root / "config.json"

        def cli(*args, expected=0):
            operation = subprocess.run([entry, "--config", str(config), *args], cwd=root,
                                       text=True, capture_output=True, timeout=15)
            assert operation.returncode == expected, operation.stdout + operation.stderr
            return operation.stdout

        preview = json.loads(cli(TARGET, "--mode", "quick", "--review", "--format", "json"))
        assert not preview["tcp_ports"] and not config.exists()
        if "coverage_preview" in preview:
            assert not preview["acquisition"]["current_acquisition_available"]
            assert "may return no observations" in preview["coverage_preview"]
        missing = json.loads(cli(TARGET, "--mode", "quick", "--approve", "--format", "json", expected=1))
        assert missing["reason"] == "no_scoped_observations" and not missing["observations"]
        assert missing["assessment_state"]["coverage"]["managed_inventory"]["managed_capture"] == "no_approved_interface"
        if "coverage_preview" in preview:
            report = cli("reports", "--show", Path(missing["report_path"]).name, "--export", "html")
            assert "provided no target coverage" in report
        cli(TARGET, "--mode", "lab", "--review", "--format", "json", expected=3)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(1)
            port = listener.getsockname()[1]
            quick = json.loads(cli("127.0.0.1", "--mode", "quick", "--tcp-port", str(port),
                                   "--approve", "--format", "json"))
            assert quick["assessment_state"]["coverage"]["current_tcp"] == [{"port": port, "state": "open"}]
            with listener.accept()[0] as peer:
                peer.settimeout(1)
                assert peer.recv(1) == b""

        evidence = root / "engineering.json"
        for firmware, disposition in [("4.4.0", "potentially_applicable"), ("4.5.0", "excluded_version")]:
            evidence.write_text(json.dumps({"schema_version": 1, "target": TARGET, "records": [
                {"fields": {"manufacturer": "Siemens", "product_family": PRODUCT, "firmware": firmware},
                 "reference": "controlled-lab-fixture", "source": "imported", "observed_at": datetime.now(UTC).isoformat()},
            ]}))
            result = json.loads(cli(TARGET, "--mode", "full", "--offline", "--evidence", str(evidence),
                                    "--evidence", official, "--format", "json"))
            advisory, = result["identification"]["operational"]["cve_records"]
            assert advisory["identifier"] == IDENTIFIER and advisory["disposition"] == disposition
            assert result["confirmed_findings"] == []
            html = cli("reports", "--show", Path(result["report_path"]).name, "--export", "html")
            assert IDENTIFIER in html and "Advisory applicability" in html
            answer = cli("chat", result["run_id"], "--topic", "advisories")
            assert IDENTIFIER in answer
        print("Remote IP without evidence reported partial coverage and zero target connections.")
        print("Quick's explicitly authorized loopback check opened one TCP connection with zero application bytes.")
        print("Public Siemens CVE record matched the synthetic 4.4.0 identity and excluded 4.5.0.")
        print("Human-readable report and deterministic advisory continuation verified.")


if __name__ == "__main__":
    main(str(Path(sys.argv[1]).absolute()), str(Path(sys.argv[2]).absolute()))
