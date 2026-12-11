"""Install an actual verified bundle through a controlled release feed and roll back."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import json
import os
import subprocess
import sys

from src import updates


def check(baseline: Path, bundle: Path, *, public=False, dependencies=False):
    with TemporaryDirectory(prefix="otsafe-managed-test-") as directory:
        root = Path(directory)
        environment = {
            "OTSAFE_DATA_DIR": str(root / "data"),
            "OTSAFE_BIN_DIR": str(root / "bin"),
            "XDG_CONFIG_HOME": str(root / "config"),
            "OTSAFE_PYTHON": sys._base_executable,
        }
        with patch.dict(os.environ, environment):
            subprocess.run([str(baseline / "install.sh"), "--offline", "--tui"], check=True,
                           stdout=subprocess.DEVNULL)
            installation = updates.Installation.current()
            entry = str(installation.entry)
            prior = installation.active()

            def active_version(package="ot-safe-assessment-agent"):
                return subprocess.check_output(
                    [installation.active().with_name("python"), "-I", "-c",
                     "from importlib.metadata import version; import sys; print(version(sys.argv[1]))", package],
                    text=True,
                ).strip()

            assert active_version() == "2.0.0rc14"
            fixture = baseline / "examples/data/target_fixtures/s7-1200.json"
            subprocess.run([entry, "config", "add", "sample-s7-1200", "192.0.2.10", "--fixture", str(fixture),
                            "--port", "102"], check=True, stdout=subprocess.DEVNULL)
            subprocess.run([entry, "sample-s7-1200", "--format", "json"], check=True, stdout=subprocess.DEVNULL)
            config = Path(environment["XDG_CONFIG_HOME"]) / "otsafe"
            report = next((config / "reports").glob("*.json"))
            payload = {path: path.read_bytes() for path in (config / "config.json", report)}
            before = json.loads(subprocess.check_output([entry, "sessions", "list"]))

            if dependencies:
                candidate = bundle.parent.parent / bundle.name.removesuffix(".tar.gz")
                subprocess.run([str(candidate / "install.sh"), "--offline", "--tui"], check=True,
                               stdout=subprocess.DEVNULL)
                assert active_version() == "2.0.0rc15"

                def check_dependencies():
                    return {row["name"]: row for row in json.loads(
                        subprocess.check_output([entry, "dependencies", "check", "--format", "json"])
                    )}

                assert check_dependencies()["pymodbus"]["installed"] is None
                refused = subprocess.run([entry, "dependencies", "install", "pymodbus"],
                                         stdin=subprocess.DEVNULL, capture_output=True, timeout=15)
                assert refused.returncode == 3 and b"declined" in refused.stderr
                assert check_dependencies()["pymodbus"]["installed"] is None
                subprocess.run([entry, "dependencies", "install", "pymodbus", "--yes"], check=True)
                assert active_version("pymodbus") == "3.16.3"
                assert check_dependencies()["nmap"]["installed"] is None
                subprocess.run([entry, "dependencies", "install", "nmap", "--system", "--yes"], check=True)
                assert check_dependencies()["nmap"]["status"] == "installed"
                assert (root / "data/dependency-cache/last.log").is_file()
                subprocess.run([entry, "rollback", "--yes"], check=True)
                assert installation.active() == prior and active_version("pymodbus") == "3.16.3"

            if public:
                subprocess.run([entry, "update", "--channel", "prerelease", "--yes"], check=True)
            else:
                checksum = sha256(bundle.read_bytes()).hexdigest()
                manifest = f"{checksum}  {bundle.name}\n".encode()
                release = updates.Release("v2.0.0-rc.15", "Controlled release feed", bundle.stat().st_size,
                                          f"sha256:{checksum}", f"sha256:{sha256(manifest).hexdigest()}")
                with patch.object(updates, "_get", return_value=manifest), patch.object(
                    updates, "_open", side_effect=lambda url: bundle.open("rb")
                ):
                    updates.install_release(release, installation)

            assert installation.active() != prior and installation.has_previous()
            assert active_version() == "2.0.0rc15"
            if dependencies:
                assert active_version("pymodbus") == "3.16.3"
            assert json.loads(subprocess.check_output([entry, "sessions", "list"])) == before
            assert all(path.read_bytes() == data for path, data in payload.items())
            subprocess.run([entry, "rollback", "--yes"], check=True)
            assert installation.active() == prior
            if dependencies:
                assert active_version("pymodbus") == "3.16.3"
            assert json.loads(subprocess.check_output([entry, "sessions", "list"])) == before
            assert all(path.read_bytes() == data for path, data in payload.items())
    print("Managed update and rollback preserved the existing SQLite session, configuration and report.")
    if dependencies:
        print("Approved Python and Debian installs passed. The Python selection survived upgrade and rollback.")


if __name__ == "__main__":
    check(Path(sys.argv[1]), Path(sys.argv[2]), public="--public" in sys.argv[3:],
          dependencies="--dependencies" in sys.argv[3:])
