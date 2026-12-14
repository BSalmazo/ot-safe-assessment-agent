"""Verify exact managed result scope and fail-closed execution."""
from ipaddress import ip_address
import subprocess
import sys
from time import monotonic

import pytest

from src import nmap_adapter as adapter
from src.assessment_plan import propose
from src.authorization import scope_from_policy
from src.contracts import Asset, RunStatus
from src.target_models import Mode, PortState

TARGET = "127.0.0.73"


def document():
    return f"""<!DOCTYPE nmaprun><nmaprun scanner="nmap" version="7.95" start="1768471200">
    <scaninfo type="connect" protocol="tcp" services="{adapter.PORT_LIST}"/>
    <host><address addr="{TARGET}" addrtype="ipv4"/><ports>
    <extraports state="closed" count="7"/>
    <port protocol="tcp" portid="502"><state state="open"/>
    <service method="table" name="mbap"/></port>
    </ports></host><runstats><finished exit="success"/></runstats></nmaprun>""".encode()


def test_managed_xml_uses_original_digest_and_documented_closed_aggregate():
    inventory, states = adapter.managed_inventory(document(), TARGET)
    assert states[502] is PortState.OPEN and len(states) == 8
    assert sum(state is PortState.REFUSED for state in states.values()) == 7
    first = inventory["endpoints"][0]
    assert first["application"] == "modbus_tcp" and first["basis"] == "port_table_hint"
    assert inventory["sources"][0]["adapter"] == "managed_nmap"


@pytest.mark.parametrize(("old", "new"), [
    (b'addr="127.0.0.73"', b'addr="127.0.0.74"'),
    (b'type="connect"', b'type="syn"'),
    (b'exit="success"', b'exit="error"'),
    (b'method="table"', b'method="probed"'),
])
def test_managed_xml_rejects_mismatches(old, new):
    with pytest.raises(ValueError):
        adapter.managed_inventory(document().replace(old, new), TARGET)


def test_nmap_denied_or_cancelled_before_process_start(monkeypatch):
    request = propose(TARGET, Mode.LAB).request
    scope = scope_from_policy(request.inline_policy)
    asset = Asset(request.asset_id, ip_address(TARGET))
    monkeypatch.setattr(adapter, "isolated_namespace", lambda: True)
    monkeypatch.setattr(adapter, "nmap_available", lambda: True)
    monkeypatch.setattr(adapter, "Popen", lambda *args, **kwargs: pytest.fail("Started Nmap before authorization"))
    for approved, cancelled, status in (
        (False, False, RunStatus.DENIED), (True, True, RunStatus.CANCELLED),
    ):
        with pytest.raises(adapter.NmapError) as error:
            adapter.discover(scope, asset, approved=approved, remaining_ms=1000, cancelled=lambda: cancelled)
        assert error.value.status is status


def test_cancel_kills_running_collector():
    with subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"],
                          stdout=subprocess.PIPE) as child:
        with pytest.raises(adapter.NmapError, match="operator_cancelled"):
            adapter._collect(child, monotonic() + 2, lambda: True)
        assert child.wait(timeout=1) < 0
