from __future__ import annotations

from .authorization import deny_legacy_network

import shutil
import subprocess
from datetime import datetime
from typing import Any, Dict, List
from urllib.error import URLError
from urllib.request import Request, urlopen


def run_lab_proof(asset: Dict[str, Any]) -> Dict[str, Any]:
    deny_legacy_network()
    if not asset.get("lab_controlled", False):
        return {
            "asset_id": asset.get("id"),
            "proof_level": "blocked",
            "access_proven": False,
            "reason": "asset_not_marked_lab_controlled",
        }

    proof_url = asset.get("proof_url")
    expected_marker = asset.get("proof_marker")
    if not proof_url or not expected_marker:
        return {
            "asset_id": asset.get("id"),
            "proof_level": "blocked",
            "access_proven": False,
            "reason": "missing_lab_proof_configuration",
        }

    curl_path = shutil.which("curl")
    try:
        if curl_path:
            completed = subprocess.run(
                [
                    curl_path,
                    "-k",
                    "-sS",
                    "-L",
                    "--max-time",
                    "2",
                    "--connect-timeout",
                    "2",
                    "--range",
                    "0-200000",
                    "-A",
                    "ot-safe-assessment-agent/0.1",
                    proof_url,
                ],
                capture_output=True,
                timeout=4,
                check=False,
            )
            if completed.returncode != 0:
                return {
                    "asset_id": asset.get("id"),
                    "proof_level": "failed",
                    "access_proven": False,
                    "reason": f"connection_failed:curl_exit:{completed.returncode}",
                }
            body = completed.stdout.decode("utf-8", errors="replace")
        else:
            request = Request(proof_url, headers={"User-Agent": "ot-safe-assessment-agent/0.1"})
            with urlopen(request, timeout=2) as response:
                body = response.read().decode("utf-8", errors="replace")
    except URLError as exc:
        return {
            "asset_id": asset.get("id"),
            "proof_level": "failed",
            "access_proven": False,
            "reason": f"connection_failed:{exc.reason}",
        }

    access_proven = expected_marker in body
    return {
        "asset_id": asset.get("id"),
        "proof_level": "L4" if access_proven else "failed",
        "access_proven": access_proven,
        "evidence_type": "lab_marker_read",
        "evidence": expected_marker if access_proven else "expected_marker_not_found",
        "impact": "Unauthorized lab-only HMI data read demonstrated",
        "mitigation": "Restrict HMI debug endpoints, require authentication, and limit access to the maintenance jump host VLAN",
        "observed_at_utc": datetime.utcnow().isoformat(),
    }


def run_lab_proofs(assets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [run_lab_proof(asset) for asset in assets if asset.get("proof_url")]
