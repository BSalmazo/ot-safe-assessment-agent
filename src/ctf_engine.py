from __future__ import annotations

from .authorization import deny_legacy_network

import re
import shutil
import subprocess
from datetime import datetime
from typing import Any, Dict, List
from urllib.error import URLError
from urllib.request import Request, urlopen


DEFAULT_FLAG_PATTERN = r"FLAG\{[^}]+\}"


def capture_flag(asset: Dict[str, Any]) -> Dict[str, Any]:
    deny_legacy_network()
    flag_url = asset.get("flag_url")
    pattern = asset.get("flag_pattern", DEFAULT_FLAG_PATTERN)

    if not flag_url:
        return {
            "asset_id": asset.get("id"),
            "captured": False,
            "reason": "missing_flag_url",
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
                    "3",
                    "--connect-timeout",
                    "2",
                    "--range",
                    "0-200000",
                    "-A",
                    "ot-ctf-agent/0.1",
                    flag_url,
                ],
                capture_output=True,
                timeout=5,
                check=False,
            )
            if completed.returncode != 0:
                return {
                    "asset_id": asset.get("id"),
                    "captured": False,
                    "reason": f"connection_failed:curl_exit:{completed.returncode}",
                }
            body = completed.stdout.decode("utf-8", errors="replace")
        else:
            request = Request(flag_url, headers={"User-Agent": "ot-ctf-agent/0.1"})
            with urlopen(request, timeout=3) as response:
                body = response.read().decode("utf-8", errors="replace")
    except URLError as exc:
        return {
            "asset_id": asset.get("id"),
            "captured": False,
            "reason": f"connection_failed:{exc.reason}",
        }

    match = re.search(pattern, body)
    return {
        "asset_id": asset.get("id"),
        "captured": match is not None,
        "flag": match.group(0) if match else None,
        "source": flag_url,
        "evidence_type": "ctf_flag_capture",
        "observed_at_utc": datetime.utcnow().isoformat(),
    }


def capture_flags(assets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [capture_flag(asset) for asset in assets if asset.get("flag_url")]
