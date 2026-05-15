from __future__ import annotations

import ftplib
import io
import re
from datetime import datetime
from typing import Any, Dict, List, Optional
from urllib.error import URLError
from urllib.request import Request, urlopen


DEFAULT_FLAG_PATTERN = r"FLAG\{[^}]+\}"
FTP_TEXT_CANDIDATES = ("flag", "user", "root", "readme", "note", "todo")


def _join_url(base_url: str, path: str) -> str:
    return f"{base_url.rstrip('/')}/{path.lstrip('/')}"


def _fetch_text(url: str, user_agent: str = "ot-ctf-agent/0.1", timeout: int = 3) -> Dict[str, Any]:
    try:
        request = Request(url, headers={"User-Agent": user_agent})
        with urlopen(request, timeout=timeout) as response:
            return {"ok": True, "body": response.read().decode("utf-8", errors="replace")}
    except URLError as exc:
        return {"ok": False, "reason": f"connection_failed:{exc.reason}"}


def _objective_result(
    asset: Dict[str, Any],
    objective_type: str,
    success: bool,
    source: Optional[str] = None,
    evidence: Optional[str] = None,
    reason: Optional[str] = None,
) -> Dict[str, Any]:
    return {
        "asset_id": asset.get("id"),
        "objective_type": objective_type,
        "success": success,
        "source": source,
        "evidence": evidence,
        "reason": reason,
        "observed_at_utc": datetime.utcnow().isoformat(),
    }


def _flag_pattern(asset: Dict[str, Any]) -> str:
    return asset.get("flag_pattern", DEFAULT_FLAG_PATTERN)


def capture_flag_objective(asset: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    flag_urls = list(asset.get("flag_urls", []))
    if asset.get("flag_url"):
        flag_urls.insert(0, asset["flag_url"])

    base_url = asset.get("base_url")
    flag_paths = asset.get("flag_paths", [])
    if base_url and flag_paths:
        flag_urls.extend(_join_url(base_url, path) for path in flag_paths)

    if not flag_urls:
        return None

    last_reason = "flag_pattern_not_found"
    pattern = _flag_pattern(asset)
    for flag_url in flag_urls:
        fetched = _fetch_text(flag_url)
        if not fetched["ok"]:
            last_reason = fetched["reason"]
            continue

        match = re.search(pattern, fetched["body"])
        if match:
            return _objective_result(asset, "flag_captured", True, source=flag_url, evidence=match.group(0))

    return _objective_result(asset, "flag_captured", False, source=flag_urls[-1], reason=last_reason)


def access_objective(asset: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    proof_url = asset.get("proof_url") or asset.get("pwn_url")
    marker = asset.get("proof_marker") or asset.get("pwn_marker")
    if not proof_url or not marker:
        return None

    fetched = _fetch_text(proof_url)
    if not fetched["ok"]:
        return _objective_result(asset, "access_proven", False, source=proof_url, reason=fetched["reason"])

    return _objective_result(
        asset,
        "access_proven",
        marker in fetched["body"],
        source=proof_url,
        evidence=marker if marker in fetched["body"] else "access_marker_not_found",
    )


def cve_objective(asset: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    cve_url = asset.get("cve_validation_url")
    marker = asset.get("cve_success_marker")
    cve_id = asset.get("target_cve")
    if not cve_url or not marker:
        return None

    fetched = _fetch_text(cve_url)
    if not fetched["ok"]:
        return _objective_result(asset, "cve_exploited", False, source=cve_url, reason=fetched["reason"])

    result = _objective_result(
        asset,
        "cve_exploited",
        marker in fetched["body"],
        source=cve_url,
        evidence=marker if marker in fetched["body"] else "cve_success_marker_not_found",
    )
    result["cve"] = cve_id
    return result


def ftp_objectives(asset: Dict[str, Any]) -> List[Dict[str, Any]]:
    target = asset.get("ip")
    open_ports = asset.get("open_ports", [])
    if not target or 21 not in open_ports:
        return []

    results: List[Dict[str, Any]] = []
    try:
        with ftplib.FTP() as ftp:
            ftp.connect(target, 21, timeout=5)
            welcome = ftp.getwelcome()
            ftp.login("anonymous", "anonymous@")
            results.append(
                _objective_result(
                    asset,
                    "access_proven",
                    True,
                    source=f"ftp://{target}/",
                    evidence=f"anonymous_login:{welcome}",
                )
            )

            try:
                names = ftp.nlst()
            except ftplib.Error:
                names = []

            for name in names[:50]:
                lower_name = name.lower()
                likely_text = lower_name.endswith(".txt") or any(token in lower_name for token in FTP_TEXT_CANDIDATES)
                if not likely_text:
                    continue

                buffer = io.BytesIO()
                try:
                    ftp.retrbinary(f"RETR {name}", buffer.write, blocksize=8192)
                except ftplib.Error:
                    continue

                body = buffer.getvalue()[:65536].decode("utf-8", errors="replace")
                match = re.search(_flag_pattern(asset), body)
                if match:
                    results.append(
                        _objective_result(
                            asset,
                            "flag_captured",
                            True,
                            source=f"ftp://{target}/{name}",
                            evidence=match.group(0),
                        )
                    )
                    break

    except (OSError, ftplib.Error) as exc:
        results.append(
            _objective_result(
                asset,
                "access_proven",
                False,
                source=f"ftp://{target}/",
                reason=f"ftp_anonymous_failed:{exc}",
            )
        )

    return results


def run_objectives(assets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    for asset in assets:
        for objective in (ftp_objectives, capture_flag_objective, access_objective, cve_objective):
            result = objective(asset)
            if isinstance(result, list):
                results.extend(result)
            elif result is not None:
                results.append(result)
    return results
