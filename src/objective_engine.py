from __future__ import annotations

import ftplib
import io
import re
from datetime import datetime
from typing import Any, Dict, List, Optional
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen


DEFAULT_FLAG_PATTERN = r"(HTB\{[^}]+\}|FLAG\{[^}]+\})"
HEX_FLAG_PATTERN = r"\b[a-fA-F0-9]{32}\b"
FTP_TEXT_CANDIDATES = ("flag", "user", "root", "readme", "note", "todo")
DEFAULT_ARTIFACT_PATHS = [
    "/data/0",
    "/data/1",
    "/data/2",
    "/data/3",
    "/data/4",
    "/data/5",
    "/capture",
    "/capture/0",
    "/download",
    "/download/0",
    "/backup",
    "/backup.pcap",
    "/capture.pcap",
]


def _join_url(base_url: str, path: str) -> str:
    return f"{base_url.rstrip('/')}/{path.lstrip('/')}"


def _fetch_text(url: str, user_agent: str = "ot-ctf-agent/0.1", timeout: int = 3) -> Dict[str, Any]:
    try:
        request = Request(url, headers={"User-Agent": user_agent})
        with urlopen(request, timeout=timeout) as response:
            return {"ok": True, "body": response.read().decode("utf-8", errors="replace")}
    except TimeoutError:
        return {"ok": False, "reason": "timeout"}
    except HTTPError as exc:
        return {"ok": False, "reason": f"http_error:{exc.code}"}
    except URLError as exc:
        return {"ok": False, "reason": f"connection_failed:{exc.reason}"}
    except OSError as exc:
        return {"ok": False, "reason": f"connection_failed:{exc}"}


def _fetch_bytes(url: str, user_agent: str = "ot-ctf-agent/0.1", timeout: int = 5) -> Dict[str, Any]:
    try:
        request = Request(url, headers={"User-Agent": user_agent})
        with urlopen(request, timeout=timeout) as response:
            return {"ok": True, "body": response.read(2_000_000), "status": response.status, "url": response.geturl()}
    except TimeoutError:
        return {"ok": False, "reason": "timeout"}
    except HTTPError as exc:
        return {"ok": False, "reason": f"http_error:{exc.code}"}
    except URLError as exc:
        return {"ok": False, "reason": f"connection_failed:{exc.reason}"}
    except OSError as exc:
        return {"ok": False, "reason": f"connection_failed:{exc}"}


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


def _flag_scope(source: Optional[str]) -> str:
    path = urlparse(source or "").path.lower()
    if "root.txt" in path or "/root/" in path or "proof.txt" in path:
        return "root"
    if "user.txt" in path or "/home/" in path or "local.txt" in path:
        return "user"
    if "flag.txt" in path or path.endswith("/flag"):
        return "generic"
    return "unknown"


def _flag_result(asset: Dict[str, Any], source: str, evidence: str, high_confidence: bool = True) -> Dict[str, Any]:
    objective_type = "flag_captured" if high_confidence else "flag_candidate"
    result = _objective_result(asset, objective_type, True, source=source, evidence=evidence)
    result["flag_scope"] = _flag_scope(source)
    return result


def _flag_pattern(asset: Dict[str, Any]) -> str:
    return asset.get("flag_pattern", DEFAULT_FLAG_PATTERN)


def _is_high_confidence_flag(url: str, evidence: str) -> bool:
    if re.fullmatch(DEFAULT_FLAG_PATTERN, evidence):
        return True
    path = urlparse(url).path.lower()
    return bool(re.fullmatch(HEX_FLAG_PATTERN, evidence) and any(name in path for name in ("user.txt", "root.txt", "flag.txt")))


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

        match = re.search(pattern, fetched["body"]) or re.search(HEX_FLAG_PATTERN, fetched["body"])
        if match:
            evidence = match.group(0)
            return _flag_result(asset, flag_url, evidence, high_confidence=_is_high_confidence_flag(flag_url, evidence))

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
                    results.append(_flag_result(asset, f"ftp://{target}/{name}", match.group(0)))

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


def _extract_ftp_credentials(data: bytes) -> Optional[Dict[str, str]]:
    text = data.decode("latin-1", errors="ignore")
    users = re.findall(r"USER\s+([^\r\n]+)", text, re.I)
    passwords = re.findall(r"PASS\s+([^\r\n]+)", text, re.I)
    if users and passwords:
        return {"username": users[0].strip(), "password": passwords[0].strip()}

    credential_pairs = re.findall(
        r"(?:user(?:name)?|login)\s*[:=]\s*([A-Za-z0-9._@-]+).*?(?:pass(?:word)?)\s*[:=]\s*([^\s<>'\"]+)",
        text,
        re.I | re.S,
    )
    if credential_pairs:
        username, password = credential_pairs[0]
        return {"username": username.strip(), "password": password.strip()}

    return None


def _candidate_artifact_urls(asset: Dict[str, Any]) -> List[str]:
    base_url = asset.get("base_url")
    urls = list(asset.get("artifact_urls", []))
    if base_url:
        for path in asset.get("artifact_paths", DEFAULT_ARTIFACT_PATHS):
            url = _join_url(base_url, path)
            if url not in urls:
                urls.append(url)
    return urls


def artifact_credential_objectives(asset: Dict[str, Any]) -> List[Dict[str, Any]]:
    target = asset.get("ip")
    if not target or not any(port in asset.get("open_ports", []) for port in (21, 22)):
        return []

    results: List[Dict[str, Any]] = []
    credentials: Optional[Dict[str, str]] = None
    credential_source = None
    for url in _candidate_artifact_urls(asset)[:40]:
        fetched = _fetch_bytes(url)
        if not fetched["ok"]:
            continue
        credentials = _extract_ftp_credentials(fetched["body"])
        if credentials:
            credential_source = url
            results.append(
                _objective_result(
                    asset,
                    "credential_found",
                    True,
                    source=url,
                    evidence=f"{credentials['username']}:{credentials['password']}",
                )
            )
            break

    if not credentials:
        return results

    if 21 in asset.get("open_ports", []):
        try:
            with ftplib.FTP() as ftp:
                ftp.connect(target, 21, timeout=5)
                ftp.login(credentials["username"], credentials["password"])
                results.append(
                    _objective_result(
                        asset,
                        "access_proven",
                        True,
                        source=f"ftp://{target}/",
                        evidence=f"ftp_login:{credentials['username']}",
                    )
                )

                for name in ("user.txt", "root.txt", "local.txt", "proof.txt", "flag.txt"):
                    buffer = io.BytesIO()
                    try:
                        ftp.retrbinary(f"RETR {name}", buffer.write, blocksize=8192)
                    except ftplib.Error:
                        continue
                    body = buffer.getvalue()[:65536].decode("utf-8", errors="replace")
                    match = re.search(HEX_FLAG_PATTERN, body) or re.search(_flag_pattern(asset), body)
                    if match:
                        results.append(_flag_result(asset, f"ftp://{target}/{name}", match.group(0)))
        except (OSError, ftplib.Error) as exc:
            results.append(
                _objective_result(
                    asset,
                    "access_proven",
                    False,
                    source=credential_source or f"ftp://{target}/",
                    reason=f"ftp_credential_login_failed:{exc}",
                )
            )

    return results


def run_objectives(assets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    for asset in assets:
        for objective in (artifact_credential_objectives, ftp_objectives, capture_flag_objective, access_objective, cve_objective):
            result = objective(asset)
            if isinstance(result, list):
                results.extend(result)
            elif result is not None:
                results.append(result)
    return results
