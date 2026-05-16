from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import urlparse


KNOWLEDGE_PATH = Path("data/knowledge/observations.jsonl")


def _read_rows(path: Path = KNOWLEDGE_PATH) -> List[Dict[str, Any]]:
    if not path.exists():
        return []

    rows: List[Dict[str, Any]] = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            rows.append(json.loads(line))
    return rows


def knowledge_summary(path: Path = KNOWLEDGE_PATH) -> Dict[str, Any]:
    rows = _read_rows(path)
    successful = [row for row in rows if row.get("success") is True]
    failed = [row for row in rows if row.get("success") is False]
    return {
        "path": str(path),
        "entries": len(rows),
        "successful_objectives": len(successful),
        "failed_objectives": len(failed),
        "learned_flag_paths": learned_flag_paths(path),
    }


def learned_flag_paths(path: Path = KNOWLEDGE_PATH) -> List[str]:
    paths: List[str] = []
    for row in _read_rows(path):
        if row.get("objective_type") != "flag_captured" or row.get("success") is not True:
            continue
        source = row.get("source", "")
        if not source.startswith(("http://", "https://")):
            continue
        parsed_path = urlparse(source).path or "/"
        if parsed_path not in paths:
            paths.append(parsed_path)
    return paths


def remember_run(target: str, report: Dict[str, Any], path: Path = KNOWLEDGE_PATH) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = []
    for objective in report.get("objectives", []):
        row = {
            "remembered_at_utc": datetime.utcnow().isoformat(),
            "target": target,
            "objective_type": objective.get("objective_type"),
            "success": objective.get("success"),
            "source": objective.get("source"),
            "evidence": objective.get("evidence"),
            "reason": objective.get("reason"),
            "cve": objective.get("cve"),
        }
        rows.append(row)

    with open(path, "a", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")


def remember_preflight(target: str, ping_ok: bool, open_ports: List[int], path: Path = KNOWLEDGE_PATH) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    row = {
        "remembered_at_utc": datetime.utcnow().isoformat(),
        "target": target,
        "event_type": "preflight",
        "ping_ok": ping_ok,
        "open_ports": open_ports,
        "reachable": ping_ok or bool(open_ports),
    }
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(row, ensure_ascii=False) + "\n")
