from __future__ import annotations

import json
import re
from hashlib import sha256
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from .persistence import atomic_write_json


def safe_target_name(target: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", target)


def state_path_for(target: str) -> Path:
    return Path("data/targets") / sha256(target.encode()).hexdigest() / "state.json"


def default_state(target: str) -> Dict[str, Any]:
    return {
        "target": target,
        "created_at_utc": datetime.now(UTC).isoformat(),
        "updated_at_utc": datetime.now(UTC).isoformat(),
        "connectivity": {},
        "ports": [],
        "services": {},
        "http": {},
        "credentials": [],
        "objectives": [],
        "tactics": [],
        "reports": [],
    }


def load_state(target: str) -> Dict[str, Any]:
    path = state_path_for(target)
    if not path.exists():
        return default_state(target)
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def save_state(state: Dict[str, Any]) -> str:
    state["updated_at_utc"] = datetime.now(UTC).isoformat()
    path = state_path_for(state["target"])
    atomic_write_json(path, state)
    return str(path)


def add_tactic_event(
    state: Dict[str, Any],
    name: str,
    phase: str,
    status: str,
    detail: Optional[Dict[str, Any]] = None,
) -> None:
    state.setdefault("tactics", []).append(
        {
            "at_utc": datetime.now(UTC).isoformat(),
            "name": name,
            "phase": phase,
            "status": status,
            "detail": detail or {},
        }
    )


def merge_ports(state: Dict[str, Any], ports: List[int]) -> None:
    merged = sorted(set(state.get("ports", [])) | set(ports))
    state["ports"] = merged


def merge_services(state: Dict[str, Any], services: Dict[str, Dict[str, Any]]) -> None:
    current = state.setdefault("services", {})
    for port, service in services.items():
        existing = current.get(str(port), {})
        existing.update({k: v for k, v in service.items() if v not in (None, "", [])})
        current[str(port)] = existing


def merge_objectives(state: Dict[str, Any], objectives: List[Dict[str, Any]]) -> None:
    existing = state.setdefault("objectives", [])
    seen = {(item.get("objective_type"), item.get("source"), item.get("evidence")) for item in existing}
    for objective in objectives:
        key = (objective.get("objective_type"), objective.get("source"), objective.get("evidence"))
        if key not in seen:
            existing.append(objective)
            seen.add(key)


def merge_credentials(state: Dict[str, Any], objectives: List[Dict[str, Any]]) -> None:
    credentials = state.setdefault("credentials", [])
    seen = {item.get("value") for item in credentials}
    for objective in objectives:
        if objective.get("objective_type") != "credential_found" or not objective.get("evidence"):
            continue
        if objective["evidence"] not in seen:
            credentials.append(
                {
                    "value": objective["evidence"],
                    "source": objective.get("source"),
                    "observed_at_utc": objective.get("observed_at_utc"),
                }
            )
            seen.add(objective["evidence"])
