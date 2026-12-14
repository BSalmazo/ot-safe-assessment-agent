"""List and summarize locally generated report files."""
import json
from pathlib import Path


def report_paths(directory: Path) -> list[Path]:
    return sorted(
        (path for pattern in ("target_assessment_*.json", "ot_assessment_*.json")
         for path in directory.glob(pattern) if path.is_file() and not path.is_symlink()),
        key=lambda path: path.stat().st_mtime, reverse=True,
    )


def read_report(path: Path) -> dict:
    with path.open("rb") as stream:
        raw = stream.read(1_048_577)
    if len(raw) > 1_048_576:
        raise ValueError("report exceeds preview limit")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("invalid report")
    return data
