"""Measure local CLI and SQLite paths against a reproducible synthetic history."""
import json
from pathlib import Path
import resource
from statistics import median
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

from src.sessions import SessionStore


def median_ms(samples, action):
    elapsed = []
    for _ in range(samples):
        started = perf_counter()
        action()
        elapsed.append((perf_counter() - started) * 1000)
    return round(median(elapsed), 2)


def main():
    with TemporaryDirectory() as directory:
        path = Path(directory) / "sessions.sqlite3"
        store = SessionStore(path)
        payload = json.dumps({"information": "x" * 150_000})
        with store.connect() as db:
            db.executemany("INSERT INTO sessions VALUES(?,?,?,?,?,?,?,?,?)", (
                (f"{index:032x}", "synthetic-asset", f"key-{index}", "2026-01-01", "2026-01-01",
                 "succeeded", None, None, payload if index == 0 else None)
                for index in range(10_000)
            ))
        SessionStore(path)
        print(json.dumps({
            "rows": 10_000,
            "history_open_and_list_median_ms": median_ms(18, lambda: SessionStore(path).list()),
            "conversation_read_large_report_median_ms": median_ms(30, lambda: store.conversation(f"{0:032x}")),
            "cli_help_median_ms": median_ms(7, lambda: subprocess.run(
                [sys.executable, "-c", "from src.operator_cli import main; main(['--help'])"],
                stdout=subprocess.DEVNULL, check=True,
            )),
            "process_peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        }))


if __name__ == "__main__":
    main()
