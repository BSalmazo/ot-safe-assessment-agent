"""Record actual assessment activities without granting any operational authority."""
from time import monotonic

from .contracts import RunEvent, RunStatus


class ActivityLog:
    def __init__(self, run_id, emit):
        self.run_id = run_id
        self.emit = emit
        self.started_at = monotonic()
        self.started = {}
        self.rows = {}

    def record(self, key, tool, description, status, result="", observations=0):
        now = monotonic()
        if status == "running":
            self.started[key] = now
        start = self.started.get(key)
        row = {
            "id": key, "tool": tool, "description": description, "status": status, "result": result,
            "elapsed_ms": None if start is None or status == "running" else round((now - start) * 1000),
            "observations": None if status == "running" else observations,
        }
        self.rows[key] = row
        self.emit(RunEvent(self.run_id, RunStatus.RUNNING, stage="activity", operation=row))

    def close_open(self, reason):
        for row in tuple(self.rows.values()):
            if row["status"] == "running":
                self.record(row["id"], row["tool"], row["description"], "failed", reason)

    def state(self):
        return {"operations": list(self.rows.values()), "elapsed_ms": round((monotonic() - self.started_at) * 1000)}
