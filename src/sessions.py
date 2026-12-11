"""Transactional local assessment history. The store has no transport authority."""
from contextlib import contextmanager
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sqlite3
from tempfile import NamedTemporaryFile
from uuid import uuid4

from .contracts import RunStatus
from .presentation import result_view

VERSION = 2
SESSION_ID = re.compile(r"[a-f0-9]{32}")
FINAL = tuple(value.value for value in RunStatus if value not in {RunStatus.PENDING, RunStatus.RUNNING})


def now():
    return datetime.now(UTC).isoformat()


class SessionError(ValueError):
    pass


class SessionStore:
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        os.close(fd)
        with self.connect() as db:
            if self._ready(db):
                return
            db.execute("BEGIN IMMEDIATE")
            if self._ready(db):
                return
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version == 0:
                db.execute("CREATE TABLE metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL)")
                db.execute("INSERT INTO metadata VALUES('salt', ?)", (uuid4().hex,))
                db.execute("""CREATE TABLE sessions(
                    id TEXT PRIMARY KEY, alias TEXT NOT NULL, asset_key TEXT NOT NULL,
                    started_at TEXT NOT NULL, updated_at TEXT NOT NULL, status TEXT NOT NULL,
                    parent TEXT REFERENCES sessions(id) ON DELETE SET NULL, snapshot TEXT, result TEXT
                )""")
                db.execute("CREATE INDEX sessions_status_date ON sessions(status, started_at)")
                db.execute("CREATE INDEX sessions_asset_date ON sessions(asset_key, started_at)")
                db.execute("PRAGMA user_version = 1")
                version = 1
            if version == 1:
                db.execute("""CREATE TABLE conversation(
                    id INTEGER PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
                    created_at TEXT NOT NULL, topic TEXT NOT NULL, answer TEXT NOT NULL
                )""")
                db.execute("CREATE INDEX conversation_session ON conversation(session_id, id)")
                db.execute("PRAGMA user_version = 2")
                version = 2
            if version != VERSION:
                raise SessionError("Unsupported session database version.")
            # Additive table: RC.2 can still read and write its session tables after rollback.
            db.execute("CREATE TABLE IF NOT EXISTS assets(asset_key TEXT PRIMARY KEY, alias TEXT NOT NULL, created_at TEXT NOT NULL)")
            # Historical runs remain readable without copying the entire history to this table.
            if version == 2:
                db.execute("CREATE INDEX IF NOT EXISTS sessions_date ON sessions(started_at DESC, id DESC)")
            db.execute("""CREATE TABLE IF NOT EXISTS follow_up_decisions(
                session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
                code TEXT NOT NULL, approved INTEGER NOT NULL, decided_at TEXT NOT NULL,
                PRIMARY KEY(session_id, code)
            )""")

    @staticmethod
    def _ready(db):
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if version not in {0, 1, VERSION}:
            raise SessionError("Unsupported session database version.")
        return version == VERSION and db.execute(
            "SELECT count(*) FROM sqlite_master WHERE "
            "(type='table' AND name IN ('assets','follow_up_decisions')) OR "
            "(type='index' AND name='sessions_date')"
        ).fetchone()[0] == 3

    @staticmethod
    def _require(db, identifier):
        if not isinstance(identifier, str) or not SESSION_ID.fullmatch(identifier):
            raise SessionError("Invalid session identifier.")
        if db.execute("SELECT 1 FROM sessions WHERE id=?", (identifier,)).fetchone() is None:
            raise SessionError("Session not found.")

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=5)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        try:
            with db:
                yield db
        finally:
            db.close()

    def create(self, request, parent: str | None = None) -> str:
        identifier = uuid4().hex
        with self.connect() as db:
            salt = db.execute("SELECT value FROM metadata WHERE key='salt'").fetchone()[0]
            # Do not keep target IPs or evidence paths in history.
            key = sha256(f"{salt}\0{request.asset_id}\0{request.target}".encode()).hexdigest()
            if parent:
                row = db.execute("SELECT asset_key,status FROM sessions WHERE id=?", (parent,)).fetchone()
                if not row or row["asset_key"] != key or row["status"] not in FINAL:
                    raise SessionError("A completed session for the same scoped asset is required.")
            stamp = now()
            db.execute("INSERT OR IGNORE INTO assets VALUES(?,?,?)", (key, request.asset_id, stamp))
            db.execute("INSERT INTO sessions VALUES(?,?,?,?,?,?,?,NULL,NULL)",
                       (identifier, request.asset_id, key, stamp, stamp, "pending", parent))
        return identifier

    def event(self, identifier, event):
        if event.run_id != identifier:
            raise SessionError("Session event does not match the assessment identifier.")
        state = json.dumps(event.assessment_state) if event.assessment_state is not None else None
        with self.connect() as db:
            db.execute("""UPDATE sessions SET status=COALESCE(?,status), updated_at=?, snapshot=COALESCE(?,snapshot)
                          WHERE id=? AND result IS NULL""", (event.status if event.status not in FINAL else None, now(), state, identifier))

    def finish(self, identifier, result):
        run = result.run
        if run.run_id != identifier:
            raise SessionError("Session result does not match the assessment identifier.")
        view = result_view(result)
        # Keep the report path out of history and Web responses.
        view["report_path"] = Path(view["report_path"]).name if view["report_path"] else None
        with self.connect() as db:
            db.execute("UPDATE sessions SET status=?, updated_at=?, result=? WHERE id=? AND result IS NULL",
                       (run.status, now(), json.dumps(view), identifier))

    def fail(self, identifier):
        with self.connect() as db:
            db.execute("UPDATE sessions SET status='failed', updated_at=? WHERE id=? AND result IS NULL",
                       (now(), identifier))

    def get(self, identifier):
        if not isinstance(identifier, str) or not SESSION_ID.fullmatch(identifier):
            raise SessionError("Invalid session identifier.")
        with self.connect() as db:
            row = db.execute("SELECT id,alias,started_at,updated_at,status,parent,snapshot,result FROM sessions WHERE id=?",
                             (identifier,)).fetchone()
        if row is None:
            raise SessionError("Session not found.")
        result = dict(row)
        for key in ("snapshot", "result"):
            result[key] = json.loads(result[key]) if result[key] else None
        return result

    def list(self, alias="", status=None):
        with self.connect() as db:
            rows = db.execute("""SELECT id,alias,started_at,updated_at,status,parent FROM sessions
                                 WHERE instr(lower(alias),lower(?))>0 AND (? IS NULL OR status=?)
                                 ORDER BY started_at DESC, id DESC LIMIT 200""", (alias[:64], status, status)).fetchall()
        return [dict(row) for row in rows]

    def report_labels(self):
        with self.connect() as db:
            rows = db.execute("SELECT id,alias,started_at FROM sessions")
            return {row["id"]: dict(row) for row in rows}

    def assets(self):
        with self.connect() as db:
            rows = db.execute("""SELECT alias, min(started_at) AS created_at, count(*) AS sessions
                                 FROM sessions GROUP BY asset_key ORDER BY created_at DESC LIMIT 200""")
            return [dict(row) for row in rows]

    def reviewed_evidence(self, target: str):
        """Find original documentary evidence under an exact historical address binding."""
        with self.connect() as db:
            salt = db.execute("SELECT value FROM metadata WHERE key='salt'").fetchone()[0]
            db.create_function("scoped_asset_key", 1, lambda alias:
                               sha256(f"{salt}\0{alias}\0{target}".encode()).hexdigest(), deterministic=True)
            rows = db.execute("""SELECT id, updated_at, result FROM sessions
                WHERE status IN ('succeeded','partial') AND result IS NOT NULL
                  AND json_extract(result, '$.origin') <> 'simulated'
                  AND json_type(result, '$.identification.reused_from') IS NULL
                  AND (json_type(result, '$.identification.inventory') = 'object'
                       OR json_type(result, '$.identification.capture') = 'object'
                       OR json_type(result, '$.identification.operational') = 'object'
                       OR json_type(result, '$.industrial') = 'object')
                  AND asset_key IN (SELECT asset_key FROM assets WHERE asset_key=scoped_asset_key(alias))
                ORDER BY updated_at DESC, id DESC LIMIT 20""")
            from .stored_evidence import reviewed_projection

            newest = identity = inventory = None
            for row in rows:
                evidence = reviewed_projection(json.loads(row["result"]), row["id"], row["updated_at"])
                if evidence is None:
                    continue
                newest = newest or evidence
                if evidence[1] and identity is None:
                    identity = evidence
                if inventory is None and evidence[0].get("inventory"):
                    inventory = evidence[0]
                if identity and inventory:
                    break
        selected = identity or newest
        if selected and inventory and not selected[0].get("inventory"):
            identification, industrial = selected
            return {**identification, "inventory": inventory["inventory"],
                    "inventory_reused_from": inventory["reused_from"]}, industrial
        return selected

    def decide(self, identifier, code, approved):
        record = self.get(identifier)
        items = (record["result"] or {}).get("recommendations", [])
        if type(approved) is not bool or not any(item["code"] == code for item in items):
            raise SessionError("Select an available recommendation from the completed session.")
        with self.connect() as db:
            db.execute("""INSERT INTO follow_up_decisions VALUES(?,?,?,?)
                          ON CONFLICT(session_id,code) DO UPDATE SET
                          approved=excluded.approved, decided_at=excluded.decided_at""",
                       (identifier, code, approved, now()))

    def decisions(self, identifier):
        with self.connect() as db:
            return dict(db.execute("SELECT code,approved FROM follow_up_decisions WHERE session_id=?", (identifier,)))

    def compare(self, first, second):
        a, b = self.get(first), self.get(second)
        def ports(session):
            return {f"{row['port']}/tcp {row['state']}" for row in (session["result"] or {}).get("observations", [])}
        left, right = ports(a), ports(b)
        return {"first": a["id"], "second": b["id"], "first_only": sorted(left - right),
                "second_only": sorted(right - left), "common": sorted(left & right)}

    def remember(self, identifier, answer):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._require(db, identifier)
            db.execute("INSERT INTO conversation(session_id,created_at,topic,answer) VALUES(?,?,?,?)",
                       (identifier, now(), answer.topic, json.dumps(asdict(answer))))
            db.execute("""DELETE FROM conversation WHERE session_id=? AND id NOT IN
                        (SELECT id FROM conversation WHERE session_id=? ORDER BY id DESC LIMIT 100)""",
                       (identifier, identifier))

    def conversation(self, identifier):
        with self.connect() as db:
            db.execute("BEGIN")
            self._require(db, identifier)
            return [json.loads(row[0]) for row in db.execute(
                "SELECT answer FROM conversation WHERE session_id=? ORDER BY id", (identifier,))]

    def prune(self, days):
        if not 1 <= days <= 36500:
            raise SessionError("Retention must be between 1 and 36500 days.")
        cutoff = (datetime.now(UTC) - timedelta(days=days)).isoformat()
        with self.connect() as db:
            return db.execute("""DELETE FROM sessions WHERE updated_at < ?
                               AND status IN ('succeeded','failed','partial','denied','unavailable','cancelled')""",
                              (cutoff,)).rowcount

    def backup(self, destination: Path):
        _copy_database(self.path, destination)


def _copy_database(source: Path, destination: Path):
    # Publish only a complete, validated backup, without replacing existing files.
    with NamedTemporaryFile(dir=destination.parent, delete=False) as handle:
        temporary = Path(handle.name)
    try:
        read = sqlite3.connect(source.absolute().as_uri() + "?mode=ro", uri=True)
        write = sqlite3.connect(temporary)
        try:
            read.execute("PRAGMA trusted_schema=OFF")
            version = read.execute("PRAGMA user_version").fetchone()[0]
            if version not in {1, VERSION} or read.execute("PRAGMA quick_check(1)").fetchone()[0] != "ok":
                raise SessionError("Invalid session backup.")
            read.backup(write)
        finally:
            read.close()
            write.close()
        os.link(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)


def restore(source: Path, destination: Path):
    destination.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    _copy_database(source, destination)


def preview_saved_evidence(path):
    if not path.is_file():
        return None

    def available(target):
        try:
            return SessionStore(path).reviewed_evidence(target)
        except (OSError, sqlite3.Error, ValueError):
            return None

    return available


def execute_session(engine, request, store, *, identifier=None, parent=None, emit=lambda event: None, **kwargs):
    if store is None:
        return engine(request, emit=emit, **kwargs)
    created_here = identifier is None
    identifier = identifier or store.create(request, parent)
    if parent and created_here:
        # create() verifies the exact target and asset binding before any parent evidence is read.
        record = store.get(parent)
        prior = record["result"] or {}
        kwargs["prior_evidence"] = {
            "session": parent,
            "recorded_at": record["updated_at"],
            "tcp": [{"port": row["port"], "state": row["state"]} for row in prior.get("observations", ())
                    if row.get("origin") == "live"],
            "historical_protocols": (session_state(record).get("coverage") or {}).get("historical_protocols", ()),
        }
    def progress(event):
        store.event(identifier, event)
        emit(event)
    try:
        if request.reuse_reviewed_evidence:
            kwargs["reviewed_evidence"] = store.reviewed_evidence
        if request.managed_inventory or request.public_advisories or request.correlate_local:
            kwargs["evidence_workspace"] = store.path.parent
        result = engine(request, emit=progress, run_id=identifier, **kwargs)
        store.finish(identifier, result)
        return result
    except BaseException:
        store.fail(identifier)
        raise


def session_state(record):
    from .adaptive_state import snapshot

    return (record["result"] or {}).get("assessment_state") or record["snapshot"] or snapshot()
