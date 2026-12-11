from dataclasses import replace
from pathlib import Path
import sqlite3

import pytest

from src.adaptive_state import Question
from src.copilot import Copilot
from src.sessions import SessionError, SessionStore, execute_session, restore, session_state
from src.target_assessment import assess_target
from src.target_models import TargetRequest
from src.contracts import Profile

ROOT = Path(__file__).resolve().parents[1]


def request():
    return TargetRequest("192.0.2.10", "sample-s7-1200", ROOT / "config/policy_target_fixture.yaml",
                         (102,), Profile.OT_ASSESSMENT, fixture=ROOT / "data/target_fixtures/s7-1200.json")


def test_sessions_round_trip_backup_resume_and_comparison(tmp_path):
    store = SessionStore(tmp_path / "sessions.sqlite3")
    result = execute_session(assess_target, request(), store, output_dir=tmp_path)
    saved = store.get(result.run.run_id)
    assert saved["status"] == "succeeded"
    assert saved["result"]["origin"] == "simulated"
    assert "192.0.2.10" not in repr(saved)
    store.remember(saved["id"], Copilot().ask(session_state(saved), Question.IDENTITY))
    assert store.conversation(saved["id"])[0]["topic"] == "identity"
    new = execute_session(assess_target, request(), store, parent=saved["id"], output_dir=tmp_path)
    assert store.get(new.run.run_id)["parent"] == saved["id"]
    assert store.compare(saved["id"], new.run.run_id)["common"] == ["102/tcp open"]
    with pytest.raises(SessionError):
        store.create(replace(request(), target="192.0.2.11"), parent=saved["id"])
    archive = tmp_path / "backup.sqlite3"
    store.backup(archive)
    out = tmp_path / "restore" / "sessions.sqlite3"
    restore(archive, out)
    assert SessionStore(out).get(saved["id"]) == saved
    with pytest.raises(FileExistsError):
        restore(archive, out)


def test_v1_migration_and_retention(tmp_path):
    path = tmp_path / "sessions.sqlite3"
    store = SessionStore(path)
    identifier = store.create(request())
    with sqlite3.connect(path) as db:
        db.execute("DROP TABLE conversation")
        db.execute("DROP TABLE assets")
        db.execute("PRAGMA user_version=1")
        db.execute("UPDATE sessions SET status='failed',updated_at='2000-01-01' WHERE id=?", (identifier,))
    migrated = SessionStore(path)
    assert migrated.conversation(identifier) == []
    assert migrated.prune(1) == 1


def test_cancelled_session_is_persisted(tmp_path):
    store = SessionStore(tmp_path / "sessions.sqlite3")
    result = execute_session(assess_target, request(), store, cancelled=lambda: True, output_dir=tmp_path)
    assert store.get(result.run.run_id)["status"] == "cancelled"
