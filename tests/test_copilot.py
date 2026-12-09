from src.adaptive_state import Question, snapshot
from src.copilot import Copilot, OpenAICopilot

import pytest


def test_copilot_egress_projects_no_raw_evidence_or_identifiers():
    contexts = []
    class Fake:
        def answer(self, context):
            contexts.append(context)
            return {"explanation": "Hypothesis only", "evidence_ids": [1]}
    state = snapshot()
    state["facts"][0]["value"] = "SYNTHETIC_SECRET 127.0.0.1"
    result = Copilot(Fake()).ask(state, Question.IDENTITY, (Question.PROTOCOL,))
    assert result.status == "provider_suggestion"
    assert result.evidence_ids == (1,)
    assert "SYNTHETIC_SECRET" not in repr(contexts)
    assert contexts[0]["previous_topics"] == ["protocol"]


def test_copilot_fallback_usage_limit_and_no_implicit_egress():
    class Fake:
        def answer(self, context):
            return {"explanation": "Unfounded", "evidence_ids": [1000]}
    copilot = Copilot(Fake())
    for _ in range(5):
        assert copilot.ask(snapshot(), Question.NEXT_STEPS).status == "provider_fallback"
    assert copilot.ask(snapshot(), Question.NEXT_STEPS).status == "usage_limited"
    assert Copilot().ask(snapshot(), Question.IDENTITY).status == "offline"
    with pytest.raises(ValueError):
        OpenAICopilot(approved=False)
