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


def test_industrial_report_numbers_resolve_copilot_citations_and_do_not_egress():
    from src.industrial import Evidence, Source, fields, summarize
    from src.report_view import evidence_sections

    state = snapshot()
    record = Evidence(fields({"manufacturer": "Synth Manufacturing", "protocol_family": "https",
                              "encryption": "encrypted"}), Source.SIMULATED, "loopback reference",
                      "2026-04-04T00:00:00Z")
    state["industrial"] = {"fields": summarize((record, record))}
    answer = Copilot().ask(state, Question.PROTOCOL)
    sections = evidence_sections({"assessment_state": state})
    assert "Recorded protocol: https" in answer.explanation
    assert "encrypted" in answer.explanation
    assert len(answer.evidence_ids) == 2
    for evidence_id in answer.evidence_ids:
        assert any(section.title.startswith(f"Evidence {evidence_id} · ") for section in sections)
    assert sum(section.title.endswith("encryption") for section in sections) == 1

    class Provider:
        def answer(self, context):
            assert "loopback reference" not in repr(context)
            assert "Synth Manufacturing" not in repr(context)
            assert "encrypted" not in repr(context)
            return {"explanation": "No shared observation", "evidence_ids": [answer.evidence_ids[0]]}

    assert Copilot(Provider()).ask(state, Question.PROTOCOL).status == "provider_fallback"
