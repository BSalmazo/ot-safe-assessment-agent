"""Structured, evidence-grounded answers with optional OpenAI egress."""
from dataclasses import dataclass
import json
import os
import re
from typing import Protocol
from urllib.request import Request, build_opener

from .adaptive_state import IDENTITY_FIELDS, UNKNOWN_FIELDS, Knowledge, Question, explain
from .research_connectors import _NoRedirect
from .evidence_index import industrial_observations, inventory_observations

FIELDS = frozenset((*IDENTITY_FIELDS, *UNKNOWN_FIELDS, "tcp_observation", "protocol_hint", "advisory_candidate"))
TOPICS = {
    Question.IDENTITY: frozenset(IDENTITY_FIELDS),
    Question.PROTOCOL: frozenset({"tcp_observation", "protocol_hint", "protocol_identity", "service_identity"}),
    Question.ADVISORIES: frozenset({"advisory_candidate", "firmware_version", "hardware_revision"}),
    Question.NEXT_STEPS: FIELDS,
}


_INDUSTRIAL_TOPICS = {
    Question.IDENTITY: {"manufacturer", "product_family", "device_category", "hardware_model", "cpu_model",
                        "order_number", "product_code", "hardware_revision", "device_revision", "firmware", "software_version"},
    Question.PROTOCOL: {"protocol_family", "protocol_variant", "encryption", "tls_version", "cipher",
                        "certificate_sha256", "security_configuration", "communication_interfaces"},
    Question.ADVISORIES: {"manufacturer", "product_family", "firmware", "hardware_revision",
                          "hardware_model", "cpu_model", "order_number", "product_code"},
    Question.NEXT_STEPS: {"protocol_family", "firmware", "security_configuration", "encryption"},
}


class CopilotProvider(Protocol):
    def answer(self, context: dict) -> dict: ...


@dataclass(frozen=True)
class Answer:
    topic: Question
    explanation: str
    evidence_ids: tuple[int, ...]
    status: str
    follow_up: tuple[str, ...] = ()


def _projection(state: dict, topic: Question) -> dict:
    facts = []
    for index, row in enumerate(state.get("facts", [])[:128], 1):
        field, confidence = row.get("field"), row.get("confidence")
        if field in TOPICS[topic] and confidence in Knowledge._value2member_map_:
            facts.append({"id": index, "kind": field, "confidence": confidence})
    return {"topic": topic.value, "facts": facts[:32]}


def _safe_text(value: str) -> str:
    return " ".join(re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", value).split())[:1200]


class Copilot:
    def __init__(self, provider: CopilotProvider | None = None):
        self.provider = provider
        self.turns = 0

    def ask(self, state: dict, topic: Question, previous: tuple[Question, ...] = ()) -> Answer:
        context = _projection(state, topic)
        context["previous_topics"] = [item.value for item in previous[-5:]]
        fallback = explain(state, topic)
        if topic is Question.NEXT_STEPS:
            tools = {"Nmap", "TCP socket", "tcpdump", "TShark", "CVE Services"}
            operations = [row for row in state.get("operations", ()) if row.get("tool") in tools
                          and row.get("status") in {"completed", "unavailable", "failed"}]
            if operations:
                fallback = " ".join(
                    f"{row['tool']} {row['status']}. {row['result'].rstrip('.')}. " for row in operations[-5:]
                ) + fallback
            if state.get("stop_reason") == "no_scoped_observations":
                fallback = "Coverage is unavailable. " + fallback
        relevant = _INDUSTRIAL_TOPICS[topic]
        industrial_ids = [index for index, field, _ in industrial_observations(state) if field in relevant]
        legacy_ids = [row["id"] for row in context["facts"] if row["confidence"] != "unknown"]
        imported_ids = []
        if topic in {Question.PROTOCOL, Question.NEXT_STEPS}:
            imported = sorted(inventory_observations(state), key=lambda item: (
                {"decoder_label": 0, "service_probe_claim": 1}.get(item[1]["basis"], 2), item[0]
            ))
            imported_ids = [index for index, _ in imported[:6]]
        ids = tuple((imported_ids + industrial_ids + legacy_ids)[:8])
        unavailable = set(state.get("completed_checks", ())) | {
            decision["capability"] for decision in state.get("operator_decisions", ())
            if decision["decision"] == "rejected"
        }
        next_steps = tuple(
            check["capability"] for check in state.get("applicable_checks", [])
            if check.get("capability") in {"firmware_advisories", "configuration_review"}
            and check["capability"] not in unavailable
        )
        result = Answer(topic, fallback, ids, "offline", next_steps)
        if self.provider is None:
            return result
        if self.turns >= 5:
            return Answer(topic, fallback, ids, "usage_limited", next_steps)

        self.turns += 1
        try:
            response = self.provider.answer(context)
            refs = response["evidence_ids"]
            if not isinstance(refs, list) or len(refs) > 16 or any(
                type(item) is not int or item not in {row["id"] for row in context["facts"]}
                for item in refs
            ):
                raise ValueError("invalid citation")
            if not isinstance(response["explanation"], str) or not _safe_text(response["explanation"]):
                raise ValueError("invalid explanation")
            return Answer(topic, _safe_text(response["explanation"]), tuple(dict.fromkeys(refs)),
                          "provider_suggestion", next_steps)
        except Exception:
            return Answer(topic, fallback, ids, "provider_fallback", next_steps)


class OpenAICopilot:
    """Optional REST provider with explicit construction-time egress approval."""

    def __init__(self, *, approved: bool, model: str = "gpt-4o-mini"):
        if approved is not True:
            raise ValueError("OpenAI egress must be explicitly approved.")
        if not re.fullmatch(r"[a-zA-Z0-9._:-]{1,64}", model):
            raise ValueError("Invalid model.")
        self.model = model

    def answer(self, context: dict) -> dict:
        if set(context) != {"topic", "facts", "previous_topics"}:
            raise ValueError("invalid context")
        topics = {item.value for item in Question}
        if (
            context["topic"] not in topics or len(context["previous_topics"]) > 5
            or any(item not in topics for item in context["previous_topics"])
            or len(context["facts"]) > 32
            or any(set(row) != {"id", "kind", "confidence"} or type(row["id"]) is not int
                   or not 1 <= row["id"] <= 128 or row["kind"] not in FIELDS
                   or row["confidence"] not in Knowledge._value2member_map_ for row in context["facts"])
        ):
            raise ValueError("invalid context")
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": "Explain only the supplied types and confidence levels. "
                 "Never infer a device or vulnerability. Return JSON with explanation and evidence_ids. "
                 "Do not give commands or perform actions."},
                {"role": "user", "content": json.dumps(context)},
            ],
            "response_format": {"type": "json_object"},
            "max_completion_tokens": 400,
        }
        request = Request(
            "https://api.openai.com/v1/chat/completions", method="POST",
            data=json.dumps(payload).encode(),
            headers={"Authorization": "Bearer " + os.environ["OPENAI_API_KEY"], "Content-Type": "application/json"},
        )
        with build_opener(_NoRedirect()).open(request, timeout=12) as response:
            raw = response.read(65_537)
        if len(raw) > 65_536:
            raise ValueError("provider response exceeds bounds")
        return json.loads(json.loads(raw)["choices"][0]["message"]["content"])
