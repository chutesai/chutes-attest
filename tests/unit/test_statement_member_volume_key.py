"""The runtime statement's ``member_volume_key``: the key facts of the owner-held volume a placement
opened (``storage_uuid``, ``key_check``, ``initialized_this_boot``, ``key_source``), absent and never
null without one, so a statement without it keeps its canonical bytes."""

from __future__ import annotations

import json

import pytest

from chutes_attest.statement import RuntimeStatementV1, canonical
from tests.unit.test_runtime_events import placement, ready, statement_document

FACTS = {
    "storage_uuid": "9a3e1f6c-2b4d-4e8a-9c1f-0d2e3f4a5b6c",
    "key_check": "ab" * 32,
    "initialized_this_boot": True,
    "key_source": "posted",
}


@pytest.mark.parametrize("source", ["prompt", "posted"])
def test_a_statement_with_volume_key_facts_keeps_its_canonical_bytes(source):
    document, _ = statement_document([ready(), placement()])
    document["member_volume_key"] = dict(FACTS, key_source=source, initialized_this_boot=False)
    model = RuntimeStatementV1.model_validate(document)
    assert canonical(model) == canonical(document)


def test_a_statement_without_volume_key_facts_keeps_its_canonical_bytes():
    document, _ = statement_document()
    model = RuntimeStatementV1.model_validate(document)
    assert "member_volume_key" not in json.loads(canonical(model))
    assert canonical(model) == canonical(document)


@pytest.mark.parametrize(
    "facts",
    [
        None,
        {},
        dict(FACTS, key_source="validator"),
        dict(FACTS, key_check="AB" * 32),
        dict(FACTS, key_check="ab" * 31),
        dict(FACTS, initialized_this_boot="yes"),
        dict(FACTS, storage_uuid="not-a-uuid"),
        dict(FACTS, extra=1),
        {name: value for name, value in FACTS.items() if name != "key_source"},
    ],
)
def test_malformed_volume_key_facts_are_refused(facts):
    document, _ = statement_document()
    document["member_volume_key"] = facts
    with pytest.raises(ValueError):
        RuntimeStatementV1.model_validate(document)
