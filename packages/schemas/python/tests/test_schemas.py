import pytest
from jsonschema import Draft202012Validator
from pydantic import ValidationError

from suite_schemas import Topic, json_schema, new_event, parse_event, parse_object, uuid7

BASE = {
    "id": "0193b7e0-0000-7000-8000-000000000001", "version": 3,
    "created_at": "2026-12-14T03:00:00Z", "updated_at": "2026-12-14T03:00:00Z",
    "owner_app": "knowledge-map", "owner_sub": "u_1", "origin": {"kind": "user"}, "sensitivity": "s2",
}


def test_topic_round_trip_keeps_unknown_fields():
    t = parse_object({**BASE, "type": "topic", "title": "Soil", "knowledge_base_id": BASE["id"], "later_field": 1})
    assert isinstance(t, Topic)
    assert t.model_dump(mode="json")["later_field"] == 1


def test_missing_version_rejected():
    bad = {k: v for k, v in BASE.items() if k != "version"}
    with pytest.raises(ValidationError):
        parse_object({**bad, "type": "topic", "title": "Soil", "knowledge_base_id": BASE["id"]})


def test_new_event_is_valid_against_json_schema():
    ev = new_event(source="knowledge-map", type="topic.updated",
                   subject={"type": "topic", "id": BASE["id"], "version": 3}, sensitivity="s2", actor_sub="u_1")
    doc = ev.model_dump(mode="json")
    assert parse_event(doc).id == ev.id
    assert doc["spec"] == "suite.event/1"


def test_uuid7_is_version_7_and_ordered():
    a, b = uuid7(), uuid7()
    assert a.version == 7 and a.variant == "specified in RFC 4122"
    assert str(a)[:8] <= str(b)[:8]


def test_bad_event_type_rejected():
    with pytest.raises(ValidationError):
        parse_event({"spec": "suite.event/1", "id": BASE["id"], "type": "TopicUpdated", "time": BASE["created_at"],
                     "source": "knowledge-map", "subject": {"type": "topic", "id": BASE["id"], "version": 1},
                     "actor_sub": None, "sensitivity": "s2", "data": {}})


def test_json_schema_files_ship():
    assert json_schema("event.v1")["title"] == "EventEnvelope"
    Draft202012Validator.check_schema(json_schema("objects/topic.v1"))


def test_a_stored_response_names_its_record_and_never_its_content():
    """openWeightGym's stored Responses (2026-12-22): the suite id beside the id its API takes."""
    from suite_schemas import Response

    record = {**BASE, "owner_app": "openweightgym", "type": "response", "owg_id": "resp_" + "a" * 32,
              "model": "qwen4-35b-a3b-q4", "status": "completed", "url": "/v1/responses/resp_" + "a" * 32,
              "usage": {"input_tokens": 12, "output_tokens": 40, "total_tokens": 52}}
    parsed = parse_object(record)
    assert isinstance(parsed, Response) and parsed.owg_id == record["owg_id"]
    schema = json_schema("objects/response.v1")  # the file ships with the package
    Draft202012Validator.check_schema(schema)
    assert schema["properties"]["type"]["const"] == "response"
    for wrong in ({"owg_id": "image_" + "a" * 32}, {"status": "done"}):
        with pytest.raises(ValidationError):
            parse_object({**record, **wrong})
