"""Suite shared object and event schemas (generated Pydantic models + JSON Schema validation)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from importlib.resources import files
from typing import Any, Literal

from pydantic import BaseModel

from .ids import uuid7
from .models.common_v1 import ObjectRef, SharedObject
from .models.event_v1 import EventEnvelope
from .models.objects.asset_v1 import Asset
from .models.objects.episode_v1 import Episode
from .models.objects.note_v1 import Note
from .models.objects.response_v1 import Response
from .models.objects.source_v1 import Source
from .models.objects.task_v1 import Task
from .models.objects.topic_v1 import Topic
from .models.objects.transcript_v1 import Transcript

__version__ = "0.1.2"
SPEC = "suite.event/1"

OBJECTS: dict[str, type[BaseModel]] = {
    "topic": Topic, "source": Source, "note": Note, "asset": Asset,
    "episode": Episode, "transcript": Transcript, "task": Task, "response": Response,
}

Sensitivity = Literal["s0", "s1", "s2", "s3"]


def json_schema(name: str) -> dict[str, Any]:
    """Raw JSON Schema, e.g. json_schema("event.v1") or json_schema("objects/topic.v1")."""
    return json.loads(files(__package__).joinpath("json", f"{name}.json").read_text())


def parse_object(value: dict[str, Any]) -> BaseModel:
    """Validate a shared object by its `type` field. Unknown fields are kept (forward compatible)."""
    model = OBJECTS.get(value.get("type", ""))
    if model is None:
        raise ValueError(f"unknown object type: {value.get('type')!r}")
    return model.model_validate(value)


def parse_event(value: dict[str, Any]) -> EventEnvelope:
    return EventEnvelope.model_validate(value)


def new_event(
    *, source: str, type: str, subject: ObjectRef | dict[str, Any], sensitivity: Sensitivity,
    actor_sub: str | None, data: dict[str, Any] | None = None,
) -> EventEnvelope:
    """Build a valid envelope with a UUIDv7 id and the current UTC time."""
    return EventEnvelope.model_validate({
        "spec": SPEC, "id": str(uuid7()), "type": type, "time": datetime.now(UTC).isoformat(),
        "source": source, "subject": subject if isinstance(subject, dict) else subject.model_dump(mode="json"),
        "actor_sub": actor_sub, "sensitivity": sensitivity, "data": data or {},
    })


__all__ = [
    "OBJECTS", "SPEC", "Asset", "Episode", "EventEnvelope", "Note", "ObjectRef", "Response", "SharedObject",
    "Source", "Task", "Topic", "Transcript", "json_schema", "new_event", "parse_event", "parse_object", "uuid7",
]
