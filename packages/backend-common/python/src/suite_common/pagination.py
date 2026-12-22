"""API-004: cursor pagination."""

from __future__ import annotations

import base64
import json
from typing import Annotated, Any

from fastapi import Query
from pydantic import BaseModel

from .errors import SuiteError

DEFAULT_LIMIT, MAX_LIMIT = 50, 200


class Page[T](BaseModel):
    items: list[T]
    next_cursor: str | None = None
    total: int | None = None


class PageParams(BaseModel):
    limit: int = DEFAULT_LIMIT
    cursor: dict[str, Any] | None = None
    sort: str | None = None


def encode_cursor(value: dict[str, Any]) -> str:
    return base64.urlsafe_b64encode(json.dumps(value, separators=(",", ":"), default=str).encode()).decode().rstrip("=")


def decode_cursor(cursor: str) -> dict[str, Any]:
    try:
        return json.loads(base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)))
    except Exception as exc:
        raise SuiteError("bad_request", "That page link is not valid. Start again from the first page.") from exc


def page_params(
    limit: Annotated[int, Query(ge=1, le=MAX_LIMIT)] = DEFAULT_LIMIT,
    cursor: Annotated[str | None, Query()] = None,
    sort: Annotated[str | None, Query(pattern=r"^-?[a-z_]+$")] = None,
) -> PageParams:
    """FastAPI dependency: `params: Annotated[PageParams, Depends(page_params)]`."""
    return PageParams(limit=limit, cursor=decode_cursor(cursor) if cursor else None, sort=sort)
