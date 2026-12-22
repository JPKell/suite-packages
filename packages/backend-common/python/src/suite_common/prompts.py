"""AI-002: prompts live in prompts/<name>.md with front matter {id, version, description}."""

from __future__ import annotations

import re
import string
from dataclasses import dataclass
from functools import cache
from pathlib import Path

_FRONT = re.compile(r"^---\n(.*?)\n---\n(.*)$", re.DOTALL)
PROMPTS_DIR = Path("prompts")


@dataclass(frozen=True)
class Prompt:
    id: str
    version: str
    description: str
    template: str

    @property
    def variables(self) -> set[str]:
        return {f for _, f, _, _ in string.Formatter().parse(self.template) if f}

    def render(self, **values: str) -> str:
        missing = self.variables - values.keys()
        extra = values.keys() - self.variables
        if missing or extra:
            raise ValueError(f"prompt {self.id}: missing {sorted(missing)}, unexpected {sorted(extra)}")
        return self.template.format(**values)

    @property
    def record(self) -> dict[str, str]:
        """What to store with every output (AI-004)."""
        return {"prompt_id": self.id, "prompt_version": self.version}


@cache
def load(name: str, directory: Path | None = None) -> Prompt:
    text = ((directory or PROMPTS_DIR) / f"{name}.md").read_text()
    m = _FRONT.match(text)
    if not m:
        raise ValueError(f"prompts/{name}.md needs front matter with id, version, description")
    meta = dict(line.split(":", 1) for line in m.group(1).splitlines() if ":" in line)
    meta = {k.strip(): v.strip().strip("\"'") for k, v in meta.items()}
    for key in ("id", "version", "description"):
        if not meta.get(key):
            raise ValueError(f"prompts/{name}.md front matter is missing {key}")
    return Prompt(meta["id"], meta["version"], meta["description"], m.group(2).strip())
