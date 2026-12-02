"""Size and nesting limits for what the engine is asked to inspect.

The transports bound each message (stdio lines and HTTP bodies are capped at
1 MiB), but the engine is also called directly (the SDK, the benchmark
adapter, embedding applications). These limits are enforced in the engine so
every entry point gets them: an event that exceeds one is not inspected, and
is denied under ``fail_mode: closed`` (the default).
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class LimitsConfig(BaseModel):
    """Bounds on one tool call's arguments or one tool result."""

    model_config = ConfigDict(extra="forbid")

    max_chars: int = Field(
        default=1_048_576, gt=0, description="Characters across all strings, keys included."
    )
    max_depth: int = Field(default=64, gt=0, description="Nesting of objects and lists.")
    max_nodes: int = Field(default=100_000, gt=0, description="Values, objects and lists.")


def exceeds(value: Any, limits: LimitsConfig) -> str | None:
    """Return why ``value`` is over a limit, or None. Stops at the first excess."""
    chars = 0
    nodes = 0
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        nodes += 1
        if nodes > limits.max_nodes:
            return f"more than {limits.max_nodes} values"
        if isinstance(item, str):
            chars += len(item)
        elif isinstance(item, Mapping):
            if depth > limits.max_depth:
                return f"nested deeper than {limits.max_depth} levels"
            for key, child in item.items():
                chars += len(key) if isinstance(key, str) else 0
                stack.append((child, depth + 1))
        elif isinstance(item, (list, tuple)):
            if depth > limits.max_depth:
                return f"nested deeper than {limits.max_depth} levels"
            stack.extend((child, depth + 1) for child in item)
        if chars > limits.max_chars:
            return f"larger than {limits.max_chars} characters"
    return None


__all__ = ["LimitsConfig", "exceeds"]
