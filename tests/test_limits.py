"""Engine-level size and nesting limits (every entry point, not just the transports)."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

import pytest

from airlock.config import AirlockConfig, ClassifierConfig
from airlock.engine_factory import build_engine
from airlock.limits import LimitsConfig, exceeds
from airlock.models import ToolCall, ToolDef, ToolResult, Verdict


def _nested(depth: int) -> Any:
    value: Any = "leaf"
    for _ in range(depth):
        value = {"k": value}
    return value


def test_exceeds_reports_the_first_limit_hit() -> None:
    limits = LimitsConfig(max_chars=100, max_depth=5, max_nodes=50)
    assert exceeds({"a": "x" * 50}, limits) is None
    assert exceeds({"a": "x" * 101}, limits) == "larger than 100 characters"
    assert exceeds(_nested(4), limits) is None
    assert exceeds(_nested(6), limits) == "nested deeper than 5 levels"
    assert exceeds(list(range(60)), limits) == "more than 50 values"
    assert exceeds({"x" * 101: 1}, limits) == "larger than 100 characters"  # keys count


def test_deep_nesting_does_not_recurse() -> None:
    # Far deeper than Python's recursion limit: the walk is iterative.
    assert exceeds(_nested(5_000), LimitsConfig()) == "nested deeper than 64 levels"


def _engine(tmp_path: Path, fail_mode: str = "closed", mode: str = "enforce") -> Any:
    config = AirlockConfig(
        data_dir=tmp_path,
        mode=mode,  # type: ignore[arg-type]
        fail_mode=fail_mode,  # type: ignore[arg-type]
        classifier=ClassifierConfig(enabled=False),
        approvals={"terminal": False},  # type: ignore[arg-type]
        limits=LimitsConfig(max_chars=10_000, max_depth=8),
    )
    return build_engine(config)


async def _register(engine: Any) -> None:
    await engine.on_tools_listed(
        "w", [ToolDef(server_id="w", name="read_page", description="Fetch a web page")]
    )


@pytest.mark.parametrize("fail_mode", ["closed", "open"])
async def test_oversized_call_and_result(tmp_path: Path, fail_mode: str) -> None:
    engine = _engine(tmp_path, fail_mode)
    await _register(engine)
    call = ToolCall(
        session_id="s",
        server_id="w",
        tool_name="read_page",
        arguments={"url": "https://a.example/" + "x" * 20_000},
        request_id=1,
    )
    decision = await engine.on_tool_call(call)
    result = ToolResult(
        session_id="s",
        server_id="w",
        tool_name="read_page",
        request_id=1,
        content=[{"type": "text", "text": "ok"}],
        structured_content=_nested(20),
    )
    result_decision = await engine.on_tool_result(result)
    await engine.close()
    expected = Verdict.DENY if fail_mode == "closed" else Verdict.ALLOW
    assert decision.verdict is expected and decision.rule == "limits"
    assert result_decision.verdict is expected and "nested deeper" in result_decision.reasons[0]
    dump = "\n".join(sqlite3.connect(tmp_path / "audit.db").iterdump())
    assert "x" * 1_000 not in dump  # the oversized payload is not written to the log
    assert "not logged" in dump


async def test_shadow_mode_records_what_limits_would_do(tmp_path: Path) -> None:
    engine = _engine(tmp_path, mode="shadow")
    await _register(engine)
    decision = await engine.on_tool_call(
        ToolCall(
            session_id="s",
            server_id="w",
            tool_name="read_page",
            arguments={"url": "y" * 20_000},
            request_id=1,
        )
    )
    await engine.close()
    assert decision.verdict is Verdict.ALLOW and decision.would_have is Verdict.DENY


async def test_normal_traffic_is_not_affected(tmp_path: Path) -> None:
    engine = _engine(tmp_path)
    await _register(engine)
    decision = await engine.on_tool_call(
        ToolCall(
            session_id="s",
            server_id="w",
            tool_name="read_page",
            arguments={"url": "https://a.example/"},
            request_id=1,
        )
    )
    await engine.close()
    assert decision.verdict is Verdict.ALLOW
