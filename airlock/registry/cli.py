"""`airlock tools`: inspect and manage registered MCP tools."""

from __future__ import annotations

import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from airlock.config import AirlockConfig, load_config
from airlock.registry.store import ToolRegistry, labels_from_row
from airlock.registry.trifecta import find_trifecta

tools_app = typer.Typer(
    name="tools",
    help="Inspect and manage registered MCP tools and definition hashes.",
    no_args_is_help=True,
)


@tools_app.command(name="list")
def tools_list(
    server: Annotated[
        str | None,
        typer.Option("--server", "-s", help="Filter tools by server ID."),
    ] = None,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Output tools as JSON."),
    ] = False,
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to airlock.yaml configuration file."),
    ] = None,
) -> None:
    """List registered tools and their approval status."""
    cfg = load_config(config)
    registry = ToolRegistry(cfg.data_dir / "registry.db")
    tool_rows = registry.list_tools(server_id=server)
    for row in tool_rows:
        resolved = labels_from_row(row).to_record()
        row["labels"] = resolved["labels"]
        row["arg_roles"] = resolved["arg_roles"]
        row["label_origin"] = resolved["origin"]
        row["label_source"] = resolved["source"]

    trifectas = [
        found
        for client in registry.clients()
        if (found := find_trifecta(registry, client)) is not None
        and (
            server is None
            or any(t.startswith(f"{server}.") for t in found.sink + found.private + found.untrusted)
        )
    ]

    if json_output:
        print(json.dumps(tool_rows, indent=2))
        for found in trifectas:
            sys.stderr.write(f"Warning: {found.message(limit=50)}\n")
        return

    if not tool_rows:
        print("No registered tools found.")
        return

    console = Console()
    table = Table(title=f"Registered MCP Tools ({len(tool_rows)})")
    table.add_column("Server", style="cyan", no_wrap=True)
    table.add_column("Tool", style="bold", no_wrap=True)
    table.add_column("Status", no_wrap=True)
    table.add_column("Labels", no_wrap=True)
    table.add_column("Label origin", style="dim", no_wrap=True)
    table.add_column("Hash", style="dim", no_wrap=True)
    table.add_column("Status Reason", style="dim")
    table.add_column("Last Seen", style="dim", no_wrap=True)

    status_styles = {
        "approved": "[green]approved[/green]",
        "pending": "[yellow]pending[/yellow]",
        "quarantined": "[bold red]quarantined[/bold red]",
    }

    for t in tool_rows:
        status_styled = status_styles.get(t["status"], t["status"])
        last_seen_str = datetime.fromtimestamp(t["last_seen"]).strftime("%Y-%m-%d %H:%M:%S")
        origin = t["label_origin"]
        origin_text = f"{origin}:{t['label_source']}" if origin == "pack" else origin
        table.add_row(
            t["server_id"],
            t["tool_name"],
            status_styled,
            ", ".join(t["labels"]) or "-",
            origin_text,
            t["hash"][:12],
            t["status_reason"] or "-",
            last_seen_str,
        )

    console.print(table)
    for found in trifectas:
        console.print()
        console.print(Text.assemble(("Warning: ", "bold yellow"), found.message(limit=50)))


@tools_app.command(name="diff")
def tools_diff(
    server: Annotated[str, typer.Argument(help="Server ID.")],
    tool: Annotated[str, typer.Argument(help="Tool name.")],
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to airlock.yaml configuration file."),
    ] = None,
) -> None:
    """Show unified diff between previous and current definitions of a tool."""
    cfg = load_config(config)
    registry = ToolRegistry(cfg.data_dir / "registry.db")
    diff_text = registry.get_tool_diff(server_id=server, tool_name=tool)

    if diff_text is None:
        sys.stderr.write(f"Error: Tool '{tool}' not found on server '{server}'.\n")
        raise typer.Exit(code=1)

    if not diff_text.strip():
        print(f"No definition changes recorded for tool '{tool}' on server '{server}'.")
        return

    print(diff_text)


@tools_app.command(name="approve")
def tools_approve(
    server: Annotated[str, typer.Argument(help="Server ID.")],
    tool: Annotated[
        str | None,
        typer.Argument(help="Tool name to approve (omit if using --all)."),
    ] = None,
    all_tools: Annotated[
        bool,
        typer.Option("--all", "-a", help="Approve all tools on this server."),
    ] = False,
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to airlock.yaml configuration file."),
    ] = None,
) -> None:
    """Approve a quarantined or pending tool on a server."""
    if not all_tools and not tool:
        sys.stderr.write(
            f"Error: Specify a tool name or --all to approve tools on server '{server}'.\n"
        )
        raise typer.Exit(code=1)

    cfg = load_config(config)
    registry = ToolRegistry(cfg.data_dir / "registry.db")

    if all_tools:
        count = registry.approve_tool(server_id=server, all_tools=True)
        print(f"Approved all ({count}) tools on server '{server}'.")
    else:
        assert tool is not None
        count = registry.approve_tool(server_id=server, tool_name=tool)
        if count == 0:
            sys.stderr.write(f"Error: Tool '{tool}' not found on server '{server}'.\n")
            raise typer.Exit(code=1)
        print(f"Approved tool '{tool}' on server '{server}'.")


def _refresh_registry_labels(cfg: AirlockConfig, server: str, tool: str) -> None:
    """Re-resolve a tool's labels after a review and store them in the registry."""
    from airlock.models import ToolDef
    from airlock.registry.autolabel import LabelStore
    from airlock.registry.labels import LabelResolver

    registry = ToolRegistry(cfg.data_dir / "registry.db")
    row = registry.get_tool(server, tool)
    if row is None:
        return
    definition = json.loads(row["definition_json"])
    tool_def = ToolDef.model_validate(
        {
            "server_id": server,
            "name": definition.get("name", tool),
            "description": definition.get("description") or "",
            "inputSchema": definition.get("input_schema") or {},
            "annotations": definition.get("annotations"),
        }
    )
    resolver = LabelResolver(user_entries=cfg.labels)
    resolver.auto_labels = LabelStore(cfg.data_dir / "auto-labels.json")
    resolver.min_confidence = cfg.auto_label.min_confidence
    registry.set_labels(server, tool, resolver.resolve(server, tool_def))


_LABEL_CHOICES = ("source_untrusted", "source_secret", "sink")
_ROLE_CHOICES = ("destination", "content", "path", "code")


def _parse_edit(labels_text: str, args_text: str) -> tuple[list[str], dict[str, str]]:
    labels = [item.strip() for item in labels_text.split(",") if item.strip()]
    for label in labels:
        if label not in _LABEL_CHOICES:
            raise ValueError(f"unknown label {label!r} (use {', '.join(_LABEL_CHOICES)})")
    args: dict[str, str] = {}
    for item in (part.strip() for part in args_text.split(",")):
        if not item:
            continue
        name, _, role = item.partition("=")
        if role.strip() not in _ROLE_CHOICES:
            raise ValueError(f"unknown role in {item!r} (use {', '.join(_ROLE_CHOICES)})")
        args[name.strip()] = role.strip()
    return labels, args


@tools_app.command(name="review")
def tools_review(
    server: Annotated[
        str | None, typer.Option("--server", "-s", help="Only this server's proposals.")
    ] = None,
    accept_all: Annotated[
        bool, typer.Option("--accept-all", help="Accept every proposal without asking.")
    ] = False,
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to airlock.yaml configuration file."),
    ] = None,
) -> None:
    """Accept, edit or reject auto-labelling proposals."""
    from airlock.approve.terminal import printable
    from airlock.registry.autolabel import LabelStore

    cfg = load_config(config)
    store = LabelStore(cfg.data_dir / "auto-labels.json")
    pending = store.records(server=server, status="proposed")
    if not pending:
        print("No proposed labels to review.")
        return
    for tool_hash, record in pending:
        name = f"{record.get('server')}.{record.get('tool')}"
        args = ", ".join(f"{k}={v}" for k, v in (record.get("args") or {}).items()) or "-"
        print(
            f"\n{printable(name, 120)}  (proposed by {printable(str(record.get('provider')), 40)}:"
            f"{printable(str(record.get('model')), 60)}, "
            f"confidence {float(record.get('confidence', 0)):.2f})\n"
            f"  labels: {', '.join(record.get('labels') or []) or 'none'}\n"
            f"  args:   {printable(args, 300)}\n"
            f"  why:    {printable(str(record.get('rationale', '')), 200)}"
        )
        choice = (
            "a"
            if accept_all
            else typer.prompt("[a]ccept, [e]dit, [r]eject, [s]kip", default="s").strip().lower()[:1]
        )
        if choice == "a":
            store.review(tool_hash, "accepted")
        elif choice == "e":
            labels_text = typer.prompt(
                "labels (comma separated; empty for none)",
                default=",".join(record.get("labels") or []),
                show_default=True,
            )
            args_text = typer.prompt(
                "sink arguments as name=role (comma separated; empty for none)",
                default=",".join(f"{k}={v}" for k, v in (record.get("args") or {}).items()),
                show_default=True,
            )
            try:
                labels, edited_args = _parse_edit(labels_text, args_text)
            except ValueError as exc:
                print(f"Skipped: {exc}")
                continue
            store.review(tool_hash, "accepted", labels=labels, args=edited_args)
        elif choice == "r":
            store.review(tool_hash, "rejected")
        else:
            print("Skipped.")
            continue
        _refresh_registry_labels(cfg, str(record.get("server")), str(record.get("tool")))
        print(f"{name}: {'rejected' if choice == 'r' else 'accepted'}.")


@tools_app.command(name="export-pack")
def tools_export_pack(
    server: Annotated[str, typer.Argument(help="Server whose accepted labels to export.")],
    out: Annotated[
        Path | None, typer.Option("--out", "-o", help="Write here (never overwrites).")
    ] = None,
    pack_name: Annotated[str | None, typer.Option("--name", help="Pack name.")] = None,
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to airlock.yaml configuration file."),
    ] = None,
) -> None:
    """Write accepted auto-labels for a server as a label pack YAML."""
    import yaml

    from airlock.registry.autolabel import LabelStore
    from airlock.registry.labels import LabelPack

    cfg = load_config(config)
    accepted = LabelStore(cfg.data_dir / "auto-labels.json").records(
        server=server, status="accepted"
    )
    if not accepted:
        sys.stderr.write(
            f"Error: no accepted labels for server '{server}'. "
            "Review proposals with `airlock tools review`.\n"
        )
        raise typer.Exit(code=1)
    tools = []
    for _, record in accepted:
        entry: dict[str, object] = {
            "tool": record["tool"],
            "labels": list(record.get("labels") or []),
        }
        if record.get("args"):
            entry["args"] = dict(record["args"])
        tools.append(entry)
    pack = {
        "name": pack_name or server,
        "description": f"Labels for the {server} MCP server, reviewed with airlock tools review",
        "source": "",
        "servers": [server],
        "tools": tools,
    }
    LabelPack.model_validate(pack)
    text = (
        f"# Label pack for {server}, written by `airlock tools export-pack`.\n"
        "# Fill in `source` (the server's repository) and check each entry before sharing.\n"
        + yaml.safe_dump(pack, sort_keys=False, allow_unicode=True)
    )
    if out is None:
        sys.stdout.write(text)
        return
    try:
        with out.open("x", encoding="utf-8") as handle:
            handle.write(text)
    except FileExistsError as exc:
        sys.stderr.write(f"Error: {out} already exists; not overwriting.\n")
        raise typer.Exit(code=1) from exc
    print(f"Wrote {out} ({len(tools)} tools).")


@tools_app.command(name="reset")
def tools_reset(
    server: Annotated[str, typer.Argument(help="Server ID to reset.")],
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to airlock.yaml configuration file."),
    ] = None,
) -> None:
    """Delete all tools for a server; next discovery will be trust-on-first-use (TOFU)."""
    cfg = load_config(config)
    registry = ToolRegistry(cfg.data_dir / "registry.db")
    count = registry.reset_server(server_id=server)
    print(
        f"Reset server '{server}' ({count} tools removed). "
        "Next discovery will be trust-on-first-use."
    )
