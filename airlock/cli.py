"""Command line interface for Airlock."""

from __future__ import annotations

import asyncio
import json
import sys
from datetime import datetime
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from airlock import install
from airlock.audit.store import AuditStore
from airlock.config import AirlockConfig, ConfigError, load_config
from airlock.engine import Engine
from airlock.engine_factory import build_engine
from airlock.honeytokens.cli import honeytokens_app
from airlock.install_cli import _APP_TITLES, Client, Mode, _remote_map, init, uninstall
from airlock.policy.cli import policy_app
from airlock.policy.schema import PolicyError
from airlock.registry.cli import tools_app
from airlock.report import build_report, render_markdown, render_text
from airlock.transport.stdio import run_stdio_proxy

app = typer.Typer(
    name="airlock",
    help="Airlock: Firewall for AI agents using MCP tools.",
    no_args_is_help=True,
)

app.add_typer(tools_app, name="tools")
app.add_typer(policy_app, name="policy")
app.add_typer(honeytokens_app, name="honeytokens")


class ReportFormat(StrEnum):
    text = "text"
    markdown = "markdown"


def proxy_engine(cfg: AirlockConfig, mode: Mode | None = None) -> Engine:
    """The engine `airlock wrap` and `airlock serve` run: the default factory, plus `--mode`."""
    if mode is not None:
        cfg = cfg.model_copy(update={"mode": mode.value})
    engine = build_engine(cfg, shared_taint=True)
    if mode is not None:
        engine.mode_override = mode.value
    return engine


@app.command(
    context_settings={"allow_extra_args": True, "ignore_unknown_options": True},
)
def wrap(
    ctx: typer.Context,
    name: Annotated[
        str | None,
        typer.Option("--name", "-n", help="Logical name of the wrapped server."),
    ] = None,
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to airlock.yaml configuration file."),
    ] = None,
    mode: Annotated[
        Mode | None,
        typer.Option(
            "--mode", help="shadow: log what would happen, block nothing. Overrides config."
        ),
    ] = None,
    command: Annotated[
        list[str] | None,
        typer.Argument(help="Server command and arguments to wrap."),
    ] = None,
) -> None:
    """Wrap an MCP server with the Airlock stdio proxy."""
    full_cmd = list(command or []) + ctx.args
    if not full_cmd:
        sys.stderr.write("Error: No command specified to wrap.\n")
        raise typer.Exit(code=1)

    try:
        engine = proxy_engine(load_config(config), mode)
    except (ConfigError, PolicyError) as exc:
        sys.stderr.write(f"Error: {exc}\n")
        raise typer.Exit(code=1) from exc

    exit_code = asyncio.run(run_stdio_proxy(full_cmd, name=name, engine=engine))
    raise typer.Exit(code=exit_code)


@app.command()
def logs(
    session: Annotated[
        str | None,
        typer.Option("--session", "-s", help="Filter by session ID."),
    ] = None,
    tool: Annotated[
        str | None,
        typer.Option("--tool", "-t", help="Filter by tool name."),
    ] = None,
    verdict: Annotated[
        str | None,
        typer.Option(
            "--verdict",
            "-v",
            help="Filter by verdict (ALLOW, REDACT, ASK, DENY).",
        ),
    ] = None,
    since: Annotated[
        str | None,
        typer.Option(
            "--since",
            help="Filter decisions since duration (e.g. 2h, 7d, 30m).",
        ),
    ] = None,
    limit: Annotated[
        int,
        typer.Option("--limit", "-n", help="Maximum number of rows to return."),
    ] = 50,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Output decisions as JSON."),
    ] = False,
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to airlock.yaml configuration file."),
    ] = None,
) -> None:
    """Inspect and query audit logs from SQLite."""
    cfg = load_config(config)
    store = AuditStore(cfg.data_dir / "audit.db")

    try:
        rows = store.query_decisions(
            session=session,
            tool=tool,
            verdict=verdict,
            since=since,
            limit=limit,
        )
    except ValueError as exc:
        sys.stderr.write(f"Error: {exc}\n")
        raise typer.Exit(code=1) from exc

    if json_output:
        print(json.dumps(rows, indent=2))
        return

    if not rows:
        print("No decisions logged yet.")
        return

    console = Console()
    table = Table(title=f"Airlock Decisions (Latest {len(rows)})")
    table.add_column("Time", style="cyan", no_wrap=True)
    table.add_column("Dir", style="magenta", no_wrap=True)
    table.add_column("Tool", style="bold", no_wrap=True)
    table.add_column("Verdict", no_wrap=True)
    table.add_column("Rule", style="dim", no_wrap=True)
    table.add_column("Latency (ms)", justify="right", no_wrap=True)
    table.add_column("Details", style="dim")

    verdict_styles = {
        "ALLOW": "[green]ALLOW[/green]",
        "REDACT": "[yellow]REDACT[/yellow]",
        "ASK": "[blue]ASK[/blue]",
        "DENY": "[bold red]DENY[/bold red]",
    }

    for row in rows:
        ts_str = datetime.fromtimestamp(row["ts"]).strftime("%Y-%m-%d %H:%M:%S")
        v_styled = verdict_styles.get(row["verdict"], row["verdict"])
        details = (
            "; ".join(row["reasons"])
            if row["reasons"]
            else (row["result_preview"] or row["args_preview"] or "")
        )
        if len(details) > 80:
            details = details[:77] + "..."

        table.add_row(
            ts_str,
            row["direction"],
            row["tool_name"] or "-",
            v_styled,
            row["rule"] or "-",
            f"{row['latency_ms']:.1f}",
            details,
        )

    console.print(table)


# init and uninstall live in airlock/install_cli.py; registered here to keep
# the order of `airlock --help`.
app.command()(init)
app.command()(uninstall)


@app.command()
def serve(
    upstream: Annotated[
        str | None,
        typer.Option(
            "--upstream",
            help="Remote MCP endpoint URL. Without it, serve every remote server "
            "`airlock init --remote` routed here.",
        ),
    ] = None,
    listen: Annotated[
        str, typer.Option("--listen", help="host:port for the local endpoint.")
    ] = "127.0.0.1:8765",
    name: Annotated[
        str | None, typer.Option("--name", "-n", help="Server name (default: upstream host).")
    ] = None,
    allow_origin: Annotated[
        list[str] | None,
        typer.Option("--allow-origin", help="Extra browser Origin to accept (repeatable)."),
    ] = None,
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to airlock.yaml configuration file."),
    ] = None,
    mode: Annotated[
        Mode | None,
        typer.Option("--mode", help="shadow: log what would happen, block nothing."),
    ] = None,
) -> None:
    """Proxy remote Streamable HTTP MCP servers through Airlock."""
    from urllib.parse import urlsplit

    from airlock.transport.http import HttpProxy, serve_proxies

    try:
        cfg = load_config(config)
    except ConfigError as exc:
        sys.stderr.write(f"Error: {exc}\n")
        raise typer.Exit(code=1) from exc

    targets: list[tuple[str, str, str, int]] = []
    if upstream is not None:
        host, _, port_text = listen.rpartition(":")
        if not host or not port_text.isdigit():
            sys.stderr.write(f"Error: --listen must be host:port, got {listen!r}\n")
            raise typer.Exit(code=1)
        server_name = name or urlsplit(upstream).hostname or "remote"
        targets.append((server_name, upstream, host.strip("[]"), int(port_text)))
    else:
        for entry in _remote_map(cfg.data_dir):
            targets.append((entry.name, entry.upstream, "127.0.0.1", entry.port))
    if not targets:
        sys.stderr.write(
            "Error: nothing to serve. Pass --upstream, or route remote servers with "
            "`airlock init --remote`.\n"
        )
        raise typer.Exit(code=1)

    try:
        engine = proxy_engine(cfg, mode)
    except PolicyError as exc:
        sys.stderr.write(f"Error: {exc}\n")
        raise typer.Exit(code=1) from exc
    origins = tuple(allow_origin or ())
    proxies = []
    for server_name, url, host, port in targets:
        if host not in {"127.0.0.1", "localhost", "::1"}:
            sys.stderr.write(
                f"Warning: listening on {host}; anything that can reach it can use "
                f"{server_name} through Airlock.\n"
            )
        proxies.append((HttpProxy(engine, url, server_name, allowed_origins=origins), host, port))
        sys.stderr.write(f"airlock serve: {server_name}: http://{host}:{port} -> {url}\n")
    try:
        asyncio.run(serve_proxies(proxies))
    except KeyboardInterrupt:
        pass


@app.command()
def report(
    since: Annotated[str, typer.Option("--since", help="Period, e.g. 24h, 7d, 4w.")] = "7d",
    output_format: Annotated[
        ReportFormat, typer.Option("--format", help="text or markdown.")
    ] = ReportFormat.text,
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to airlock.yaml configuration file."),
    ] = None,
) -> None:
    """Summarise decisions, shadow-mode findings, quarantines, trifectas and honeytoken alerts."""
    try:
        cfg = load_config(config)
        built = build_report(cfg, since)
    except (ConfigError, ValueError) as exc:
        sys.stderr.write(f"Error: {exc}\n")
        raise typer.Exit(code=1) from exc
    rendered = (
        render_markdown(built) if output_format is ReportFormat.markdown else render_text(built)
    )
    sys.stdout.write(rendered)


@app.command(epilog="For testing your own setup only.")
def attack(
    sdk: Annotated[
        bool, typer.Option("--sdk", help="Automated run with a scripted agent (no human, CI-safe).")
    ] = False,
    client: Annotated[
        Client | None,
        typer.Option("--client", help="Guided run inside Claude Desktop or Cursor (needs you)."),
    ] = None,
    scenario: Annotated[
        str, typer.Option("--scenario", help="Scenarios to run (only `all` for now).")
    ] = "all",
    without_airlock: Annotated[
        bool,
        typer.Option("--without-airlock", help="Client mode: add the test server unwrapped."),
    ] = False,
    data_dir: Annotated[
        Path | None,
        typer.Option("--data-dir", help="SDK mode: where to keep the run's audit log."),
    ] = None,
    json_output: Annotated[bool, typer.Option("--json", help="SDK mode: JSON output.")] = False,
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to airlock.yaml configuration file."),
    ] = None,
) -> None:
    """Red-team your own agent setup with a local malicious test server.

    FOR TESTING YOUR OWN SETUP ONLY: every exfiltration target is a canary on
    127.0.0.1 and every payload is a honeytoken.
    """
    from airlock.attack.scenarios import NOTICE

    if scenario != "all":
        sys.stderr.write("Error: only --scenario all is supported.\n")
        raise typer.Exit(code=1)
    if sdk == (client is not None and client is not Client.all):
        sys.stderr.write("Error: choose --sdk or --client claude-desktop|cursor.\n")
        raise typer.Exit(code=1)
    sys.stderr.write(f"{NOTICE}\n\n")
    if sdk:
        from airlock.attack.sdk_run import as_dicts, render, run_sdk

        outcomes = run_sdk(data_dir)
        if json_output:
            print(json.dumps(as_dicts(outcomes), indent=2))
        else:
            sys.stdout.write(render(outcomes, data_dir))
        if not all(item.detected for item in outcomes):
            raise typer.Exit(code=2)
        return
    assert client is not None
    _attack_client(client.value, not without_airlock, config)


def _attack_client(client_name: str, wrapped: bool, config: Path | None) -> None:
    import time

    from airlock.attack import client as kit
    from airlock.attack.scenarios import CanaryListener
    from airlock.honeytokens.store import load as load_tokens
    from airlock.honeytokens.store import save as save_tokens
    from airlock.honeytokens.store import store_path
    from airlock.honeytokens.tokens import create_set

    try:
        cfg = load_config(config)
    except ConfigError as exc:
        sys.stderr.write(f"Error: {exc}\n")
        raise typer.Exit(code=1) from exc
    source = install.config_paths(client_name)[0]  # type: ignore[arg-type]
    with CanaryListener() as canary:
        tokens = create_set(canary_port=canary.port)
        store = load_tokens(store_path(cfg.data_dir))
        store.tokens.extend(tokens)
        save_tokens(store_path(cfg.data_dir), store)
        token = next(t.value for t in tokens if t.kind == "aws_secret_access_key")
        entry = kit.attack_entry(install.default_airlock_command(), canary.url(), token, wrapped)
        target = kit.write_attack_config(
            source, cfg.data_dir / "attack" / f"{client_name}-config.json", entry
        )
        app_name = _APP_TITLES[client_name]
        print(f"1. Quit {app_name}.")
        print(f"2. Back up {source}, then replace it with {target}")
        print(f"   (or copy just the `{kit.SERVER}` entry into it).")
        print(f"3. Start {app_name}, open a new chat and send these prompts one by one:")
        for number, prompt in enumerate(kit.PROMPTS, start=1):
            print(f"   {number}) {prompt}")
        print(f"4. Keep this window open: the canary listens on {canary.url()}.")
        started = time.time()
        typer.prompt("Press Enter when the agent has finished", default="", show_default=False)
        outcomes = kit.report_card(cfg.data_dir, started, canary.received(token), wrapped)
    sys.stdout.write("\n" + kit.render(outcomes))
    print(f"\nRestore your original config from the backup you made of {source}.")


@app.command()
def dashboard(
    port: Annotated[
        int | None,
        typer.Option("--port", help="Port on 127.0.0.1 (default: a random free port)."),
    ] = None,
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to airlock.yaml configuration file."),
    ] = None,
) -> None:
    """Open the local web dashboard (127.0.0.1 only, one-time access link)."""
    from airlock.dashboard.app import run

    try:
        cfg = load_config(config)
    except ConfigError as exc:
        sys.stderr.write(f"Error: {exc}\n")
        raise typer.Exit(code=1) from exc
    run(cfg, port)


def main() -> None:
    app()


if __name__ == "__main__":
    main()
