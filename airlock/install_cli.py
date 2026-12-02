"""`airlock init` and `airlock uninstall`: wrap and unwrap servers in MCP client configs."""

from __future__ import annotations

import sys
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer

from airlock import install
from airlock.config import ConfigError, find_config_path, load_config


class Mode(StrEnum):
    enforce = "enforce"
    shadow = "shadow"


class Client(StrEnum):
    all = "all"
    claude_desktop = "claude-desktop"
    cursor = "cursor"
    claude_code = "claude-code"
    vscode = "vscode"
    windsurf = "windsurf"


_APP_TITLES = {
    "claude-desktop": "Claude Desktop",
    "cursor": "Cursor",
    "claude-code": "Claude Code",
    "vscode": "VS Code",
    "windsurf": "Windsurf",
}


def _targets(client: Client, config_paths: list[Path] | None) -> list[tuple[str, Path]]:
    """``(label, path)`` of the client configs to work on."""
    if config_paths:
        return [(str(path), path.expanduser()) for path in config_paths]
    apps = install.APPS if client is Client.all else (client.value,)
    found: list[tuple[str, Path]] = []
    for app_name in apps:
        for path in install.config_paths(app_name):  # type: ignore[arg-type]
            if path.is_file():
                found.append((_APP_TITLES[app_name], path))
    return found


def _looked_in(client: Client) -> str:
    apps = install.APPS if client is Client.all else (client.value,)
    return ", ".join(
        str(path)
        for app_name in apps
        for path in install.config_paths(app_name)  # type: ignore[arg-type]
    )


ClientOption = Annotated[
    Client,
    typer.Option("--client", help="Which app's MCP config to change."),
]
ConfigPathOption = Annotated[
    list[Path] | None,
    typer.Option(
        "--config-path",
        help="An MCP config file to use instead of the apps' default locations (repeatable), "
        "for example a project's .cursor/mcp.json.",
    ),
]
YesOption = Annotated[bool, typer.Option("--yes", "-y", help="Do not ask for confirmation.")]


def _data_dir() -> Path:
    try:
        return load_config().data_dir
    except ConfigError as exc:
        sys.stderr.write(f"Error: {exc}\n")
        raise typer.Exit(code=1) from exc


def _remote_map(data_dir: Path) -> list[install.RemoteEntry]:
    try:
        return install.load_remote_map(data_dir)
    except install.InstallError as exc:
        sys.stderr.write(f"Error: {exc}\n")
        raise typer.Exit(code=1) from exc


def init(
    client: ClientOption = Client.all,
    config_path: ConfigPathOption = None,
    mode: Annotated[
        Mode | None,
        typer.Option("--mode", help="Wrap servers in shadow mode: log only, block nothing."),
    ] = None,
    remote: Annotated[
        bool | None,
        typer.Option(
            "--remote/--no-remote",
            help="Route remote HTTP servers through a local `airlock serve` "
            "(asked when not given; off with --yes).",
        ),
    ] = None,
    yes: YesOption = False,
    airlock_command: Annotated[
        str | None,
        typer.Option("--airlock-command", help="Command written into the configs."),
    ] = None,
) -> None:
    """Wrap the MCP servers of Claude Desktop, Cursor, Claude Code, VS Code and Windsurf."""
    targets = _targets(client, config_path)
    if not targets:
        print(f"No MCP client config found. Looked in: {_looked_in(client)}")
        print("Pass --config-path to point at one.")
    command = airlock_command or install.default_airlock_command()
    data_dir = _data_dir()
    remote_map = _remote_map(data_dir)
    plans: list[tuple[str, install.ConfigPlan]] = []
    for label, path in targets:
        try:
            config_plan = install.plan(path, remote_map)
        except install.InstallError as exc:
            sys.stderr.write(f"Error: {exc}\n")
            raise typer.Exit(code=1) from exc
        plans.append((label, config_plan))
        print(f"{label}: {path}")
        if not config_plan.servers:
            print("  no servers configured")
        for server in config_plan.servers:
            entry = config_plan.entry(server)
            url_key = install.url_field(entry) if isinstance(entry, dict) else None
            if server.status == "wrap":
                original = " ".join([entry["command"], *map(str, entry.get("args", []))])
                print(f"  wrap  {server.label}: {original}")
            elif server.status == "remote" and url_key is not None:
                print(f"  remote {server.label}: {entry[url_key]}")
            else:
                print(f"  skip  {server.label}: {server.note}")
        if config_plan.had_comments and config_plan.to_wrap:
            print("  note: this file has comments; they are not kept (the backup has them)")

    routable = sum(
        1 for _, plan_ in plans for server in plan_.remote if install.url_field(plan_.entry(server))
    )
    if routable and remote is None:
        if yes:
            remote = False
            print(
                f"\n{routable} remote server(s) left as they are; "
                "rerun with --remote to route them through `airlock serve`."
            )
        else:
            remote = typer.confirm(
                f"\nAlso route {routable} remote server(s) through a local `airlock serve`? "
                "It must then be running for those servers to work",
                default=False,
            )
    route = bool(remote) and routable > 0

    pending = [
        (label, plan_) for label, plan_ in plans if plan_.to_wrap or (route and plan_.remote)
    ]
    if pending:
        count = sum(len(plan_.to_wrap) for _, plan_ in pending)
        shadow = " in shadow mode" if mode is Mode.shadow else ""
        question = f"\nWrap {count} server(s){shadow} with {command}"
        question += f" and route {routable} remote server(s)?" if route else "?"
        if not yes and not typer.confirm(question, default=False):
            print("Nothing changed.")
            raise typer.Exit(code=1)
        added: list[install.RemoteEntry] = []
        for _label, config_plan in pending:
            try:
                saved, new_remote = install.apply_init(
                    config_plan,
                    command,
                    mode.value if mode is Mode.shadow else None,
                    remote_map=[*remote_map, *added] if route else None,
                )
            except (OSError, install.InstallError) as exc:
                sys.stderr.write(f"Error: could not update {config_plan.path}: {exc}\n")
                raise typer.Exit(code=1) from exc
            added.extend(new_remote)
            print(f"Updated {config_plan.path} (backup: {saved})")
        if added:
            install.save_remote_map(data_dir, [*remote_map, *added])
            for routed in added:
                print(f"  {routed.name}: {routed.local_url} -> {routed.upstream}")
            print("Keep `airlock serve` running (no arguments) for the routed remote servers.")
        apps = ", ".join(sorted({label for label, _ in pending}))
        print(f"Restart {apps} to load the wrapped servers. Undo with `airlock uninstall`.")
    elif plans:
        print("\nNothing to wrap.")

    existing = find_config_path()
    if existing is not None:
        print(f"Using Airlock config {existing} (left unchanged).")
        return
    starter = install.starter_config_path()
    if yes or typer.confirm(f"Write a starter Airlock config to {starter}?", default=True):
        if install.write_starter_config(starter):
            print(f"Wrote {starter}")
        else:
            print(f"{starter} already exists; left unchanged.")


def uninstall(
    client: ClientOption = Client.all,
    config_path: ConfigPathOption = None,
    yes: YesOption = False,
) -> None:
    """Undo `airlock init`: restore the latest backup, or unwrap in place if there is none."""
    targets = _targets(client, config_path)
    if not targets:
        print(f"No MCP client config found. Looked in: {_looked_in(client)}")
        return
    data_dir = _data_dir()
    remote_map = _remote_map(data_dir)
    forget: set[str] = set()
    for label, path in targets:
        saved = install.latest_backup(path)
        if saved is not None:
            question = (
                f"{label}: restore {path} from {saved.name}? "
                "Changes made to it after `airlock init` are lost."
            )
            if yes or typer.confirm(question, default=False):
                install.restore(path, saved)
                forget.add(str(path))
                print(f"Restored {path} from {saved}")
            continue
        try:
            config_plan = install.plan(path, remote_map)
        except install.InstallError as exc:
            sys.stderr.write(f"Error: {exc}\n")
            raise typer.Exit(code=1) from exc
        names = [server.label for server in config_plan.wrapped + config_plan.proxied]
        if not names:
            print(f"{label}: nothing wrapped in {path}")
            continue
        question = f"{label}: no backup found; unwrap {', '.join(names)} in {path}?"
        if yes or typer.confirm(question, default=False):
            install.apply_unwrap_in_place(config_plan, remote_map)
            forget.add(str(path))
            print(f"Unwrapped {', '.join(names)} in {path}")
    kept = [entry for entry in remote_map if entry.config not in forget]
    if len(kept) != len(remote_map):
        install.save_remote_map(data_dir, kept)
