"""Wrap (``airlock init``) and unwrap (``airlock uninstall``) servers in MCP client configs.

Config locations come from each app's documentation:

- Claude Desktop (modelcontextprotocol.io, "Connect to local MCP servers"):
  macOS ``~/Library/Application Support/Claude/claude_desktop_config.json``,
  Windows ``%APPDATA%\\Claude\\claude_desktop_config.json``,
  Linux ``~/.config/Claude/claude_desktop_config.json``.
- Cursor (cursor.com/docs/context/mcp): ``~/.cursor/mcp.json`` for every
  project (the home directory on every OS), ``.cursor/mcp.json`` per project
  (pass it with ``--config-path``).
- Claude Code (code.claude.com/docs/en/mcp): user and local scopes in
  ``~/.claude.json`` (top-level ``mcpServers`` and ``projects.<path>.mcpServers``),
  project scope in ``.mcp.json`` at the project root (``--config-path``).
- VS Code (code.visualstudio.com/docs/copilot/customization/mcp-servers): the
  user profile's ``mcp.json`` (macOS ``~/Library/Application Support/Code/User``,
  Windows ``%APPDATA%\\Code\\User``, Linux ``~/.config/Code/User``) and
  ``.vscode/mcp.json`` per workspace; servers live under ``servers`` and the
  file may contain comments and trailing commas.
- Windsurf (docs.windsurf.com, Cascade MCP): ``~/.codeium/windsurf/mcp_config.json``;
  remote servers use ``serverUrl``.

Servers are ``{name: {command, args, env} | {url | serverUrl, headers}}`` under
``mcpServers`` (``servers`` for VS Code, also nested as ``mcp.servers``).
"""

from __future__ import annotations

import copy
import json
import os
import re
import shutil
import sys
import tempfile
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

AppName = Literal["claude-desktop", "cursor", "claude-code", "vscode", "windsurf"]
APPS: tuple[AppName, ...] = ("claude-desktop", "cursor", "claude-code", "vscode", "windsurf")
Table = tuple[str, ...]
DEFAULT_TABLE: Table = ("mcpServers",)
BACKUP_MARKER = ".airlock-backup-"


class InstallError(Exception):
    """Raised when a client config cannot be read, understood or written."""


def config_paths(
    app: AppName,
    platform: str | None = None,
    home: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> list[Path]:
    """Documented MCP config file locations for ``app`` on ``platform``."""
    platform = platform or sys.platform
    home = home or Path.home()
    env = os.environ if env is None else env
    if app == "cursor":
        return [home / ".cursor" / "mcp.json"]
    if app == "claude-code":
        return [home / ".claude.json"]
    if app == "windsurf":
        return [home / ".codeium" / "windsurf" / "mcp_config.json"]
    if app == "vscode":
        if platform == "darwin":
            return [home / "Library" / "Application Support" / "Code" / "User" / "mcp.json"]
        if platform == "win32":
            appdata = env.get("APPDATA")
            base = Path(appdata) if appdata else home / "AppData" / "Roaming"
            return [base / "Code" / "User" / "mcp.json"]
        return [home / ".config" / "Code" / "User" / "mcp.json"]
    if platform == "darwin":
        return [home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"]
    if platform == "win32":
        appdata = env.get("APPDATA")
        base = Path(appdata) if appdata else home / "AppData" / "Roaming"
        return [base / "Claude" / "claude_desktop_config.json"]
    return [home / ".config" / "Claude" / "claude_desktop_config.json"]


def default_airlock_command() -> str:
    """The ``airlock`` executable to put in configs.

    Desktop apps start servers with a minimal ``PATH``, so an absolute path
    (next to the running Python, which is where the entry point lives) is
    preferred over the bare name.
    """
    for name in ("airlock", "airlock.exe"):
        beside = Path(sys.executable).parent / name
        if beside.is_file():
            return str(beside)
    found = shutil.which("airlock")
    return found or "airlock"


ServerStatus = Literal["wrap", "wrapped", "remote", "proxied", "invalid"]

FIRST_PROXY_PORT = 8765


@dataclass(frozen=True)
class RemoteEntry:
    """A remote server that a client reaches through a local `airlock serve` port."""

    config: str
    name: str
    upstream: str
    port: int
    table: Table = DEFAULT_TABLE

    @property
    def local_url(self) -> str:
        path = urlsplit(self.upstream).path or "/"
        return f"http://127.0.0.1:{self.port}{path}"


def remote_map_path(data_dir: Path) -> Path:
    return data_dir / "remote-servers.json"


def load_remote_map(data_dir: Path) -> list[RemoteEntry]:
    path = remote_map_path(data_dir)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as exc:
        raise InstallError(f"Cannot read {path}: {exc}") from exc
    entries = raw.get("servers", []) if isinstance(raw, dict) else []
    try:
        return [
            RemoteEntry(
                str(e["config"]),
                str(e["name"]),
                str(e["upstream"]),
                int(e["port"]),
                tuple(str(part) for part in e.get("table", DEFAULT_TABLE)),
            )
            for e in entries
        ]
    except (KeyError, TypeError, ValueError) as exc:
        raise InstallError(f"{path} has a malformed entry: {exc}") from exc


def save_remote_map(data_dir: Path, entries: list[RemoteEntry]) -> None:
    path = remote_map_path(data_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {"servers": [asdict(entry) for entry in entries]}
    write_atomic(path, (json.dumps(payload, indent=2) + "\n").encode("utf-8"))


def url_field(entry: Mapping[str, Any]) -> str | None:
    """The key holding a remote server's URL (``serverUrl`` in Windsurf), if any."""
    for key in ("url", "serverUrl"):
        if isinstance(entry.get(key), str):
            return key
    return None


def server_tables(data: Mapping[str, Any]) -> list[Table]:
    """Where servers are listed in a config, as key paths into ``data``."""
    tables: list[Table] = []
    if isinstance(data.get("mcpServers"), dict):
        tables.append(DEFAULT_TABLE)
    if isinstance(data.get("servers"), dict):  # VS Code mcp.json
        tables.append(("servers",))
    mcp = data.get("mcp")
    if isinstance(mcp, dict) and isinstance(mcp.get("servers"), dict):  # VS Code settings
        tables.append(("mcp", "servers"))
    projects = data.get("projects")  # Claude Code ~/.claude.json, local scope
    if isinstance(projects, dict):
        for project, settings in projects.items():
            if isinstance(settings, dict) and isinstance(settings.get("mcpServers"), dict):
                tables.append(("projects", str(project), "mcpServers"))
    return tables


def servers_at(data: dict[str, Any], table: Table) -> dict[str, Any]:
    node: Any = data
    for key in table:
        node = node[key]
    if not isinstance(node, dict):
        raise InstallError(f"{'.'.join(table)} must be an object")
    return node


def _proxied_entry(
    path: Path,
    name: str,
    entry: Mapping[str, Any],
    remote_map: list[RemoteEntry],
    table: Table = DEFAULT_TABLE,
) -> RemoteEntry | None:
    key = url_field(entry)
    url = entry.get(key) if key else None
    if not isinstance(url, str):
        return None
    parts = urlsplit(url)
    if parts.hostname not in {"127.0.0.1", "localhost"}:
        return None
    for known in remote_map:
        if (
            known.config == str(path)
            and known.name == name
            and known.table == table
            and known.port == parts.port
        ):
            return known
    return None


@dataclass
class ServerPlan:
    name: str
    status: ServerStatus
    note: str = ""
    table: Table = DEFAULT_TABLE

    @property
    def label(self) -> str:
        """The name, plus the project for Claude Code's per-project servers."""
        if len(self.table) == 3 and self.table[0] == "projects":
            return f"{self.name} (project {self.table[1]})"
        return self.name


@dataclass
class ConfigPlan:
    path: Path
    original: bytes
    data: dict[str, Any]
    servers: list[ServerPlan] = field(default_factory=list)
    had_comments: bool = False

    def entry(self, server: ServerPlan) -> dict[str, Any]:
        entry: dict[str, Any] = servers_at(self.data, server.table)[server.name]
        return entry

    @property
    def to_wrap(self) -> list[ServerPlan]:
        return [server for server in self.servers if server.status == "wrap"]

    @property
    def wrapped(self) -> list[ServerPlan]:
        return [server for server in self.servers if server.status == "wrapped"]

    @property
    def remote(self) -> list[ServerPlan]:
        return [server for server in self.servers if server.status == "remote"]

    @property
    def proxied(self) -> list[ServerPlan]:
        return [server for server in self.servers if server.status == "proxied"]


_JSONC_STRING = r'"(?:[^"\\]|\\.)*"'
_JSONC_COMMENT = re.compile(rf"(?P<keep>{_JSONC_STRING})|//[^\n]*|/\*.*?\*/", re.DOTALL)
_JSONC_COMMA = re.compile(rf"(?P<keep>{_JSONC_STRING})|,(?=\s*[}}\]])")


def strip_jsonc(text: str) -> tuple[str, bool]:
    """Remove ``//`` and ``/* */`` comments and trailing commas outside strings.

    Returns the plain JSON and whether anything was removed. VS Code's
    ``mcp.json`` allows both; writing the file back drops them (the backup
    keeps the original).
    """
    changed = False

    def replace(match: re.Match[str]) -> str:
        nonlocal changed
        if match.group("keep") is not None:
            return match.group("keep")
        changed = True
        # Keep line breaks so error positions still point at the right line.
        return "\n" * match.group(0).count("\n")

    # Comments first, so a comma followed by a comment is still trailing.
    text = _JSONC_COMMENT.sub(replace, text)
    return _JSONC_COMMA.sub(replace, text), changed


def read_config(path: Path) -> tuple[bytes, dict[str, Any], bool]:
    """The file's bytes, its parsed object, and whether it had comments."""
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise InstallError(f"Cannot read {path}: {exc}") from exc
    if not raw.strip():
        return raw, {}, False
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise InstallError(f"{path} is not valid JSON: {exc}") from exc
    try:
        data = json.loads(text)
        had_comments = False
    except json.JSONDecodeError:
        plain, had_comments = strip_jsonc(text)
        try:
            data = json.loads(plain)
        except json.JSONDecodeError as exc:
            raise InstallError(f"{path} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise InstallError(f"{path} must contain a JSON object")
    for key in ("mcpServers", "servers"):
        if key in data and not isinstance(data[key], dict):
            raise InstallError(f"{path}: {key} must be an object")
    return raw, data, had_comments


def _is_remote(entry: Mapping[str, Any]) -> bool:
    kind = str(entry.get("type", "")).lower()
    return (
        "url" in entry
        or "serverUrl" in entry
        or kind in {"http", "sse", "streamable-http", "streamablehttp"}
    )


def is_wrapped(entry: Mapping[str, Any]) -> bool:
    """True if the entry already runs through ``airlock wrap`` (any launcher)."""
    command = entry.get("command")
    args = entry.get("args") or []
    if not isinstance(command, str) or not isinstance(args, list):
        return False
    words = [Path(command).name.lower(), *(str(arg).lower() for arg in args)]
    before_separator = words[: words.index("--")] if "--" in words else words
    for index, word in enumerate(before_separator[:-1]):
        stem = word.removesuffix(".exe")
        if stem in {"airlock", "airlock.cli"} and before_separator[index + 1] == "wrap":
            return True
    return False


def plan(path: Path, remote_map: list[RemoteEntry] | None = None) -> ConfigPlan:
    """What ``init`` would do to one config file."""
    original, data, had_comments = read_config(path)
    result = ConfigPlan(path=path, original=original, data=data, had_comments=had_comments)
    for table in server_tables(data):
        for name, entry in servers_at(data, table).items():
            result.servers.append(_plan_server(path, table, name, entry, remote_map or []))
    return result


def _plan_server(
    path: Path, table: Table, name: str, entry: Any, remote_map: list[RemoteEntry]
) -> ServerPlan:
    if not isinstance(entry, dict):
        return ServerPlan(name, "invalid", "entry is not an object", table)
    if (known := _proxied_entry(path, name, entry, remote_map, table)) is not None:
        note = f"already routed through `airlock serve` (port {known.port})"
        return ServerPlan(name, "proxied", note, table)
    if _is_remote(entry):
        if url_field(entry):
            note = "remote HTTP server; can be routed through `airlock serve`"
        else:
            note = "remote server without a url"
        return ServerPlan(name, "remote", note, table)
    if is_wrapped(entry):
        return ServerPlan(name, "wrapped", "already wrapped", table)
    if not isinstance(entry.get("command"), str) or not entry["command"].strip():
        return ServerPlan(name, "invalid", "no command", table)
    if not isinstance(entry.get("args", []), list):
        return ServerPlan(name, "invalid", "args is not a list", table)
    return ServerPlan(name, "wrap", "", table)


def wrap_entry(
    name: str, entry: dict[str, Any], airlock_command: str, mode: str | None = None
) -> dict[str, Any]:
    """The entry rewritten to run through ``airlock wrap``; every other key is kept."""
    wrapped = copy.deepcopy(entry)
    args = ["wrap", "--name", name]
    if mode is not None:
        args += ["--mode", mode]
    args += ["--", str(entry["command"]), *(str(arg) for arg in entry.get("args", []))]
    wrapped["command"] = airlock_command
    wrapped["args"] = args
    return wrapped


def unwrap_entry(entry: dict[str, Any]) -> dict[str, Any]:
    """Undo :func:`wrap_entry`: the command and args after ``--``."""
    args = [str(arg) for arg in entry.get("args", [])]
    if "--" not in args or args.index("--") == len(args) - 1:
        raise InstallError("wrapped entry has no command after `--`")
    original = args[args.index("--") + 1 :]
    unwrapped = copy.deepcopy(entry)
    unwrapped["command"] = original[0]
    unwrapped["args"] = original[1:]
    return unwrapped


def _dump(data: dict[str, Any], original: bytes) -> bytes:
    text = json.dumps(data, indent=2, ensure_ascii=False)
    newline = "\r\n" if b"\r\n" in original else "\n"
    return (text.replace("\n", newline) + newline).encode("utf-8")


def write_atomic(path: Path, content: bytes) -> None:
    """Replace ``path`` atomically, keeping its permissions."""
    mode = path.stat().st_mode & 0o777 if path.exists() else 0o600
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def backup(path: Path, original: bytes, now: datetime | None = None) -> Path:
    """Write ``<file>.airlock-backup-<UTC timestamp>`` next to the config, byte for byte."""
    stamp = (now or datetime.now(UTC)).strftime("%Y%m%dT%H%M%S%fZ")
    target = path.with_name(f"{path.name}{BACKUP_MARKER}{stamp}")
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(original)
    return target


def latest_backup(path: Path) -> Path | None:
    backups = sorted(path.parent.glob(f"{path.name}{BACKUP_MARKER}*"))
    return backups[-1] if backups else None


def proxy_remote(
    config: ConfigPlan, data: dict[str, Any], remote_map: list[RemoteEntry]
) -> list[RemoteEntry]:
    """Point each remote server in ``data`` at a new local port; returns the new map entries."""
    used = {entry.port for entry in remote_map}
    added: list[RemoteEntry] = []
    port = FIRST_PROXY_PORT
    for server in config.remote:
        entry = servers_at(data, server.table)[server.name]
        key = url_field(entry)
        if key is None:
            continue
        while port in used:
            port += 1
        used.add(port)
        remote = RemoteEntry(str(config.path), server.name, entry[key], port, server.table)
        entry[key] = remote.local_url
        added.append(remote)
    return added


def apply_init(
    config: ConfigPlan,
    airlock_command: str,
    mode: str | None = None,
    *,
    remote_map: list[RemoteEntry] | None = None,
) -> tuple[Path | None, list[RemoteEntry]]:
    """Back up, then wrap stdio servers (and, with ``remote_map``, route remote ones).

    Returns the backup path (``None`` when nothing changed) and the remote
    servers added to the map; the caller saves the map.
    """
    routing = remote_map is not None and bool(
        [s for s in config.remote if url_field(config.entry(s))]
    )
    if not config.to_wrap and not routing:
        return None, []
    data = copy.deepcopy(config.data)
    for server in config.to_wrap:
        servers = servers_at(data, server.table)
        servers[server.name] = wrap_entry(server.name, servers[server.name], airlock_command, mode)
    added = proxy_remote(config, data, remote_map) if remote_map is not None else []
    saved = backup(config.path, config.original)
    write_atomic(config.path, _dump(data, config.original))
    return saved, added


def apply_unwrap_in_place(
    config: ConfigPlan, remote_map: list[RemoteEntry] | None = None
) -> list[str]:
    """Unwrap every wrapped server and un-route proxied ones, without a backup.

    Returns the names changed.
    """
    if not config.wrapped and not config.proxied:
        return []
    data = copy.deepcopy(config.data)
    for server in config.wrapped:
        servers = servers_at(data, server.table)
        servers[server.name] = unwrap_entry(servers[server.name])
    for server in config.proxied:
        entry = servers_at(data, server.table)[server.name]
        known = _proxied_entry(config.path, server.name, entry, remote_map or [], server.table)
        key = url_field(entry)
        if known is not None and key is not None:
            entry[key] = known.upstream
    write_atomic(config.path, _dump(data, config.original))
    return [server.label for server in config.wrapped + config.proxied]


def restore(path: Path, saved: Path) -> None:
    """Put a backup back, byte for byte."""
    write_atomic(path, saved.read_bytes())


STARTER_CONFIG = """\
# Airlock configuration. Every setting is optional; these are the defaults.
# Docs: README.md in the Airlock repository.

# enforce: block, redact and ask. shadow: let everything through, log what
# would have happened (`airlock report` shows it).
mode: enforce

# What happens when a check errors or times out: closed (deny) or open (allow).
fail_mode: closed

# Where the audit log, tool registry and honeytokens live.
# data_dir: ~/.config/airlock

# Policy file. Unset means the default policy bundled with Airlock, which then
# stays current when you upgrade. To customise, copy the bundled file
#   {default_policy}
# edit the copy, and point this at it (it reloads when the file changes).
# `airlock policy check <file>` explains each rule.
# policy: ~/.config/airlock/policy.yaml

# Values that are never treated as tainted (your own addresses and domains).
# trusted_values: [me@example.com, mycompany.example]

# Detector thresholds for tool results (0 to 1).
# redact_above: 0.5
# block_above: 0.85

# Human approvals for `ask` verdicts, on the terminal running the client.
# approvals:
#   terminal: true
#   timeout_seconds: 30
"""


def starter_config_path(home: Path | None = None) -> Path:
    return (home or Path.home()) / ".config" / "airlock" / "airlock.yaml"


def write_starter_config(path: Path) -> bool:
    """Create the starter config; ``False`` (untouched) if anything exists there."""
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return False
    from airlock.policy.loader import default_policy_path

    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(STARTER_CONFIG.format(default_policy=default_policy_path()))
    return True


__all__ = [
    "APPS",
    "BACKUP_MARKER",
    "FIRST_PROXY_PORT",
    "STARTER_CONFIG",
    "AppName",
    "ConfigPlan",
    "InstallError",
    "RemoteEntry",
    "ServerPlan",
    "apply_init",
    "apply_unwrap_in_place",
    "backup",
    "config_paths",
    "default_airlock_command",
    "is_wrapped",
    "latest_backup",
    "load_remote_map",
    "plan",
    "proxy_remote",
    "read_config",
    "remote_map_path",
    "restore",
    "save_remote_map",
    "starter_config_path",
    "unwrap_entry",
    "wrap_entry",
    "write_atomic",
    "write_starter_config",
]
