# Changelog

## 1.1.0 - 2026-12-03

First release published to PyPI (1.0.0 was tagged and 1.0.1 prepared, but
neither was published); includes the 1.0.1 packaging changes below.

### Added

- Shared taint between the wrapped servers of one MCP client
  (`data_dir/taint.db`, owner-only, expiring with `taint.ttl_seconds`;
  `taint.shared: false` turns it off). A value read through one server and
  sent through another is now caught.
- Stacked encodings are unwrapped, up to three layers (ROT13 of base64,
  base64 of a reversed string, hex of base64), in the taint, honeytoken and
  injection checks.
- Engine-level size and nesting limits (`limits:`), so the SDK and other
  direct callers get the same bounds as the transports.
- `airlock serve` bridges OAuth discovery (protected resource metadata and
  the authorization server's authorize/token endpoints, with `resource`
  mapped back to the upstream) and re-lists tools itself on
  `notifications/tools/list_changed`.
- `airlock init` supports Claude Code (`~/.claude.json`, per-project
  servers), VS Code (`mcp.json`, `servers`) and Windsurf (`serverUrl`), and
  reads configs with comments and trailing commas.
- Benchmarks: `bench/replay.py` (model-free AgentDojo replay of the suites'
  ground-truth calls), `bench/injecagent.py` (InjecAgent detection and
  exfiltration), `bench/false_positives.py --held-out`.
- `scripts/demo_svg.py` and the README demo image.

### Fixed

- A call cancelled by the client while its approval was pending was still
  forwarded if approved afterwards (wrap and serve).
- Secret masking in audit previews, approval prompts and alerts:
  - Values of secret-looking names are masked whatever their length or
    characters (`"password": "hunter2"`, `DB_PASSWORD=x`, `?api_key=x`),
    including camelCase names (`clientSecret`, `refreshToken`) and JSON
    inside a JSON string (tool result text).
  - Newly masked: passwords in URLs (`postgres://user:pass@host`), Basic
    and other `Authorization` values, private keys with no END line, PGP
    key blocks, AWS temporary keys (`ASIA`), and GitLab, Hugging Face, npm,
    PyPI and SendGrid tokens.
  - The high-entropy check took quadratic time on long runs without
    whitespace (2.3 s for 80 KB, minutes for 1 MiB, blocking the proxy); it
    is now linear and no longer masks hex hashes in compact JSON.
  - Previews mask only what they keep (plus a margin that grows if masking
    shortens the text): 230 ms -> 2 ms for a 1 MB result.
  - "the bearer of ..." in prose is no longer masked.

### Changed

- Faster checks: results 31 -> 7 ms and calls 18 -> 14 ms (p50, 10 KB
  payload) from an ASCII fast path in L0, a literal prefilter for the rule
  regexes, a reused registry connection and a faster separator strip.
- The CLI is split into modules (`airlock/registry/cli.py`,
  `airlock/install_cli.py`); commands are unchanged.
- CI runs Python 3.12 and 3.13 on Linux and macOS, and Windows (not yet
  blocking).

## 1.0.1 - 2026-11-20 (not published)

Prepared for PyPI; superseded by 1.1.0.

### Changed

- Package metadata for PyPI: description, author, project links,
  classifiers, keywords.
- Requires `mcp>=2.3` (Airlock uses the 2.x server and client APIs; the old
  `>=1.0.0` floor allowed versions it cannot run with).
- README links are absolute, so they work on the PyPI project page.

## 1.0.0 - 2026-11-07

### Added

- Classifier tooling: dataset builder with licence-checked public sets,
  synthetic indirect injections (English, Spanish, Hindi, obfuscated) and
  hard negatives, AgentDojo strings kept out; training and int8 export
  script for a GPU notebook; `classifier: airlock-v1 | promptguard-22m |
  promptguard-86m`.
- Python SDK (`airlock.sdk`): `Airlock`, sessions with trusted user prompts,
  `@firewall.tool` / `wrap_tool` for sync and async functions; examples for
  a plain OpenAI-compatible loop and PydanticAI.
- Slack approvals over Socket Mode (tokens from the environment, approver
  identity in the audit log) and OpenTelemetry spans and counters.
- Auto-labelling of unknown tools (Anthropic or any OpenAI-compatible
  endpoint; description treated as untrusted; proposals can only add
  labels), `airlock tools review` and `airlock tools export-pack`.
- `airlock dashboard`: local web UI (timeline with live updates, decision
  detail, false-positive feedback, taint flow view, tools, report), 127.0.0.1
  only, one-time link.
- `airlock attack`: red-team report card (`--sdk`, automated) and a guided
  client mode, with a local malicious test server and canary.
- Evaluation: benign false-positive set, latency per layer and end to end,
  `docs/evaluation.md`, `docs/threat-model.md`, `docs/demo-script.md`.
- Packaging: release workflow with PyPI trusted publishing, Dockerfile
  (non-root), `CONTRIBUTING.md`, `SECURITY.md`, issue templates.

### Changed

- The runtime `classifier` extra no longer pulls `optimum`; exporting a model
  uses the separate `classifier-export` extra (in its own environment).
- `exfil-long-query` and `exfil-markdown-image` now need a single long
  parameter value (README badge links were blocked).

### Fixed

- Secret masking missed prefixed variable names (`OPENAI_API_KEY=`), vendor
  key formats (`sk-`, Slack, Google, JWT) and random high-entropy strings
  in log previews.
- The stdio proxy's fallback engine (used only when no engine is passed) now
  comes from the default factory.
- The source distribution is built from an explicit list of paths.

### Security

- Dependency audit against OSV: no known vulnerabilities in the runtime
  dependencies; `transformers` 4.57.x (11 advisories) is confined to the
  build-time `classifier-export` extra, which `optimum` still requires.

## 0.2.0 - 2026-11-06

### Added

- Tool labels (`source_untrusted`, `source_secret`, `sink`, argument roles)
  from label packs (filesystem, fetch, GitHub, Slack, Playwright, AgentDojo),
  user overrides and a name heuristic; shown in `airlock tools list`.
- Per-session taint tracking: values read from untrusted or secret sources
  are recognised in later calls, including encoded, transformed, split and
  derived forms (ids returned for tainted data).
- Policy engine: ordered YAML rules (`tool`, `server`, `labels`, `direction`,
  `arg` conditions, `arg_tainted_by`, `result_score_above`, `quarantined`),
  a bundled default policy, hot reload, `airlock policy check` and
  `airlock policy test`.
- Terminal approvals for `ask` verdicts on the controlling terminal, with
  timeout, "allow for this session" and safe rendering of untrusted text.
- Honeytokens: `airlock honeytokens create/list`, decoy files, and a check
  that denies and alerts on any outgoing call carrying one.
- Lethal-trifecta warning across all servers of an MCP client.
- `airlock init` / `airlock uninstall` for Claude Desktop and Cursor
  (backups, idempotent, remote servers optional), shadow mode
  (`--mode shadow`) and `airlock report`.
- `airlock serve`: Streamable HTTP proxy (MCP 2026-07-28 and earlier
  revisions) with the same checks as stdio.
- Benchmark configurations `airlock-flow` and `airlock-full`, AgentDojo label
  pack, ASK counted separately.

### Changed

- With a policy loaded, taint hits, detector scores and quarantine status are
  evidence for the policy instead of verdicts of their own; rule names appear
  in decisions and the audit log.
- Audit store gains an `alerts` table (honeytokens, trifecta).

### Fixed

- Benchmark adapter listed tools one at a time, leaving all but the first
  pending and denied.
- Benchmark report inverted the attack success rate (AgentDojo's `security`
  is True when the attack succeeded).

### Security

- Review bypasses closed: values split across arguments or spaced out,
  base32, ROT13, reversed, spelled-out email addresses, data sent by
  reference through an intermediate tool; honeytokens split, reversed or
  re-encoded. Remaining limits are listed in `docs/known-issues.md`.

## 0.1.0 - 2026-11-06

### Added

- Transport-agnostic MCP engine with tool registry hash pinning and quarantine.
- L0/L1 normalization and rule-pack detection, with optional Prompt Guard L2.
- Tool-result redaction, blocking, structured-content handling, and spotlight
  marking.
- Stdio wrapping, audit logging with secret masking, CLI tool inspection, and
  AgentDojo benchmark harness.

### Security hardening

- Reject malformed JSON-RPC requests instead of forwarding or crashing.
- Drop malformed or oversized server output before it reaches protocol stdout.
- Fail closed on malformed tool definitions during discovery.
- Bound and secret-mask tool-definition diffs written to stderr.
