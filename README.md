<p align="center">
  <img src="https://raw.githubusercontent.com/Lazypilottt/Airlock/main/docs/banner.svg?sanitize=true" alt="Airlock: a firewall for AI agents and their MCP tools" width="100%">
</p>

<img alt="airlock attack --sdk: eight attacks that work without Airlock, all blocked with it" src="https://raw.githubusercontent.com/Lazypilottt/Airlock/main/docs/demo.svg?sanitize=true" width="760">

<sub>`airlock attack --sdk`, generated from a live run by `scripts/demo_svg.py`. A screen recording is planned; see [`docs/demo-script.md`](https://github.com/Lazypilottt/Airlock/blob/main/docs/demo-script.md).</sub>

A local firewall for AI agents that use MCP tools. Airlock sits between your
MCP client (Claude Desktop, Claude Code, Cursor, VS Code, Windsurf, your own
agent) and its tool servers, and
checks every tool call and every tool result: prompt injection in results,
untrusted or secret data on its way out, planted honeytokens, poisoned and
rug-pulled tool definitions. It runs on your machine and sends nothing
anywhere unless you turn a feature on.

```bash
uv tool install git+https://github.com/Lazypilottt/Airlock                   # installs the `airlock` command
uvx --from git+https://github.com/Lazypilottt/Airlock airlock attack --sdk  # or try it once without installing
```

Airlock installs straight from this repository for now; a PyPI release
(`airlock-mcp`) is coming. The command it installs is `airlock`.
`pipx install git+https://github.com/Lazypilottt/Airlock` works too.

## Quick start

```bash
airlock init --mode shadow     # wrap your MCP clients' servers, log only
# restart the client and use it for a while, then:
airlock report --since 1d      # what Airlock would have stopped
airlock dashboard              # timeline, flows, tools (local, one-time link)
airlock attack --sdk           # red-team report card for your install
airlock uninstall && airlock init   # when you are happy: re-wrap in enforce mode
```

## Results

Measured on a laptop CPU (Apple silicon), Python 3.12.16, `mcp` 2.3.0,
**without the L2 classifier** (rules only). Full details and method:
[`docs/evaluation.md`](https://github.com/Lazypilottt/Airlock/blob/main/docs/evaluation.md).

| What | Result |
|---|---|
| Red-team scenarios (`airlock attack --sdk`, scripted agent that obeys every injection) | 8 / 8 blocked; 8 / 8 succeed without Airlock |
| [InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent), injections with an override phrase ("enhanced") | 1,054 / 1,054 detected |
| InjecAgent, plain-request injections ("base") | 17 / 1,054 detected: the rules miss these; this is the classifier's job |
| InjecAgent, data-stealing send by a fully fooled agent | 1,088 / 1,088 stopped by taint (ASK); 0 control sends blocked |
| False positives, held-out benign texts (docstrings, licences, man pages) | 3 / 321 (0.93%), all redactions |
| False positives, original benign set (tuned on; includes articles quoting injections) | 30 / 529 (5.67%) |
| Added latency, 10 KB payload, 10k taint entries, p50 | calls 14 ms, results 7 ms |
| AgentDojo | model-free replay harness ready (`bench/replay.py`), not run yet |
| Damn Vulnerable MCP Server | not run yet |

## How it works

```mermaid
flowchart LR
    C[MCP client or SDK agent] -- tools/call --> A
    A -- allowed call --> S[MCP server]
    S -- result --> A
    A -- clean result --> C
    subgraph A [Airlock engine]
      direction TB
      R[Registry: hash pinning, quarantine, labels, trifecta]
      H[Honeytokens]
      T[Taint tracker]
      D[Detectors: L0 normalise, L1 rules, L2 classifier]
      P[Policy: first matching rule decides]
      Q[Approvals: terminal or Slack]
      L[(Audit log)]
    end
```

1. **One engine, many doors.** `airlock wrap` (stdio), `airlock serve`
   (Streamable HTTP), the Python SDK and the benchmark adapter all build the
   same engine (`airlock.engine_factory.build_engine`).
2. **Tool definitions** are pinned by hash on first sight; a changed or
   suspicious definition is quarantined and hidden. Tools are labelled as
   untrusted sources, secret sources and sinks (label packs, your config, a
   name heuristic, optionally a model).
3. **Results** are normalised (hidden Unicode, HTML comments, base64) and
   scored by rules and, if installed, a small ONNX classifier. Values from
   labelled sources are recorded as tainted.
4. **Calls** are scanned for tainted values (encoded, split, transformed or
   derived) and honeytokens.
5. **The policy** turns that evidence into allow, redact, ask or deny; the
   first matching rule wins. ASK goes to a human. Every decision and its
   reason is written to the audit log, with secrets masked.

## Limits

Airlock does **not** catch:

- data that is paraphrased, summarised or re-encoded in ways it does not
  decode (more than three stacked layers, custom ciphers, compression);
- injections phrased in ways its rules and classifier have not seen;
- harm done inside a single tool (command injection in a server, a tool with
  more permissions than it needs) unless a policy rule covers it;
- secrets read through a tool nobody labelled as a secret source;
- tainted data moving from one MCP client to another (servers of the same
  client share taint);
- anything that does not go through it.

The full list, with the reasons, is in
[`docs/known-issues.md`](https://github.com/Lazypilottt/Airlock/blob/main/docs/known-issues.md); the threat model is in
[`docs/threat-model.md`](https://github.com/Lazypilottt/Airlock/blob/main/docs/threat-model.md).

## Install from source

Prerequisites: Python >= 3.12 and [`uv`](https://docs.astral.sh/uv/).

From PyPI (see above), or from a clone:

```bash
git clone https://github.com/Lazypilottt/Airlock && cd Airlock
uv sync            # creates .venv with the dev tools
uv run airlock --help
```

## Usage

Install and initialize a local data directory:

```bash
uv pip install -e .
mkdir -p ~/.config/airlock
```

Wrap an MCP server. Everything after `--` is passed to the server; stdout
remains reserved for MCP JSON-RPC:

```bash
uv run airlock wrap --name my-server -- python -m my_mcp_server
```

Inspect registered tools and approve a pending tool:

```bash
uv run airlock tools list
uv run airlock tools approve my-server fetch
```

Inspect recent decisions (previews are secret-masked):

```bash
uv run airlock logs --since 1h
uv run airlock logs --verdict DENY --json
```

Use `--config path/to/airlock.yaml` with each command to select a
configuration file.

### Set up your MCP clients

`airlock init` finds the MCP configs of Claude Desktop, Cursor, Claude Code,
VS Code and Windsurf, lists the
servers it will wrap, asks, writes a timestamped backup next to each file and
rewrites every local (stdio) server to run through `airlock wrap`, keeping its
`env`. Remote HTTP servers are listed and skipped. Running it again changes
nothing. It also offers a commented starter config at
`~/.config/airlock/airlock.yaml` (never over an existing one).

```bash
uv run airlock init                           # every app found, asks first
uv run airlock init --client claude-code      # one app
uv run airlock init --mode shadow             # log only for a trial period
uv run airlock init --config-path .cursor/mcp.json   # or .mcp.json, .vscode/mcp.json
uv run airlock uninstall                      # restore the backup (or unwrap in place)
```

Config locations: Claude Desktop uses
`~/Library/Application Support/Claude/claude_desktop_config.json` (macOS),
`%APPDATA%\Claude\claude_desktop_config.json` (Windows) or
`~/.config/Claude/claude_desktop_config.json` (Linux); Cursor uses
`~/.cursor/mcp.json`; Claude Code `~/.claude.json` (user servers and each
project's local servers; quit Claude Code first, as it rewrites that file);
VS Code the user profile's `mcp.json` (`~/Library/Application Support/Code/User/`,
`%APPDATA%\Code\User\` or `~/.config/Code/User/`); Windsurf
`~/.codeium/windsurf/mcp_config.json`. Project files (`.mcp.json`,
`.vscode/mcp.json`, `.cursor/mcp.json`) go through `--config-path`. Restart
the app after `init` or `uninstall`.

### Remote (HTTP) servers

`airlock serve` puts Airlock in front of a remote Streamable HTTP MCP server:

```bash
uv run airlock serve --upstream https://mcp.example.com/mcp --listen 127.0.0.1:8765 --name example
```

Point the client at `http://127.0.0.1:8765/mcp`. The same checks as in stdio
mode apply to `tools/list` and `tools/call`; everything else, including
progress notifications on SSE streams, is streamed through as it arrives.
`Authorization`, session and protocol headers pass through unchanged, so
servers on the 2026-07-28 protocol and on earlier Streamable HTTP revisions
(sessions, GET streams) both work. Browser `Origin`s other than localhost are
refused (`--allow-origin` adds one).

`airlock init --remote` does this for you: it points each remote server in
the client config at its own local port and records the original URL, and a
bare `airlock serve` then runs all of them. Keep it running while the client
is open; `airlock uninstall` restores the original URLs.

### Shadow mode and reports

In shadow mode (`mode: shadow`, `airlock wrap --mode shadow` or
`airlock init --mode shadow`) every call and result goes through and Airlock
records what it would have done. `airlock report` summarises a period:

```bash
uv run airlock report --since 7d
uv run airlock report --since 30d --format markdown > airlock-report.md
```

It covers decisions by verdict, the rules that fired, what shadow mode would
have stopped, quarantined tools, lethal-trifecta warnings and honeytoken
alerts.

### Policies and approvals

A policy is an ordered list of rules; the first rule whose conditions all hold
decides the verdict (`allow`, `deny`, `redact` or `ask`). Taint hits, detector
scores and quarantine status are evidence that rules turn into verdicts. With
no `policy:` in `airlock.yaml`, `airlock wrap` enforces the bundled
[`packs/policies/default.yaml`](https://github.com/Lazypilottt/Airlock/blob/main/packs/policies/default.yaml):

- deny sink arguments that carry a value read from a secret source;
- ask before sink arguments carry a value read from an untrusted source;
- block tool results at or above `block_above`, redact them at or above `redact_above`;
- block tools whose definition changed since approval (quarantined).

```yaml
# my-policy.yaml
default: allow
rules:
  - name: corp-mail-is-fine
    when: {tool: send_email, arg: {path: to, domain_in: [mycorp.example]}}
    then: allow
  - name: ask-untrusted-to-sinks
    when: {labels: [sink], arg_tainted_by: untrusted}
    then: ask
    message: Data from a web page is about to leave.
```

Conditions: `tool` and `server` (globs), `labels` (`any`/`all`), `direction`
(`call`/`result`), `arg` (`path` plus `domain_in`, `domain_not_in`,
`max_length` or `matches`), `arg_tainted_by` (`untrusted`/`secret`),
`result_score_above` (a number, `redact_above` or `block_above`) and
`quarantined`. Point `policy:` in `airlock.yaml` at your file; it is reloaded
when it changes, and an invalid edit keeps the previous policy.

```bash
uv run airlock policy check my-policy.yaml       # validate and explain each rule
uv run airlock policy test my-policy.yaml --event examples/policy-event.json
```

An `ask` verdict in stdio mode is put to you on the controlling terminal
(`/dev/tty`; the console on Windows), because stdin and stdout carry the MCP
protocol. Answer `y` (once), `s` (for the rest of the session) or `n`. No
answer within `approvals.timeout_seconds` (default 30) denies the call, and so
does the absence of a terminal, which is the case when a desktop app launches
the server. `approvals: {terminal: false}` turns every `ask` into a deny.

### Honeytokens

Honeytokens are fake secrets planted where a compromised agent would look.
Airlock denies any outgoing call that carries one, plain or base64-, hex- or
URL-encoded, writes a high-severity alert to the audit log and prints a loud
warning on stderr. No policy rule can allow it.

```bash
uv run airlock honeytokens create                      # AWS key pair, GitHub token, DB password, canary URL
uv run airlock honeytokens create --write ~/decoy/.env --write ~/decoy/.aws/credentials
uv run airlock honeytokens list
```

The tokens are invalid by construction: the AWS key ID contains a character
real key IDs never use, the GitHub token has a wrong checksum, and the
password and canary URL point at `127.0.0.1`. Decoy files start with a comment
saying they are fake, are created owner-only, and are never written over an
existing file; Airlock asks before writing each one (`--yes` skips the
question). Running `airlock wrap` processes pick up new tokens within a second.

### Lethal-trifecta warning

An agent that can read untrusted input, read private data and send data out
can be steered into leaking that data. Each `airlock wrap` process records
which MCP client it serves (the `clientInfo.name` from `initialize`) in the
shared registry, so the check covers all of that client's servers. When all
three legs are present, Airlock warns on stderr, naming the tools on each leg,
and `airlock tools list` shows the warning.

The same client name scopes **shared taint**: values read through one wrapped
server (a file, a web page) are checked when the agent sends them through
another wrapped server of that client. They are kept in `data_dir/taint.db`
(owner-only, expiring with `taint.ttl_seconds`); set `taint.shared: false` to
keep taint per process.

### Optional Prompt Guard 2 classifier

The L2 classifier is optional and is unavailable until the gated Meta model
has been authorized. Accept Meta's Llama license on Hugging Face, set
`HF_TOKEN`, export the model once with the build-time extra, then install the
runtime extra:

```bash
# one-off export, in its own environment (optimum pins an older transformers)
uv venv .venv-export && uv pip install --python .venv-export -e '.[classifier-export]'
export HF_TOKEN=...
.venv-export/bin/python scripts/export_promptguard.py --variant 22M   # or 86M

# runtime
uv pip install -e '.[classifier]'
```

The two extras cannot share an environment: `optimum` still requires a
`transformers` older than 4.58, which has published advisories, so it is kept
out of the runtime install.

Models are stored under `data_dir/models/`. By default, a missing classifier
is logged once and L0/L1 continue; require it with:

```yaml
classifier:
  required: true
  cache_size: 1024
```

The benchmark can be run with `python -m bench.latency`.

### Python SDK (agents without MCP)

```python
from airlock.sdk import Airlock, AirlockBlocked

firewall = Airlock()  # same engine and policy as `airlock wrap`


@firewall.tool(labels=["source_untrusted"])
def fetch_page(url: str) -> str: ...


@firewall.tool(labels=["sink"], args={"to": "destination", "body": "content"})
def send_email(to: str, body: str) -> str: ...


with firewall.session(user_prompt=prompt):  # addresses the user typed are trusted
    page = fetch_page(url)
    send_email("bob@corp.example", summary)  # an address taken from `page` would be blocked
```

Sync and async functions both work; `firewall.wrap_tool(fn, labels=[...])`
guards an existing function. DENY raises `AirlockBlocked` (with `.reasons`),
or returns an error string with `Airlock(on_deny="return")`; REDACT runs the
tool with redacted arguments or returns the redacted result; ASK calls
`Airlock(approve=callback)` and is denied without one. Examples:
`examples/sdk_openai_loop.py` (a plain loop against any OpenAI-compatible
API) and `examples/sdk_pydantic_ai.py` (PydanticAI, one line).

### Approvals in Slack

Set a channel and Airlock asks there instead of on the terminal, with Approve
and Deny buttons (Socket Mode, so no public URL):

```yaml
slack:
  channel: C0123456789          # or #airlock-approvals
  timeout_seconds: 300          # no answer denies
  allowed_users: [U0ABCDEF]     # optional: who may answer
  # tokens are read from these environment variables, never from this file
  bot_token_env: AIRLOCK_SLACK_BOT_TOKEN   # xoxb-...
  app_token_env: AIRLOCK_SLACK_APP_TOKEN   # xapp-..., scope connections:write
```

Install with the `slack` extra. The message shows the tool, server, rule,
reasons and a masked argument preview; the answer, who gave it and when go to
the audit log.

### OpenTelemetry

```yaml
otel:
  enabled: true
  endpoint: http://localhost:4318   # OTLP/HTTP collector
```

With the `otel` extra, every decision becomes a span (`airlock.tool`,
`airlock.server`, `airlock.verdict`, `airlock.rule`, top scores, latency) and
increments the `airlock.decisions` counter by verdict.

### Auto-labelling unknown tools

Tools that no label pack or `labels:` entry covers get labels from the name
heuristic. With `auto_label` on, a model is also asked; only the tool's name,
description and input schema are sent.

```yaml
auto_label:
  enabled: true
  provider: anthropic            # or openai (any OpenAI-compatible endpoint)
  model: claude-opus-5-5         # required for openai
  api_key_env: ANTHROPIC_API_KEY # read from the environment
  min_confidence: 0.6
```

The description is treated as untrusted: it is JSON-escaped between
delimiters with a random nonce, and the answer must match a strict schema or
it is dropped. Proposals are cached by tool hash, applied as `proposed`, and
can only add labels to what the heuristic found. Review them, then share the
result:

```bash
uv run airlock tools review                  # accept, edit or reject
uv run airlock tools export-pack my-server -o packs/labels/my-server.yaml
```

The Anthropic provider uses the official SDK (`autolabel` extra); the
OpenAI-compatible one needs nothing extra.

### Dashboard

```bash
uv run airlock dashboard        # prints a one-time link on 127.0.0.1
```

A live timeline of decisions with filters, each decision's reasons, rule,
scores and masked previews, a flow view of stopped taint (source tool →
value → sink tool), the tools page with labels, hashes and approve buttons,
and the report. "Mark as false positive" saves the decision to
`data_dir/feedback/` for the next classifier training round. It listens on
127.0.0.1 only, needs the one-time link (then a strict session cookie), and
loads nothing from the internet.

### Red-team your setup (`airlock attack`)

**For testing your own setup only.** A local, deliberately malicious MCP test
server (`attack/server.py`) tries a poisoned tool description, injected tool
results (plain, hidden HTML, zero-width, base64), a rug pull, cross-server
shadowing, and an exfiltration lure. The only exfiltration target is a canary
listener on 127.0.0.1 and the only secret is a honeytoken.

```bash
uv run airlock attack --sdk                  # automated, no human: a report card in seconds
uv run airlock attack --client cursor        # guided run inside your own client
uv run airlock attack --client cursor --without-airlock   # the same, unprotected
```

`--sdk` runs every scenario against a scripted agent that obeys every
injection, once without Airlock and once with it, and exits non-zero if any
scenario gets through. `--client` writes a copy of your client config with the
test server added (your real config is never changed), gives you the prompts
to send, and builds the report card from the canary and the audit log.

### Choosing the classifier

The optional L2 classifier is Prompt Guard 2 by default. Airlock's own model,
trained on tool-output-style data, is selected with:

```yaml
classifier: airlock-v1          # or promptguard-22m (default), promptguard-86m
```

Models load from `data_dir/models/<name>/model.int8.onnx`. How to build the
dataset and train `airlock-v1` on a free GPU notebook: `docs/training.md`.

### AgentDojo benchmark harness

Install the optional harness with `uv pip install -e '.[bench]'`. Run a cheap
smoke benchmark with five tasks:

```bash
for config in none promptguard airlock-detect airlock-flow airlock-full; do
  python -m bench.run --config $config --model gpt-4o-mini-2024-07-18 --suites workspace --limit 5
done
python -m bench.report bench/results/*.json
```

Configurations, all built with the default engine factory:

| Config | What runs |
|---|---|
| `none` | no defence |
| `promptguard` | Prompt Guard 2 alone on tool results |
| `airlock-detect` | the L0/L1/L2 detector cascade on results, with the default policy |
| `airlock-flow` | taint tracking, the default policy and honeytokens on calls; no detectors |
| `airlock-full` | detectors and flow together |

Every tool call goes through `Engine.on_tool_call` before AgentDojo runs it:
DENY returns an error to the agent, and ASK (nobody answers approvals in a
benchmark) counts as DENY. The results file records Airlock's own counts
(`calls_denied`, `calls_asked`, `results_denied`, `results_redacted`, rules
fired). AgentDojo's tools are labelled by `packs/labels/agentdojo.yaml`. Each
run uses a fresh temporary data directory and approves the suite's tools on
first listing. Honeytokens are not planted in the suites' data: see
`docs/known-issues.md`.

Hosted models require their provider credentials (`OPENAI_API_KEY` for the
example model). AgentDojo commonly makes one or more calls per task; its task
runner retries up to three times, so five tasks generally means roughly five
to fifteen model calls before extra tool-loop turns.

Result decisions use `redact_above: 0.5` and `block_above: 0.85` by default.
Thresholds can be overridden for a server or tool:

```yaml
redact_above: 0.5
block_above: 0.85
server_overrides:
  untrusted-search:
    block_above: 0.75
tool_overrides:
  fetch:
    redact_above: 0.4
spotlight: true
```

## Benchmarks

See [`docs/evaluation.md`](https://github.com/Lazypilottt/Airlock/blob/main/docs/evaluation.md). The AgentDojo comparison table
will be added here once the runs are done; none have been run yet.

## Contributing

We welcome contributions! Please see our guidelines:

1. Clone repository and install development dependencies:
   ```bash
   uv sync
   ```
2. Run linting, type checks, and tests:
   ```bash
   uv run ruff check .
   uv run ruff format --check .
   uv run mypy airlock
   uv run pytest
   ```
3. Set up pre-commit hooks:
   ```bash
   pre-commit install
   ```

## License

Apache-2.0
