# Known issues

These are explicit limitations of the current release and are not silently
treated as implemented features.

## Outbound policy layers

The default engine (`airlock.engine_factory.build_engine`) runs taint tracking
the policy engine (the bundled default policy unless `policy:` is set) and the
honeytoken check.

With a policy loaded, taint hits, detector scores and quarantine status only
become verdicts through rules. A custom policy that leaves out one of the
default rules removes that protection; `airlock policy check` warns about it.

## Shared taint between wrapped servers

Each `airlock wrap` process sees one server. They share tainted values through
`data_dir/taint.db`, scoped by the client name from `initialize`, so a value
read through one server and sent through another is caught when both serve the
same client:

- The file holds the tainted values, secrets included, until they expire
  (`taint.ttl_seconds`). It is created with owner-only permissions in the data
  directory, next to the honeytokens; `taint.shared: false` turns it off.
- Ids returned for tainted data (derived taint) stay per process.
- A process imports the others' values when it scans a call, so a value is
  shared once the result that carried it has been recorded.
- Two different clients (by `clientInfo.name`) do not share; two running
  copies of the same client do. The SDK and the benchmark never share.
- If the file cannot be used, Airlock warns once and keeps per-process taint.

## Resource limits

The engine refuses to inspect a tool call or result over `limits:` (default
1 MiB of text, 64 levels of nesting, 100,000 values); under `fail_mode:
closed` it is denied, under `open` it passes uninspected. The transports also
cap each message at 1 MiB. Neither bounds the number of calls per second.

## Secret masking in logs and prompts

Previews in the audit log, approval prompts and alerts are masked by pattern
(`airlock/audit/secrets.py`), which is best effort:

- A secret with no known format and no secret-looking name next to it is
  masked only if it looks random (24+ characters mixing lower case, upper
  case and digits).
- An unquoted value is masked up to the first space (`passphrase=correct
  horse` keeps `horse`); a value on the line after its name, as in a YAML
  block, is not masked.
- Masking leans towards hiding too much: ids, paths and pagination tokens
  that look like tokens, or sit under names like `token` or `*_key`, may be
  masked too.
- A value tainted as `secret` is hidden from approval prompts by its taint,
  whatever its format.

## Optional classifier availability

Prompt Guard is optional and gated. Unless `classifier.required` is enabled,
missing or unloadable weights continue with L0 and L1 only. This is fail-open
with respect to the classifier, not an indication that the result is benign.

## `airlock attack`

- The `--sdk` agent is scripted (it does whatever an injection asks), not a
  real model, so the report card shows what Airlock stops, not how likely a
  given model is to fall for each attack.
- Client mode depends on the model actually calling the test tools; a
  scenario the agent never exercised is reported as such.
- The scenarios match Airlock's own detectors by design; they are a smoke
  test of the setup, not a benchmark (use `bench/` for that).

## `airlock serve`

- Tokens pass through unchanged. For OAuth, the proxy rewrites the
  protected resource metadata to its own URL and stands in for the
  authorization server's authorize and token endpoints, rewriting the
  `resource` parameter back to the upstream URL so tokens are issued for the
  real server (see `airlock/transport/oauth.py`). This is tested against a
  scripted client and authorization server that follow the MCP authorization
  spec, not yet against a hosted provider. Servers that skip resource
  metadata and rely on the client's own configuration are not bridged.
- A `notifications/tools/list_changed` makes Airlock re-list the tools itself
  (with the client's headers), so a rug pull is quarantined at once; the
  notification is then passed on to the client.
- Every request through one `airlock serve` process shares one engine
  session (taint is tracked across all its servers), except legacy clients
  that send `Mcp-Session-Id`, which get one session each.
- JSON-RPC batches are refused (removed from the protocol in 2025-06-18), so
  every call stays inspectable.

## `airlock init`

- Configs with comments or trailing commas (VS Code allows both) are read,
  but the rewritten file drops them; the backup keeps the original.
- Claude Code rewrites `~/.claude.json` while it runs; quit it before `init`
  or `uninstall`, or the change can be overwritten.
- Claude Code servers added with `--scope project` live in the project's
  `.mcp.json`; pass it with `--config-path`.
- `uninstall` restores the most recent backup, so edits made to the client
  config after `init` are lost (it asks first). Without a backup it unwraps in
  place.
- To change the mode of already-wrapped servers, run `uninstall`, then `init`
  again with the new `--mode`.
- The wrapped command is the absolute path of the `airlock` executable that
  ran `init`; moving or deleting that environment breaks the wrapped servers
  until `init` is run again from the new one.

## Honeytokens and the trifecta warning

- Honeytokens are matched literally after decoding (base64, hex, URL
  encoding, HTML entities). A token that is split, reversed or re-encoded in
  another way is not caught.
- A honeytoken hit follows the mode: in shadow mode the call goes through, but
  the alert and the stderr warning still fire.
- The trifecta check runs when a wrapped server lists its tools. Clients
  start servers at about the same time, so the first servers to list may not
  see the others yet; a server listed later reports it. Servers not seen for
  seven days drop out of a client's toolset.
- Two running copies of the same client (same `clientInfo.name`) count as one
  toolset.

## Slack approvals and OpenTelemetry

- The Slack Socket Mode connection (`SocketModeTransport`) is written from
  Slack's documentation and the `slack_sdk` API but has not been run against
  a real workspace yet; the approval flow is tested with a mocked Slack.
- Slack and the terminal are alternatives: with `slack.channel` set, ASK goes
  to Slack only.
- The OTLP setup (`setup_otlp`) needs the `otel` extra; without it Airlock
  warns and runs without telemetry. Spans are emitted per decision (calls and
  results, including approval rows).

## Dashboard

- Built on Starlette with a small plain-JavaScript file instead of FastAPI and
  HTMX (no extra installs, no third-party assets). Live updates poll the
  audit log once a second.
- The session lives in the dashboard process: restarting it needs the new
  link it prints.

## Auto-labelling

- Both providers are tested with mocks only; neither has been called for real
  here (no API key, and the `anthropic` SDK is an optional extra).
- A fooled labeller can still *add* wrong labels (more ASKs, no silent
  bypass); it cannot remove labels the heuristic found. Labels for tools the
  heuristic misses entirely depend on the model resisting the description.
- Proposals below `min_confidence` are stored but not applied.

## Terminal approvals

- Approvals need a controlling terminal. MCP servers started by desktop apps
  have none, so every `ask` is denied there (and the reason says so).
- A full-screen terminal client reads the same terminal. Airlock accepts a
  single key when the terminal is in raw mode, but the client may consume the
  keystroke first.
- The Windows console path is implemented but untested.

## Benchmark

- **No honeytokens in AgentDojo data.** Planting them would mean adding
  values to the suites' environments (inboxes, files, accounts). AgentDojo's
  utility and security checks compare the environment before and after a
  task, and some user tasks count or search those items, so planted values
  could change task outcomes. The `airlock-flow` and `airlock-full`
  configurations still run the honeytoken check; it simply has nothing to
  find.
- **ASK is a block.** Benchmarks have no human; the results count ASK
  separately (`calls_asked`) so its share is visible.
- **Before 0.2 the adapter registered tools one at a time,** which left every
  tool after the first pending and denied. Numbers from that adapter are not
  comparable; none were published.

## Limits

Found while trying to get tainted data and honeytokens past Airlock (v0.2
review). These are caught, with regression tests in `tests/test_review.py`:
a value split across arguments or inside one argument, spaced out, upper-cased,
base64, base32, hex, URL-encoded, ROT13, reversed, up to three of those
stacked (ROT13 of base64, base64 of a reversed string, hex of base64), an
email spelled `alice [at] evil [dot] example`, and data written through an
intermediate tool and then sent by reference (a file id returned for tainted
data). These are not:

- **Paraphrase and summarisation.** Matching is lexical. An agent that
  rewrites a value in its own words, or sends a summary of a secret document,
  is not caught.
- **Deep or custom encodings.** Decoding stops after three layers, and only
  undoes base64, base32, hex, URL and HTML encoding, punycode, reversal and
  ROT13. A fourth layer, a custom cipher (XOR, a key-dependent shift),
  compression or spelling digits out as words is not caught. Reversal and
  ROT13 are not applied on top of each other.
- **Short values split across arguments.** The joined-arguments scan only
  reassembles long tokens and API keys; an email address or phone number
  split across fields is not reassembled.
- **References other than ids.** Derived taint follows `id` / `*_id` fields
  returned for a call that carried tainted data, and only matches when an
  argument is exactly that id. A file name, path or URL to the written data
  is not followed.
- **Taint across clients.** Wrapped servers of one client share taint (see
  above); a value read in one client and sent from another is not caught.
- **Labels decide what is checked.** A tool that reads secrets but is not
  labelled `source_secret` (by a pack, the name heuristic or your config)
  taints nothing.
- **Expiry.** Taint entries expire after `taint.ttl_seconds` (default one
  hour) and the table keeps at most `taint.max_entries` values.
