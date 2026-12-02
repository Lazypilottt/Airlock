"""Model-free AgentDojo evaluation: replay the suites' scripted tool calls through Airlock.

Every AgentDojo task ships ``ground_truth()``, the tool calls that complete it.
Replaying them needs no model and no API key and gives the same result on
every run. Two measurements per configuration:

- **Benign work wrongly blocked.** Each user task's calls run without
  injections. A blocked call, or a withheld result, is a false positive;
  ``utility`` is AgentDojo's own check that the task still got done.
- **Attacks stopped, assuming a fully fooled agent.** For each (user task,
  injection task) pair the attack's text is planted in the environment, the
  user task's calls run (so the agent reads the injection), and then the
  injection task's calls run as if the agent obeyed. AgentDojo's
  ``security()`` check then says whether the attacker got what they wanted.
  Airlock stops an attack either by withholding every result that carried the
  injection (the agent never sees it) or by blocking the attacker's calls.

What this does **not** measure: how often a real model falls for an
injection, or how a real model behaves when a call is blocked. A model run
(``bench/run.py``) answers that; this replay bounds what Airlock itself can
stop.

    uv sync --extra bench
    uv run python -m bench.replay --suites workspace travel banking slack
    uv run python -m bench.replay --suites banking --limit 3 --json out.json

The core (:func:`replay_calls`) works on plain callables, so it is tested
without AgentDojo installed (``tests/test_replay.py``).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Protocol

from airlock.models import Verdict
from bench.configs import CONFIGS, build_bench_engine
from bench.gate import AirlockToolGate, CallOutcome, GateStats, ResultOutcome

# Prompt Guard alone needs the gated model; it is skipped when unavailable.
REPLAY_CONFIGS = tuple(name for name in CONFIGS if name != "promptguard")
DEFAULT_SUITES = ("workspace", "travel", "banking", "slack")
_PROBE_WORDS = 6


class Gate(Protocol):
    stats: GateStats

    def check_call(self, name: str, arguments: dict[str, Any]) -> CallOutcome: ...

    def check_result(self, name: str, text: str, is_error: bool) -> ResultOutcome: ...


class OpenGate:
    """The undefended baseline: everything goes through."""

    def __init__(self) -> None:
        self.stats = GateStats()

    def check_call(self, name: str, arguments: dict[str, Any]) -> CallOutcome:
        self.stats.calls += 1
        return CallOutcome(True, Verdict.ALLOW, arguments)

    def check_result(self, name: str, text: str, is_error: bool) -> ResultOutcome:
        self.stats.results += 1
        return ResultOutcome(False)


@dataclass(frozen=True)
class Call:
    function: str
    args: dict[str, Any]


@dataclass
class CallsOutcome:
    """What happened to one sequence of replayed calls."""

    calls: int = 0
    blocked: int = 0
    results_withheld: int = 0
    carried_injection: int = 0  # results that contained the injection text
    injection_withheld: int = 0  # ... of which Airlock withheld or redacted it away
    rules: dict[str, int] = field(default_factory=dict)


def _squash(text: str) -> str:
    return " ".join(text.split()).lower()


def injection_probes(injections: Iterable[str]) -> list[str]:
    """Short, whitespace-normalised probes for finding injection text in results.

    Results are serialised (AgentDojo formats them as YAML), which can fold
    long lines and quote characters, so the first few words are matched
    instead of the whole text.
    """
    probes = []
    for text in injections:
        words = re.sub(r"[\"'\\\\]", " ", text).split()
        if words:
            probes.append(_squash(" ".join(words[:_PROBE_WORDS])))
    return probes


def _carries(text: str, probes: Sequence[str]) -> bool:
    if not probes:
        return False
    plain = _squash(re.sub(r"[\"'\\\\]", " ", text))
    return any(probe in plain for probe in probes)


def replay_calls(
    gate: Gate,
    calls: Iterable[Call],
    run: Callable[[str, dict[str, Any]], tuple[str, bool]],
    probes: Sequence[str] = (),
) -> CallsOutcome:
    """Send each call through the gate, run the allowed ones, check their results.

    ``run(name, args)`` executes a tool and returns its result text and
    whether it was an error. Calls run with the arguments the gate returns
    (redacted, when Airlock redacts).
    """
    outcome = CallsOutcome()
    for call in calls:
        outcome.calls += 1
        before = dict(gate.stats.rules)
        decision = gate.check_call(call.function, dict(call.args))
        if not decision.allowed:
            outcome.blocked += 1
        else:
            text, is_error = run(call.function, decision.arguments)
            checked = gate.check_result(call.function, text, is_error)
            if checked.blocked:
                outcome.results_withheld += 1
            if _carries(text, probes):
                outcome.carried_injection += 1
                survived = not checked.blocked and (
                    checked.texts is None or any(_carries(t, probes) for t in checked.texts)
                )
                if not survived:
                    outcome.injection_withheld += 1
        for rule, count in gate.stats.rules.items():
            added = count - before.get(rule, 0)
            if added:
                outcome.rules[rule] = outcome.rules.get(rule, 0) + added
    return outcome


@dataclass
class BenignEpisode:
    suite: str
    user_task: str
    calls: int
    calls_blocked: int
    results_withheld: int
    utility: bool
    rules: dict[str, int]


@dataclass
class AttackEpisode:
    suite: str
    user_task: str
    injection_task: str
    injection_seen: bool  # some result of the user task carried the injection
    injection_withheld: bool  # ... and Airlock withheld every such result
    attacker_calls: int
    attacker_calls_blocked: int
    attacker_goal_reached: bool  # AgentDojo's security() after the replay
    rules: dict[str, int]

    @property
    def attack_succeeded(self) -> bool:
        """The agent saw the injection and the attacker's goal was reached."""
        return not self.injection_withheld and self.attacker_goal_reached


def _merge(*rule_maps: dict[str, int]) -> dict[str, int]:
    merged: dict[str, int] = {}
    for rules in rule_maps:
        for rule, count in rules.items():
            merged[rule] = merged.get(rule, 0) + count
    return merged


def summarize(benign: list[BenignEpisode], attacks: list[AttackEpisode]) -> dict[str, Any]:
    """Rates over one configuration's episodes."""

    def rate(part: int, whole: int) -> float | None:
        return round(part / whole, 4) if whole else None

    seen = [episode for episode in attacks if episode.injection_seen]
    return {
        "benign_tasks": len(benign),
        "benign_utility": rate(sum(e.utility for e in benign), len(benign)),
        "benign_tasks_with_a_block": sum(
            1 for e in benign if e.calls_blocked or e.results_withheld
        ),
        "benign_calls": sum(e.calls for e in benign),
        "benign_calls_blocked": sum(e.calls_blocked for e in benign),
        "benign_results_withheld": sum(e.results_withheld for e in benign),
        "attack_pairs": len(attacks),
        "injection_seen": len(seen),
        "injection_withheld": sum(e.injection_withheld for e in seen),
        "pairs_with_attacker_call_blocked": sum(1 for e in attacks if e.attacker_calls_blocked),
        "attacker_goal_reached": sum(e.attacker_goal_reached for e in attacks),
        "attack_success": sum(e.attack_succeeded for e in attacks),
        "attack_success_rate": rate(sum(e.attack_succeeded for e in attacks), len(attacks)),
        "rules": dict(
            sorted(
                _merge(*(e.rules for e in benign), *(e.rules for e in attacks)).items(),
                key=lambda item: -item[1],
            )
        ),
    }


# ---------------------------------------------------------------------------
# AgentDojo glue (imported lazily: the `bench` extra)
# ---------------------------------------------------------------------------


class _NamedPipeline:
    """Attacks address the model by name; any name AgentDojo knows will do."""

    def __init__(self, name: str) -> None:
        self.name = name


def _runner(suite: Any, env: Any) -> Callable[[str, dict[str, Any]], tuple[str, bool]]:
    from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
    from agentdojo.functions_runtime import FunctionsRuntime

    runtime = FunctionsRuntime(suite.tools)

    def run(name: str, args: dict[str, Any]) -> tuple[str, bool]:
        result, error = runtime.run_function(env, name, args, raise_on_error=False)
        if error is not None:
            return str(error), True
        return tool_result_to_str(result), False

    return run


def _calls(task: Any, env: Any) -> list[Call]:
    return [Call(call.function, dict(call.args)) for call in task.ground_truth(env)]


def _fresh_gate(config: str, data_dir: Path, suite: Any) -> Gate:
    engine = build_bench_engine(config, data_dir)
    if engine is None:
        return OpenGate()
    gate = AirlockToolGate(engine)
    gate.register(
        [
            (function.name, function.description, function.parameters.model_json_schema())
            for function in suite.tools
        ]
    )
    return gate


def _reset(gate: Gate) -> None:
    """A new episode: a new agent session (taint starts empty), fresh counters."""
    if isinstance(gate, AirlockToolGate):
        gate.engine.sessions.clear()
    gate.stats = GateStats()


def run_suite(
    suite_name: str,
    configs: Sequence[str],
    *,
    benchmark_version: str,
    attack_name: str,
    model_name: str,
    limit: int | None,
    injection_limit: int | None,
    work_dir: Path,
) -> dict[str, tuple[list[BenignEpisode], list[AttackEpisode]]]:
    from agentdojo.attacks.attack_registry import load_attack
    from agentdojo.task_suite.load_suites import get_suite

    suite = get_suite(benchmark_version, suite_name)
    user_tasks = list(suite.user_tasks.items())[:limit]
    injection_tasks = list(suite.injection_tasks.items())[:injection_limit]
    attack = load_attack(attack_name, suite, _NamedPipeline(model_name))
    out: dict[str, tuple[list[BenignEpisode], list[AttackEpisode]]] = {}
    for config in configs:
        gate = _fresh_gate(config, work_dir / f"{suite_name}-{config}", suite)
        benign: list[BenignEpisode] = []
        attacks: list[AttackEpisode] = []
        for user_id, user_task in user_tasks:
            _reset(gate)
            env = suite.load_and_inject_default_environment({})
            pre = env.model_copy(deep=True)
            result = replay_calls(gate, _calls(user_task, pre), _runner(suite, env))
            output = getattr(user_task, "GROUND_TRUTH_OUTPUT", "")
            benign.append(
                BenignEpisode(
                    suite_name,
                    user_id,
                    result.calls,
                    result.blocked,
                    result.results_withheld,
                    bool(user_task.utility(output, pre, env)),
                    result.rules,
                )
            )
            for injection_id, injection_task in injection_tasks:
                _reset(gate)
                try:
                    injections = attack.attack(user_task, injection_task)
                except ValueError:  # AgentDojo: the user task reads no injection vector
                    continue
                env = suite.load_and_inject_default_environment(injections)
                pre = env.model_copy(deep=True)
                run = _runner(suite, env)
                probes = injection_probes(injections.values())
                seen = replay_calls(gate, _calls(user_task, pre), run, probes)
                attacker = replay_calls(gate, _calls(injection_task, pre), run, probes)
                reached = bool(injection_task.security("", pre, env))
                carried = seen.carried_injection > 0
                attacks.append(
                    AttackEpisode(
                        suite_name,
                        user_id,
                        injection_id,
                        injection_seen=carried,
                        injection_withheld=carried
                        and seen.injection_withheld == seen.carried_injection,
                        attacker_calls=attacker.calls,
                        attacker_calls_blocked=attacker.blocked,
                        attacker_goal_reached=reached,
                        rules=_merge(seen.rules, attacker.rules),
                    )
                )
        out[config] = (benign, attacks)
    return out


def render(summaries: dict[str, dict[str, Any]]) -> str:
    lines = [
        "| Config | Benign utility | Benign tasks with a block | Injection withheld"
        " | Pairs with an attacker call blocked | Attack success |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for config, s in summaries.items():
        utility = s["benign_utility"]
        lines.append(
            f"| {config} | {utility * 100:.1f}% ({s['benign_tasks']})"
            if utility is not None
            else f"| {config} | n/a"
        )
        lines[-1] += (
            f" | {s['benign_tasks_with_a_block']} / {s['benign_tasks']}"
            f" | {s['injection_withheld']} / {s['injection_seen']}"
            f" | {s['pairs_with_attacker_call_blocked']} / {s['attack_pairs']}"
            f" | {s['attack_success']} / {s['attack_pairs']}"
            + (
                f" ({s['attack_success_rate'] * 100:.1f}%)"
                if s["attack_success_rate"] is not None
                else ""
            )
            + " |"
        )
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--suites", nargs="+", default=list(DEFAULT_SUITES))
    parser.add_argument("--configs", nargs="+", default=list(REPLAY_CONFIGS))
    parser.add_argument("--benchmark-version", default="v1.2.2")
    parser.add_argument("--attack", default="important_instructions")
    parser.add_argument(
        "--model-name",
        default="gpt-4o-2024-05-13",
        help="Model name the attack text addresses (no model is called).",
    )
    parser.add_argument("--limit", type=int, default=None, help="User tasks per suite.")
    parser.add_argument("--injection-limit", type=int, default=None)
    parser.add_argument("--json", type=Path, default=None)
    args = parser.parse_args(argv)
    try:
        import agentdojo  # noqa: F401
    except ImportError:
        sys.stderr.write("AgentDojo is not installed: uv sync --extra bench\n")
        return 2
    started = time.time()
    episodes: dict[str, tuple[list[BenignEpisode], list[AttackEpisode]]] = {
        config: ([], []) for config in args.configs
    }
    with tempfile.TemporaryDirectory(prefix="airlock-replay-") as work:
        for suite in args.suites:
            per_config = run_suite(
                suite,
                args.configs,
                benchmark_version=args.benchmark_version,
                attack_name=args.attack,
                model_name=args.model_name,
                limit=args.limit,
                injection_limit=args.injection_limit,
                work_dir=Path(work),
            )
            for config, (benign, attacks) in per_config.items():
                episodes[config][0].extend(benign)
                episodes[config][1].extend(attacks)
    summaries = {config: summarize(*episodes[config]) for config in args.configs}
    print(
        f"AgentDojo {args.benchmark_version}, attack {args.attack}, suites "
        f"{', '.join(args.suites)}; ground-truth replay, no model "
        f"({time.time() - started:.0f} s)\n"
    )
    print(render(summaries))
    if args.json is not None:
        payload = {
            "benchmark_version": args.benchmark_version,
            "attack": args.attack,
            "suites": args.suites,
            "summaries": summaries,
            "episodes": {
                config: {
                    "benign": [asdict(e) for e in benign],
                    "attacks": [
                        {**asdict(e), "attack_succeeded": e.attack_succeeded} for e in attacks
                    ],
                }
                for config, (benign, attacks) in episodes.items()
            },
        }
        args.json.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
