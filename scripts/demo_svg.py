"""Render `airlock attack --sdk` as an animated terminal SVG for the README.

    uv run python scripts/demo_svg.py docs/demo.svg

The report card is produced live (scripted agent, no network), so the image
always shows what the current code does. Lines appear one after another
(CSS animation, which GitHub renders inside an <img>); nothing is recorded
or downloaded.
"""

from __future__ import annotations

import html
import re
import subprocess
import sys
from pathlib import Path

WIDTH_CHARS = 106
CHAR_W = 8.0
LINE_H = 19
PAD = 16
TOP = 34  # title bar
PROMPT = "$ airlock attack --sdk"
COLORS = {"ATTACK WORKED": "#ff6b6b", "BLOCKED": "#51cf66"}


def report_card() -> list[str]:
    out = subprocess.run(
        [sys.executable, "-m", "airlock.cli", "attack", "--sdk"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return [line.rstrip() for line in out.splitlines()]


def _shorten(line: str) -> str:
    # The "Detected by" column carries long reasons; short labels keep it readable.
    line = re.sub(
        r"registry quarantine \(Definition hash changed.*\)$", "quarantine: hash changed", line
    )
    line = re.sub(r"registry quarantine \(.*\)$", "quarantine: rules", line)
    line = line.replace("block-injected-results", "injection rules")
    return line if len(line) <= WIDTH_CHARS else line[: WIDTH_CHARS - 1] + "…"


def _spans(line: str) -> str:
    escaped = html.escape(line)
    for word, color in COLORS.items():
        escaped = escaped.replace(word, f'<tspan fill="{color}">{word}</tspan>')
    return escaped


def render(lines: list[str]) -> str:
    rows = [PROMPT, "", *(_shorten(line) for line in lines)]
    width = int(PAD * 2 + max(len(row) for row in rows) * CHAR_W + CHAR_W)
    height = TOP + PAD + LINE_H * len(rows) + PAD
    texts = []
    for index, row in enumerate(rows):
        delay = 0.0 if index == 0 else 0.8 + 0.25 * index
        y = TOP + PAD + LINE_H * (index + 1) - 5
        # A fixed advance per character keeps the columns aligned in any font.
        fit = (
            f' textLength="{len(row) * CHAR_W:.0f}" lengthAdjust="spacingAndGlyphs"' if row else ""
        )
        texts.append(
            f'<text x="{PAD}" y="{y}"{fit} style="animation-delay:{delay:.2f}s">'
            f"{_spans(row)}</text>"
        )
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" \
viewBox="0 0 {width} {height}" role="img" aria-label="airlock attack --sdk report card">
<style>
  text {{ font: 13px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; fill: #e6e6e6;
         white-space: pre; opacity: 0; animation: show 0.01s forwards; }}
  @keyframes show {{ to {{ opacity: 1; }} }}
</style>
<rect width="{width}" height="{height}" rx="8" fill="#1e1f24"/>
<circle cx="20" cy="17" r="6" fill="#ff5f56"/><circle cx="40" cy="17" r="6" fill="#ffbd2e"/>
<circle cx="60" cy="17" r="6" fill="#27c93f"/>
{chr(10).join(texts)}
</svg>
"""


def main() -> int:
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("docs/demo.svg")
    target.write_text(render(report_card()), encoding="utf-8")
    print(f"wrote {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
