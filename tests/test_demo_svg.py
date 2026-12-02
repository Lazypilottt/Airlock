"""scripts/demo_svg.py renders well-formed SVG with fixed-width lines."""

from __future__ import annotations

import xml.dom.minidom

from scripts.demo_svg import render


def test_render_is_valid_svg_with_colours_and_short_labels() -> None:
    lines = [
        "Scenario                 Without Airlock  With Airlock  Detected by",
        "Rug pull <x>             ATTACK WORKED    BLOCKED       registry quarantine (Definition"
        " hash changed from a to b)",
    ]
    svg = render(lines)
    xml.dom.minidom.parseString(svg)
    assert "quarantine: hash changed" in svg and "&lt;x&gt;" in svg
    assert 'fill="#51cf66">BLOCKED' in svg and 'fill="#ff6b6b">ATTACK WORKED' in svg
    assert svg.count("textLength=") == 3  # prompt + two lines; the blank line has none
