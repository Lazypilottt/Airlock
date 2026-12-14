"""Tests for secret masking (airlock/audit/secrets.py).

Vendor-format samples are built by concatenation so that the source file
itself holds nothing a secret scanner would flag.
"""

from __future__ import annotations

import json
import time

import pytest

from airlock.audit.secrets import mask_secrets, sanitize_preview

GITHUB = "ghp_" + "a1B2c3D4e5" * 3 + "f6G7h8"
MIXED = "q7Rz" * 10  # 40 characters mixing lower case, upper case and digits

# (text, value that must disappear, placeholder that must appear)
MASKED = [
    ('password: "hunter2"', "hunter2", "[REDACTED_SECRET]"),
    ('{"password": "P@ss w0rd!"}', "P@ss", "[REDACTED_SECRET]"),
    ('password = "it\\"s secret"', "secret", "[REDACTED_SECRET]"),
    ("DB_PASSWORD=hunter2", "hunter2", "[REDACTED_SECRET]"),
    ("password2: hunter2", "hunter2", "[REDACTED_SECRET]"),
    ("export GITHUB_TOKEN=abc", "abc", "[REDACTED_SECRET]"),
    ('{"clientSecret": "s3cr3t"}', "s3cr3t", "[REDACTED_SECRET]"),
    ('{"refreshToken": "r3fr3sh"}', "r3fr3sh", "[REDACTED_SECRET]"),
    ('{"apiKey": "k3y"}', "k3y", "[REDACTED_SECRET]"),
    ("x-api-key: 12345", "12345", "[REDACTED_SECRET]"),
    ('{"aws_secret_access_key": "' + MIXED + '"}', MIXED, "[REDACTED_SECRET]"),
    ("Set-Cookie: sessionid=abc123; Path=/", "abc123", "[REDACTED_SECRET]"),
    ("https://api.example.com/v1?api_key=abc123&page=2", "abc123", "[REDACTED_SECRET]"),
    ('{"sortKey": "' + MIXED + '"}', MIXED, "[REDACTED_SECRET]"),
    # JSON inside a JSON string, as when a tool result's text is logged.
    ('{"text": "{\\"password\\": \\"horse battery\\"}"}', "horse", "[REDACTED_SECRET]"),
    ("postgres://admin:hunter2@db.example.com:5432/app", "hunter2", "[REDACTED_PASSWORD]"),
    ("redis://:hunter2@cache:6379/0", "hunter2", "[REDACTED_PASSWORD]"),
    ("Authorization: Basic dXNlcjpodW50ZXIy", "dXNlcjpodW50ZXIy", "[REDACTED_CREDENTIAL]"),
    ('"Authorization": "Bearer abc.def-123"', "abc.def", "[REDACTED_BEARER_TOKEN]"),
    ("Authorization: token " + GITHUB, GITHUB, "[REDACTED_GITHUB_TOKEN]"),
    ("ASIA" + "QWERTYUIOP234567", "QWERTYUIOP", "[REDACTED_AWS_KEY]"),
    ("glpat-" + "x" * 20, "x" * 20, "[REDACTED_API_KEY]"),
    ("hf_" + "Ab" * 17, "Ab" * 17, "[REDACTED_API_KEY]"),
    ("npm_" + "a1" * 18, "a1" * 18, "[REDACTED_API_KEY]"),
    ("SG." + "a" * 22 + "." + "b" * 43, "b" * 43, "[REDACTED_API_KEY]"),
    ("xoxe.xoxp-1-" + "abcdefghijk", "abcdefghijk", "[REDACTED_SLACK_TOKEN]"),
    (
        "-----BEGIN PGP PRIVATE KEY BLOCK-----\nxyz\n-----END PGP PRIVATE KEY BLOCK-----",
        "xyz",
        "[REDACTED_PRIVATE_KEY]",
    ),
    # A key cut short (no END line) is masked to the end of the text.
    ("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk\nzzz", "zzz", "[REDACTED_PRIVATE_KEY]"),
]

# Text that must come through unchanged.
KEPT = [
    "the bearer of this letter",
    "bearer instruments are risky",
    '{"max_tokens": 4096, "token_count": 12, "tokenizer": "cl100k"}',
    '{"secret_name": "prod-db", "secretName": "prod-db", "password_hash_algo": "bcrypt"}',
    '{"password": null, "token": "", "secret": false}',
    '{"author": "Ada", "oauth": "enabled", "monkey": "abcdefghijklmnopqrst"}',
    '{"key": "users"}',
    # A hex hash next to other text with no whitespace (compact JSON).
    '{"sha":"3f2a9c1e8b7d6a5f4e3d2c1b0a9f8e7d6c5b4a39","Name":"x"}',
    "https://example.com:8443/path?x=1",
    "git@github.com:org/repo.git",
    "Use the token parameter to authenticate.",
    "risk_assessment_v2 and desk-lamp-collection-2024",
    "secret:\nnext line",
]


@pytest.mark.parametrize(("text", "secret", "placeholder"), MASKED)
def test_secret_is_masked(text: str, secret: str, placeholder: str) -> None:
    masked = mask_secrets(text)
    assert secret not in masked
    assert placeholder in masked


@pytest.mark.parametrize(("text", "_secret", "_placeholder"), MASKED)
def test_masking_is_idempotent(text: str, _secret: str, _placeholder: str) -> None:
    once = mask_secrets(text)
    assert mask_secrets(once) == once


@pytest.mark.parametrize("text", KEPT)
def test_ordinary_text_is_kept(text: str) -> None:
    assert mask_secrets(text) == text


def test_value_on_the_next_line_is_not_taken_for_the_names_value() -> None:
    """``secret:`` with nothing after it must not swallow the next line's name."""
    assert mask_secrets("secret:\ntoken: abc123") == "secret:\ntoken: [REDACTED_SECRET]"


@pytest.mark.parametrize(
    "text",
    [
        # Long runs that are each a high-entropy candidate but lack a class:
        # the check used to scan past each run to the end of the text.
        ("A" * 25 + ",") * 8000,
        "aA" * 100_000,
        ("token:'x" + "password:\\'y") * 10_000,
        ("postgres://" + "u" * 50 + ":" + "p" * 50) * 2000,
        "password: " + "\\" * 200_000,
    ],
)
def test_masking_time_is_linear(text: str) -> None:
    start = time.perf_counter()
    mask_secrets(text)
    assert time.perf_counter() - start < 2.0


def test_preview_of_a_large_payload_matches_full_masking() -> None:
    rows = [{"id": i, "name": f"user{i}", "password": f"pw{i}"} for i in range(20_000)]
    rows[3]["token"] = GITHUB
    data = {"rows": rows}
    preview = sanitize_preview(data, max_length=500)
    assert mask_secrets(json.dumps(data, ensure_ascii=False)).startswith(preview)
    assert len(preview) > 480
    assert "pw1" not in preview
    assert GITHUB not in preview


def test_preview_window_grows_when_masking_shortens_the_text() -> None:
    """A secret cut by the first window must not surface after a key shrinks."""
    header = "-----BEGIN RSA PRIVATE KEY-----\n"
    footer = "-----END RSA PRIVATE KEY-----"
    url = "postgres://admin:hunter2hunter2@db:5432/app"
    window = 500 + 4096
    url_start = window - 25  # the first window ends inside the password
    body_len = url_start - len(header) - len(footer) - 102
    key = header + ("QUJD\n" * (body_len // 5 + 1))[:body_len] + footer
    text = key + " " + "x" * 100 + " " + url + " " + "y" * 100_000
    assert text.index(url) == url_start
    # Masking only the first window would show part of the password.
    assert "hunter2" in mask_secrets(text[:window])[:500]

    preview = sanitize_preview(text, max_length=500)
    assert preview.startswith("[REDACTED_PRIVATE_KEY]")
    assert "postgres://admin:[REDACTED_PASSWORD]@db" in preview
    assert "hunter2" not in preview


def test_preview_cut_inside_a_secret_reveals_none_of_it() -> None:
    text = "start " + "postgres://admin:hunter2hunter2@db/app " * 3 + "z" * 20_000
    for limit in range(1, 200, 7):
        assert "hunter" not in sanitize_preview(text, max_length=limit)


def test_preview_never_ends_in_half_a_placeholder() -> None:
    preview = sanitize_preview("x" * 495 + " " + GITHUB, max_length=500)
    assert preview == "x" * 495 + " "


def test_preview_of_plain_values() -> None:
    assert sanitize_preview(None) == ""
    assert sanitize_preview("password=abc") == "password=[REDACTED_SECRET]"
    assert sanitize_preview(42) == "42"
    assert sanitize_preview({"a": 1}) == '{"a": 1}'
