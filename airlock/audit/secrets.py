"""Secret masking for everything Airlock shows or stores.

Audit previews, approval prompts, alerts, taint reasons and tool-definition
diffs pass through ``mask_secrets``, or through ``sanitize_preview``, which
also bounds the work and the length. Masking is best effort and leans towards
hiding too much: a preview that loses some detail is the safe trade-off.

The rules run in order. Every placeholder starts with ``[REDACTED_`` and no
rule matches inside one, so masking twice gives the same text as masking
once. The text comes from tool servers, which may be hostile, so every
pattern runs in linear time.
"""

from __future__ import annotations

import json
import re
from typing import Any

_PLACEHOLDER = "[REDACTED_"

# Characters of API tokens, and of base64 (standard and URL-safe).
_TOKEN = r"[A-Za-z0-9_\-.~+/]"
_B64 = r"[A-Za-z0-9+/_-]"

# A secret-looking name is a whole word of an identifier: it starts the
# identifier, follows a separator or quote, or starts a camelCase word
# (``clientSecret``); and it ends the identifier, digits allowed
# (``password2``, but not ``secret_name`` or ``tokenCount``).
_WORD_START = r"(?:(?<![A-Za-z0-9])|(?<=[a-z0-9])(?=[A-Z]))"
_WORD_END = r"[0-9]*(?![A-Za-z0-9_]|[.-][A-Za-z0-9])"
# Between a name and its value: the name's closing quote (escaped when the
# JSON is itself inside a JSON string), then ``:`` or ``=`` on the same line.
_SEP = r"""\\{0,3}["']?[ \t]*[:=][ \t]*"""

# Names whose value is a secret whatever it looks like.
_SECRET_NAMES = "|".join(
    (
        r"pass(?:word|wd|phrase)",
        r"secret",
        r"token",
        r"auth",
        r"credentials?",
        r"cookie",
        r"api[_-]?key",
        r"(?:private|secret|access|client|signing|encryption|master|account|auth|session)[_-]?key",
        r"session[_-]?id",
    )
)
# Their first letters. Checking one character first makes the name rules
# about three times faster on ordinary text.
_SECRET_INITIALS = "acempst"

# A quoted value runs to its unescaped closing quote. The quote may itself be
# escaped (``\"``) when JSON sits inside a JSON string, as in tool results. An
# unclosed value is masked for 1024 characters, which also bounds the scan.
_QUOTED_VALUE = r"""(?P<q>\\{0,3}["'])(?!\[REDACTED_)(?:(?!(?<!\\)(?P=q))[^\n]){1,1024}"""
# A bare value runs to whitespace or punctuation that ends values in JSON,
# YAML, .env files and query strings. Objects, arrays and JSON literals are
# left alone.
_BARE_CHAR = r"""[^\s"'\\,;&<>(){}\[\]]"""
_BARE_VALUE = rf"(?!(?i:null|true|false|none|nil|undefined)(?!{_BARE_CHAR})){_BARE_CHAR}{{1,1024}}"

SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # PEM private keys, including PGP key blocks. A block with no END line
    # (cut short, or truncated by the caller) is masked to the end of the text.
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
            r"(?:[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|[\s\S]*)"
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    # Passwords in URLs: postgres://user:password@host, https://user:token@host.
    (
        re.compile(
            r"(?i)\b([a-z][a-z0-9+.-]{1,30}://[^\s/?#@:\"'<>\\]*:)"
            r"(?!\[REDACTED_)[^\s/?#@\"'<>\\]+(?=@)"
        ),
        r"\1[REDACTED_PASSWORD]",
    ),
    # AWS access key ids: long-term (AKIA) and temporary (ASIA) among others.
    (
        re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA|A3T[A-Z0-9])[0-9A-Z]{16}\b"),
        "[REDACTED_AWS_KEY]",
    ),
    # GitHub tokens: classic (ghp_, gho_, ...) and fine-grained.
    (
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b"),
        "[REDACTED_GITHUB_TOKEN]",
    ),
    # Vendor key formats: OpenAI/Anthropic sk-, Stripe sk_/rk_, GitLab,
    # Hugging Face, npm, PyPI, SendGrid.
    (
        re.compile(
            r"\b(?:(?:sk|rk)[-_](?:[A-Za-z]+[-_])?[A-Za-z0-9_-]{16,}"
            r"|glpat-[A-Za-z0-9_-]{20,}"
            r"|hf_[A-Za-z0-9]{30,}"
            r"|npm_[A-Za-z0-9]{36}"
            r"|pypi-AgE[A-Za-z0-9_-]{50,}"
            r"|SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})"
        ),
        "[REDACTED_API_KEY]",
    ),
    (re.compile(r"\b(?:xox[abeprs]|xapp)-[A-Za-z0-9-]{10,}"), "[REDACTED_SLACK_TOKEN]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "[REDACTED_GOOGLE_KEY]"),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
        "[REDACTED_JWT]",
    ),
    # Bearer tokens. The token must hold a digit or punctuation, so prose
    # ("the bearer of this letter") is left alone.
    (
        re.compile(
            rf"(?i)\b(bearer[ \t]+)(?!\[REDACTED_)(?={_TOKEN}*[0-9_\-.~+/])({_TOKEN}{{8,}}=*)"
        ),
        r"\1[REDACTED_BEARER_TOKEN]",
    ),
    # Authorization headers with any other scheme (Basic, token, none).
    (
        re.compile(
            rf"(?i)(?=[ap])(?<![A-Za-z0-9])((?:proxy-)?authorization{_SEP}\\{{0,3}}[\"']?)"
            r"(?!(?:(?:basic|bearer|token)[ \t]+)?\[REDACTED_)"
            r"((?:(?:basic|bearer|token)[ \t]+)?)[^\s\"'\\,;]+"
        ),
        r"\1\2[REDACTED_CREDENTIAL]",
    ),
    # Values of secret-looking names: password, client_secret, GITHUB_TOKEN,
    # apiKey, x-api-key, session_id... Masked whatever their length or form.
    (
        re.compile(
            rf"(?P<head>(?=(?i:[{_SECRET_INITIALS}])){_WORD_START}(?i:{_SECRET_NAMES}){_WORD_END}{_SEP})"
            rf"(?:{_QUOTED_VALUE}|{_BARE_VALUE})"
        ),
        r"\g<head>\g<q>[REDACTED_SECRET]",
    ),
    # Values of other names ending in "key" (sort_key, cacheKey) only when
    # they look like a token, since many such keys are ids or paths.
    (
        re.compile(
            rf"(?P<head>(?=[Kk]){_WORD_START}(?i:key){_WORD_END}{_SEP})"
            rf"(?P<q>\\{{0,3}}[\"'])?{_TOKEN}{{16,}}=*"
        ),
        r"\g<head>\g<q>[REDACTED_SECRET]",
    ),
    # High-entropy strings anywhere: 24+ characters mixing lower case, upper
    # case and digits (random keys, passwords, honeytokens). Hex hashes and
    # words are left alone. Each check looks only inside the run itself.
    (
        re.compile(
            rf"(?<!{_B64})(?={_B64}{{24}})"
            rf"(?={_B64}*?[a-z])(?={_B64}*?[A-Z])(?={_B64}*?[0-9])"
            rf"{_B64}{{24,}}={{0,2}}(?!{_B64})"
        ),
        "[REDACTED_HIGH_ENTROPY]",
    ),
]

# sanitize_preview masks only the start of a long text: the preview length
# plus this margin. A secret cut by the end of that window can stay unmasked,
# but only within its last _CUT_TAIL characters, so the window grows until
# those fall past the preview (masking can shorten the text a lot, e.g. a
# whole private key).
_PREVIEW_MARGIN = 4096
_CUT_TAIL = 1024


def mask_secrets(text: str) -> str:
    """Replace every known secret pattern in ``text`` with a placeholder.

    Takes time linear in ``text``. For a preview of a possibly large payload,
    use ``sanitize_preview``, which masks only what it keeps.
    """
    if not text:
        return ""
    for pattern, replacement in SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def sanitize_preview(data: Any, max_length: int = 500) -> str:
    """Text of ``data`` (JSON for dicts and lists), secrets masked, cut to ``max_length``."""
    if data is None:
        return ""
    text = data if isinstance(data, str) else _as_text(data)
    window = max_length + _PREVIEW_MARGIN
    while len(text) > window:
        masked = mask_secrets(text[:window])
        if len(masked) >= max_length + _CUT_TAIL:
            return _clip(masked, max_length)
        window *= 2
    return _clip(mask_secrets(text), max_length)


def _as_text(data: Any) -> str:
    if isinstance(data, (dict, list)):
        try:
            return json.dumps(data, ensure_ascii=False, default=str)
        except Exception:
            return str(data)
    return str(data)


def _clip(text: str, limit: int) -> str:
    """Cut ``text`` to ``limit`` characters without leaving half a placeholder."""
    if len(text) <= limit:
        return text
    start = text.rfind("[", 0, limit)
    if start != -1 and text.startswith(_PLACEHOLDER, start) and text.find("]", start) >= limit:
        return text[:start]
    return text[:limit]


__all__ = [
    "SECRET_PATTERNS",
    "mask_secrets",
    "sanitize_preview",
]
