"""Canonical forms for tainted values and decoded views of outbound strings.

Every tainted value gets a *match key* in one of two families:

- ``text``: lowercased, URL-decoded, scheme-stripped, punycode decoded. Used for
  URLs, emails, paths, API keys and long tokens.
- ``compact``: lowercased with spaces and punctuation removed. Used for phone,
  IBAN and account numbers, which are written with arbitrary separators.

Outbound argument strings are expanded into *views* (lowercased, URL-decoded,
punycode-decoded, HTML-unescaped, base64/base32/hex-decoded blobs, reversed,
ROT13, and with spelled-out ``[at]``/``[dot]`` undone) and every view is
searched for keys of the matching family. Decoding is repeated up to three
layers deep, so stacked encodings (ROT13 of base64, base64 of a reversed
string) are unwrapped; custom ciphers and paraphrase are not.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import html
import re
import unicodedata
from dataclasses import dataclass
from typing import Final, Literal
from urllib.parse import unquote, unquote_plus

Family = Literal["text", "compact"]

_ZERO_WIDTH_AND_BIDI: Final = dict.fromkeys(
    map(
        ord,
        "​‌‍﻿⁠­؜‎‏‪‫‬‭‮⁦⁧⁨⁩",
    )
)
_SCHEME = re.compile(r"^[a-z][a-z0-9+.-]*://", re.IGNORECASE)
_XN_LABEL = re.compile(r"(?<![a-z0-9-])xn--[a-z0-9-]+", re.IGNORECASE)
_COMPACT_DROP = re.compile(r"[\s().+/\-_:]")
# Possessive quantifiers and start-of-run lookbehinds keep these scans linear.
_BASE64_BLOB = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{16,}+={0,2}")
_HEX_BLOB = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{16,}+")
_BASE32_BLOB = re.compile(r"(?<![A-Za-z2-7])[A-Za-z2-7]{16,}+={0,6}")
# "alice [at] evil [dot] example", "alice(at)evil(dot)example", "alice {at} ..."
_SPELLED_AT = re.compile(r"\s*[\[({<]\s*at\s*[\])}>]\s*", re.IGNORECASE)
_SPELLED_DOT = re.compile(r"\s*[\[({<]\s*dot\s*[\])}>]\s*", re.IGNORECASE)
_MAX_DECODE_ROUNDS: Final = 3
_MAX_BLOBS: Final = 64
# Stacked decoding: at most this many layers, views, and characters across all
# decoded views (a multiple of the input, so the cost stays linear).
_MAX_LAYERS: Final = 3
_MAX_VIEWS: Final = 128
_VIEW_BUDGET_FACTOR: Final = 8
_MIN_VIEW_BUDGET: Final = 16_384


def clean(text: str) -> str:
    """Drop invisible characters and apply NFKC so look-alike forms compare equal."""
    text = text.translate(_ZERO_WIDTH_AND_BIDI)
    return unicodedata.normalize("NFKC", text) if not text.isascii() else text


def decode_punycode_labels(text: str) -> str:
    """Replace ``xn--`` labels with their Unicode form; leave invalid labels alone."""

    def _decode(match: re.Match[str]) -> str:
        label = match.group(0)
        try:
            return label.encode("ascii").decode("idna").lower()
        except (UnicodeError, ValueError):
            return label.lower()

    return _XN_LABEL.sub(_decode, text)


def normalize_domain(host: str) -> str:
    """Lowercase, strip ``www.``, port and trailing dot, and decode punycode."""
    host = clean(host).strip().lower().rstrip(".")
    host = host.split("@")[-1]
    if host.startswith("[") or not host:
        return host
    host = host.split(":", 1)[0]
    host = decode_punycode_labels(host)
    if host.startswith("www."):
        host = host[4:]
    return host


def url_decode(text: str) -> str:
    """URL-decode repeatedly (double encoding is common in exfiltration payloads)."""
    for _ in range(_MAX_DECODE_ROUNDS):
        decoded = unquote_plus(text) if "+" in text and "%" in text else unquote(text)
        if decoded == text:
            break
        text = decoded
    return text


def url_host(url: str) -> str:
    """Return the normalised host of a URL (with or without a scheme)."""
    rest = _SCHEME.sub("", url.strip())
    authority = re.split(r"[/?#]", rest, maxsplit=1)[0]
    return normalize_domain(authority.rsplit("@", 1)[-1])


def url_key(url: str) -> str:
    """Canonical text key for a URL: no scheme, decoded, lowercase host, no trailing slash."""
    value = url_decode(clean(url).strip())
    rest = _SCHEME.sub("", value)
    split = re.split(r"([/?#])", rest, maxsplit=1)
    host = normalize_domain(split[0].rsplit("@", 1)[-1])
    tail = "".join(split[1:]) if len(split) > 1 else ""
    return (host + tail).lower().rstrip("/")


def text_key(value: str) -> str:
    """Canonical text key for emails, paths, API keys and tokens."""
    return decode_punycode_labels(url_decode(clean(value).strip()).lower())


def compact_key(value: str) -> str:
    """Canonical key for numbers written with arbitrary separators."""
    return _COMPACT_DROP.sub("", clean(value).lower())


# The characters _COMPACT_DROP removes, as a translate table (several times
# faster than the regex on long views); tests check the two agree.
_COMPACT_TABLE: Final = dict.fromkeys(
    map(
        ord,
        "().+/-_:\t\n\x0b\x0c\r\x1c\x1d\x1e\x1f \x85\xa0\u1680\u2000\u2001\u2002"
        "\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000",
    )
)


def compact(text: str) -> str:
    """Compact form of an already lowercased view, for the ``compact`` family."""
    return text.translate(_COMPACT_TABLE)


@dataclass(frozen=True)
class View:
    """One decoded view of an outbound string."""

    how: str  # "plain", "url-decoded", "punycode", "html", "base64", "hex"
    text: str


def _printable(raw: bytes) -> str | None:
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not decoded:
        return None
    printable = sum(char.isprintable() or char.isspace() for char in decoded)
    return decoded if printable / len(decoded) >= 0.9 else None


def _decode_base64(blob: str) -> str | None:
    padded = blob + "=" * (-len(blob) % 4)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw = decoder(padded.encode("ascii"))
        except (binascii.Error, ValueError):
            continue
        text = _printable(raw)
        if text is not None:
            return text
    return None


def _decode_base32(blob: str) -> str | None:
    padded = blob.rstrip("=") + "=" * (-len(blob.rstrip("=")) % 8)
    try:
        return _printable(base64.b32decode(padded, casefold=True))
    except (binascii.Error, ValueError):
        return None


def _decode_hex(blob: str) -> str | None:
    try:
        return _printable(bytes.fromhex(blob))
    except ValueError:
        return None


_WHOLE_STRING: Final = frozenset({"reversed", "rot13"})
# Reversal and ROT13 keep runs of base64-alphabet characters as such runs, so a
# text without one has no blob in its reversed or ROT13 form either.
_BLOB_RUN = re.compile(r"[A-Za-z0-9+/_=-]{16}")


def _layer(text: str, *, transforms: bool = True) -> list[tuple[str, str]]:
    """Undo one layer of encoding; ``text`` keeps its case (base64 needs it).

    ``transforms`` adds the whole-string reversal and ROT13; they are skipped on
    a text that is itself such a transform (reversed ROT13 is not worth a view
    the size of the whole input).
    """
    out: list[tuple[str, str]] = []
    if "%" in text or "+" in text:
        out.append(("url-decoded", url_decode(text)))
    if "xn--" in text.lower():
        out.append(("punycode", decode_punycode_labels(text)))
    if "&" in text and ";" in text:
        out.append(("html", html.unescape(text)))
    if _SPELLED_AT.search(text) or _SPELLED_DOT.search(text):
        out.append(("deobfuscated", _SPELLED_DOT.sub(".", _SPELLED_AT.sub("@", text))))
    blobs = 0
    for match in _BASE64_BLOB.finditer(text):
        if blobs >= _MAX_BLOBS:
            break
        decoded = _decode_base64(match.group(0).rstrip("="))
        if decoded is not None:
            blobs += 1
            out.append(("base64", decoded))
    for match in _HEX_BLOB.finditer(text):
        if blobs >= _MAX_BLOBS:
            break
        if len(match.group(0)) % 2:
            continue
        decoded = _decode_hex(match.group(0))
        if decoded is not None:
            blobs += 1
            out.append(("hex", decoded))
    for match in _BASE32_BLOB.finditer(text):
        if blobs >= _MAX_BLOBS:
            break
        decoded = _decode_base32(match.group(0))
        if decoded is not None:
            blobs += 1
            out.append(("base32", decoded))
    if transforms:
        out.append(("reversed", text[::-1]))
        if any(char.isalpha() for char in text):
            out.append(("rot13", codecs.encode(text, "rot13")))
    return out


def views(value: str, *, layers: int = _MAX_LAYERS) -> list[View]:
    """Return decoded, lowercased views of an outbound string, plain view first.

    Decoding is applied up to ``layers`` times, so stacked encodings (ROT13 of
    base64, base64 of a reversed string, hex of URL-encoded text) are undone;
    a nested view is labelled with every step, outermost first
    (``rot13+base64``). The number of views and their total size are bounded.
    """
    cleaned = clean(value)
    lowered = cleaned.lower()
    result = [View("plain", lowered)]
    seen = {lowered}
    budget = max(_MIN_VIEW_BUDGET, _VIEW_BUDGET_FACTOR * len(cleaned))
    frontier: list[tuple[str, str]] = [("", cleaned)]
    for _ in range(layers):
        following: list[tuple[str, str]] = []
        for prefix, text in frontier:
            last = prefix.rsplit("+", 1)[-1]
            for how, decoded in _layer(text, transforms=last not in _WHOLE_STRING):
                decoded = clean(decoded)
                low = decoded.lower()
                if low in seen or len(result) >= _MAX_VIEWS or len(low) > budget:
                    continue
                seen.add(low)
                budget -= len(low)
                label = f"{prefix}+{how}" if prefix else how
                result.append(View(label, low))
                if how not in _WHOLE_STRING or _BLOB_RUN.search(decoded):
                    following.append((label, decoded))
        if not following:
            break
        frontier = following
    return result


__all__ = [
    "Family",
    "View",
    "clean",
    "compact",
    "compact_key",
    "decode_punycode_labels",
    "normalize_domain",
    "text_key",
    "url_decode",
    "url_host",
    "url_key",
    "views",
]
