"""OAuth discovery through the local proxy (``airlock serve``).

An MCP client authorizes for the URL it talks to: it reads the protected
resource metadata (RFC 9728), checks that its ``resource`` is that URL, and
asks the authorization server for a token bound to it (RFC 8707). Behind a
local proxy the client talks to ``http://127.0.0.1:PORT/mcp`` while the server
expects tokens for ``https://upstream/mcp``, so either the client refuses the
metadata or the server refuses the token.

The proxy bridges the two:

- ``WWW-Authenticate: ... resource_metadata="<upstream>/..."`` is rewritten to
  point at the proxy, which serves the upstream document with ``resource``
  set to the proxy URL and each authorization server replaced by a proxy
  path (``/__airlock/oauth/<key>``).
- At that path the proxy serves the server's metadata with its own issuer and
  authorize/token endpoints. ``/authorize`` redirects the browser to the real
  endpoint and ``/token`` forwards the request, each with ``resource``
  rewritten from the proxy URL back to the upstream URL, so the token is
  issued for the upstream server. Registration, PKCE and everything else pass
  through unchanged; the proxy never stores a token.

Only authorization servers named by the upstream's own metadata are reachable
this way, so a web page cannot use the proxy to fetch arbitrary URLs.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import httpx2
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response

PRM_PREFIX = "/.well-known/oauth-protected-resource"
OAUTH_PREFIX = "/__airlock/oauth/"
_LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_RESOURCE_METADATA = re.compile(r'(resource_metadata\s*=\s*")([^"]+)(")', re.IGNORECASE)
_KEY = re.compile(r"/__airlock/oauth/([A-Za-z0-9_-]+)")
_METADATA_KINDS = ("oauth-authorization-server", "openid-configuration")
_PASS_HEADERS = ("authorization", "content-type", "accept", "dpop")


def _origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


def _key(issuer: str) -> str:
    return base64.urlsafe_b64encode(issuer.encode("utf-8")).decode("ascii").rstrip("=")


def _issuer(key: str) -> str | None:
    try:
        return base64.urlsafe_b64decode(key + "=" * (-len(key) % 4)).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None


def _metadata_urls(issuer: str) -> list[str]:
    """Where an issuer's metadata may live (RFC 8414 path insertion, then OIDC)."""
    parts = urlsplit(issuer.rstrip("/"))
    path = parts.path
    urls = [
        urlunsplit((parts.scheme, parts.netloc, f"/.well-known/{kind}{path}", "", ""))
        for kind in _METADATA_KINDS
    ]
    if path:
        urls.append(issuer.rstrip("/") + "/.well-known/openid-configuration")
    return urls


class OAuthBridge:
    """The OAuth rewriting for one proxy in front of one upstream server."""

    def __init__(self, upstream: str, client: httpx2.AsyncClient) -> None:
        self.upstream = upstream
        self.upstream_origin = _origin(upstream)
        self._client = client
        self._issuers: set[str] = set()  # learned from the upstream's metadata
        self._endpoints: dict[str, dict[str, str]] = {}

    # ------------------------------------------------------------- local URLs

    @staticmethod
    def local_origin(request: Request) -> str:
        return f"{request.url.scheme}://{request.url.netloc}"

    def _to_local(self, url: str, request: Request) -> str:
        if url.startswith(self.upstream_origin):
            return self.local_origin(request) + url[len(self.upstream_origin) :]
        return url

    def _to_upstream(self, url: str, request: Request) -> str:
        """Map a proxy URL (any loopback spelling, this port) back to the upstream."""
        parts = urlsplit(url)
        if (parts.hostname or "") in _LOCAL_HOSTS and parts.port == request.url.port:
            return self.upstream_origin + url[len(f"{parts.scheme}://{parts.netloc}") :]
        return url

    # ------------------------------------------------------ resource server side

    def rewrite_challenge(self, headers: dict[str, str], request: Request) -> None:
        """Point ``resource_metadata`` in a 401/403 challenge at the proxy."""
        for name in list(headers):
            if name.lower() != "www-authenticate":
                continue
            headers[name] = _RESOURCE_METADATA.sub(
                lambda m: m.group(1) + self._to_local(m.group(2), request) + m.group(3),
                headers[name],
            )

    def rewrite_resource_metadata(self, document: Any, request: Request) -> Any:
        """The upstream's RFC 9728 document as the client must see it."""
        if not isinstance(document, dict):
            return document
        document = dict(document)
        resource = document.get("resource")
        if isinstance(resource, str):
            document["resource"] = self._to_local(resource, request)
        servers = document.get("authorization_servers")
        if isinstance(servers, list):
            rewritten = []
            for issuer in servers:
                if not isinstance(issuer, str) or not issuer.startswith(("https://", "http://")):
                    continue
                self._issuers.add(issuer)
                rewritten.append(f"{self.local_origin(request)}{OAUTH_PREFIX}{_key(issuer)}")
            document["authorization_servers"] = rewritten
        return document

    # ------------------------------------------------- authorization server side

    @staticmethod
    def handles(path: str) -> bool:
        return "/__airlock/oauth/" in path

    async def handle(self, request: Request) -> Response:
        match = _KEY.search(request.url.path)
        issuer = _issuer(match.group(1)) if match else None
        if match is None or issuer is None or issuer not in self._issuers:
            return JSONResponse({"error": "unknown authorization server"}, status_code=404)
        local_issuer = f"{self.local_origin(request)}{OAUTH_PREFIX}{match.group(1)}"
        tail = request.url.path[match.end() :]
        try:
            if "/.well-known/" in request.url.path:
                return await self._metadata(issuer, local_issuer)
            if tail == "/authorize" and request.method == "GET":
                return await self._authorize(issuer, request)
            if tail == "/token" and request.method == "POST":
                return await self._token(issuer, request)
        except httpx2.HTTPError as exc:
            return JSONResponse(
                {"error": "temporarily_unavailable", "error_description": type(exc).__name__},
                status_code=502,
            )
        return JSONResponse({"error": "not found"}, status_code=404)

    async def _real_metadata(self, issuer: str) -> dict[str, Any] | None:
        for url in _metadata_urls(issuer):
            response = await self._client.get(url, headers={"accept": "application/json"})
            if response.status_code != 200:
                continue
            try:
                document = response.json()
            except (json.JSONDecodeError, UnicodeDecodeError):
                continue
            if isinstance(document, dict):
                endpoints = {
                    name: document[field]
                    for name, field in (
                        ("authorize", "authorization_endpoint"),
                        ("token", "token_endpoint"),
                    )
                    if isinstance(document.get(field), str)
                }
                self._endpoints[issuer] = endpoints
                return document
        return None

    async def _metadata(self, issuer: str, local_issuer: str) -> Response:
        document = await self._real_metadata(issuer)
        if document is None:
            return JSONResponse({"error": "metadata not found"}, status_code=404)
        document = dict(document)
        document["issuer"] = local_issuer
        if "authorization_endpoint" in document:
            document["authorization_endpoint"] = f"{local_issuer}/authorize"
        if "token_endpoint" in document:
            document["token_endpoint"] = f"{local_issuer}/token"
        # The real server's `iss` in the redirect would not match the proxy issuer.
        document.pop("authorization_response_iss_parameter_supported", None)
        return JSONResponse(document, headers={"cache-control": "no-store"})

    async def _endpoint(self, issuer: str, name: str) -> str | None:
        if name not in self._endpoints.get(issuer, {}):
            await self._real_metadata(issuer)
        return self._endpoints.get(issuer, {}).get(name)

    def _rewrite_params(self, pairs: list[tuple[str, str]], request: Request) -> str:
        return urlencode(
            [
                (name, self._to_upstream(value, request) if name == "resource" else value)
                for name, value in pairs
            ]
        )

    async def _authorize(self, issuer: str, request: Request) -> Response:
        endpoint = await self._endpoint(issuer, "authorize")
        if endpoint is None:
            return JSONResponse({"error": "no authorization endpoint"}, status_code=404)
        query = self._rewrite_params(parse_qsl(request.url.query, keep_blank_values=True), request)
        separator = "&" if "?" in endpoint else "?"
        return RedirectResponse(f"{endpoint}{separator}{query}", status_code=302)

    async def _token(self, issuer: str, request: Request) -> Response:
        endpoint = await self._endpoint(issuer, "token")
        if endpoint is None:
            return JSONResponse({"error": "no token endpoint"}, status_code=404)
        body = (await request.body()).decode("utf-8", errors="replace")
        form = self._rewrite_params(parse_qsl(body, keep_blank_values=True), request)
        headers: Mapping[str, str] = {
            name: value for name, value in request.headers.items() if name.lower() in _PASS_HEADERS
        }
        response = await self._client.post(endpoint, content=form.encode(), headers=dict(headers))
        return Response(
            response.content,
            status_code=response.status_code,
            media_type=response.headers.get("content-type", "application/json"),
            headers={"cache-control": "no-store"},
        )


__all__ = ["OAUTH_PREFIX", "PRM_PREFIX", "OAuthBridge"]
