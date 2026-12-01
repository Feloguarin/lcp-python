# Copyright 2026 Legal Context Protocol Python Contributors
# Licensed under the Apache License, Version 2.0

"""LCP /.well-known/legal-context.json discovery client, cache enforcement, and local mock HTTP server."""

from __future__ import annotations

import json
import re
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Callable
from urllib.parse import urlparse

from lcp_python.crypto import compute_atr_hash, verify_atr_hash, verify_clause_id
from lcp_python.errors import LCPError, LCPErrorCode, ValidationIssue
from lcp_python.schema import (
    LegalContextDocument,
    TrustLevel,
    is_valid_https_url,
    parse_legal_context,
)

MAX_CACHE_TTL_SECONDS = 86400  # 24 hours per LCP v1 Serving Requirements
_MAX_AGE_RE = re.compile(r"(?:^|,)\s*max-age\s*=\s*(\d+)", re.IGNORECASE)


def parse_cache_control_max_age(cache_control: str | None) -> int | None:
    """Extract max-age seconds from an HTTP Cache-Control header, if present."""
    if not cache_control:
        return None
    if "no-store" in cache_control.lower() or "no-cache" in cache_control.lower():
        return 0
    match = _MAX_AGE_RE.search(cache_control)
    return int(match.group(1)) if match else None


@dataclass
class HTTPResponse:
    """Minimal HTTP response container for live, fixture, and local mock transports."""

    status_code: int
    body: bytes
    headers: dict[str, str] = field(default_factory=dict)

    def header(self, name: str, default: str | None = None) -> str | None:
        target = name.lower()
        for k, v in self.headers.items():
            if k.lower() == target:
                return v
        return default


TransportFn = Callable[[str], HTTPResponse]


def urllib_transport(url: str, timeout: float = 15.0) -> HTTPResponse:
    """Default stdlib HTTP/HTTPS transport."""
    req = urllib.request.Request(
        url, headers={"Accept": "application/json, text/markdown, text/plain"}
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return HTTPResponse(
                status_code=resp.status,
                body=resp.read(),
                headers=dict(resp.headers.items()),
            )
    except urllib.error.HTTPError as exc:
        return HTTPResponse(
            status_code=exc.code,
            body=exc.read(),
            headers=dict(exc.headers.items()),
        )


class FixtureTransport:
    """In-memory HTTPS fixture transport for fast, offline LCP conformance testing."""

    def __init__(self, routes: dict[str, HTTPResponse] | None = None) -> None:
        self.routes: dict[str, HTTPResponse] = dict(routes or {})
        self.request_log: list[str] = []

    def register(
        self,
        url: str,
        body: bytes | str | dict[str, Any],
        status_code: int = 200,
        headers: dict[str, str] | None = None,
    ) -> None:
        if isinstance(body, dict):
            raw = json.dumps(body).encode("utf-8")
            default_ct = "application/json"
        elif isinstance(body, str):
            raw = body.encode("utf-8")
            default_ct = "text/markdown; charset=utf-8"
        else:
            raw = bytes(body)
            default_ct = "application/octet-stream"

        hdrs = {"Content-Type": default_ct, "Cache-Control": "public, max-age=3600"}
        if headers:
            hdrs.update(headers)
        self.routes[url] = HTTPResponse(status_code=status_code, body=raw, headers=hdrs)

    def __call__(self, url: str) -> HTTPResponse:
        self.request_log.append(url)
        if url not in self.routes:
            return HTTPResponse(
                status_code=404, body=b"Not Found", headers={"Content-Type": "text/plain"}
            )
        return self.routes[url]


class LocalMockLCPServer:
    """Local HTTP test fixture server for /.well-known/legal-context.json, terms, and clauses."""

    def __init__(self, virtual_domain: str = "merchant.example.test") -> None:
        self.virtual_domain = virtual_domain
        self.routes: dict[str, HTTPResponse] = {}
        self.request_paths: list[str] = []
        self._server: HTTPServer | None = None
        self._thread: threading.Thread | None = None

    def register_path(
        self,
        path: str,
        body: bytes | str | dict[str, Any],
        status_code: int = 200,
        headers: dict[str, str] | None = None,
    ) -> str:
        if not path.startswith("/"):
            path = "/" + path
        if isinstance(body, dict):
            raw = json.dumps(body).encode("utf-8")
            default_ct = "application/json"
        elif isinstance(body, str):
            raw = body.encode("utf-8")
            default_ct = "text/markdown; charset=utf-8"
        else:
            raw = bytes(body)
            default_ct = "application/octet-stream"

        hdrs = {"Content-Type": default_ct, "Cache-Control": "public, max-age=3600"}
        if headers:
            hdrs.update(headers)
        self.routes[path] = HTTPResponse(status_code=status_code, body=raw, headers=hdrs)
        return f"https://{self.virtual_domain}{path}"

    def start(self) -> "LocalMockLCPServer":
        parent = self

        class _Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                parent.request_paths.append(self.path)
                resp = parent.routes.get(self.path)
                if resp is None:
                    self.send_response(404)
                    self.send_header("Content-Type", "text/plain")
                    self.end_headers()
                    self.wfile.write(b"Not Found")
                    return
                self.send_response(resp.status_code)
                for k, v in resp.headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(resp.body)))
                self.end_headers()
                self.wfile.write(resp.body)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        try:
            self._server = HTTPServer(("localhost", 0), _Handler)
            self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
            self._thread.start()
        except PermissionError:
            # Restricted/offline CI sandboxes may disallow socket.bind();
            # fall back seamlessly to direct in-process dispatch over self.routes.
            self._server = None
            self._thread = None
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def __enter__(self) -> "LocalMockLCPServer":
        return self.start()

    def __exit__(self, *args: Any) -> None:
        self.stop()

    @property
    def port(self) -> int:
        assert self._server is not None, "Server not started"
        return int(self._server.server_address[1])

    def transport(self, url: str) -> HTTPResponse:
        parsed = urlparse(url)
        if parsed.scheme != "https":
            raise LCPError(
                LCPErrorCode.DISCOVERY_NOT_HTTPS,
                f"Only HTTPS URLs are permitted by LCP, got: {url!r}",
            )
        if parsed.netloc != self.virtual_domain:
            return HTTPResponse(status_code=404, body=b"Unknown virtual domain")
        if self._server is None:
            self.request_paths.append(parsed.path)
            resp = self.routes.get(parsed.path)
            if resp is None:
                return HTTPResponse(
                    status_code=404, body=b"Not Found", headers={"Content-Type": "text/plain"}
                )
            return resp
        local_url = f"http://localhost:{self.port}{parsed.path}"
        return urllib_transport(local_url)


@dataclass
class DiscoveryResult:
    """Verified outcome of fetching /.well-known/legal-context.json, terms, and optional clause."""

    domain: str
    discovery_url: str
    document: LegalContextDocument
    terms_bytes: bytes
    terms_text: str
    computed_atr_hash: str
    atr_hash_verified: bool | None
    clause_text: str | None
    clause_id_verified: bool | None
    cache_ttl_seconds: int
    fetched_at: float
    from_cache: bool = False
    warnings: list[ValidationIssue] = field(default_factory=list)

    @property
    def verified_trust_level(self) -> TrustLevel:
        doc = self.document
        if doc.atr_hash and self.atr_hash_verified:
            if doc.acceptance_required and (
                doc.dispute_resolution is not None or doc.api is not None
            ):
                if (
                    doc.dispute_resolution
                    and doc.dispute_resolution.clause_id
                    and self.clause_id_verified is False
                ):
                    return TrustLevel.L3_SIGNED
                return TrustLevel.L4_INTEGRATED
            if doc.acceptance_required:
                return TrustLevel.L3_SIGNED
            return TrustLevel.L2_PROVABLE
        return TrustLevel.L1_INFORMATIONAL


@dataclass
class _CacheEntry:
    document: LegalContextDocument
    expires_at: float
    ttl_seconds: int


class LCPDiscoveryClient:
    """Standards-compliant LCP discovery client with 24h cache ceiling and integrity checks."""

    def __init__(
        self,
        transport: TransportFn | None = None,
        strict_cache_headers: bool = True,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.transport: TransportFn = transport or urllib_transport
        self.strict_cache_headers = strict_cache_headers
        self.clock = clock
        self._discovery_cache: dict[str, _CacheEntry] = {}

    def discover(self, domain_or_url: str) -> DiscoveryResult:
        if "://" in domain_or_url:
            if not is_valid_https_url(domain_or_url):
                raise LCPError(
                    LCPErrorCode.DISCOVERY_NOT_HTTPS,
                    f"Discovery endpoint must use HTTPS, got: {domain_or_url!r}",
                    field="discovery_url",
                )
            parsed = urlparse(domain_or_url)
            domain = parsed.netloc
            discovery_url = domain_or_url
        else:
            domain = domain_or_url.strip().rstrip("/")
            discovery_url = f"https://{domain}/.well-known/legal-context.json"

        now = self.clock()
        warnings: list[ValidationIssue] = []
        cached = self._discovery_cache.get(discovery_url)
        from_cache = False

        if cached is not None and now < cached.expires_at:
            document = cached.document
            cache_ttl = cached.ttl_seconds
            from_cache = True
        else:
            resp = self.transport(discovery_url)
            if resp.status_code != 200:
                raise LCPError(
                    LCPErrorCode.DISCOVERY_FETCH_FAILED,
                    f"Failed to fetch {discovery_url}: HTTP {resp.status_code}",
                    field="discovery_url",
                )

            max_age = parse_cache_control_max_age(resp.header("Cache-Control"))
            if max_age is not None and max_age > MAX_CACHE_TTL_SECONDS:
                issue = ValidationIssue(
                    code=LCPErrorCode.CACHE_TTL_EXCEEDED,
                    field="Cache-Control",
                    message=(
                        f"Cache-Control max-age={max_age}s exceeds LCP 24h ceiling "
                        f"({MAX_CACHE_TTL_SECONDS}s)."
                    ),
                )
                if self.strict_cache_headers:
                    raise LCPError(
                        code=issue.code,
                        message=issue.message,
                        field=issue.field,
                        issues=[issue],
                    )
                warnings.append(issue)
                cache_ttl = MAX_CACHE_TTL_SECONDS
            else:
                cache_ttl = (
                    min(max_age, MAX_CACHE_TTL_SECONDS)
                    if max_age is not None
                    else MAX_CACHE_TTL_SECONDS
                )

            document = parse_legal_context(resp.body)
            if cache_ttl > 0:
                self._discovery_cache[discovery_url] = _CacheEntry(
                    document=document,
                    expires_at=now + cache_ttl,
                    ttl_seconds=cache_ttl,
                )

        terms_resp = self.transport(document.terms)
        if terms_resp.status_code != 200 or not terms_resp.body:
            raise LCPError(
                LCPErrorCode.TERMS_FETCH_FAILED,
                f"Failed to download standalone terms artifact from {document.terms}: HTTP {terms_resp.status_code}",
                field="terms",
            )

        content_type = (terms_resp.header("Content-Type") or "").lower()
        body_lower = terms_resp.body[:512].lower()
        if (
            document.terms_format != "html"
            and "text/html" in content_type
            and (b"<html" in body_lower or b"<!doctype html" in body_lower)
        ):
            raise LCPError(
                LCPErrorCode.TERMS_NOT_STANDALONE,
                f"Terms URL {document.terms} returned an HTML webpage instead of a standalone document.",
                field="terms",
            )

        terms_bytes = terms_resp.body
        terms_text = terms_bytes.decode("utf-8", errors="replace")
        computed_atr = compute_atr_hash(terms_bytes)

        atr_verified: bool | None = None
        if document.atr_hash is not None:
            if not verify_atr_hash(terms_bytes, document.atr_hash):
                raise LCPError(
                    LCPErrorCode.ATR_HASH_MISMATCH,
                    f"Downloaded terms SHA-256 ({computed_atr}) does not match atrHash ({document.atr_hash}).",
                    field="atrHash",
                )
            atr_verified = True

        clause_text: str | None = None
        clause_verified: bool | None = None
        dr = document.dispute_resolution
        if dr is not None and dr.clause_id and dr.source:
            clause_resp = self.transport(dr.source)
            if clause_resp.status_code == 200 and clause_resp.body:
                clause_text = clause_resp.body.decode("utf-8", errors="replace")
                if not verify_clause_id(clause_resp.body, dr.clause_id):
                    raise LCPError(
                        LCPErrorCode.CLAUSE_ID_MISMATCH,
                        f"Fetched dispute clause from {dr.source} does not match clauseId {dr.clause_id}.",
                        field="disputeResolution.clauseId",
                    )
                clause_verified = True

        return DiscoveryResult(
            domain=domain,
            discovery_url=discovery_url,
            document=document,
            terms_bytes=terms_bytes,
            terms_text=terms_text,
            computed_atr_hash=computed_atr,
            atr_hash_verified=atr_verified,
            clause_text=clause_text,
            clause_id_verified=clause_verified,
            cache_ttl_seconds=cache_ttl,
            fetched_at=now,
            from_cache=from_cache,
            warnings=warnings,
        )
