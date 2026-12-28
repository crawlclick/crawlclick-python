"""Verify AI crawler requests in a FastAPI or Starlette app, without blocking anyone.

The middleware classifies each request the way CrawlClick does — a claim by ``User-Agent`` or
``Signature-Agent``, then verification by the vendor's published IP ranges and, for signed
requests, Web Bot Auth — and stores the result in ``scope["state"]["crawlclick"]``, readable in
a handler as ``request.state.crawlclick``::

    {"claimed": "gptbot" or None, "ip_range": "ip_range" | "refuted" | "no-evidence" |
     "not-claimed", "signature": "verified" | "refuted" | "no-evidence"}

It never blocks, rewrites or rejects a request: deciding what a verdict means for your app
(serve, log, meter, challenge) is your code's job, in the handler. A ``User-Agent`` match is a
claim, not an identity, so treat ``claimed`` on its own as untrusted.

The registry, IP ranges and signing keys load once at start-up (lifespan) and refresh hourly in
a background task; the request path does no network I/O. The loaders are synchronous, so they
run with ``asyncio.to_thread``.

FastAPI and uvicorn are example-only and are not dependencies of this package. To run it:

    pip install fastapi uvicorn
    uvicorn examples.fastapi_verify:app

Then: ``curl -H 'User-Agent: Mozilla/5.0 (compatible; GPTBot/1.2)' localhost:8000/``
"""

from __future__ import annotations

import asyncio
import logging
import sys
from collections.abc import AsyncIterator, Awaitable, Callable, MutableMapping
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass
from typing import Any

from fastapi import FastAPI, Request

from crawlclick.verify import IpRanges, KeyDirectory, Registry, load_registry, verify_request

logger = logging.getLogger(__name__)

REFRESH_SECONDS = 3600  # hourly; the registry itself changes on the order of days

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
ASGIApp = Callable[
    [Scope, Callable[[], Awaitable[Message]], Callable[[Message], Awaitable[None]]], Awaitable[None]
]


def _warn(url: str, error: str) -> None:
    print(f"warning: {url}: {error}", file=sys.stderr)


@dataclass
class VerificationData:
    """The registry, ranges and keys currently in force; swapped whole on each refresh."""

    registry: Registry
    ranges: IpRanges
    keys: KeyDirectory


def _load(previous: VerificationData | None) -> VerificationData:
    """Load everything once (synchronous; call it in a thread, never on the request path).

    Ranges refresh with ``previous=`` so a vendor file that fails or comes back empty keeps the
    previous list: a vendor outage never turns genuine crawlers into spoofs.
    """
    registry = load_registry()
    ranges = IpRanges.load(registry, previous=previous.ranges if previous else None, on_error=_warn)
    keys = KeyDirectory.load_registry(registry, on_error=_warn)
    return VerificationData(registry=registry, ranges=ranges, keys=keys)


class CrawlerVerification:
    """Holds the loaded data and refreshes it hourly in the background."""

    def __init__(self) -> None:
        self.data: VerificationData | None = None

    async def start(self) -> None:
        self.data = await asyncio.to_thread(_load, None)

    async def refresh_forever(self) -> None:
        while True:
            await asyncio.sleep(REFRESH_SECONDS)
            try:
                self.data = await asyncio.to_thread(_load, self.data)
            except OSError as error:  # keep serving with the previous data
                logger.warning("crawlclick refresh failed, keeping previous data: %s", error)

    def classify(self, scope: Scope) -> dict[str, str | None]:
        """The verdict for one request. Pure local lookups: no network I/O."""
        result: dict[str, str | None] = {
            "claimed": None,
            "ip_range": "not-claimed",
            "signature": "no-evidence",
        }
        data = self.data
        if data is None:  # start-up load has not finished; claim nothing rather than guess
            return result
        headers = {key.decode("latin-1"): value.decode("latin-1") for key, value in scope.get("headers", [])}
        agent = data.registry.claimed_agent(headers)
        if agent is None:
            return result
        result["claimed"] = agent.id
        # Use the connecting address, never X-Forwarded-For: that header is client-supplied, so
        # trusting it would let any visitor claim a crawler's address. Behind a proxy you control,
        # scope["client"] is the proxy unless the server is configured to rewrite it from the
        # proxy's own forwarded header (uvicorn --proxy-headers with --forwarded-allow-ips set to
        # your proxy only) — only then is the rewritten address trustworthy.
        client = scope.get("client")
        ip = client[0] if client else ""
        result["ip_range"] = data.ranges.check(agent, ip) if ip else "no-evidence"
        raw_path = scope.get("raw_path") or scope.get("path", "/").encode()
        query = scope.get("query_string", b"")
        if query:
            raw_path = raw_path + b"?" + query
        _, signature = verify_request(
            scope.get("method", "GET"), raw_path.decode("latin-1"), headers, data.registry, data.keys
        )
        result["signature"] = signature.outcome
        return result


class CrawlClickMiddleware:
    """Pure ASGI middleware: annotate ``scope["state"]["crawlclick"]``, never block."""

    def __init__(self, app: ASGIApp, verification: CrawlerVerification) -> None:
        self.app = app
        self.verification = verification

    async def __call__(
        self,
        scope: Scope,
        receive: Callable[[], Awaitable[Message]],
        send: Callable[[Message], Awaitable[None]],
    ) -> None:
        if scope["type"] == "http":
            try:
                verdict = self.verification.classify(scope)
            except (KeyError, TypeError, ValueError) as error:  # a verdict must never break a request
                logger.warning("crawlclick classification failed: %s", error)
                verdict = {"claimed": None, "ip_range": "no-evidence", "signature": "no-evidence"}
            scope.setdefault("state", {})["crawlclick"] = verdict
        await self.app(scope, receive, send)


verification = CrawlerVerification()


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    await verification.start()
    refresh = asyncio.create_task(verification.refresh_forever())
    try:
        yield
    finally:
        refresh.cancel()
        with suppress(asyncio.CancelledError):
            await refresh


app = FastAPI(lifespan=lifespan)
app.add_middleware(CrawlClickMiddleware, verification=verification)


@app.get("/")
async def index(request: Request) -> dict[str, str | None]:
    """Example handler: read the verdict; your app decides what it means."""
    return request.state.crawlclick
