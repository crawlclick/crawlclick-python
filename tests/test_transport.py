"""The default transport against a loopback server (127.0.0.1 only; nothing leaves the machine)."""

from __future__ import annotations

import threading
from collections.abc import Iterator
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from crawlclick import HttpRequest, TransportError, UrllibTransport
from crawlclick._http import Headers, retry_after_seconds


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/redirect":
            self.send_response(301)
            self.send_header("Location", "/ok")
            self.end_headers()
            return
        status = 503 if self.path == "/busy" else 200
        body = b'{"ok": true}'
        self.send_response(status)
        self.send_header("Retry-After", "3")
        self.send_header("X-Agent", self.headers.get("User-Agent", ""))
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture(scope="module")
def base() -> Iterator[str]:
    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def test_returns_error_statuses_instead_of_raising(base: str) -> None:
    r = UrllibTransport()(HttpRequest("GET", base + "/busy", timeout=5))
    assert r.status == 503 and r.headers["retry-after"] == "3" and r.body == b'{"ok": true}'
    assert retry_after_seconds(r.headers) == 3.0


def test_sends_an_sdk_user_agent_unless_overridden(base: str) -> None:
    r = UrllibTransport()(HttpRequest("GET", base + "/ok", timeout=5))
    assert r.headers["X-Agent"].startswith("crawlclick-python/")
    r = UrllibTransport()(HttpRequest("GET", base + "/ok", headers={"User-Agent": "GPTBot/1.2"}, timeout=5))
    assert r.headers["x-agent"] == "GPTBot/1.2"


def test_redirects_followed_or_surfaced(base: str) -> None:
    assert UrllibTransport()(HttpRequest("GET", base + "/redirect", timeout=5)).status == 200
    r = UrllibTransport()(HttpRequest("GET", base + "/redirect", timeout=5, follow_redirects=False))
    assert r.status == 301 and r.headers["location"] == "/ok"


def test_no_response_raises_transport_error() -> None:
    with pytest.raises(TransportError):
        UrllibTransport()(HttpRequest("GET", "http://127.0.0.1:9/", timeout=2))


def test_headers_are_case_insensitive_and_retry_after_is_lenient() -> None:
    h = Headers([("Retry-After", "Wed, 21 Oct 2026 07:28:00 GMT"), ("retry-after", "5")])
    assert h["RETRY-AFTER"].startswith("Wed") and "Retry-after" in h
    base = datetime(2026, 10, 21, 7, 27, 50, tzinfo=timezone.utc).timestamp()
    assert retry_after_seconds(h, now=lambda: base) == 10.0
    assert retry_after_seconds(h, now=lambda: base + 15) == 0.0
    legacy = Headers({"Retry-After": "Wed Oct 21 07:28:00 2026"})
    assert retry_after_seconds(legacy, now=lambda: base) == 10.0
    assert retry_after_seconds(Headers({"Retry-After": "soon"})) == 0.0
    assert retry_after_seconds(Headers({"Retry-After": "-4"})) == 0.0
