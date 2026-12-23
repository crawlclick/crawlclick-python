"""The default transport against a loopback server (127.0.0.1 only; nothing leaves the machine)."""

from __future__ import annotations

import io
import ssl
import threading
import urllib.request
import urllib.response
from collections.abc import Iterator
from email.message import Message
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import Mock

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
    assert retry_after_seconds(h) == 0.0
    assert retry_after_seconds(Headers({"Retry-After": "-4"})) == 0.0


@pytest.mark.parametrize("follow_redirects", [True, False])
def test_https_uses_supplied_context_for_every_request(
    monkeypatch: pytest.MonkeyPatch, follow_redirects: bool
) -> None:
    context = ssl.create_default_context()
    contexts = []

    def do_open(
        self: object, http_class: object, request: urllib.request.Request, **kwargs: object
    ) -> urllib.response.addinfourl:
        contexts.append(kwargs["context"])
        headers = Message()
        headers["Location"] = "/final"
        status = 302 if request.full_url.endswith("/redirect") else 200
        response = urllib.response.addinfourl(io.BytesIO(b"ok"), headers, request.full_url, status)
        response.msg = "Found" if status == 302 else "OK"
        return response

    monkeypatch.setattr(urllib.request.HTTPSHandler, "do_open", do_open)
    transport = UrllibTransport(ssl_context=context)
    for _ in range(2):
        response = transport(
            HttpRequest("GET", "https://example.test/redirect", follow_redirects=follow_redirects)
        )
        assert response.status == (200 if follow_redirects else 302)
        assert response.body == b"ok"
    assert contexts == [context] * (4 if follow_redirects else 2)
    assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED


def test_cafile_builds_a_verifying_context(monkeypatch: pytest.MonkeyPatch) -> None:
    context = ssl.create_default_context()
    create_context = Mock(return_value=context)
    monkeypatch.setattr(ssl, "create_default_context", create_context)
    transport = UrllibTransport(cafile="private-ca.pem")
    create_context.assert_called_once_with(cafile="private-ca.pem")
    # Verify that the generated context is passed to HTTPS as well.
    contexts = []

    def do_open(self: object, *args: object, **kwargs: object) -> urllib.response.addinfourl:
        contexts.append(kwargs["context"])
        response = urllib.response.addinfourl(io.BytesIO(b"ok"), Message(), "https://example.test/", 200)
        response.msg = "OK"
        return response

    monkeypatch.setattr(urllib.request.HTTPSHandler, "do_open", do_open)
    transport(HttpRequest("GET", "https://example.test/"))
    assert contexts == [context]


def test_context_and_cafile_are_mutually_exclusive() -> None:
    with pytest.raises(ValueError, match="ssl_context and cafile are mutually exclusive"):
        UrllibTransport(ssl_context=ssl.create_default_context(), cafile="private-ca.pem")


def test_missing_cafile_fails_during_setup(tmp_path: Path) -> None:
    with pytest.raises(OSError):
        UrllibTransport(cafile=str(tmp_path / "missing-ca.pem"))
