"""The CrawlClick conversion postback (``POST /v1/conversions``), for advertisers.

When a person taps an offer in the CrawlClick Earn app, they reach your landing URL with one query
parameter added, ``cc_click``: a 32-hex-character click id. Keep it with the visitor (server-side
session or a first-party ``HttpOnly`` cookie), and when they convert, report it from your server with
your ``cck_…`` conversion key. Behaviour follows https://docs.crawlclick.com/advertisers/conversions/:

* ``202 {"status": "accepted" | "pending" | "duplicate"}`` are all final: you are done with the click.
* ``404 {"status": "unknown_click"}`` is final too (not yours, or not a click id).
* ``400`` and ``401`` are refused; fix the body or key, do not retry.
* A network error, ``429``, ``500`` and ``503`` are retried; the route is idempotent per click id.

Status: the postback belongs to the Earn channel, which is not open yet. Until it is, the route answers
``404 {"code": "not_found"}`` for every request, which :meth:`ConversionsClient.report` raises as
:class:`ConversionRefused`. Code written against this module works unchanged when the channel opens.
Campaigns on the publisher network need no code on your site.
"""

from __future__ import annotations

import json
import os
import random
import re
import time
import urllib.parse
from collections.abc import Callable, Mapping
from typing import Any, Literal

from ._http import HttpRequest, Transport, TransportError, default_transport, retry_after_seconds

__all__ = [
    "CLICK_PARAM",
    "DEFAULT_BASE_URL",
    "ConversionError",
    "ConversionNotDelivered",
    "ConversionRefused",
    "ConversionStatus",
    "ConversionsClient",
    "capture_click_id",
    "is_click_id",
]

DEFAULT_BASE_URL = "https://api.crawlclick.com"
CLICK_PARAM = "cc_click"
MAX_ATTEMPTS = 5
TIMEOUT_S = 10.0
_CLICK = re.compile(r"^[0-9a-fA-F]{32}$")

ConversionStatus = Literal["accepted", "pending", "duplicate", "unknown_click"]
_FINAL: dict[object, ConversionStatus] = {
    "accepted": "accepted",
    "pending": "pending",
    "duplicate": "duplicate",
}


class ConversionError(Exception):
    """Base class for conversion postback failures."""


class ConversionRefused(ConversionError):
    """A response that will fail the same way on every retry (``400``, ``401``, ``404 not_found``)."""

    def __init__(self, status: int, code: str | None, error: str | None, body: str) -> None:
        super().__init__(f"conversion refused: {status} {code or ''} {error or body}".strip())
        self.status = status
        self.code = code
        self.error = error
        self.body = body


class ConversionNotDelivered(ConversionError):
    """Every attempt failed with a retryable outcome. The postback is safe to send again later."""


def is_click_id(value: object) -> bool:
    """True when ``value`` is a ``cc_click`` value: exactly 32 hexadecimal characters."""
    return isinstance(value, str) and bool(_CLICK.match(value))


def capture_click_id(source: str | Mapping[str, Any]) -> str | None:
    """Read and validate ``cc_click`` from a landing request.

    ``source`` is a full URL, a query string (with or without ``?``), or a mapping of query
    parameters such as a framework's ``request.args`` / ``request.GET`` (a list value uses its first
    item). Returns the click id, or ``None`` when it is absent or malformed. A click that arrives
    without ``cc_click`` did not come from the Earn app; do not report it.
    """
    value: Any
    if isinstance(source, str):
        text = source.split("#", 1)[0]  # cc_click goes before any fragment
        if "?" in text:
            query = text.split("?", 1)[1]
        elif "://" in text or text.startswith("/"):
            query = ""  # a URL or path with no query string
        else:
            query = text
        values = urllib.parse.parse_qs(query, keep_blank_values=True).get(CLICK_PARAM, [])
        value = values[0] if values else None
    else:
        value = source.get(CLICK_PARAM)
        if isinstance(value, (list, tuple)):
            value = value[0] if value else None
    if isinstance(value, str):
        value = value.strip()
    return value if is_click_id(value) else None


class ConversionsClient:
    """Report conversions with a ``cck_…`` key. ``transport``, ``sleep``, ``jitter`` and ``clock`` are
    injectable for tests."""

    def __init__(
        self,
        *,
        conversion_key: str,
        base_url: str = DEFAULT_BASE_URL,
        max_attempts: int = MAX_ATTEMPTS,
        timeout_s: float = TIMEOUT_S,
        transport: Transport | None = None,
        sleep: Callable[[float], None] = time.sleep,
        jitter: Callable[[], float] = random.random,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not conversion_key:
            raise ValueError("conversion_key is required")
        self._key = conversion_key.strip()
        self.base_url = base_url.strip().rstrip("/")
        self.max_attempts = max(1, max_attempts)
        self.timeout_s = timeout_s
        self._transport = transport or default_transport()
        self._sleep = sleep
        self._jitter = jitter
        self._clock = clock

    def __repr__(self) -> str:
        return f"ConversionsClient(base_url={self.base_url!r})"

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None, **kwargs: Any) -> ConversionsClient:
        """Build a client from ``CRAWLCLICK_CONVERSION_KEY``."""
        env = os.environ if environ is None else environ
        key = env.get("CRAWLCLICK_CONVERSION_KEY", "").strip()
        if not key:
            raise RuntimeError("CRAWLCLICK_CONVERSION_KEY is not set")
        return cls(conversion_key=key, **kwargs)

    def report(self, click_id: str) -> ConversionStatus:
        """Report one conversion for ``click_id``. Any returned status means you are done.

        Raises :class:`ValueError` for a value that is not a click id (do not report it),
        :class:`ConversionRefused` for ``400``/``401``/other final refusals, and
        :class:`ConversionNotDelivered` when every attempt failed retryably.
        """
        click_id = click_id.strip() if isinstance(click_id, str) else click_id
        if not is_click_id(click_id):
            raise ValueError("not a cc_click value: expected 32 hexadecimal characters")
        body = json.dumps({"click_id": click_id}).encode("utf-8")
        last = ""
        for attempt in range(self.max_attempts):
            retry_after = 0.0
            try:
                response = self._transport(
                    HttpRequest(
                        method="POST",
                        url=self.base_url + "/v1/conversions",
                        headers={
                            "Authorization": "Bearer " + self._key,
                            "Content-Type": "application/json",
                        },
                        body=body,
                        timeout=self.timeout_s,
                    )
                )
            except TransportError as error:
                last = repr(error)
            else:
                text = response.text()
                parsed = _json_object(text)
                status_field = parsed.get("status")
                if 200 <= response.status < 300 and status_field in _FINAL:
                    return _FINAL[status_field]
                if response.status == 404 and status_field == "unknown_click":
                    return "unknown_click"
                if response.status not in (429, 500, 503):
                    raise ConversionRefused(
                        response.status, _str(parsed.get("code")), _str(parsed.get("error")), text
                    )
                last = f"{response.status} {text}".strip()
                retry_after = retry_after_seconds(response.headers, now=self._clock)
            if attempt + 1 < self.max_attempts:
                self._sleep(max(2**attempt + self._jitter() / 4, retry_after))
        raise ConversionNotDelivered(f"conversion not delivered after {self.max_attempts} attempts: {last}")


def _json_object(text: str) -> dict[str, Any]:
    try:
        value = json.loads(text)
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def _str(value: object) -> str | None:
    return value if isinstance(value, str) else None
