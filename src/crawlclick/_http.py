"""The one seam between this SDK and the network.

Every client takes a ``transport``: a callable that turns an :class:`HttpRequest` into an
:class:`HttpResponse`. The default, :class:`UrllibTransport`, uses only the standard library, so the
SDK's single runtime dependency stays ``cryptography``. Tests pass a fake, which keeps them hermetic;
applications that already run ``httpx`` or ``requests`` can pass an adapter of their own.

The contract a transport must keep, because the retry rules depend on it:

* an HTTP response of any status, including 4xx and 5xx, is *returned*, never raised;
* a failure to get a response at all (DNS, connect, TLS, timeout) raises :class:`TransportError`.
"""

from __future__ import annotations

import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import timezone
from email.utils import parsedate_to_datetime

USER_AGENT = "crawlclick-python/0.1.0 (+https://github.com/crawlclick/crawlclick-python)"


class TransportError(OSError):
    """No HTTP response arrived: the request may or may not have reached the server."""


class Headers(Mapping[str, str]):
    """A read-only, case-insensitive header map. Repeated headers keep their first value."""

    def __init__(self, items: Mapping[str, str] | Iterable[tuple[str, str]] = ()) -> None:
        pairs = items.items() if isinstance(items, Mapping) else items
        self._items: dict[str, str] = {}
        for name, value in pairs:
            self._items.setdefault(name.lower(), value)

    def __getitem__(self, name: str) -> str:
        return self._items[name.lower()]

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and name.lower() in self._items

    def __iter__(self):  # type: ignore[no-untyped-def]
        return iter(self._items)

    def __len__(self) -> int:
        return len(self._items)

    def __repr__(self) -> str:
        return f"Headers({self._items!r})"


@dataclass(frozen=True)
class HttpRequest:
    method: str
    url: str
    headers: Mapping[str, str] = field(default_factory=dict)
    body: bytes | None = None
    timeout: float = 10.0
    follow_redirects: bool = True


@dataclass(frozen=True)
class HttpResponse:
    status: int
    headers: Headers
    body: bytes

    def text(self) -> str:
        return self.body.decode("utf-8", "replace")


Transport = Callable[[HttpRequest], HttpResponse]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None  # surface the 3xx as the response instead of following it


class UrllibTransport:
    """The default transport: ``urllib.request``, standard library only.

    Redirects are followed (urllib bounds the hops) unless the request says otherwise.
    """

    def __call__(self, request: HttpRequest) -> HttpResponse:
        headers = {"User-Agent": USER_AGENT, **dict(request.headers)}
        req = urllib.request.Request(request.url, data=request.body, method=request.method, headers=headers)
        opener = (
            urllib.request.build_opener()
            if request.follow_redirects
            else urllib.request.build_opener(_NoRedirect)
        )
        try:
            with opener.open(req, timeout=request.timeout) as response:
                return HttpResponse(response.status, Headers(response.headers.items()), response.read())
        except urllib.error.HTTPError as error:  # 4xx, 5xx and unfollowed 3xx carry a body
            body = error.read() if error.fp is not None else b""
            return HttpResponse(error.code, Headers(error.headers.items()), body)
        except (urllib.error.URLError, OSError, ValueError) as error:
            raise TransportError(str(getattr(error, "reason", error))) from error


def default_transport() -> Transport:
    return UrllibTransport()


def retry_after_seconds(headers: Headers, now: Callable[[], float] = time.time) -> float:
    """Return the remaining delay from a Retry-After value in seconds or as an HTTP date."""
    header = headers.get("retry-after", "")
    if not header.strip():
        return 0.0
    try:
        value = float(header)
    except ValueError:
        try:
            date = parsedate_to_datetime(header)
        except (ValueError, OverflowError):
            return 0.0
        if date.tzinfo is None:
            date = date.replace(tzinfo=timezone.utc)
        value = date.timestamp() - now()
    return value if value > 0 else 0.0
