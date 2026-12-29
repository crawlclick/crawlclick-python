"""Verify an AI crawler by its vendor's published IP ranges, with the rules CrawlClick's parser uses.

See https://docs.crawlclick.com/verification/ip-ranges/. The rules, each of which stops a vendor's
change from silently switching verification off:

* Unreadable entries are skipped, not fatal; the rest of the list is kept.
* Malformed and empty are different: a body that is not a range list is an error; a valid document
  with no prefixes is an empty list.
* An empty or failed list is never cached over a good one: the previous list is kept.
* Redirects are followed (bounded). Refresh slowly (hourly is plenty); never fetch on the request path.
* Use the *connecting* address, never a client-supplied ``X-Forwarded-For``; unmap IPv4-mapped IPv6.
* Only a non-empty list can refute a claim. With no list you know nothing either way.
"""

from __future__ import annotations

import bisect
import contextlib
import ipaddress
import json
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Literal

from .._http import HttpRequest, Transport, TransportError, default_transport
from .registry import Agent, Registry

__all__ = ["IpRangeResult", "IpRanges", "normalize_ip", "parse_published"]

IpRangeResult = Literal["ip_range", "refuted", "no-evidence", "not-claimed"]
"""``ip_range``: inside the vendor's list (a verified tier). ``refuted``: outside a non-empty list, or
not an address. ``no-evidence``: no list held for the agent. ``not-claimed``: no registry agent."""

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def _embedded(page: str) -> dict[str, Any] | None:
    """Amazon embeds the published object in an HTML page, its quotes written as entities."""
    for entity in ("&quot;", "&#34;", "&#x22;"):
        page = page.replace(entity, '"')
    page = page.replace("&amp;", "&")
    at = page.find('"prefixes"')
    start = page.rfind("{", 0, at) if at >= 0 else -1
    if start < 0:
        return None
    try:
        doc, _ = json.JSONDecoder().raw_decode(page, start)
    except ValueError:
        return None
    return doc if isinstance(doc, dict) and doc.get("prefixes") else None


def parse_published(body: str | bytes) -> list[str]:
    """CIDR strings from a published range list. Raises :class:`ValueError` if the body is not one.

    Host addresses without ``/`` become ``/32`` or ``/128`` prefixes. CIDRs that do not parse are
    *not* filtered here; :class:`IpRanges` drops them and keeps the rest.
    """
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else body
    try:
        doc = json.loads(text)
    except ValueError:
        doc = _embedded(text)
        if doc is None:
            raise ValueError("not a published range list") from None
    if not isinstance(doc, dict):
        raise ValueError("not a published range list")
    cidrs: list[str] = []
    prefixes = doc.get("prefixes")
    for p in prefixes if isinstance(prefixes, list) else []:
        if not isinstance(p, dict):
            continue
        ipv4 = p.get("ipv4Prefix")
        ipv6 = p.get("ipv6Prefix")
        s = (ipv4 if isinstance(ipv4, str) else "").strip() or (ipv6 if isinstance(ipv6, str) else "").strip()
        if s:
            cidrs.append(s if "/" in s else s + ("/128" if ":" in s else "/32"))
    return cidrs


def normalize_ip(ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse an address, unmapping IPv4-mapped IPv6 (``::ffff:203.0.113.9`` → ``203.0.113.9``)."""
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def _networks(cidrs: Iterable[str]) -> list[Network]:
    nets: list[Network] = []
    for cidr in cidrs:
        with contextlib.suppress(ValueError):  # drop an unparseable entry, keep the rest
            nets.append(ipaddress.ip_network(cidr, strict=False))
    return nets


class _Index:
    """Collapsed networks sorted by start address, for a bisect lookup on the request path.

    Collapsing removes nesting and overlap, so at most one network can start at or before an
    address and still contain it.
    """

    def __init__(self, nets: Iterable[Network]) -> None:
        nets = list(nets)
        self.v4: list[Network] = list(
            ipaddress.collapse_addresses(n for n in nets if isinstance(n, ipaddress.IPv4Network))
        )
        self.v6: list[Network] = list(
            ipaddress.collapse_addresses(n for n in nets if isinstance(n, ipaddress.IPv6Network))
        )
        self._starts4 = [int(n.network_address) for n in self.v4]
        self._starts6 = [int(n.network_address) for n in self.v6]

    def __len__(self) -> int:
        return len(self.v4) + len(self.v6)

    def contains(self, addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        nets, starts = (self.v4, self._starts4) if addr.version == 4 else (self.v6, self._starts6)
        i = bisect.bisect_right(starts, int(addr))
        return i > 0 and addr in nets[i - 1]


@dataclass(frozen=True)
class LoadError:
    url: str
    error: str


class IpRanges:
    """Published IP ranges per registry agent id."""

    def __init__(self, ranges: Mapping[str, Iterable[Network]] | None = None) -> None:
        self._index = {agent_id: _Index(nets) for agent_id, nets in (ranges or {}).items()}
        self._index = {k: v for k, v in self._index.items() if len(v)}
        self.errors: list[LoadError] = []

    @classmethod
    def from_cidrs(cls, ranges: Mapping[str, Iterable[str]]) -> IpRanges:
        return cls({agent_id: _networks(cidrs) for agent_id, cidrs in ranges.items()})

    @classmethod
    def load(
        cls,
        registry: Registry,
        *,
        previous: IpRanges | None = None,
        transport: Transport | None = None,
        timeout_s: float = 15.0,
        on_error: Callable[[str, str], None] | None = None,
    ) -> IpRanges:
        """Fetch every range file the registry names, once per URL.

        A file that fails or comes back empty keeps ``previous``'s list for each agent that names it;
        failures are collected in :attr:`errors` (and passed to ``on_error``).
        """
        fetch = transport or default_transport()
        by_url: dict[str, list[Network] | None] = {}
        errors: list[LoadError] = []
        ranges: dict[str, list[Network]] = {}
        for agent in registry:
            url = agent.ip_range_source
            if not url:
                continue
            if url not in by_url:
                try:
                    response = fetch(HttpRequest(method="GET", url=url, timeout=timeout_s))
                    if response.status != 200:
                        raise ValueError(f"HTTP {response.status}")
                    nets = _networks(parse_published(response.body))
                    if not nets:
                        raise ValueError("empty list")
                    by_url[url] = nets
                except (TransportError, ValueError) as err:
                    errors.append(LoadError(url, str(err)))
                    if on_error is not None:
                        on_error(url, str(err))
                    by_url[url] = None
            fetched = by_url[url]
            if fetched:
                ranges[agent.id] = fetched
            elif previous is not None and agent.id in previous._index:
                held = previous._index[agent.id]
                ranges[agent.id] = [*held.v4, *held.v6]
        result = cls(ranges)
        result.errors = errors
        return result

    def agent_ids(self) -> list[str]:
        return list(self._index)

    def has(self, agent_id: str) -> bool:
        """Whether a non-empty list is held for this agent (only then can it refute)."""
        return agent_id in self._index

    def contains(self, agent_id: str, ip: str) -> bool | None:
        """``True``/``False`` for an address inside/outside the agent's list; ``None`` when no list is
        held. An unparseable address is ``False``."""
        index = self._index.get(agent_id)
        if index is None:
            return None
        addr = normalize_ip(ip)
        return addr is not None and index.contains(addr)

    def check(self, agent: Agent | str, ip: str) -> IpRangeResult:
        """The ``ip_range`` tier result for a claimed agent and the *connecting* address."""
        agent_id = agent if isinstance(agent, str) else agent.id
        inside = self.contains(agent_id, ip)
        if inside is None:
            return "no-evidence"
        return "ip_range" if inside else "refuted"

    def check_request(
        self, registry: Registry, user_agent: str | None, ip: str
    ) -> tuple[Agent | None, IpRangeResult]:
        """Claim by ``User-Agent``, then check the address: ``(agent or None, result)``."""
        agent = registry.match_user_agent(user_agent)
        if agent is None:
            return None, "not-claimed"
        return agent, self.check(agent, ip)
