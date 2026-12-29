from __future__ import annotations

import ipaddress
import json

import pytest
from hypothesis import assume, given
from hypothesis import strategies as st

from crawlclick import TransportError
from crawlclick.verify import IpRanges, Registry, normalize_ip, parse_published

from .conftest import FakeTransport, response

GOOGLE_SHAPE = json.dumps(
    {
        "creationTime": "2026-07-01T00:00:00Z",
        "prefixes": [
            {"ipv4Prefix": "23.102.140.112/28"},
            {"ipv6Prefix": "2a01:111:2054::/48"},
            {"ipv4Prefix": "not-a-cidr"},
            {"somethingElse": "1.2.3.4/32"},
            {"ipv4Prefix": "203.0.113.0/24"},
            {"ipv4Prefix": "203.0.113.128/25"},
        ],
    }
)

AMAZON_PAGE = (
    "<html><body><pre>{&quot;createDate&quot;:&quot;2026-01-01&quot;,&quot;prefixes&quot;:["
    "{&quot;ip_prefix&quot;:&quot;x&quot;,&quot;ipv4Prefix&quot;:&quot;52.70.240.171&quot;},"
    "{&quot;ipv6Prefix&quot;:&quot;2600:1f18::1&quot;}]}</pre> &amp; more</body></html>"
)


def test_parse_google_shape_leaves_bad_cidrs_for_the_loader_to_drop() -> None:
    assert parse_published(GOOGLE_SHAPE) == [
        "23.102.140.112/28",
        "2a01:111:2054::/48",
        "not-a-cidr/32",
        "203.0.113.0/24",
        "203.0.113.128/25",
    ]


def test_parse_amazon_embedded_page_and_host_addresses() -> None:
    assert parse_published(AMAZON_PAGE) == ["52.70.240.171/32", "2600:1f18::1/128"]


def test_malformed_and_empty_are_different() -> None:
    with pytest.raises(ValueError):
        parse_published("<html>no list here</html>")
    with pytest.raises(ValueError):
        parse_published("<html>{&quot;prefixes&quot;:[]}</html>")  # embedded but empty
    assert parse_published('{"prefixes": []}') == []


@pytest.mark.parametrize(
    ("ip", "inside"),
    [
        ("23.102.140.112", True),
        ("23.102.140.127", True),
        ("23.102.140.128", False),
        ("::ffff:23.102.140.120", True),  # IPv4-mapped IPv6 is unmapped
        ("2a01:111:2054::1", True),
        ("2a01:111:2054:ffff:ffff:ffff:ffff:ffff", True),
        ("2a01:111:2055::", False),
        ("203.0.113.200", True),  # nested prefixes still match
        ("203.0.112.255", False),
        ("not an ip", False),
    ],
)
def test_contains_edges(ip: str, inside: bool) -> None:
    ranges = IpRanges.from_cidrs({"a": parse_published(GOOGLE_SHAPE)})
    assert ranges.contains("a", ip) is inside
    assert ranges.check("a", ip) == ("ip_range" if inside else "refuted")


def test_no_list_is_no_evidence() -> None:
    ranges = IpRanges.from_cidrs({"a": [], "b": ["bogus"]})
    assert not ranges.has("a") and not ranges.has("b")
    assert ranges.contains("a", "1.2.3.4") is None
    assert ranges.check("a", "1.2.3.4") == "no-evidence"


def test_normalize_ip() -> None:
    assert str(normalize_ip("::ffff:203.0.113.9")) == "203.0.113.9"
    assert str(normalize_ip(" 2001:db8::1 ")) == "2001:db8::1"
    assert normalize_ip("999.1.1.1") is None


def _registry() -> Registry:
    def agent(i: str, url: str | None, ua: str) -> dict:
        return {
            "id": i,
            "vendor": "V",
            "product": i,
            "phase": "user_live",
            "ad_eligible": True,
            "ua_match": [ua],
            "ip_range_source": url,
            "docs": "https://v",
        }

    return Registry.from_json(
        {
            "agents": [
                agent("one", "https://v.test/shared.json", "one-bot"),
                agent("two", "https://v.test/shared.json", "two-bot"),
                agent("three", "https://v.test/three.json", "three-bot"),
                agent("four", None, "four-bot"),
            ]
        }
    )


def test_load_fetches_each_url_once_and_shares_it() -> None:
    fake = FakeTransport(
        {
            "https://v.test/shared.json": response(200, '{"prefixes":[{"ipv4Prefix":"198.51.100.0/24"}]}'),
            "https://v.test/three.json": response(200, '{"prefixes":[{"ipv6Prefix":"2001:db8::/32"}]}'),
        }
    )
    ranges = IpRanges.load(_registry(), transport=fake)
    assert [r.url for r in fake.requests].count("https://v.test/shared.json") == 1
    assert sorted(ranges.agent_ids()) == ["one", "three", "two"]
    reg = _registry()
    assert ranges.check_request(reg, "x One-Bot/1", "198.51.100.7")[1] == "ip_range"
    assert ranges.check_request(reg, "x Two-Bot/1", "192.0.2.1")[1] == "refuted"
    assert ranges.check_request(reg, "x Four-Bot/1", "192.0.2.1")[1] == "no-evidence"
    assert ranges.check_request(reg, "Mozilla/5.0", "192.0.2.1") == (None, "not-claimed")


def test_failed_or_empty_refresh_keeps_the_previous_list() -> None:
    good = FakeTransport(
        {
            "https://v.test/shared.json": response(200, '{"prefixes":[{"ipv4Prefix":"198.51.100.0/24"}]}'),
            "https://v.test/three.json": response(200, '{"prefixes":[{"ipv4Prefix":"192.0.2.0/24"}]}'),
        }
    )
    first = IpRanges.load(_registry(), transport=good)
    errors: list = []
    bad = FakeTransport(
        {
            "https://v.test/shared.json": response(200, '{"prefixes":[]}'),
            "https://v.test/three.json": TransportError("down"),
        }
    )
    second = IpRanges.load(_registry(), previous=first, transport=bad, on_error=lambda u, e: errors.append(u))
    assert second.check("one", "198.51.100.1") == "ip_range"
    assert second.check("three", "192.0.2.1") == "ip_range"
    assert sorted(errors) == ["https://v.test/shared.json", "https://v.test/three.json"]
    assert len(second.errors) == 2
    # Without a previous list, a failure leaves the agent with no evidence either way.
    assert IpRanges.load(_registry(), transport=bad).check("one", "198.51.100.1") == "no-evidence"


def test_http_error_status_is_a_failed_fetch() -> None:
    fake = FakeTransport(
        {
            "https://v.test/shared.json": response(404, "nope"),
            "https://v.test/three.json": response(200, "garbage"),
        }
    )
    ranges = IpRanges.load(_registry(), transport=fake)
    assert ranges.agent_ids() == [] and len(ranges.errors) == 2


def test_real_registry_range_sources_are_distinct_urls(registry: Registry) -> None:
    sources = registry.range_sources()
    assert len(sources) == len(set(sources)) and all(s.startswith("https://") for s in sources)


def test_malformed_prefix_shapes_are_skipped() -> None:
    assert parse_published('{"prefixes": 5}') == []
    assert parse_published('{"prefixes": [{"ipv4Prefix": 1}]}') == []
    assert parse_published('{"prefixes": "not-a-list"}') == []
    assert parse_published('{"prefixes": {"ipv4Prefix": "198.51.100.0/24"}}') == []
    assert parse_published('{"prefixes": [{"ipv4Prefix": 1, "ipv6Prefix": "2001:db8::/32"}]}') == [
        "2001:db8::/32"
    ]
    assert parse_published('{"prefixes": [{"ipv4Prefix": "   ", "ipv6Prefix": "2001:db8::1"}]}') == [
        "2001:db8::1/128"
    ]


@pytest.mark.parametrize("bad_body", ['{"prefixes": 5}', '{"prefixes": [{"ipv4Prefix": 1}]}'])
def test_load_isolates_malformed_vendor_file(bad_body: str) -> None:
    fake = FakeTransport(
        {
            "https://v.test/shared.json": response(200, bad_body),
            "https://v.test/three.json": response(200, '{"prefixes":[{"ipv6Prefix":"2001:db8::/32"}]}'),
        }
    )
    errors: list[tuple[str, str]] = []
    ranges = IpRanges.load(_registry(), transport=fake, on_error=lambda u, e: errors.append((u, e)))
    assert ranges.agent_ids() == ["three"]
    assert ranges.check("three", "2001:db8::1") == "ip_range"
    assert ranges.check("one", "198.51.100.1") == "no-evidence"
    assert [e.url for e in ranges.errors] == ["https://v.test/shared.json"]
    assert [u for u, _ in errors] == ["https://v.test/shared.json"]


_JSON = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats(allow_nan=True, allow_infinity=True) | st.text(),
    lambda children: st.lists(children, max_size=5) | st.dictionaries(st.text(), children, max_size=5),
    max_leaves=15,
)
_V4_NETWORKS = st.tuples(st.ip_addresses(v=4), st.integers(min_value=0, max_value=32)).map(
    lambda pair: ipaddress.IPv4Network(f"{pair[0]}/{pair[1]}", strict=False)
)
_V6_NETWORKS = st.tuples(st.ip_addresses(v=6), st.integers(min_value=0, max_value=128)).map(
    lambda pair: ipaddress.IPv6Network(f"{pair[0]}/{pair[1]}", strict=False)
)


@given(doc=_JSON)
def test_parse_published_is_total_on_arbitrary_json(doc: object) -> None:
    body = json.dumps(doc)
    try:
        result = parse_published(body)
    except ValueError:
        return
    assert isinstance(result, list)
    assert all(isinstance(entry, str) for entry in result)


@given(net=st.one_of(_V4_NETWORKS, _V6_NETWORKS))
def test_generated_cidr_contains_endpoints_only_inside(
    net: ipaddress.IPv4Network | ipaddress.IPv6Network,
) -> None:
    first = net.network_address
    last = net.broadcast_address
    if isinstance(first, ipaddress.IPv6Address) and isinstance(last, ipaddress.IPv6Address):
        assume(first.ipv4_mapped is None and last.ipv4_mapped is None)
    ranges = IpRanges.from_cidrs({"a": [str(net)]})
    assert ranges.contains("a", str(first)) is True
    assert ranges.contains("a", str(last)) is True
    max_int = (1 << net.max_prefixlen) - 1
    if int(first) > 0:
        assert ranges.contains("a", str(type(first)(int(first) - 1))) is False
    if int(last) < max_int:
        assert ranges.contains("a", str(type(last)(int(last) + 1))) is False
