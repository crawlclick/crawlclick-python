# crawlclick (Python)

[![CI](https://github.com/crawlclick/crawlclick-python/actions/workflows/ci.yml/badge.svg)](https://github.com/crawlclick/crawlclick-python/actions/workflows/ci.yml)
[![License](https://img.shields.io/github/license/crawlclick/crawlclick-python)](LICENSE)

The CrawlClick SDK for Python: verify AI crawlers and agents, check a publisher integration, and, for
partners and advertisers, request placements, confirm them with signed receipts and report
conversions.

It packages the reference code from [docs.crawlclick.com](https://docs.crawlclick.com) as a typed,
tested library. Every route, header, field and retry rule follows those pages and the CrawlClick API's
own contracts; when the two differ, the docs and the API win, so please
[open an issue](https://github.com/crawlclick/crawlclick-python/issues).

```bash
pip install "crawlclick @ git+https://github.com/crawlclick/crawlclick-python"
```

> **Not on PyPI yet.** Install from GitHub as above until the package is published. When it is,
> this README and [docs.crawlclick.com/reference/sdks/](https://docs.crawlclick.com/reference/sdks/)
> will say so. Until then, a `crawlclick` package on PyPI was not published by CrawlClick; do not give
> it a key.

Python 3.10 or later. One runtime dependency: [`cryptography`](https://cryptography.io), for Ed25519.
HTTP uses the standard library, behind an injectable `transport`.

## What is live today?

| Surface | Module | Status |
|---|---|---|
| Crawler registry | `crawlclick.verify.registry` | Live |
| Crawler verification (IP ranges, Web Bot Auth, reverse DNS) | `crawlclick.verify` | Live |
| Publisher edge integration check | `crawlclick.publisher` | Live |
| Partner decision API (decide + receipts) | `crawlclick.partner` | Coming: built and tested, not yet open to partners |
| Conversion postback (CrawlClick Earn) | `crawlclick.conversions` | Coming: answers `404 not_found` until the Earn channel opens |

The live status of each surface is on [docs.crawlclick.com/start/status/](https://docs.crawlclick.com/start/status/).
Code written against a Coming surface runs unchanged when it opens.

## Verify an AI crawler

A `User-Agent` match is a claim, not an identity: anyone can send `GPTBot`. Verify it by the vendor's
published IP ranges or a Web Bot Auth signature. Use the **connecting** address, never a
client-supplied `X-Forwarded-For`.

```python
from crawlclick.verify import IpRanges, load_registry

registry = load_registry()  # https://docs.crawlclick.com/crawlers.json
ranges = IpRanges.load(registry)  # every vendor range file, once per URL; refresh hourly, not per request

agent, result = ranges.check_request(registry, "Mozilla/5.0 (compatible; GPTBot/1.2)", "203.0.113.9")
# result: "ip_range" (verified) | "refuted" (outside a held list) | "no-evidence" | "not-claimed"
print(agent.id if agent else "-", result, agent.phase if agent else "")
```

On refresh, pass the old object as `IpRanges.load(registry, previous=ranges)`: a vendor file that fails
or comes back empty keeps the previous list, so a vendor outage never turns genuine crawlers into spoofs.

### Web Bot Auth (RFC 9421) signatures

```python
from crawlclick.verify import KeyDirectory, load_registry, verify_request

registry = load_registry()
keys = KeyDirectory.load_registry(registry)  # every key_directory the registry names

# headers: any-case names → values; raw_path may include the query string
agent, result = verify_request("GET", "/compare?x=1", headers, registry, keys)
# result.outcome: "verified" | "refuted" | "no-evidence"; result.reason explains it
```

The rules are CrawlClick's, step for step ([Web Bot Auth signatures](https://docs.crawlclick.com/verification/web-bot-auth/)):
`@method`, `@authority` and `@path` must be covered, the validity window is at most 3,600 s with 60 s of
skew, an unknown key id is *no evidence* (not a refutation), and a key can vouch only for its own
vendor's agents.

### Forward-confirmed reverse DNS

```python
from crawlclick.verify import CachedReverseDns

rdns = CachedReverseDns()  # caches verdicts for an hour; never caches a failed lookup
verdict = rdns.verify("66.249.66.1", registry.get("googlebot").rdns_suffixes)
# verdict.result: "rdns" | "refuted" | "no-evidence" (a DNS error is never a refutation)
```

## Check a publisher integration

Runs the console's two probes (a `GPTBot` crawler probe and a browser probe) from your machine:

```python
from crawlclick.publisher import integration_check

check = integration_check("www.example.com", "/")
print(check.ready, check.crawler, check.human, check.message)
```

`ready` needs `X-Crawlclick: served` with `Cache-Control: private, no-store` on the crawler probe and no
`X-Crawlclick` on the human one. It tests routing only: your machine is not on OpenAI's ranges, so the
proxy treats the probe as a spoof suspect, inserts nothing and bills nothing. See
[Test the integration](https://docs.crawlclick.com/publishers/integration-check/).

## Partners: decide, show, confirm

For chat apps, agent search APIs and data/RAG APIs. Configuration comes from four **server-side**
environment variables: `CRAWLCLICK_DECISION_URL`, `CRAWLCLICK_PARTNER_KEY` (`ccp_…`),
`CRAWLCLICK_RECEIPT_KEY` (your Ed25519 seed, unpadded base64url) and `CRAWLCLICK_RECEIPT_KEY_ID`.
Never ship any of them in an app or a browser.

```python
from crawlclick.partner import PartnerClient, jsonl_serve_log, render

client = PartnerClient.from_env(serve_log=jsonl_serve_log("crawlclick-serves.jsonl"))

fill = client.decide(
    query="best crm for a two-person startup", topics=["crm"]
)  # None on no fill or any error
print(render(answer, fill))  # your answer, then disclosure.passage unchanged as its own paragraph
if fill is not None:
    client.shown(fill)
    outcome = client.confirm(fill)  # after the answer has gone out, never before
```

- `decide` uses a 400 ms deadline, **never raises and never retries**: a failure is "no placement".
- `confirm` signs `crawlclick-receipt-v1\n<decision_id>` and retries only `503`, `429` and transport
  failures, with exponential backoff from 1 s that honours `Retry-After` and stops 30 s before
  `expires_at`. It never retries `400`, `401`, `403` or `410`. It returns `recorded`, `duplicate`,
  `budget_exhausted`, `expired`, `refused` or `gave_up`.
- Show `disclosure.passage` as written. Disclosure is a condition of payment; see
  [Show the disclosure](https://docs.crawlclick.com/partners/disclosure/).
- Keep the serve log: it is your side of reconciliation. `serve_log` takes any callable, so write it
  to your own durable store in production.

Generate a receipt key once, keep the seed secret, and send CrawlClick the public key and a key id:

```python
from crawlclick.partner import generate_receipt_key

pair = generate_receipt_key()
print(pair.public_key)  # register this; store pair.seed in your secret manager as CRAWLCLICK_RECEIPT_KEY
```

## Advertisers: conversion postback

```python
from crawlclick.conversions import ConversionsClient, capture_click_id

# On the landing request: keep cc_click with the visitor (server session or HttpOnly cookie).
click_id = capture_click_id(request.url)  # None unless it is exactly 32 hex characters

# When the visitor converts, from your server:
status = ConversionsClient.from_env().report(click_id)  # CRAWLCLICK_CONVERSION_KEY (cck_…)
# "accepted" | "pending" | "duplicate" are all final; "unknown_click" is a 404 for a click that is not yours
```

The route is idempotent per click id, so the client retries network errors, `429`, `500` and `503`,
and raises `ConversionRefused` for `400`/`401`. See
[Conversion postback](https://docs.crawlclick.com/advertisers/conversions/).

## Proxies and private CAs

The standard-library transport uses urllib's proxy handling: set `HTTPS_PROXY` (or `https_proxy`)
for HTTPS requests, `HTTP_PROXY` for HTTP requests, and `NO_PROXY` for hosts that bypass the proxy.
Default TLS trust follows Python/OpenSSL settings, including `SSL_CERT_FILE` and `SSL_CERT_DIR`.

For an explicit private CA bundle, pass `UrllibTransport(cafile="/path/to/private-ca.pem")` as a
client's `transport=`. This creates a verifying default SSL context using that bundle. To customize
trust or use a client certificate for mTLS, create the context yourself:

```python
import ssl
from crawlclick import UrllibTransport
from crawlclick.partner import PartnerClient

context = ssl.create_default_context(cafile="/path/to/private-ca.pem")
context.load_cert_chain("/path/to/client-cert.pem", "/path/to/client-key.pem")
client = PartnerClient.from_env(transport=UrllibTransport(ssl_context=context))
```

Choose either `ssl_context` or `cafile`; supplying both raises `ValueError`. Without either option,
TLS behavior stays unchanged. Custom contexts apply to every HTTPS request, including redirects.

If your application already uses httpx (install it separately), adapt its synchronous client while
preserving the transport contract. Keep the httpx client open for as long as the SDK client uses it:

```python
import httpx
from crawlclick import Headers, HttpRequest, HttpResponse, TransportError

http = httpx.Client()  # Honors proxy environment variables by default; close it when finished.


def transport(request: HttpRequest) -> HttpResponse:
    try:
        response = http.request(
            request.method,
            request.url,
            headers=request.headers,
            content=request.body,
            timeout=request.timeout,
            follow_redirects=request.follow_redirects,
        )
    except httpx.RequestError as error:
        raise TransportError(str(error)) from error
    return HttpResponse(response.status_code, Headers(response.headers), response.content)
```

Pass `transport=transport` to the SDK client. HTTP error statuses are returned for the SDK to handle.

## Testing your own code

Every client takes `transport=`: a callable from `HttpRequest` to `HttpResponse` that returns every
HTTP status and raises `TransportError` only when no response arrived. Pass a fake in tests, or an
adapter for the HTTP library you already use. Clients with retries also take `sleep=` (and `clock=`).

## Money, keys and claims

- Money is integer micro-dollars (`price_micros`), never floating point.
- Keys are read from environment variables or passed in; the SDK never logs them, and `repr()` of a
  client or key pair never shows one.
- CrawlClick measures; it never guarantees a citation, mention, ranking or referral. Prices are on
  [crawlclick.com/pricing](https://www.crawlclick.com/pricing/).

## Links

- Docs: <https://docs.crawlclick.com> · machine-readable: <https://docs.crawlclick.com/llms.txt>
- Crawler registry: <https://docs.crawlclick.com/crawlers.json>
- Security: report vulnerabilities as described in [SECURITY](https://github.com/crawlclick/.github/blob/main/SECURITY.md).

Licensed under the [Apache License 2.0](LICENSE).

## Releasing

1. Record changes under `## [Unreleased]` in [CHANGELOG.md](CHANGELOG.md).
2. To release, rename that section to `## [X.Y.Z] - YYYY-MM-DD` and merge it.
3. Tag and push: `git tag vX.Y.Z && git push origin vX.Y.Z`.

The release workflow publishes a GitHub Release with that changelog section as its notes, and fails if the section is missing.
