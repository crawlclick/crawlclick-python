# Changelog

All notable changes to this package are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the version follows
[Semantic Versioning](https://semver.org/).
## [Unreleased]

### Added

- `examples/fastapi_verify.py`: a pure ASGI middleware example for FastAPI/Starlette that verifies AI
  crawler requests (claim, IP ranges, Web Bot Auth) and stores the verdict on
  `request.state.crawlclick` without blocking; registry, ranges and keys load at start-up and refresh
  hourly in the background. FastAPI/uvicorn stay example-only, not package dependencies.

### Fixed

- `PartnerClient` rejects an empty or malformed `receipt_key_id` when it is created; new
  `is_valid_key_id` helper (#11).

### Changed

- CI now tests Python 3.14 and 3.15, and runs the test suite on macOS and Windows. Added 3.14 and 3.15 classifiers.

## [0.1.0] - 2026-12-13

First public version. Not yet on PyPI; install from GitHub.

### Added

- `crawlclick.partner`: `PartnerClient` for `POST /v1/decide` and `POST /v1/decide/receipts`, with the
  reference client's rules (400 ms decide deadline, no retries on the answer path, receipt retries
  only on 503/429/transport with backoff, `Retry-After` and a 30 s expiry margin); receipt keys,
  the published Ed25519 test vector, `render` and a pluggable serve log.
- `crawlclick.conversions`: `capture_click_id`, `is_click_id` and `ConversionsClient` for
  `POST /v1/conversions`.
- `crawlclick.verify`: the crawler registry and its first-match rule, published IP ranges (including
  Amazon's embedded page, host addresses, keep-previous on failure), Web Bot Auth (RFC 9421) with
  CrawlClick's ten checks, and forward-confirmed reverse DNS with a verdict cache.
- `crawlclick.publisher`: the console's integration check, run from your own machine.
