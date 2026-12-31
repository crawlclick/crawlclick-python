"""Client for the CrawlClick partner decision API (``POST /v1/decide``, ``POST /v1/decide/receipts``).

For chat apps, agent search APIs and data/RAG APIs that show a labelled CrawlClick placement in their
answers. The behaviour is a port of the reference client on
https://docs.crawlclick.com/partners/reference-client/, which follows ``contracts/decision-api.md``:

* :meth:`PartnerClient.decide` asks for a placement with a short deadline and **never raises and never
  retries**: a slow ad must not make your answer slower, so every failure is "no placement".
* :func:`render` shows ``disclosure.passage`` unchanged under your answer. Disclosure is a condition
  of payment; see https://docs.crawlclick.com/partners/disclosure/.
* :meth:`PartnerClient.confirm` signs and sends the Ed25519 receipt *after* the answer went out,
  retrying only what can succeed (503, 429, no response) and never 400/401/403/410.

Status: the decision API is built and tested but not yet open to partners. CrawlClick issues the
``ccp_…`` key and the base URL when it is; this client then runs against it unchanged.
"""

from __future__ import annotations

import datetime
import json
import os
import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from ._b64 import b64url_decode, b64url_encode
from ._http import HttpRequest, Transport, TransportError, default_transport, retry_after_seconds

__all__ = [
    "RECEIPT_PREFIX",
    "Disclosure",
    "Fill",
    "PartnerClient",
    "ReceiptKeyPair",
    "ReceiptOutcome",
    "ServeLog",
    "generate_receipt_key",
    "is_valid_key_id",
    "jsonl_serve_log",
    "load_receipt_key",
    "public_key_of",
    "receipt_message",
    "render",
    "sign_receipt",
    "verify_receipt",
]

RECEIPT_PREFIX = "crawlclick-receipt-v1\n"
DECIDE_TIMEOUT_S = 0.4  # your latency budget for an ad; tune it to your answer path
RECEIPT_TIMEOUT_S = 5.0
RECEIPT_MARGIN_S = 30  # stop retrying this long before expires_at
MAX_RECEIPT_DELAY_S = 60.0

ReceiptOutcome = Literal["recorded", "duplicate", "budget_exhausted", "expired", "refused", "gave_up"]
"""The final result of confirming one decision.

``recorded``: billed serve. ``duplicate``: already confirmed. ``budget_exhausted``: the campaign ran
out before the receipt arrived, not billed. ``expired``: ``410``, costs and earns nothing.
``refused``: ``400``/``401``/``403`` or an unexpected answer; fix the cause, do not resend.
``gave_up``: still failing too close to ``expires_at``.
"""

ServeLog = Callable[[dict[str, Any]], None]
"""Receives one event dict per serve-log line: ``decide_failed``, ``shown``, ``receipt_attempt``,
``receipt_outcome``. Your side of reconciliation; write it to a durable store in production."""


# ---------------------------------------------------------------------------------------------
# Receipt keys and signatures
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class ReceiptKeyPair:
    """A new receipt key. Keep ``seed`` secret (``CRAWLCLICK_RECEIPT_KEY``); send CrawlClick
    ``public_key`` and the key id you chose."""

    seed: str
    """The 32-byte Ed25519 private seed, unpadded base64url."""
    public_key: str
    """The raw 32-byte Ed25519 public key, unpadded base64url (43 characters)."""

    def __repr__(self) -> str:  # never print the seed by accident
        return f"ReceiptKeyPair(seed=<redacted>, public_key={self.public_key!r})"


def is_valid_key_id(key_id: str) -> bool:
    """True for a receipt key id: 1-64 ASCII letters, digits, dots, underscores or hyphens."""
    return re.fullmatch(r"[A-Za-z0-9._-]{1,64}", key_id) is not None


def load_receipt_key(seed: str | bytes | Ed25519PrivateKey) -> Ed25519PrivateKey:
    """Load a receipt key from its 32-byte seed (unpadded base64url string, or raw bytes)."""
    if isinstance(seed, Ed25519PrivateKey):
        return seed
    raw = seed if isinstance(seed, bytes) else b64url_decode(seed)
    if len(raw) != 32:
        raise ValueError("the receipt key must be a 32-byte Ed25519 seed in base64url")
    return Ed25519PrivateKey.from_private_bytes(raw)


def public_key_of(seed: str | bytes | Ed25519PrivateKey) -> str:
    """The unpadded base64url public key a receipt seed pairs with, to check against what you
    registered."""
    key = load_receipt_key(seed)
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return b64url_encode(raw)


def generate_receipt_key() -> ReceiptKeyPair:
    """Generate a receipt key pair. Run once, store the seed, register the public key."""
    key = Ed25519PrivateKey.generate()
    seed = key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    return ReceiptKeyPair(seed=b64url_encode(seed), public_key=public_key_of(key))


def receipt_message(decision_id: str) -> bytes:
    """The exact bytes a receipt signs: ``crawlclick-receipt-v1``, a line feed, the decision id.

    No trailing newline, no JSON, no hashing. Sign the ``decision_id`` exactly as returned.
    """
    return (RECEIPT_PREFIX + decision_id).encode("utf-8")


def sign_receipt(decision_id: str, key: str | bytes | Ed25519PrivateKey) -> str:
    """The unpadded base64url Ed25519 signature for a decision's receipt."""
    return b64url_encode(load_receipt_key(key).sign(receipt_message(decision_id)))


def verify_receipt(public_key: str, decision_id: str, signature: str) -> bool:
    """Return whether an unpadded base64url Ed25519 receipt signature is valid.

    Invalid keys, malformed encodings and invalid signatures return ``False``; this helper never
    raises for untrusted input.
    """
    try:
        # A 32-byte public key encodes to 43 unpadded base64url characters; a 64-byte
        # Ed25519 signature encodes to 86. Check the alphabet and lengths before decoding:
        # the shared decoder is intentionally more permissive for configuration inputs.
        if re.fullmatch(r"[A-Za-z0-9_-]{43}", public_key) is None:
            return False
        if re.fullmatch(r"[A-Za-z0-9_-]{86}", signature) is None:
            return False
        raw_key = b64url_decode(public_key)
        raw_signature = b64url_decode(signature)
        if len(raw_key) != 32 or len(raw_signature) != 64:
            return False
        Ed25519PublicKey.from_public_bytes(raw_key).verify(
            raw_signature, receipt_message(decision_id)
        )
        return True
    except (InvalidSignature, TypeError, ValueError):
        return False


# ---------------------------------------------------------------------------------------------
# Decisions
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Disclosure:
    format: str
    label: str
    passage: str
    advertiser: str


@dataclass(frozen=True)
class Fill:
    """A filled decision. Money is integer micro-dollars (1 USD = 1 000 000)."""

    decision_id: str
    expires_at: int
    sponsored: bool
    disclosure: Disclosure
    campaign_id: str
    creative_id: str
    landing_url: str
    price_micros: int
    marker: str
    raw: Mapping[str, Any] = field(repr=False, compare=False, default_factory=dict)
    """The whole response body, for fields this version does not model."""

    @classmethod
    def from_json(cls, body: Mapping[str, Any]) -> Fill:
        d = body["disclosure"]
        return cls(
            decision_id=str(body["decision_id"]),
            expires_at=int(body["expires_at"]),
            sponsored=bool(body.get("sponsored", True)),
            disclosure=Disclosure(
                format=str(d["format"]),
                label=str(d["label"]),
                passage=str(d["passage"]),
                advertiser=str(d["advertiser"]),
            ),
            campaign_id=str(body["campaign_id"]),
            creative_id=str(body["creative_id"]),
            landing_url=str(body["landing_url"]),
            price_micros=int(body["price_micros"]),
            marker=str(body["marker"]),
            raw=dict(body),
        )


def render(answer: str, fill: Fill | None) -> str:
    """Put the placement under the answer as its own paragraph, exactly as CrawlClick wrote it."""
    if fill is None:
        return answer
    return f"{answer}\n\n{fill.disclosure.passage}"


def jsonl_serve_log(path: str | os.PathLike[str]) -> ServeLog:
    """A :data:`ServeLog` that appends one JSON line per event, with a UTC timestamp."""

    def write(entry: dict[str, Any]) -> None:
        line = {"ts": datetime.datetime.now(datetime.timezone.utc).isoformat(), **entry}
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(line) + "\n")

    return write


def _env(environ: Mapping[str, str], name: str) -> str:
    value = environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"{name} is not set")
    return value


class PartnerClient:
    """Decide, show and confirm against the CrawlClick decision API.

    ``receipt_key`` is the 32-byte Ed25519 seed in unpadded base64url (or raw bytes, or a loaded
    key). ``transport``, ``clock`` and ``sleep`` are injectable for tests.
    """

    def __init__(
        self,
        *,
        base_url: str,
        partner_key: str,
        receipt_key: str | bytes | Ed25519PrivateKey,
        receipt_key_id: str,
        decide_timeout_s: float = DECIDE_TIMEOUT_S,
        receipt_timeout_s: float = RECEIPT_TIMEOUT_S,
        serve_log: ServeLog | None = None,
        transport: Transport | None = None,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if not base_url:
            raise ValueError("base_url is required")
        if not partner_key:
            raise ValueError("partner_key is required")
        receipt_key_id = receipt_key_id.strip()
        if not is_valid_key_id(receipt_key_id):
            raise ValueError("receipt_key_id must be 1-64 of A-Z a-z 0-9 . _ -")
        self.base_url = base_url.strip().rstrip("/")
        self._partner_key = partner_key.strip()
        self._receipt_key = load_receipt_key(receipt_key)
        self.receipt_key_id = receipt_key_id
        self.decide_timeout_s = decide_timeout_s
        self.receipt_timeout_s = receipt_timeout_s
        self._log = serve_log or (lambda entry: None)
        self._transport = transport or default_transport()
        self._clock = clock
        self._sleep = sleep

    def __repr__(self) -> str:
        return f"PartnerClient(base_url={self.base_url!r}, receipt_key_id={self.receipt_key_id!r})"

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None, **kwargs: Any) -> PartnerClient:
        """Build a client from ``CRAWLCLICK_DECISION_URL``, ``CRAWLCLICK_PARTNER_KEY``,
        ``CRAWLCLICK_RECEIPT_KEY`` and ``CRAWLCLICK_RECEIPT_KEY_ID``. Raises if one is missing."""
        env = os.environ if environ is None else environ
        return cls(
            base_url=_env(env, "CRAWLCLICK_DECISION_URL"),
            partner_key=_env(env, "CRAWLCLICK_PARTNER_KEY"),
            receipt_key=_env(env, "CRAWLCLICK_RECEIPT_KEY"),
            receipt_key_id=_env(env, "CRAWLCLICK_RECEIPT_KEY_ID"),
            **kwargs,
        )

    # -- HTTP ---------------------------------------------------------------------------------

    def _post(self, path: str, payload: Mapping[str, Any], timeout: float):  # type: ignore[no-untyped-def]
        return self._transport(
            HttpRequest(
                method="POST",
                url=self.base_url + path,
                headers={
                    "Authorization": "Bearer " + self._partner_key,
                    "Content-Type": "application/json",
                },
                body=json.dumps(payload).encode("utf-8"),
                timeout=timeout,
            )
        )

    # -- decide -------------------------------------------------------------------------------

    def decide(
        self,
        query: str | None = None,
        topics: Sequence[str] | None = None,
        url: str | None = None,
        safe: bool = True,
    ) -> Fill | None:
        """Ask for a placement. Returns ``None`` on no fill, on any error, and when the budget runs
        out. Never raises and never retries: answer without a placement instead."""
        payload: dict[str, Any] = {"query": query, "topics": list(topics or []), "url": url, "safe": safe}
        payload = {k: v for k, v in payload.items() if v is not None}
        try:
            response = self._post("/v1/decide", payload, self.decide_timeout_s)
        except TransportError as error:  # includes timeouts
            self._log({"event": "decide_failed", "error": repr(error)})
            return None
        if response.status != 200:
            # 401, 429, 400 and 5xx: answer without a placement. Never retry inside the answer path.
            self._log({"event": "decide_failed", "status": response.status, "body": response.text()})
            return None
        try:
            body = json.loads(response.body)
            if not isinstance(body, dict) or body.get("filled") is not True:
                return None
            return Fill.from_json(body)
        except (ValueError, KeyError, TypeError) as error:
            self._log({"event": "decide_failed", "status": 200, "error": repr(error)})
            return None

    def shown(self, fill: Fill) -> None:
        """Record in the serve log that a placement went out with your answer."""
        self._log(
            {
                "event": "shown",
                "decision_id": fill.decision_id,
                "campaign_id": fill.campaign_id,
                "creative_id": fill.creative_id,
                "advertiser": fill.disclosure.advertiser,
                "price_micros": fill.price_micros,
                "expires_at": fill.expires_at,
            }
        )

    # -- receipts -----------------------------------------------------------------------------

    def sign(self, decision_id: str) -> str:
        """The receipt signature for ``decision_id`` with this client's key."""
        return sign_receipt(decision_id, self._receipt_key)

    def confirm(self, fill: Fill) -> ReceiptOutcome:
        """Confirm a placement you showed. Call it after the answer has gone out, never before."""
        return self.confirm_decision(fill.decision_id, fill.expires_at)

    def confirm_decision(self, decision_id: str, expires_at: int) -> ReceiptOutcome:
        """:meth:`confirm` for a decision you hold only by id and ``expires_at`` (Unix seconds)."""
        payload = {
            "decision_id": decision_id,
            "key_id": self.receipt_key_id,
            "signature": self.sign(decision_id),
        }
        delay = 1.0
        attempt = 0
        while True:
            attempt += 1
            status, retry_after, text = 0, 0.0, ""
            try:
                response = self._post("/v1/decide/receipts", payload, self.receipt_timeout_s)
                status, text = response.status, response.text()
                retry_after = retry_after_seconds(response.headers)
            except TransportError as error:
                text = repr(error)  # it may not have arrived: the same receipt is safe to resend
            self._log(
                {
                    "event": "receipt_attempt",
                    "decision_id": decision_id,
                    "attempt": attempt,
                    "status": status,
                    "body": text,
                }
            )
            outcome = _receipt_outcome(status, text)
            if outcome is not None:
                self._log({"event": "receipt_outcome", "decision_id": decision_id, "outcome": outcome})
                return outcome
            wait = max(delay, retry_after)
            if self._clock() + wait > expires_at - RECEIPT_MARGIN_S:
                self._log({"event": "receipt_outcome", "decision_id": decision_id, "outcome": "gave_up"})
                return "gave_up"
            self._sleep(wait)
            delay = min(delay * 2, MAX_RECEIPT_DELAY_S)


def _receipt_outcome(status: int, text: str) -> ReceiptOutcome | None:
    """The final outcome for one receipt response, or ``None`` to retry it."""
    if status in (200, 202):
        try:
            result = json.loads(text)
        except ValueError:
            return "refused"
        if not isinstance(result, dict):
            return "refused"
        if result.get("recorded") is True:
            return "recorded"
        if result.get("duplicate") is True:
            return "duplicate"
        if result.get("code") == "budget_exhausted":
            return "budget_exhausted"
        return "refused"
    if status == 410:
        return "expired"
    if status not in (0, 429, 503):
        # 400, 401 and 403 fail the same way every time. Fix the cause; do not resend.
        return "refused"
    return None
