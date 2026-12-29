from __future__ import annotations

import base64

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from hypothesis import given
from hypothesis import strategies as st

from crawlclick._b64 import b64url_encode
from crawlclick.verify import (
    KeyDirectory,
    Registry,
    parse_signature_input,
    signature_base,
    thumbprint,
    verify_request,
    verify_signed_request,
)
from crawlclick.verify.web_bot_auth import _signature_bytes

from .conftest import FakeTransport, response

NOW = 1_800_000_000
BROWSER = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/140 Safari/537.36"
PRIVATE = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
X = b64url_encode(
    PRIVATE.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
)
KID = thumbprint(X)


def keys(vendor: str = "OpenAi") -> KeyDirectory:
    directory = KeyDirectory()
    directory.add_jwks({"keys": [{"kty": "OKP", "crv": "Ed25519", "x": X}]}, vendor)
    return directory


def signed_headers(
    *,
    components: str = '"@method" "@authority" "@path" "signature-agent"',
    created: int = NOW - 10,
    expires: int = NOW + 290,
    keyid: str | None = KID,
    alg: str | None = "ed25519",
    path: str = "/compare",
    method: str = "GET",
    host: str = "Example.com",
    tamper: bool = False,
) -> dict[str, str]:
    params = f"({components});created={created};expires={expires}"
    if keyid is not None:
        params += f';keyid="{keyid}"'
    if alg is not None:
        params += f';alg="{alg}"'
    params += ';tag="web-bot-auth"'
    headers = {
        "Host": host,
        "User-Agent": BROWSER,
        "Signature-Agent": '"https://chatgpt.com"',
        "Signature-Input": "sig1=" + params,
    }
    parsed = parse_signature_input(headers["Signature-Input"])
    assert parsed is not None
    lower = {k.lower(): v for k, v in headers.items()}
    # Sign whatever components are valid; unsupported ones are signed over a stand-in base.
    base = signature_base(method, path, lower, parsed) or "unsupported"
    sig = PRIVATE.sign((base + ("x" if tamper else "")).encode())
    headers["Signature"] = "sig1=:" + base64.b64encode(sig).decode() + ":"
    return headers


def verify(
    headers: dict[str, str],
    vendor: str = "OpenAi",
    directory: KeyDirectory | None = None,
    path: str = "/compare",
    now: int = NOW,
) -> tuple[str, str]:
    result = verify_signed_request("GET", path, headers, directory or keys(), vendor, now)
    return result.outcome, result.reason


def test_signature_base_matches_the_documented_example() -> None:
    sig_input = (
        'sig1=("@method" "@authority" "@path" "signature-agent");created=1799999990;'
        'expires=1800000290;keyid="Qp34WT-6Td7XN7qxbcifgl-glK5-7y2MJkJMzD0cuGo";'
        'alg="ed25519";tag="web-bot-auth"'
    )
    parsed = parse_signature_input(sig_input)
    assert parsed is not None and parsed["keyid"] == "Qp34WT-6Td7XN7qxbcifgl-glK5-7y2MJkJMzD0cuGo"
    base = signature_base(
        "get", "/compare", {"host": "example.com", "signature-agent": '"https://chatgpt.com"'}, parsed
    )
    assert base == "\n".join(
        [
            '"@method": GET',
            '"@authority": example.com',
            '"@path": /compare',
            '"signature-agent": "https://chatgpt.com"',
            '"@signature-params": ("@method" "@authority" "@path" "signature-agent");created=1799999990;'
            'expires=1800000290;keyid="Qp34WT-6Td7XN7qxbcifgl-glK5-7y2MJkJMzD0cuGo";alg="ed25519";tag="web-bot-auth"',
        ]
    )


def test_thumbprint_is_rfc7638() -> None:
    # RFC 8037 appendix A.3 example key and thumbprint.
    assert (
        thumbprint("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
        == "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
    )


def test_a_valid_signature_verifies() -> None:
    assert verify(signed_headers()) == ("verified", "signature verified")


def test_alg_may_be_absent() -> None:
    assert verify(signed_headers(alg=None))[0] == "verified"


def test_unknown_key_is_no_evidence_not_refuted() -> None:
    assert verify(signed_headers(keyid="someone-else")) == ("no-evidence", "key not held")


def test_unsigned_request_is_no_evidence() -> None:
    assert verify({"Host": "example.com", "User-Agent": BROWSER})[0] == "no-evidence"


@pytest.mark.parametrize(
    ("kwargs", "reason"),
    [
        ({"alg": "rsa-pss-sha512"}, "alg rsa-pss-sha512"),
        ({"components": '"@method" "@authority"'}, "@path not covered"),
        ({"created": NOW + 100, "expires": NOW + 200}, "outside validity window"),
        ({"created": NOW - 400, "expires": NOW - 61}, "outside validity window"),
        ({"created": NOW, "expires": NOW + 3601}, "validity window"),
        ({"created": NOW, "expires": NOW}, "validity window"),
        (
            {"components": '"@method" "@authority" "@path" "@query"'},
            "a covered component is unsupported or absent",
        ),
        (
            {"components": '"@method" "@authority" "@path" "x-missing"'},
            "a covered component is unsupported or absent",
        ),
        ({"tamper": True}, "bad signature"),
    ],
)
def test_refutations(kwargs: dict, reason: str) -> None:
    assert verify(signed_headers(**kwargs)) == ("refuted", reason)


def test_skew_edges_are_allowed() -> None:
    assert verify(signed_headers(created=NOW + 60, expires=NOW + 120))[0] == "verified"
    assert verify(signed_headers(created=NOW - 400, expires=NOW - 60))[0] == "verified"


def test_a_different_path_fails() -> None:
    assert verify(signed_headers(), path="/other") == ("refuted", "bad signature")


def test_missing_keyid_and_garbage_input_are_refuted() -> None:
    headers = signed_headers(keyid=None)
    assert verify(headers) == ("refuted", "no keyid")
    assert verify({**headers, "Signature-Input": "garbage"}) == ("refuted", "unparseable Signature-Input")


def test_signature_of_wrong_length_or_label() -> None:
    headers = signed_headers()
    assert verify({**headers, "Signature": "sig1=:AAAA:"})[1] == "no usable signature for this label"
    assert verify({**headers, "Signature": headers["Signature"].replace("sig1", "sig2")})[0] == "refuted"


def test_another_vendors_key_is_refuted() -> None:
    assert verify(signed_headers(), directory=keys("Google")) == ("refuted", "key is registered to Google")


def test_directory_rules() -> None:
    d = KeyDirectory()
    added = d.add_jwks(
        {
            "keys": [
                {"kty": "OKP", "crv": "Ed25519", "x": X, "kid": "explicit"},
                {"kty": "RSA", "n": "x", "e": "AQAB"},
                {"kty": "OKP", "crv": "Ed25519", "x": "AAAA"},  # not 32 bytes
                {"kty": "OKP", "crv": "X25519", "x": X},
            ]
        },
        "OpenAi",
    )
    assert added == 2 and "explicit" in d and KID in d
    with pytest.raises(ValueError):
        KeyDirectory().add_jwks({"keys": [{"kty": "RSA"}]}, "OpenAi")


def test_load_registry_binds_each_directory_to_its_vendor(registry: Registry) -> None:
    jwks = {"keys": [{"kty": "OKP", "crv": "Ed25519", "x": X}]}
    urls = {a.key_directory for a in registry if a.key_directory}
    fake = FakeTransport({u: response(200, jwks) for u in urls})
    errors: list = []
    directory = KeyDirectory.load_registry(registry, transport=fake, on_error=lambda u, e: errors.append(u))
    assert KID in directory and errors == []
    broken = FakeTransport({u: response(500) for u in urls})
    assert (
        len(KeyDirectory.load_registry(registry, transport=broken, on_error=lambda u, e: errors.append(u)))
        == 0
    )
    assert len(errors) == len(urls)


def test_verify_request_claims_chatgpt_agent_by_signature_agent(registry: Registry) -> None:
    headers = signed_headers()
    agent, result = verify_request("GET", "/compare?q=1", headers, registry, keys("OpenAi"), NOW)
    assert agent is not None and agent.id == "chatgpt-agent"
    assert result.verified
    # Same signature, but the key belongs to another vendor.
    _, result = verify_request("GET", "/compare", headers, registry, keys("Google"), NOW)
    assert result.outcome == "refuted"


def test_verify_request_without_a_claim(registry: Registry) -> None:
    headers = {"Host": "example.com", "User-Agent": BROWSER}
    assert verify_request("GET", "/", headers, registry, keys(), NOW)[0] is None


@given(header=st.text())
def test_parse_signature_input_never_raises(header: str) -> None:
    result = parse_signature_input(header)
    assert result is None or isinstance(result, dict)


@given(header=st.text(), label=st.text())
def test_signature_bytes_never_raises(header: str, label: str) -> None:
    result = _signature_bytes(header, label)
    assert result is None or isinstance(result, bytes)
