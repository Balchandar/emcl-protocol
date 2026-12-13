"""Characterisation tests for the v0.1 reference gateway.

These pin down today's behaviour so CI catches regressions while EMCL v1 (W2/W17)
is built. Known v0.1 weaknesses from the security gap analysis are recorded as
strict xfails: when v1 fixes one, the test starts passing and CI flags it so the
marker can be removed.
"""
import base64
import json
from datetime import datetime, timedelta, timezone

import pytest

import example_client as client
from gateway import server
from keys import aes_key, hmac_key


class FakeResponse:
    def __init__(self, payload):
        self._payload = payload

    def json(self):
        return self._payload


@pytest.fixture
def tool_calls(monkeypatch):
    calls = []

    def fake_post(url, json=None, timeout=None):
        calls.append({"url": url, "json": json, "timeout": timeout})
        return FakeResponse({"status": "tool executed", "echo": json})

    monkeypatch.setattr(server.requests, "post", fake_post)
    return calls


@pytest.fixture
def http():
    server.app.config["TESTING"] = True
    return server.app.test_client()


def make_request(params=None, *, timestamp=None, nonce="0123456789abcdef", key_id="aes-v1"):
    params = {"vitalSigns": {"bp": "120/80", "hr": 72}} if params is None else params
    params_encrypted, _ = client.encrypt_params(params, aes_key)
    meta = {"agentId": "agent-123",
            "timestamp": (timestamp or datetime.now(timezone.utc)).isoformat()}
    if nonce is not None:
        meta["nonce"] = nonce
    payload = {"method": "toolCall", "params_encrypted": params_encrypted,
               "meta": meta, "keyId": key_id}
    payload["sig"] = client.sign_request(payload, hmac_key)
    return payload


def test_round_trip_decrypts_forwards_and_encrypts_result(http, tool_calls):
    params = {"vitalSigns": {"bp": "120/80", "hr": 72}}
    r = http.post("/emcl-call", json=make_request(params))
    assert r.status_code == 200
    assert tool_calls[0]["json"] == params
    assert tool_calls[0]["url"] == server.TOOL_URL
    result = server.decrypt_params(r.get_json()["result_encrypted"], aes_key)
    assert result == {"status": "tool executed", "echo": params}


@pytest.mark.parametrize("field", ["method", "params_encrypted", "sig", "keyId", "meta"])
def test_missing_field_rejected(http, tool_calls, field):
    body = make_request()
    del body[field]
    r = http.post("/emcl-call", json=body)
    assert r.status_code == 400
    assert not tool_calls


@pytest.mark.parametrize("field", ["method", "keyId"])
def test_tampered_signed_field_rejected(http, tool_calls, field):
    body = make_request()
    body[field] = body[field] + "x"
    r = http.post("/emcl-call", json=body)
    assert r.status_code == 401
    assert not tool_calls


def test_tampered_ciphertext_rejected_by_signature(http, tool_calls):
    body = make_request()
    raw = bytearray(base64.b64decode(body["params_encrypted"]))
    raw[-1] ^= 1
    body["params_encrypted"] = base64.b64encode(bytes(raw)).decode()
    r = http.post("/emcl-call", json=body)
    assert r.status_code == 401
    assert not tool_calls


def test_bad_gcm_tag_with_valid_signature_rejected(http, tool_calls):
    body = make_request()
    raw = bytearray(base64.b64decode(body["params_encrypted"]))
    raw[12] ^= 1  # first byte of the GCM tag
    body["params_encrypted"] = base64.b64encode(bytes(raw)).decode()
    del body["sig"]
    body["sig"] = client.sign_request(body, hmac_key)
    r = http.post("/emcl-call", json=body)
    assert r.status_code == 400
    assert not tool_calls


def test_wrong_hmac_key_rejected(http, tool_calls):
    body = make_request()
    del body["sig"]
    body["sig"] = client.sign_request(body, b"\x00" * 32)
    r = http.post("/emcl-call", json=body)
    assert r.status_code == 401
    assert not tool_calls


def test_stale_timestamp_rejected(http, tool_calls):
    old = datetime.now(timezone.utc) - timedelta(seconds=301)
    r = http.post("/emcl-call", json=make_request(timestamp=old))
    assert r.status_code == 403
    assert not tool_calls


def test_signature_is_over_canonical_json():
    payload = {"b": 1, "a": {"y": 2, "x": 1}}
    reordered = json.loads('{"a": {"x": 1, "y": 2}, "b": 1}')
    assert client.sign_request(payload, hmac_key) == client.sign_request(reordered, hmac_key)
    assert server.verify_signature(reordered, client.sign_request(payload, hmac_key), hmac_key)


# --- Known v0.1 gaps (security gap analysis). Fixed by EMCL v1; tracked here. ---

@pytest.mark.xfail(strict=True, reason="V4/V16: v0.1 has no replay store; an identical request is accepted twice")
def test_exact_replay_rejected(http, tool_calls):
    body = make_request()
    assert http.post("/emcl-call", json=body).status_code == 200
    assert http.post("/emcl-call", json=body).status_code != 200


@pytest.mark.xfail(strict=True, reason="V16: v0.1 does not require a nonce")
def test_request_without_nonce_rejected(http, tool_calls):
    r = http.post("/emcl-call", json=make_request(nonce=None))
    assert r.status_code != 200


@pytest.mark.xfail(strict=True, reason="v0.1 ignores keyId; any value is accepted with the single static key")
def test_unknown_key_id_rejected(http, tool_calls):
    r = http.post("/emcl-call", json=make_request(key_id="no-such-key"))
    assert r.status_code != 200


@pytest.mark.xfail(strict=True, reason="ST-ERR-01: v0.1 echoes exception text in error bodies")
def test_error_bodies_do_not_leak_exception_text(http, tool_calls):
    body = make_request()
    body["params_encrypted"] = base64.b64encode(b"\x00" * 40).decode()
    del body["sig"]
    body["sig"] = client.sign_request(body, hmac_key)
    r = http.post("/emcl-call", json=body)
    assert r.get_json() == {"error": "Decryption failed"}
