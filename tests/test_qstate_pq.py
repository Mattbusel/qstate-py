from __future__ import annotations

import base64
import json
import os
import pathlib
import urllib.request
from concurrent.futures import ThreadPoolExecutor

import pytest

import qstate_pq as q

DATA = pathlib.Path(__file__).parent / "data"
FAST = ["mldsa44", "mldsa65", "slh-shake-128f", "slh-sha2-128f", "mldsa44+slh-sha2-128f", "mldsa65+slh-shake-192f"]


@pytest.fixture(scope="module")
def default_key():
    return q.SecretKey.generate()


def test_default_suite_roundtrip(default_key):
    assert q.DEFAULT_SUITE == "mldsa87+slh-shake-256f" == default_key.suite
    sig = default_key.sign(b"pay 10 USDC to bob", context=b"app/v1")
    pk = default_key.public_key
    assert pk.verify(b"pay 10 USDC to bob", sig, context=b"app/v1")
    assert not pk.verify(b"pay 11 USDC to bob", sig, context=b"app/v1")
    assert not pk.verify(b"pay 10 USDC to bob", sig, context=b"app/v2")
    assert not pk.verify(b"pay 10 USDC to bob", sig)  # empty context differs
    _, _, _, pk_len, sig_len = q.suite_info()
    assert len(sig) == sig_len and len(bytes(pk)) == pk_len


def test_halves_are_both_required(default_key):
    msg = b"m"
    sig = bytearray(default_key.sign(msg))
    _, _, _, _, total = q.suite_info()
    ml_len = 4627  # ML-DSA-87 signature
    for i in (2 + 10, 2 + ml_len + 10):  # flip one byte in the ML-DSA half, then in the SLH-DSA half
        bad = bytearray(sig)
        bad[i] ^= 1
        assert not default_key.public_key.verify(msg, bytes(bad))
    assert len(sig) == total


@pytest.mark.parametrize("bad", [b"", b"\x01", b"\x00" * 100, b"\x01\x01" + b"\x00" * 10])
def test_malformed_signature_is_false(default_key, bad):
    assert default_key.public_key.verify(b"m", bad) is False
    assert q.verify(bytes(default_key.public_key), b"m", bad) is False
    assert q.verify(b"junk", b"m", bad) is False


@pytest.mark.parametrize("suite", FAST)
def test_suites_roundtrip_and_do_not_cross(suite):
    sk = q.SecretKey.generate(suite)
    sig = sk.sign(b"hello", context=b"x")
    assert sk.public_key.verify(b"hello", sig, context=b"x")
    assert q.verify(sk.public_key.to_bytes(), b"hello", sig, context=b"x")
    other = q.SecretKey.generate("mldsa44" if suite != "mldsa44" else "mldsa65")
    assert not other.public_key.verify(b"hello", sig, context=b"x")


def test_suite_list_and_unknown_suite():
    s = q.suites()
    assert len(s) == 51 and len(set(s)) == 51 and q.DEFAULT_SUITE in s
    assert sum("+" in x for x in s) == 36
    with pytest.raises(ValueError):
        q.SecretKey.generate("rsa-2048")
    assert q.suite_info("mldsa44")[1] == "ML-DSA-44"


def test_seed_is_deterministic():
    seed = q.generate_seed()
    assert len(seed) == 32
    a = q.SecretKey.from_seed(seed, "mldsa44+slh-sha2-128f")
    b = q.SecretKey.from_seed(seed, "mldsa44+slh-sha2-128f")
    assert a.public_key == b.public_key and hash(a.public_key) == hash(b.public_key)
    assert q.SecretKey.from_seed(q.generate_seed(), "mldsa44+slh-sha2-128f").public_key != a.public_key
    with pytest.raises(ValueError):
        q.SecretKey.from_seed(b"short")


def test_public_key_encoding_roundtrip(default_key):
    pk = default_key.public_key
    again = q.PublicKey.from_bytes(pk.to_bytes())
    assert again == pk and again.fingerprint == pk.fingerprint and len(pk.fingerprint) == 32
    assert "SecretKey" in repr(default_key) and "seed" not in repr(default_key).lower()
    with pytest.raises(ValueError):
        q.PublicKey.from_bytes(pk.to_bytes()[:-1])


def test_verifies_tensorust_notary_receipt_offline():
    """Cross-implementation: a receipt the qstate notary (Node + WASM build of the crate) signed."""
    key = json.loads((DATA / "notary_key.json").read_text())
    receipt = json.loads((DATA / "notary_sample_receipt.json").read_text())
    pk = q.PublicKey.from_bytes(bytes.fromhex(key["public_key_hex"]))
    assert pk.suite == receipt["suite"] == key["suite"]
    assert pk.fingerprint.hex() == key["fingerprint"] == receipt["public_key_fingerprint"]
    sig = base64.b64decode(receipt["signature"])
    ctx = key["fips_context"].encode()
    assert pk.verify(receipt["message"].encode(), sig, context=ctx)
    assert not pk.verify(receipt["message"].replace("hash=c", "hash=d").encode(), sig, context=ctx)


def test_threads_share_a_key(default_key):
    pk = default_key.public_key
    sigs = [(m, default_key.sign(m)) for m in (b"a", b"b", b"c", b"d")]
    with ThreadPoolExecutor(4) as ex:
        assert all(ex.map(lambda ms: pk.verify(*ms), sigs))


@pytest.mark.skipif(os.environ.get("QSTATE_LIVE") != "1", reason="set QSTATE_LIVE=1")
def test_notary_verifies_our_signature():
    sk = q.SecretKey.generate()
    msg, ctx = "signed by qstate-pq", "qstate-pq/test"
    body = json.dumps({"public_key": sk.public_key.to_bytes().hex(), "message": msg, "context": ctx,
                       "signature": base64.b64encode(sk.sign(msg.encode(), ctx.encode())).decode()}).encode()
    req = urllib.request.Request("https://qstate.tensorust.com/api/verify", data=body,
                                 headers={"content-type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=60) as r:
        out = json.load(r)
    assert out.get("valid") is True, out
