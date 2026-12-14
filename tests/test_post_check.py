"""Receipt verification and check derivation for the reusable verify action."""

from __future__ import annotations

import base64
import json

import pytest

cryptography = pytest.importorskip("cryptography")

from cryptography.hazmat.primitives.asymmetric import ed25519  # noqa: E402

import post_check  # noqa: E402

SHA = "a" * 40


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _envelope(statement: dict, key: ed25519.Ed25519PrivateKey) -> dict:
    payload = json.dumps(statement).encode("utf-8")
    signature = key.sign(post_check._pae(post_check.PAYLOAD_TYPE, payload))
    public = key.public_key().public_bytes_raw()
    return {
        "payloadType": post_check.PAYLOAD_TYPE,
        "payload": _b64(payload),
        "signatures": [
            {"sig": _b64(signature), "public_key_b64": _b64(public)}
        ],
    }


def _statement(level: str = "verified") -> dict:
    return {
        "_type": post_check.STATEMENT_TYPE,
        "subject": [{"name": "git+acme/repo@a", "digest": {"gitCommit": SHA}}],
        "predicateType": post_check.PREDICATE_TYPE,
        "predicate": {
            "assurance": {"level": level, "reasons": []},
            "repository": "acme/repo",
            "repository_id": 42,
        },
    }


def _trusted(key: ed25519.Ed25519PrivateKey) -> str:
    return _b64(key.public_key().public_bytes_raw())


def _write(tmp_path, envelope: dict) -> str:
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps(envelope), encoding="utf-8")
    return str(path)


def test_verified_receipt_maps_to_success(tmp_path):
    key = ed25519.Ed25519PrivateKey.generate()
    path = _write(tmp_path, _envelope(_statement("verified"), key))
    verdict = post_check.verify_receipt(
        path,
        head_sha=SHA,
        repository="acme/repo",
        repository_id=42,
        trusted_public_key_b64=_trusted(key),
    )
    assert verdict["conclusion"] == "success"
    assert verdict["level"] == "verified"
    assert SHA in verdict["summary"]


@pytest.mark.parametrize(
    ("level", "conclusion"),
    [
        ("failed", "failure"),
        ("weak", "action_required"),
        ("capped", "action_required"),
        ("accepted", "action_required"),
    ],
)
def test_non_verified_levels_never_pass(tmp_path, level, conclusion):
    key = ed25519.Ed25519PrivateKey.generate()
    path = _write(tmp_path, _envelope(_statement(level), key))
    assert (
        post_check.verify_receipt(
            path, head_sha=SHA, trusted_public_key_b64=_trusted(key)
        )["conclusion"]
        == conclusion
    )


def test_receipt_for_another_commit_is_refused(tmp_path):
    key = ed25519.Ed25519PrivateKey.generate()
    path = _write(tmp_path, _envelope(_statement(), key))
    with pytest.raises(ValueError, match="not the event head"):
        post_check.verify_receipt(
            path, head_sha="b" * 40, trusted_public_key_b64=_trusted(key)
        )


def test_tampered_payload_breaks_the_signature(tmp_path):
    key = ed25519.Ed25519PrivateKey.generate()
    envelope = _envelope(_statement("verified"), key)
    payload = json.loads(base64.b64decode(envelope["payload"]))
    payload["predicate"]["assurance"]["level"] = "failed"
    envelope["payload"] = _b64(json.dumps(payload).encode("utf-8"))
    path = _write(tmp_path, envelope)
    with pytest.raises(ValueError, match="signature is invalid"):
        post_check.verify_receipt(
            path, head_sha=SHA, trusted_public_key_b64=_trusted(key)
        )


def test_unexpected_statement_type_is_refused(tmp_path):
    key = ed25519.Ed25519PrivateKey.generate()
    statement = _statement()
    statement["_type"] = "https://example.test/Other/v1"
    path = _write(tmp_path, _envelope(statement, key))
    with pytest.raises(ValueError, match="unexpected statement type"):
        post_check.verify_receipt(
            path, head_sha=SHA, trusted_public_key_b64=_trusted(key)
        )


def test_repository_mismatch_is_refused(tmp_path):
    key = ed25519.Ed25519PrivateKey.generate()
    path = _write(tmp_path, _envelope(_statement(), key))
    with pytest.raises(ValueError, match="repository"):
        post_check.verify_receipt(
            path,
            head_sha=SHA,
            repository="other/repo",
            trusted_public_key_b64=_trusted(key),
        )
    with pytest.raises(ValueError, match="repository id"):
        post_check.verify_receipt(
            path, head_sha=SHA, repository_id=7, trusted_public_key_b64=_trusted(key)
        )


def test_forged_receipt_signed_by_attacker_key_is_refused(tmp_path):
    # Anyone can write receipt.json and self-sign it with their own keypair;
    # the envelope-embedded key must not be the verification anchor.
    attacker = ed25519.Ed25519PrivateKey.generate()
    legitimate = ed25519.Ed25519PrivateKey.generate()
    path = _write(tmp_path, _envelope(_statement("verified"), attacker))
    with pytest.raises(ValueError, match="not the pinned trusted key"):
        post_check.verify_receipt(
            path,
            head_sha=SHA,
            repository="acme/repo",
            repository_id=42,
            trusted_public_key_b64=_trusted(legitimate),
        )


def test_missing_trusted_key_fails_closed(tmp_path):
    key = ed25519.Ed25519PrivateKey.generate()
    path = _write(tmp_path, _envelope(_statement("verified"), key))
    with pytest.raises(ValueError, match="no trusted receipt public key"):
        post_check.verify_receipt(path, head_sha=SHA)


def test_malformed_trusted_key_fails_closed(tmp_path):
    key = ed25519.Ed25519PrivateKey.generate()
    path = _write(tmp_path, _envelope(_statement("verified"), key))
    with pytest.raises(ValueError, match="32 raw Ed25519 bytes"):
        post_check.verify_receipt(
            path, head_sha=SHA, trusted_public_key_b64=_b64(b"short")
        )


def test_materialized_key_file_is_raw_seed_bytes(tmp_path):
    # Mirrors the workflow's materialize step and the engine loader
    # (security.keyring_client._load_or_generate_instance_key passes the
    # file bytes straight to Ed25519PrivateKey.from_private_bytes).
    key = ed25519.Ed25519PrivateKey.generate()
    seed = key.private_bytes_raw()
    path = tmp_path / "instance_key"
    path.write_bytes(seed)
    assert len(path.read_bytes()) == 32
    loaded = ed25519.Ed25519PrivateKey.from_private_bytes(path.read_bytes())
    assert loaded.public_key().public_bytes_raw() == key.public_key().public_bytes_raw()


def test_receipt_without_repository_is_refused_when_one_is_expected(tmp_path):
    key = ed25519.Ed25519PrivateKey.generate()
    statement = _statement("verified")
    del statement["predicate"]["repository"]
    path = _write(tmp_path, _envelope(statement, key))
    with pytest.raises(ValueError, match="receipt has no repository"):
        post_check.verify_receipt(
            path,
            head_sha=SHA,
            repository="acme/repo",
            trusted_public_key_b64=_trusted(key),
        )
