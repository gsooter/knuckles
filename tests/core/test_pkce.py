"""Tests for the PKCE helpers."""

from __future__ import annotations

from knuckles.core import pkce


def test_s256_is_unpadded_base64url_sha256() -> None:
    """The challenge is SHA-256 in base64url without padding."""
    import base64
    import hashlib

    verifier = pkce.new_verifier()
    expected = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())

    assert pkce.s256(verifier) == expected.rstrip(b"=").decode()
    assert len(pkce.s256(verifier)) == 43
    assert pkce.verify(verifier, pkce.s256(verifier))


def test_verify_rejects_wrong_or_malformed_verifiers() -> None:
    """A different or malformed verifier never verifies."""
    challenge = pkce.s256(pkce.new_verifier())

    assert not pkce.verify(pkce.new_verifier(), challenge)
    assert not pkce.verify("too-short", challenge)
    assert not pkce.verify("x" * 200, challenge)


def test_format_checks() -> None:
    """Verifiers and challenges must be 43-128 unreserved characters."""
    assert pkce.is_valid_verifier(pkce.new_verifier())
    assert not pkce.is_valid_verifier("has space" * 10)
    assert pkce.is_valid_challenge(pkce.s256("a" * 43))
    assert not pkce.is_valid_challenge("")
