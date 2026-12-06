"""PKCE (RFC 7636) helpers shared by hosted login and the MCP OAuth server.

Only the ``S256`` method is supported; ``plain`` offers no protection
against an intercepted authorization code and OAuth 2.1 drops it.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets

_UNRESERVED = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")


def is_valid_verifier(value: str) -> bool:
    """Report whether a string is a well-formed PKCE code verifier.

    Args:
        value: Candidate verifier.

    Returns:
        True for 43-128 characters from the RFC 7636 unreserved set.
    """
    return bool(_UNRESERVED.match(value))


def is_valid_challenge(value: str) -> bool:
    """Report whether a string is a well-formed S256 code challenge.

    Args:
        value: Candidate challenge.

    Returns:
        True for 43-128 characters from the unreserved set (an S256
        challenge is always exactly 43 base64url characters, but the
        RFC's general grammar is accepted).
    """
    return bool(_UNRESERVED.match(value))


def s256(verifier: str) -> str:
    """Compute the S256 challenge for a verifier.

    Args:
        verifier: PKCE code verifier.

    Returns:
        ``BASE64URL(SHA256(verifier))`` without padding.
    """
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def verify(verifier: str, challenge: str) -> bool:
    """Check a verifier against the challenge sent at authorize time.

    Args:
        verifier: Verifier presented at the token step.
        challenge: S256 challenge bound into the authorization code.

    Returns:
        True when the verifier is well formed and hashes to the
        challenge (compared in constant time).
    """
    if not is_valid_verifier(verifier):
        return False
    return hmac.compare_digest(s256(verifier), challenge)


def new_verifier() -> str:
    """Mint a fresh high-entropy code verifier.

    Returns:
        A 64-character URL-safe verifier.
    """
    return secrets.token_urlsafe(48)
