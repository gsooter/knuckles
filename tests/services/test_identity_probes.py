"""Tests for the "is this method set up?" probes hosted login relies on."""

from __future__ import annotations

import hashlib

import pytest
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from knuckles.core import pkce
from knuckles.core.admin_auth import admin_token_fingerprint, admin_token_matches
from knuckles.core.exceptions import AppError
from knuckles.core.state_jwt import issue_state
from knuckles.data.repositories import auth as repo
from knuckles.services import (
    apple_oauth,
    google_oauth,
    hosted_login,
    magic_link,
    passkey,
    tokens,
)


@pytest.fixture()
def tenant(db_session: Session) -> str:
    """Create a tenant with no config.

    Args:
        db_session: SQLite session.

    Returns:
        Its client id.
    """
    repo.create_app_client(
        db_session,
        client_id="probe-app",
        app_name="Probe",
        client_secret_hash=hashlib.sha256(b"s").hexdigest(),
        allowed_origins=["http://localhost:3000"],
    )
    return "probe-app"


def test_probes_false_when_fallback_retired(
    db_session: Session, tenant: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With no tenant config and no fallback every probe says no."""
    monkeypatch.setenv("KNUCKLES_ALLOW_ENV_TENANT_FALLBACK", "false")

    assert not google_oauth.is_configured(db_session, tenant)
    assert not apple_oauth.is_configured(db_session, tenant)
    assert not magic_link.email_available(db_session, tenant)
    assert passkey.relying_party_id(db_session, tenant) is None


def test_email_available_in_debug_without_key(
    db_session: Session, tenant: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Debug mode offers email (the console sender prints links)."""
    monkeypatch.setenv("RESEND_API_KEY", "")
    monkeypatch.setenv("DEBUG", "false")
    assert not magic_link.email_available(db_session, tenant)
    monkeypatch.setenv("DEBUG", "true")
    assert magic_link.email_available(db_session, tenant)


def test_context_for_deleted_tenant_is_refused(db_session: Session) -> None:
    """A context naming a tenant that no longer exists is invalid."""
    context = issue_state(
        purpose=hosted_login.CONTEXT_PURPOSE,
        payload={"cid": "gone", "ru": "http://localhost:3000/cb"},
    )
    with pytest.raises(AppError):
        hosted_login.read_context(db_session, context)


def test_concurrent_exchange_loses_cleanly(
    db_session: Session, tenant: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If a parallel exchange wins the insert, this one fails as a bad code."""
    verifier = pkce.new_verifier()
    login = hosted_login.start(
        db_session,
        client_id=tenant,
        redirect_uri="http://localhost:3000/cb",
        state="",
        code_challenge=pkce.s256(verifier),
        code_challenge_method="S256",
        response_type="",
    )
    user = repo.create_user(db_session, email="race@example.com")
    redirect = hosted_login._code_redirect(login, user)
    assert "state=" not in redirect
    code = redirect.split("code=")[1].split("&")[0]

    def lose(*_args: object, **_kwargs: object) -> tokens.TokenPair:
        """Simulate the unique-index violation.

        Args:
            *_args: Unused.
            **_kwargs: Unused.

        Raises:
            IntegrityError: Always.
        """
        raise IntegrityError("insert", {}, Exception("duplicate"))

    monkeypatch.setattr(hosted_login.tokens, "issue_session", lose)
    with pytest.raises(AppError) as exc:
        hosted_login.exchange_code(
            db_session,
            code=code,
            code_verifier=verifier,
            redirect_uri="http://localhost:3000/cb",
            app_client_id=tenant,
        )
    assert exc.value.code == "AUTHORIZATION_CODE_INVALID"


def test_admin_token_helpers(monkeypatch: pytest.MonkeyPatch) -> None:
    """Token matching and fingerprints follow KNUCKLES_ADMIN_TOKEN."""
    monkeypatch.setenv("KNUCKLES_ADMIN_TOKEN", "")
    assert not admin_token_matches("anything")
    assert admin_token_fingerprint() == ""

    monkeypatch.setenv("KNUCKLES_ADMIN_TOKEN", "tok")
    first = admin_token_fingerprint()
    assert admin_token_matches(" tok ")
    assert not admin_token_matches("")
    monkeypatch.setenv("KNUCKLES_ADMIN_TOKEN", "tok2")
    assert admin_token_fingerprint() != first
