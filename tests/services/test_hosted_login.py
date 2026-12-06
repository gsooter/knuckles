"""Tests for hosted login (Decision #029): requests, methods, codes."""

from __future__ import annotations

import hashlib
import html
import re
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy.orm import Session

from knuckles.core import pkce
from knuckles.core.exceptions import AppError
from knuckles.core.state_jwt import issue_state, verify_state
from knuckles.data.models import User
from knuckles.data.repositories import auth as repo
from knuckles.services import hosted_login, magic_link, tokens

CLIENT_ID = "acme-prod"
REDIRECT = "http://localhost:3000/auth/callback"
VERIFIER = pkce.new_verifier()
CHALLENGE = pkce.s256(VERIFIER)


class _Outbox:
    """Fake email sender recording every message."""

    def __init__(self) -> None:
        """Start with an empty outbox."""
        self.bodies: list[str] = []

    def send(
        self,
        *,
        to: str,
        subject: str,
        body: str,
        from_name: str | None = None,
    ) -> None:
        """Record a message.

        Args:
            to: Recipient.
            subject: Subject line.
            body: HTML body.
            from_name: Display name.
        """
        self.bodies.append(body)

    def last_link(self) -> str:
        """Return the sign-in link from the most recent message.

        Returns:
            The unescaped href.
        """
        match = re.search(r'href="([^"]+)"', self.bodies[-1])
        assert match is not None
        return html.unescape(match.group(1))


@pytest.fixture()
def outbox(monkeypatch: pytest.MonkeyPatch) -> _Outbox:
    """Route magic-link email to an in-memory outbox.

    Args:
        monkeypatch: pytest's monkeypatch helper.

    Returns:
        The outbox.
    """
    box = _Outbox()
    monkeypatch.setattr(magic_link, "_tenant_sender", lambda _client: box)
    return box


@pytest.fixture()
def tenant(db_session: Session) -> str:
    """Create the test tenant.

    Args:
        db_session: SQLite session.

    Returns:
        Its client id.
    """
    repo.create_app_client(
        db_session,
        client_id=CLIENT_ID,
        app_name="Acme",
        client_secret_hash=hashlib.sha256(b"s").hexdigest(),
        allowed_origins=["http://localhost:3000"],
    )
    return CLIENT_ID


def _start(session: Session, **overrides: str) -> hosted_login.LoginRequest:
    """Call :func:`hosted_login.start` with valid defaults.

    Args:
        session: SQLite session.
        **overrides: Parameters to replace.

    Returns:
        The login request.
    """
    params = {
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT,
        "state": "xyz",
        "code_challenge": CHALLENGE,
        "code_challenge_method": "S256",
        "response_type": "code",
        **overrides,
    }
    return hosted_login.start(session, **params)


def _code_from(url: str) -> dict[str, str]:
    """Parse the query of a redirect URL.

    Args:
        url: Redirect URL.

    Returns:
        Single-valued query parameters.
    """
    return {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}


def _user(session: Session, email: str = "ada@example.com") -> User:
    """Create an active user.

    Args:
        session: SQLite session.
        email: Address.

    Returns:
        The user.
    """
    return repo.create_user(session, email=email)


@pytest.mark.parametrize(
    ("overrides", "fragment"),
    [
        ({"client_id": ""}, "client_id is required"),
        ({"client_id": "nope"}, "Unknown client_id"),
        ({"redirect_uri": "https://evil.test/cb"}, "not registered"),
        ({"redirect_uri": "javascript:alert(1)"}, "absolute http"),
        ({"redirect_uri": REDIRECT + "#frag"}, "fragment"),
        ({"response_type": "token"}, "response_type"),
        ({"code_challenge_method": "plain"}, "S256"),
        ({"code_challenge": "short"}, "code_challenge"),
        ({"state": "x" * 2000}, "too long"),
    ],
)
def test_start_rejects_bad_requests(
    db_session: Session, tenant: str, overrides: dict[str, str], fragment: str
) -> None:
    """Every malformed authorization request is refused before any redirect."""
    with pytest.raises(AppError) as exc:
        _start(db_session, **overrides)
    assert exc.value.code == "LOGIN_REQUEST_INVALID"
    assert fragment in exc.value.message


def test_start_and_read_context_round_trip(db_session: Session, tenant: str) -> None:
    """The signed context carries the whole request to later steps."""
    login = _start(db_session)
    again = hosted_login.read_context(db_session, login.context)

    assert again == login
    assert again.app_name == "Acme"


def test_read_context_rejects_forgery_and_expiry(
    db_session: Session, tenant: str
) -> None:
    """Forged or expired contexts are refused."""
    expired = issue_state(
        purpose=hosted_login.CONTEXT_PURPOSE, payload={}, ttl_seconds=-1
    )
    for bad in ("garbage", expired):
        with pytest.raises(AppError) as exc:
            hosted_login.read_context(db_session, bad)
        assert exc.value.code == "LOGIN_REQUEST_INVALID"


def test_read_context_rechecks_origins(db_session: Session, tenant: str) -> None:
    """Removing an origin stops sign-ins already in progress."""
    login = _start(db_session)
    repo.set_app_client_origins(
        db_session, CLIENT_ID, allowed_origins=["https://other.test"]
    )

    with pytest.raises(AppError):
        hosted_login.read_context(db_session, login.context)


def test_available_methods_with_operator_fallback(
    db_session: Session, tenant: str
) -> None:
    """The test env's operator fallback enables every method."""
    methods = hosted_login.available_methods(db_session, CLIENT_ID)

    assert methods == hosted_login.LoginMethods(
        email=True, google=True, apple=True, passkey=True
    )
    assert methods.any


def test_available_methods_without_config(
    db_session: Session, tenant: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With the fallback retired and no tenant config, nothing is offered."""
    monkeypatch.setenv("KNUCKLES_ALLOW_ENV_TENANT_FALLBACK", "false")

    methods = hosted_login.available_methods(db_session, CLIENT_ID)

    assert not methods.any


def test_passkeys_hidden_when_rp_id_does_not_fit_host(
    db_session: Session, tenant: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A passkey bound to another domain cannot be used on Knuckles' page."""
    monkeypatch.setenv("KNUCKLES_BASE_URL", "https://auth.knuckles.test")
    assert not hosted_login.available_methods(db_session, CLIENT_ID).passkey

    monkeypatch.setenv("WEBAUTHN_RP_ID", "knuckles.test")
    assert hosted_login.available_methods(db_session, CLIENT_ID).passkey


def test_email_flow_issues_single_use_code(
    db_session: Session, tenant: str, outbox: _Outbox
) -> None:
    """Magic link → code → token pair; a replayed code fails and revokes."""
    login = _start(db_session)
    hosted_login.send_email_link(db_session, request=login, email=" Ada@Example.com ")
    link = outbox.last_link()
    assert link.startswith("http://localhost:5001/login/email/callback?ctx=")
    query = _code_from(link)

    request = hosted_login.read_context(db_session, query["ctx"])
    redirect = hosted_login.finish_email(
        db_session, request=request, token=query["token"]
    )
    params = _code_from(redirect)
    assert redirect.startswith(REDIRECT + "?")
    assert params["state"] == "xyz"
    assert params["iss"] == "http://localhost:5001"

    pair = hosted_login.exchange_code(
        db_session,
        code=params["code"],
        code_verifier=VERIFIER,
        redirect_uri=REDIRECT,
        app_client_id=CLIENT_ID,
    )
    rotated = tokens.rotate_refresh_token(
        db_session, refresh_token=pair.refresh_token, app_client_id=CLIENT_ID
    )

    with pytest.raises(AppError) as exc:
        hosted_login.exchange_code(
            db_session,
            code=params["code"],
            code_verifier=VERIFIER,
            redirect_uri=REDIRECT,
            app_client_id=CLIENT_ID,
        )
    assert exc.value.code == "AUTHORIZATION_CODE_INVALID"
    with pytest.raises(AppError):
        tokens.rotate_refresh_token(
            db_session, refresh_token=rotated.refresh_token, app_client_id=CLIENT_ID
        )


def test_send_email_link_validates_and_rate_limits(
    db_session: Session, tenant: str, outbox: _Outbox
) -> None:
    """Bad addresses are refused and the per-email budget applies."""
    login = _start(db_session)
    with pytest.raises(AppError) as bad:
        hosted_login.send_email_link(db_session, request=login, email="not an email")
    assert bad.value.code == "LOGIN_REQUEST_INVALID"

    for _ in range(5):
        hosted_login.send_email_link(db_session, request=login, email="a@b.co")
    with pytest.raises(AppError) as limited:
        hosted_login.send_email_link(db_session, request=login, email="a@b.co")
    assert limited.value.status_code == 429


def _code_for(session: Session, user: User, **overrides: str) -> str:
    """Mint a code through the real redirect builder.

    Args:
        session: SQLite session.
        user: Signed-in user.
        **overrides: Overrides for the login request.

    Returns:
        The code.
    """
    login = _start(session, **overrides)
    return _code_from(hosted_login._code_redirect(login, user))["code"]


@pytest.mark.parametrize(
    "change",
    [
        {"code_verifier": pkce.new_verifier()},
        {"code_verifier": "bad"},
        {"redirect_uri": "http://localhost:3000/other"},
        {"app_client_id": "other-app"},
        {"code": "not-a-code"},
    ],
)
def test_exchange_rejects_mismatches(
    db_session: Session, tenant: str, change: dict[str, str]
) -> None:
    """Wrong verifier, redirect, client or a garbage code all fail alike."""
    args = {
        "code": _code_for(db_session, _user(db_session)),
        "code_verifier": VERIFIER,
        "redirect_uri": REDIRECT,
        "app_client_id": CLIENT_ID,
        **change,
    }
    with pytest.raises(AppError) as exc:
        hosted_login.exchange_code(db_session, **args)
    assert exc.value.code == "AUTHORIZATION_CODE_INVALID"


def test_exchange_rejects_deactivated_user(db_session: Session, tenant: str) -> None:
    """A user deactivated between sign-in and exchange gets no session."""
    user = _user(db_session)
    code = _code_for(db_session, user)
    user.is_active = False
    db_session.flush()

    with pytest.raises(AppError):
        hosted_login.exchange_code(
            db_session,
            code=code,
            code_verifier=VERIFIER,
            redirect_uri=REDIRECT,
            app_client_id=CLIENT_ID,
        )


def test_exchange_rejects_bad_subject(db_session: Session, tenant: str) -> None:
    """A code whose subject is not a user id is refused."""
    code = issue_state(
        purpose=hosted_login.CODE_PURPOSE,
        payload={"sub": "nope", "cid": CLIENT_ID, "ru": REDIRECT, "cc": CHALLENGE},
    )
    with pytest.raises(AppError):
        hosted_login.exchange_code(
            db_session,
            code=code,
            code_verifier=VERIFIER,
            redirect_uri=REDIRECT,
            app_client_id=CLIENT_ID,
        )


def test_redeem_code_internally_returns_user(db_session: Session, tenant: str) -> None:
    """The console path returns the user and mints no refresh token."""
    user = _user(db_session)
    code = _code_for(db_session, user)

    redeemed = hosted_login.redeem_code_internally(
        db_session,
        code=code,
        code_verifier=VERIFIER,
        redirect_uri=REDIRECT,
        app_client_id=CLIENT_ID,
    )

    assert redeemed.id == user.id
    assert not tokens.list_sessions(
        db_session, user_id=user.id, app_client_id=CLIENT_ID
    )


def test_google_flow_carries_context_through_state(
    db_session: Session, tenant: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Google's state carries the login context back to the callback."""
    login = _start(db_session)
    url = hosted_login.google_redirect(db_session, request=login)
    query = _code_from(url)
    assert query["redirect_uri"] == "http://localhost:5001/login/google/callback"
    assert verify_state(query["state"], purpose="google_oauth")["login_ctx"]

    user = _user(db_session)
    seen: dict[str, Any] = {}

    def fake_authenticate(session: Session, **kwargs: Any) -> User:
        """Stand in for Google's code exchange.

        Args:
            session: SQLite session.
            **kwargs: Arguments passed by hosted login.

        Returns:
            The test user.
        """
        seen.update(kwargs)
        return user

    monkeypatch.setattr(hosted_login.google_oauth, "authenticate", fake_authenticate)
    redirect = hosted_login.finish_google(db_session, code="g", state=query["state"])

    assert seen["app_client_id"] == CLIENT_ID
    assert "code" in _code_from(redirect)


def test_apple_flow_parses_user_payload(
    db_session: Session, tenant: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Apple's form_post ``user`` JSON is passed through when valid."""
    login = _start(db_session)
    state = _code_from(hosted_login.apple_redirect(db_session, request=login))["state"]
    user = _user(db_session)
    seen: list[Any] = []

    def fake_authenticate(session: Session, **kwargs: Any) -> User:
        """Stand in for Apple's code exchange.

        Args:
            session: SQLite session.
            **kwargs: Arguments passed by hosted login.

        Returns:
            The test user.
        """
        seen.append(kwargs["user_data"])
        return user

    monkeypatch.setattr(hosted_login.apple_oauth, "authenticate", fake_authenticate)
    hosted_login.finish_apple(
        db_session, code="a", state=state, user_json='{"name": {"firstName": "Ada"}}'
    )
    hosted_login.finish_apple(db_session, code="a", state=state, user_json="not json")
    hosted_login.finish_apple(db_session, code="a", state=state, user_json=None)

    assert seen == [{"name": {"firstName": "Ada"}}, None, None]


def test_provider_state_must_be_valid(db_session: Session, tenant: str) -> None:
    """A forged provider state fails before any exchange."""
    with pytest.raises(AppError) as google:
        hosted_login.finish_google(db_session, code="g", state="forged")
    assert google.value.code == "GOOGLE_AUTH_FAILED"
    with pytest.raises(AppError) as apple:
        hosted_login.finish_apple(db_session, code="a", state="forged", user_json=None)
    assert apple.value.code == "APPLE_AUTH_FAILED"


def test_passkey_flow_checks_knuckles_origin(
    db_session: Session, tenant: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Hosted passkey sign-in verifies against the Knuckles origin."""
    login = _start(db_session)
    started = hosted_login.passkey_begin(db_session, request=login)
    assert started["options"]["rpId"] == "localhost"
    user = _user(db_session)
    seen: dict[str, Any] = {}

    def fake_authenticate_user(session: Session, **kwargs: Any) -> User:
        """Stand in for WebAuthn verification.

        Args:
            session: SQLite session.
            **kwargs: Arguments passed by hosted login.

        Returns:
            The test user.
        """
        seen.update(kwargs)
        return user

    monkeypatch.setattr(
        hosted_login.passkey, "authenticate_user", fake_authenticate_user
    )
    redirect = hosted_login.passkey_finish(
        db_session, request=login, state=started["state"], credential={"id": "x"}
    )

    assert seen["expected_origin"] == "http://localhost:5001"
    assert "code" in _code_from(redirect)


def test_methods_not_configured_are_refused(
    db_session: Session, tenant: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each method refuses to start when the tenant has not set it up."""
    login = _start(db_session)
    monkeypatch.setenv("KNUCKLES_ALLOW_ENV_TENANT_FALLBACK", "false")

    for call in (
        lambda: hosted_login.google_redirect(db_session, request=login),
        lambda: hosted_login.apple_redirect(db_session, request=login),
        lambda: hosted_login.passkey_begin(db_session, request=login),
        lambda: hosted_login.passkey_finish(
            db_session, request=login, state="s", credential={}
        ),
        lambda: hosted_login.send_email_link(db_session, request=login, email="a@b.co"),
    ):
        with pytest.raises(AppError) as exc:
            call()
        assert "not set up" in exc.value.message


def test_login_url_builds_authorize_request() -> None:
    """The console's helper produces a valid /login URL."""
    url = hosted_login.login_url(
        client_id=CLIENT_ID, redirect_uri=REDIRECT, state="s", code_challenge=CHALLENGE
    )
    query = _code_from(url)

    assert url.startswith("http://localhost:5001/login?")
    assert query["code_challenge_method"] == "S256"
    assert query["client_id"] == CLIENT_ID
