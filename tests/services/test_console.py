"""Tests for admin console sessions and forms (Decision #030)."""

from __future__ import annotations

import hashlib
from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy.orm import Session

from knuckles.core.exceptions import AppError, NotFoundError, UnauthorizedError
from knuckles.data.repositories import auth as repo
from knuckles.services import console, hosted_login

ADMIN_TOKEN = "console-test-admin-token"
CONSOLE_CLIENT = "knuckles-console"


@pytest.fixture(autouse=True)
def _admin(monkeypatch: pytest.MonkeyPatch) -> None:
    """Enable the admin surface for every test here.

    Args:
        monkeypatch: pytest's monkeypatch helper.
    """
    monkeypatch.setenv("KNUCKLES_ADMIN_TOKEN", ADMIN_TOKEN)


@pytest.fixture()
def email_login(db_session: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    """Configure "Sign in with Knuckles" with a console tenant.

    Args:
        db_session: SQLite session.
        monkeypatch: pytest's monkeypatch helper.
    """
    repo.create_app_client(
        db_session,
        client_id=CONSOLE_CLIENT,
        app_name="Knuckles console",
        client_secret_hash=hashlib.sha256(b"x").hexdigest(),
        allowed_origins=["http://localhost:5001"],
    )
    monkeypatch.setenv("KNUCKLES_CONSOLE_CLIENT_ID", CONSOLE_CLIENT)
    monkeypatch.setenv("KNUCKLES_ADMIN_EMAILS", "Ops@Example.com, other@example.com")


def test_require_enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    """The console does not exist without an admin token."""
    console.require_enabled()
    monkeypatch.setenv("KNUCKLES_ADMIN_TOKEN", "")
    with pytest.raises(NotFoundError):
        console.require_enabled()


def test_token_login_round_trip() -> None:
    """A correct token yields a session readable back."""
    cookie = console.login_with_token(provided=ADMIN_TOKEN, client_key="1.2.3.4")
    session = console.read_session(cookie)

    assert session is not None
    assert session.subject == console.ADMIN_TOKEN_SUBJECT
    assert session.method == console.METHOD_TOKEN


def test_token_login_rejects_wrong_token_and_rate_limits() -> None:
    """Wrong tokens fail; the eleventh attempt from one IP is throttled."""
    for _ in range(10):
        with pytest.raises(UnauthorizedError):
            console.login_with_token(provided="wrong", client_key="9.9.9.9")
    with pytest.raises(AppError) as exc:
        console.login_with_token(provided=ADMIN_TOKEN, client_key="9.9.9.9")
    assert exc.value.status_code == 429


def test_rotating_admin_token_ends_sessions(monkeypatch: pytest.MonkeyPatch) -> None:
    """Sessions carry the token fingerprint; rotation invalidates them."""
    cookie = console.login_with_token(provided=ADMIN_TOKEN, client_key="k")
    monkeypatch.setenv("KNUCKLES_ADMIN_TOKEN", "rotated-token")

    assert console.read_session(cookie) is None
    assert console.read_session("forged") is None
    assert console.read_session(None) is None


def test_principal_validity_rules(
    email_login: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Email principals need the allowlist; unknown methods never pass."""
    from knuckles.core.admin_auth import admin_token_fingerprint

    fp = admin_token_fingerprint()
    assert console.principal_still_valid(
        method="email", subject="ops@example.com", fingerprint=fp
    )
    assert not console.principal_still_valid(
        method="email", subject="stranger@example.com", fingerprint=fp
    )
    assert not console.principal_still_valid(
        method="token", subject="ops@example.com", fingerprint=fp
    )
    assert not console.principal_still_valid(method="?", subject="x", fingerprint=fp)
    monkeypatch.setenv("KNUCKLES_ADMIN_EMAILS", "")
    assert not console.principal_still_valid(
        method="email", subject="ops@example.com", fingerprint=fp
    )


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, "/admin"),
        ("", "/admin"),
        ("/admin/apps/x", "/admin/apps/x"),
        ("/oauth/authorize?client_id=a", "/oauth/authorize?client_id=a"),
        ("//evil.test", "/admin"),
        ("https://evil.test", "/admin"),
        ("/\\evil.test", "/admin"),
    ],
)
def test_safe_next(value: str | None, expected: str) -> None:
    """Only same-site paths survive as post-login destinations."""
    assert console.safe_next(value) == expected


def test_email_login_flow(db_session: Session, email_login: None) -> None:
    """Sign in with Knuckles admits allowlisted emails via hosted login."""
    url, pending = console.start_email_login(next_url="/admin/apps/x")
    query = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
    assert query["client_id"] == CONSOLE_CLIENT
    assert query["redirect_uri"] == "http://localhost:5001/admin/callback"

    login = hosted_login.start(
        db_session,
        client_id=CONSOLE_CLIENT,
        redirect_uri=query["redirect_uri"],
        state=query["state"],
        code_challenge=query["code_challenge"],
        code_challenge_method="S256",
        response_type="code",
    )
    user = repo.create_user(db_session, email="ops@example.com")
    redirect = hosted_login._code_redirect(login, user)
    code = parse_qs(urlsplit(redirect).query)["code"][0]

    cookie, next_url = console.finish_email_login(
        db_session, code=code, state=query["state"], pending_cookie=pending
    )
    session = console.read_session(cookie)
    assert session is not None
    assert session.subject == "ops@example.com"
    assert next_url == "/admin/apps/x"


def test_email_login_refuses_non_admins_and_bad_state(
    db_session: Session, email_login: None
) -> None:
    """Non-admins, stale pending cookies and state mismatches are refused."""
    url, pending = console.start_email_login(next_url=None)
    query = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
    login = hosted_login.start(
        db_session,
        client_id=CONSOLE_CLIENT,
        redirect_uri=query["redirect_uri"],
        state=query["state"],
        code_challenge=query["code_challenge"],
        code_challenge_method="S256",
        response_type="code",
    )
    stranger = repo.create_user(db_session, email="stranger@example.com")
    code = parse_qs(urlsplit(hosted_login._code_redirect(login, stranger)).query)[
        "code"
    ][0]

    with pytest.raises(UnauthorizedError, match="not an admin"):
        console.finish_email_login(
            db_session, code=code, state=query["state"], pending_cookie=pending
        )
    with pytest.raises(UnauthorizedError):
        console.finish_email_login(
            db_session, code=code, state="other", pending_cookie=pending
        )
    with pytest.raises(UnauthorizedError):
        console.finish_email_login(
            db_session, code=code, state=query["state"], pending_cookie=None
        )


def test_email_login_unavailable_without_config(db_session: Session) -> None:
    """Without a console tenant, Sign in with Knuckles does not exist."""
    assert not console.email_login_available()
    with pytest.raises(NotFoundError):
        console.start_email_login(next_url=None)
    with pytest.raises(NotFoundError):
        console.finish_email_login(db_session, code="c", state="s", pending_cookie="p")


def test_csrf() -> None:
    """Each session has its own CSRF token; wrong or missing ones fail."""
    one = console.read_session(
        console.login_with_token(provided=ADMIN_TOKEN, client_key="a")
    )
    two = console.read_session(
        console.login_with_token(provided=ADMIN_TOKEN, client_key="a")
    )
    assert one is not None and two is not None

    console.check_csrf(one, console.csrf_token(one))
    for bad in (None, "", console.csrf_token(two)):
        with pytest.raises(AppError) as exc:
            console.check_csrf(one, bad)
        assert exc.value.code == "CSRF_FAILED"


def _tenant(session: Session) -> str:
    """Create a tenant with no config.

    Args:
        session: SQLite session.

    Returns:
        Its client id.
    """
    repo.create_app_client(
        session,
        client_id="acme-prod",
        app_name="Acme",
        client_secret_hash=hashlib.sha256(b"s").hexdigest(),
        allowed_origins=[],
    )
    return "acme-prod"


def test_parse_origins_and_summaries(db_session: Session) -> None:
    """Origins split on lines and commas; summaries count check results."""
    assert console.parse_origins(
        " https://a.test\n\nhttps://b.test, https://c.test "
    ) == [
        "https://a.test",
        "https://b.test",
        "https://c.test",
    ]
    _tenant(db_session)
    (summary,) = console.tenant_summaries(db_session)
    assert summary.client.client_id == "acme-prod"
    assert summary.fails >= 1  # no origins


def test_apply_provider_forms(db_session: Session) -> None:
    """Each group saves; blank secret fields keep the stored value."""
    client_id = _tenant(db_session)
    console.apply_provider_form(
        db_session,
        client_id=client_id,
        group="email",
        form={"resend_api_key": "re_123", "resend_from_email": "A <a@acme.test>"},
    )
    client = console.apply_provider_form(
        db_session,
        client_id=client_id,
        group="email",
        form={"resend_api_key": "  ", "resend_from_email": "B <b@acme.test>"},
    )
    assert client.resend_api_key == "re_123"
    assert client.resend_from_email == "B <b@acme.test>"

    console.apply_provider_form(
        db_session,
        client_id=client_id,
        group="google",
        form={"google_oauth_client_id": "g.apps", "google_oauth_client_secret": "gs"},
    )
    console.apply_provider_form(
        db_session,
        client_id=client_id,
        group="apple",
        form={
            "apple_oauth_client_id": "com.acme",
            "apple_oauth_team_id": "T",
            "apple_oauth_key_id": "K",
            "apple_oauth_private_key": "-----BEGIN PRIVATE KEY-----",
        },
    )
    client = console.apply_provider_form(
        db_session,
        client_id=client_id,
        group="passkey",
        form={"webauthn_origin": "https://app.acme.test", "webauthn_rp_name": "Acme"},
    )
    assert client.webauthn_rp_id == "app.acme.test"

    with pytest.raises(AppError):
        console.apply_provider_form(db_session, client_id=client_id, group="x", form={})
    with pytest.raises(AppError):
        console.apply_provider_form(
            db_session, client_id=client_id, group="google", form={}
        )


def test_clear_provider(db_session: Session) -> None:
    """Clearing a group nulls its columns; unknown groups are refused."""
    client_id = _tenant(db_session)
    console.apply_provider_form(
        db_session,
        client_id=client_id,
        group="google",
        form={"google_oauth_client_id": "g", "google_oauth_client_secret": "s"},
    )
    client = console.clear_provider(
        db_session, client_id=client_id, group="google", force_rp_id=False
    )
    assert client.google_oauth_client_id is None
    with pytest.raises(AppError):
        console.clear_provider(
            db_session, client_id=client_id, group="nope", force_rp_id=False
        )
