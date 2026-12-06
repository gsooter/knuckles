"""Route tests for the admin console (Decision #030)."""

from __future__ import annotations

import hashlib
import html
import re
from urllib.parse import parse_qs, urlsplit

import pytest
from flask.testing import FlaskClient
from sqlalchemy.orm import Session

from knuckles.data.repositories import auth as repo
from knuckles.services import console, hosted_login

ADMIN_TOKEN = "console-route-admin-token"


@pytest.fixture()
def admin(monkeypatch: pytest.MonkeyPatch) -> None:
    """Enable the admin surface.

    Args:
        monkeypatch: pytest's monkeypatch helper.
    """
    monkeypatch.setenv("KNUCKLES_ADMIN_TOKEN", ADMIN_TOKEN)


def _sign_in(client: FlaskClient) -> str:
    """Sign in with the admin token and return a CSRF token.

    Args:
        client: Flask test client (keeps cookies).

    Returns:
        The CSRF token from the console home page.
    """
    response = client.post("/admin/login", data={"token": ADMIN_TOKEN})
    assert response.status_code == 303
    home = client.get("/admin").get_data(as_text=True)
    match = re.search(r'name="csrf" value="([^"]+)"', home)
    assert match is not None
    return match.group(1)


def test_console_404_when_disabled(client: FlaskClient) -> None:
    """Without an admin token the console does not exist."""
    assert client.get("/admin").status_code == 404
    assert client.get("/admin/login").status_code == 404
    assert client.post("/admin/login", data={"token": "x"}).status_code == 404


def test_pages_redirect_to_sign_in(client: FlaskClient, admin: None) -> None:
    """Unauthenticated visits go to sign-in, keeping the destination."""
    response = client.get("/admin/apps/acme")

    assert response.status_code == 302
    assert response.headers["Location"] == "/admin/login?next=%2Fadmin%2Fapps%2Facme"


def test_login_page_and_wrong_token(client: FlaskClient, admin: None) -> None:
    """The form renders; a wrong token re-renders it with 401."""
    page = client.get("/admin/login?next=/admin")
    wrong = client.post("/admin/login", data={"token": "nope"})

    assert page.status_code == 200
    assert "Admin token" in page.get_data(as_text=True)
    assert "Sign in with Knuckles" not in page.get_data(as_text=True)
    assert wrong.status_code == 401
    assert "not valid" in wrong.get_data(as_text=True)


def test_sign_in_sets_hardened_cookie(client: FlaskClient, admin: None) -> None:
    """The session cookie is HttpOnly and SameSite=Lax."""
    response = client.post(
        "/admin/login", data={"token": ADMIN_TOKEN, "next": "/admin/apps/new"}
    )
    cookie = response.headers["Set-Cookie"]

    assert response.headers["Location"] == "/admin/apps/new"
    assert "HttpOnly" in cookie
    assert "SameSite=Lax" in cookie


def test_full_tenant_lifecycle(
    client: FlaskClient, admin: None, db_session: Session
) -> None:
    """Create, view, edit origins and providers, clear, rotate, sign out."""
    csrf = _sign_in(client)
    assert "No apps yet" in client.get("/admin").get_data(as_text=True)
    assert client.get("/admin/apps/new").status_code == 200

    created = client.post(
        "/admin/apps",
        data={
            "csrf": csrf,
            "app_name": "Acme",
            "client_id": "acme-prod",
            "origins": "http://localhost:3000",
        },
    )
    body = created.get_data(as_text=True)
    assert created.status_code == 200
    assert "KNUCKLES_CLIENT_SECRET=" in body
    secret = re.search(r"KNUCKLES_CLIENT_SECRET=([A-Za-z0-9_-]+)", body)
    assert secret is not None
    row = repo.get_app_client(db_session, "acme-prod")
    assert row is not None
    assert (
        row.client_secret_hash
        == hashlib.sha256(html.unescape(secret.group(1)).encode()).hexdigest()
    )

    duplicate = client.post(
        "/admin/apps",
        data={"csrf": csrf, "app_name": "Acme", "client_id": "acme-prod"},
    )
    assert duplicate.status_code == 400

    detail = client.get("/admin/apps/acme-prod")
    assert detail.status_code == 200
    assert "Hosted login" in detail.get_data(as_text=True)

    saved = client.post(
        "/admin/apps/acme-prod/origins",
        data={"csrf": csrf, "origins": "https://acme.test\nhttp://localhost:3000"},
    )
    assert saved.status_code == 303
    assert "saved=origins" in saved.headers["Location"]

    bad_origin = client.post(
        "/admin/apps/acme-prod/origins", data={"csrf": csrf, "origins": "nope"}
    )
    assert bad_origin.status_code == 400

    provider = client.post(
        "/admin/apps/acme-prod/providers/google",
        data={
            "csrf": csrf,
            "google_oauth_client_id": "g.apps",
            "google_oauth_client_secret": "gs",
        },
    )
    assert provider.status_code == 303
    empty = client.post("/admin/apps/acme-prod/providers/google", data={"csrf": csrf})
    assert empty.status_code == 400

    cleared = client.post(
        "/admin/apps/acme-prod/providers/google/clear", data={"csrf": csrf}
    )
    assert cleared.status_code == 303
    bad_clear = client.post(
        "/admin/apps/acme-prod/providers/nope/clear", data={"csrf": csrf}
    )
    assert bad_clear.status_code == 400

    rotated = client.post("/admin/apps/acme-prod/rotate-secret", data={"csrf": csrf})
    assert "Secret rotated" in rotated.get_data(as_text=True)

    out = client.post("/admin/logout", data={"csrf": csrf})
    assert out.status_code == 303
    assert client.get("/admin").status_code == 302


def test_post_without_csrf_is_refused(client: FlaskClient, admin: None) -> None:
    """Form posts without the CSRF token get 403."""
    _sign_in(client)
    response = client.post(
        "/admin/apps", data={"app_name": "A", "client_id": "acme-prod"}
    )

    assert response.status_code == 403
    assert "expired" in response.get_data(as_text=True)


def test_missing_tenant_is_404(client: FlaskClient, admin: None) -> None:
    """Unknown tenants render a 404 page."""
    csrf = _sign_in(client)

    assert client.get("/admin/apps/ghost").status_code == 404
    assert (
        client.post("/admin/apps/ghost/origins", data={"csrf": csrf}).status_code == 404
    )


def test_sign_in_with_knuckles(
    client: FlaskClient,
    admin: None,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The console signs operators in through a tenant's hosted login."""
    repo.create_app_client(
        db_session,
        client_id="knuckles-console",
        app_name="Console",
        client_secret_hash=hashlib.sha256(b"x").hexdigest(),
        allowed_origins=["http://localhost:5001"],
    )
    monkeypatch.setenv("KNUCKLES_CONSOLE_CLIENT_ID", "knuckles-console")
    monkeypatch.setenv("KNUCKLES_ADMIN_EMAILS", "ops@example.com")
    assert "Sign in with Knuckles" in client.get("/admin/login").get_data(as_text=True)

    started = client.get("/admin/login/knuckles?next=/admin")
    assert started.status_code == 302
    query = {
        k: v[0]
        for k, v in parse_qs(urlsplit(started.headers["Location"]).query).items()
    }

    login = hosted_login.start(
        db_session,
        client_id="knuckles-console",
        redirect_uri=query["redirect_uri"],
        state=query["state"],
        code_challenge=query["code_challenge"],
        code_challenge_method="S256",
        response_type="code",
    )
    user = repo.create_user(db_session, email="ops@example.com")
    code = parse_qs(urlsplit(hosted_login._code_redirect(login, user)).query)["code"][0]

    finished = client.get(f"/admin/callback?code={code}&state={query['state']}")
    assert finished.status_code == 303
    assert client.get("/admin").status_code == 200


def test_console_session_cookie_name_is_stable() -> None:
    """The cookie name is part of the contract with the OAuth consent page."""
    assert console.SESSION_COOKIE == "knuckles_console"


def test_rate_limit_uses_proxy_appended_address(
    client: FlaskClient, admin: None
) -> None:
    """Forged leading X-Forwarded-For hops don't reset the limiter."""
    for i in range(10):
        client.post(
            "/admin/login",
            data={"token": "wrong"},
            headers={"X-Forwarded-For": f"10.0.0.{i}, 203.0.113.7"},
        )
    blocked = client.post(
        "/admin/login",
        data={"token": ADMIN_TOKEN},
        headers={"X-Forwarded-For": "10.9.9.9, 203.0.113.7"},
    )

    assert blocked.status_code == 429
