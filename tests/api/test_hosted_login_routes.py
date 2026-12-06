"""Route tests for hosted login pages and ``/v1/auth/hosted/complete``."""

from __future__ import annotations

import html
import re
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest
from flask.testing import FlaskClient

from knuckles.core import pkce
from knuckles.services import hosted_login, magic_link

REDIRECT = "http://localhost:3000/auth/callback"
VERIFIER = pkce.new_verifier()


class _Outbox:
    """Fake email sender recording message bodies."""

    def __init__(self) -> None:
        """Start empty."""
        self.bodies: list[str] = []

    def send(
        self, *, to: str, subject: str, body: str, from_name: str | None = None
    ) -> None:
        """Record a message.

        Args:
            to: Recipient.
            subject: Subject.
            body: HTML body.
            from_name: Display name.
        """
        self.bodies.append(body)


@pytest.fixture()
def outbox(monkeypatch: pytest.MonkeyPatch) -> _Outbox:
    """Capture magic-link email.

    Args:
        monkeypatch: pytest's monkeypatch helper.

    Returns:
        The outbox.
    """
    box = _Outbox()
    monkeypatch.setattr(magic_link, "_tenant_sender", lambda _client: box)
    return box


def _login_query(client_id: str, **overrides: str) -> str:
    """Build a valid ``/login`` query string.

    Args:
        client_id: Tenant id.
        **overrides: Parameters to replace.

    Returns:
        The encoded query.
    """
    params = {
        "client_id": client_id,
        "redirect_uri": REDIRECT,
        "state": "st8",
        "code_challenge": pkce.s256(VERIFIER),
        "code_challenge_method": "S256",
        **overrides,
    }
    return urlencode(params)


def _ctx(page: str) -> str:
    """Pull the login context out of a rendered page.

    Args:
        page: HTML.

    Returns:
        The ``ctx`` hidden-field value.
    """
    match = re.search(r'name="ctx" value="([^"]+)"', page)
    assert match is not None
    return html.unescape(match.group(1))


def _query(url: str) -> dict[str, str]:
    """Parse a URL's query.

    Args:
        url: URL.

    Returns:
        Single-valued parameters.
    """
    return {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}


def test_login_page_renders_methods_and_security_headers(
    client: FlaskClient, app_client_creds: tuple[str, str]
) -> None:
    """The page lists every configured method under a strict CSP."""
    response = client.get(f"/login?{_login_query(app_client_creds[0])}")
    page = response.get_data(as_text=True)

    assert response.status_code == 200
    assert "Sign in to Greenroom" in page
    for label in ("passkey", "Google", "Apple", "Email me a sign-in link"):
        assert label in page
    assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]
    assert response.headers["Referrer-Policy"] == "no-referrer"
    assert response.headers["Cache-Control"] == "no-store"


def test_login_page_bad_request_renders_error_without_redirect(
    client: FlaskClient, app_client_creds: tuple[str, str]
) -> None:
    """An unregistered redirect URI is an error page, never a redirect."""
    query = _login_query(app_client_creds[0], redirect_uri="https://evil.test/cb")
    response = client.get(f"/login?{query}")

    assert response.status_code == 400
    assert "not registered" in response.get_data(as_text=True)
    assert "Location" not in response.headers


def test_email_flow_end_to_end(
    client: FlaskClient, app_client_creds: tuple[str, str], outbox: _Outbox
) -> None:
    """Page → email → confirm → redirect with code → token pair."""
    client_id, secret = app_client_creds
    page = client.get(f"/login?{_login_query(client_id)}").get_data(as_text=True)
    ctx = _ctx(page)

    sent = client.post("/login/email", data={"ctx": ctx, "email": "ada@example.com"})
    assert "Check your email" in sent.get_data(as_text=True)
    link = html.unescape(re.findall(r'href="([^"]+)"', outbox.bodies[-1])[0])
    path = urlsplit(link)

    confirm = client.get(f"{path.path}?{path.query}")
    assert confirm.status_code == 200
    assert "Continue to Greenroom" in confirm.get_data(as_text=True)

    params = _query(link)
    finished = client.post(
        "/login/email/callback", data={"ctx": params["ctx"], "token": params["token"]}
    )
    assert finished.status_code == 303
    location = finished.headers["Location"]
    assert location.startswith(REDIRECT)
    code = _query(location)["code"]

    exchanged = client.post(
        "/v1/auth/hosted/complete",
        json={"code": code, "code_verifier": VERIFIER, "redirect_uri": REDIRECT},
        headers={"X-Client-Id": client_id, "X-Client-Secret": secret},
    )
    assert exchanged.status_code == 200
    assert exchanged.get_json()["data"]["token_type"] == "Bearer"

    replay = client.post(
        "/v1/auth/hosted/complete",
        json={"code": code, "code_verifier": VERIFIER, "redirect_uri": REDIRECT},
        headers={"X-Client-Id": client_id, "X-Client-Secret": secret},
    )
    assert replay.status_code == 400
    assert replay.get_json()["error"]["code"] == "AUTHORIZATION_CODE_INVALID"


def test_hosted_complete_requires_fields_and_client_auth(
    client: FlaskClient, app_client_creds: tuple[str, str]
) -> None:
    """Missing fields are 400; missing client credentials are 401."""
    client_id, secret = app_client_creds
    headers = {"X-Client-Id": client_id, "X-Client-Secret": secret}

    missing = client.post(
        "/v1/auth/hosted/complete", json={"code": "x"}, headers=headers
    )
    not_object = client.post("/v1/auth/hosted/complete", json=[1], headers=headers)
    no_auth = client.post("/v1/auth/hosted/complete", json={})

    assert missing.status_code == 422
    assert not_object.status_code == 422
    assert no_auth.status_code == 401


def test_page_with_ctx_returns_to_the_form(
    client: FlaskClient, app_client_creds: tuple[str, str]
) -> None:
    """``/login?ctx=…`` re-renders the page for a request in progress."""
    page = client.get(f"/login?{_login_query(app_client_creds[0])}").get_data(
        as_text=True
    )
    again = client.get(f"/login?{urlencode({'ctx': _ctx(page)})}")

    assert again.status_code == 200
    assert "Sign in to Greenroom" in again.get_data(as_text=True)


def test_google_and_apple_start_redirect_to_provider(
    client: FlaskClient, app_client_creds: tuple[str, str]
) -> None:
    """The provider buttons redirect to the provider's consent screen."""
    page = client.get(f"/login?{_login_query(app_client_creds[0])}").get_data(
        as_text=True
    )
    ctx = urlencode({"ctx": _ctx(page)})

    google = client.get(f"/login/google?{ctx}")
    apple = client.get(f"/login/apple?{ctx}")

    assert google.status_code == 302
    assert google.headers["Location"].startswith("https://accounts.google.com/")
    assert apple.status_code == 302
    assert apple.headers["Location"].startswith("https://appleid.apple.com/")


def test_provider_callbacks(
    client: FlaskClient,
    app_client_creds: tuple[str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Callbacks finish via the service; cancellations render an error."""
    monkeypatch.setattr(
        hosted_login, "finish_google", lambda _s, **_k: REDIRECT + "?code=g"
    )
    monkeypatch.setattr(
        hosted_login, "finish_apple", lambda _s, **_k: REDIRECT + "?code=a"
    )

    google = client.get("/login/google/callback?code=c&state=s")
    apple = client.post("/login/apple/callback", data={"code": "c", "state": "s"})
    google_cancel = client.get("/login/google/callback?error=access_denied")
    apple_cancel = client.post(
        "/login/apple/callback", data={"error": "user_cancelled"}
    )

    assert google.headers["Location"].endswith("code=g")
    assert apple.status_code == 303
    assert google_cancel.status_code == 422
    assert "cancelled" in google_cancel.get_data(as_text=True)
    assert apple_cancel.status_code == 422


def test_passkey_endpoints_speak_json(
    client: FlaskClient,
    app_client_creds: tuple[str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Passkey begin/complete use JSON bodies and JSON errors."""
    page = client.get(f"/login?{_login_query(app_client_creds[0])}").get_data(
        as_text=True
    )
    ctx = _ctx(page)

    begun = client.post("/login/passkey/begin", json={"ctx": ctx})
    assert begun.status_code == 200
    assert "challenge" in begun.get_json()["data"]["options"]

    missing = client.post("/login/passkey/complete", json={"ctx": ctx})
    assert missing.status_code == 422
    assert missing.get_json()["error"]["code"] == "VALIDATION_ERROR"

    not_object = client.post("/login/passkey/begin", json=["x"])
    assert not_object.status_code == 422

    def fake_finish(_session: Any, **_kwargs: Any) -> str:
        """Pretend the assertion verified.

        Args:
            _session: Unused.
            **_kwargs: Unused.

        Returns:
            A redirect URL.
        """
        return REDIRECT + "?code=p"

    monkeypatch.setattr(hosted_login, "passkey_finish", fake_finish)
    done = client.post(
        "/login/passkey/complete",
        json={"ctx": ctx, "state": "s", "credential": {"id": "x"}},
    )
    assert done.get_json()["data"]["redirect"].endswith("code=p")
