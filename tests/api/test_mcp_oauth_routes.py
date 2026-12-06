"""Route tests for MCP OAuth (Decision #031), end to end through ``/v1/mcp``."""

from __future__ import annotations

import html
import re
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest
from flask.testing import FlaskClient

from knuckles.core import pkce

ADMIN_TOKEN = "mcp-oauth-route-token"
REDIRECT = "http://127.0.0.1:43123/callback"
VERIFIER = pkce.new_verifier()
_INIT = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {"protocolVersion": "2025-11-25", "capabilities": {}},
}


@pytest.fixture()
def admin(monkeypatch: pytest.MonkeyPatch) -> None:
    """Enable the admin surface.

    Args:
        monkeypatch: pytest's monkeypatch helper.
    """
    monkeypatch.setenv("KNUCKLES_ADMIN_TOKEN", ADMIN_TOKEN)


def _query(url: str) -> dict[str, str]:
    """Parse a URL query.

    Args:
        url: URL.

    Returns:
        Single-valued parameters.
    """
    return {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}


def test_oauth_surface_404_when_disabled(client: FlaskClient) -> None:
    """Without an admin token none of the OAuth endpoints exist."""
    for path in (
        "/.well-known/oauth-protected-resource/v1/mcp",
        "/.well-known/oauth-authorization-server",
        "/oauth/authorize",
    ):
        assert client.get(path).status_code == 404
    assert client.post("/oauth/register", json={}).status_code == 404
    assert client.post("/oauth/token", data={}).status_code == 404


def test_unauthenticated_mcp_call_points_at_metadata(
    client: FlaskClient, admin: None
) -> None:
    """A bare /v1/mcp call gets a 401 with the resource-metadata challenge."""
    response = client.post("/v1/mcp", json=_INIT)
    challenge = response.headers["WWW-Authenticate"]

    assert response.status_code == 401
    assert 'resource_metadata="http://localhost:5001/.well-known/' in challenge
    metadata = client.get(urlsplit(challenge.split('"')[1]).path).get_json()
    assert metadata["authorization_servers"] == ["http://localhost:5001"]
    server = client.get("/.well-known/oauth-authorization-server").get_json()
    assert server["token_endpoint"] == "http://localhost:5001/oauth/token"


def test_invalid_bearer_is_invalid_token(client: FlaskClient, admin: None) -> None:
    """A rejected bearer token says so in the challenge."""
    response = client.post(
        "/v1/mcp", json=_INIT, headers={"Authorization": "Bearer nope"}
    )

    assert response.status_code == 401
    assert 'error="invalid_token"' in response.headers["WWW-Authenticate"]


def test_register_errors_and_rate_limit(client: FlaskClient, admin: None) -> None:
    """Bad bodies are RFC 7591 errors; registration is throttled per IP."""
    not_json = client.post("/oauth/register", data="x")
    bad = client.post("/oauth/register", json={"redirect_uris": ["http://evil.test"]})

    assert not_json.status_code == 400
    assert not_json.get_json()["error"] == "invalid_client_metadata"
    assert bad.get_json()["error"] == "invalid_redirect_uri"
    for _ in range(18):
        client.post("/oauth/register", json={"redirect_uris": [REDIRECT]})
    assert client.post("/oauth/register", json={}).status_code == 429


def test_full_oauth_flow_then_tools(client: FlaskClient, admin: None) -> None:
    """Register → sign in → consent → token → list tools with the bearer."""
    registered = client.post(
        "/oauth/register",
        json={"redirect_uris": [REDIRECT], "client_name": "Claude Code"},
    )
    assert registered.status_code == 201
    client_id = registered.get_json()["client_id"]

    authorize = "/oauth/authorize?" + urlencode(
        {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": REDIRECT,
            "state": "s1",
            "code_challenge": pkce.s256(VERIFIER),
            "code_challenge_method": "S256",
            "resource": "http://localhost:5001/v1/mcp",
        }
    )
    first = client.get(authorize)
    assert first.status_code == 302
    login_next = _query(first.headers["Location"])["next"]
    assert login_next.startswith("/oauth/authorize?")

    signed_in = client.post(
        "/admin/login", data={"token": ADMIN_TOKEN, "next": login_next}
    )
    assert signed_in.headers["Location"] == login_next

    consent = client.get(login_next)
    page = consent.get_data(as_text=True)
    assert "Allow Claude Code?" in page
    csrf = html.unescape(re.search(r'name="csrf" value="([^"]+)"', page).group(1))  # type: ignore[union-attr]
    request_token = html.unescape(
        re.search(r'name="request" value="([^"]+)"', page).group(1)  # type: ignore[union-attr]
    )

    approved = client.post(
        "/oauth/authorize",
        data={"csrf": csrf, "request": request_token, "decision": "approve"},
    )
    assert approved.status_code == 303
    redirect = _query(approved.headers["Location"])
    assert redirect["state"] == "s1"

    tokens = client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "client_id": client_id,
            "code": redirect["code"],
            "redirect_uri": REDIRECT,
            "code_verifier": VERIFIER,
        },
    )
    assert tokens.status_code == 200
    assert tokens.headers["Cache-Control"] == "no-store"
    access = tokens.get_json()["access_token"]

    listed = client.post(
        "/v1/mcp",
        json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        headers={"Authorization": f"Bearer {access}"},
    )
    assert listed.status_code == 200
    assert any(
        t["name"] == "knuckles_list_apps" for t in listed.get_json()["result"]["tools"]
    )

    denied = client.post(
        "/oauth/authorize",
        data={"csrf": csrf, "request": request_token, "decision": "deny"},
    )
    assert _query(denied.headers["Location"])["error"] == "access_denied"


def test_authorize_error_paths(client: FlaskClient, admin: None) -> None:
    """Unknown clients render locally; bad params redirect; stale forms fail."""
    local = client.get("/oauth/authorize?client_id=nope")
    assert local.status_code == 400

    client_id = client.post(
        "/oauth/register", json={"redirect_uris": [REDIRECT]}
    ).get_json()["client_id"]
    redirected = client.get(
        "/oauth/authorize?"
        + urlencode(
            {"client_id": client_id, "redirect_uri": REDIRECT, "response_type": "token"}
        )
    )
    assert redirected.status_code == 302
    assert "unsupported_response_type" in redirected.headers["Location"]

    no_session = client.post("/oauth/authorize", data={"request": "x"})
    assert no_session.headers["Location"] == "/admin/login"

    client.post("/admin/login", data={"token": ADMIN_TOKEN})
    home = client.get("/admin").get_data(as_text=True)
    csrf = re.search(r'name="csrf" value="([^"]+)"', home).group(1)  # type: ignore[union-attr]
    stale = client.post("/oauth/authorize", data={"csrf": csrf, "request": "forged"})
    assert stale.status_code == 400


def test_token_endpoint_errors(client: FlaskClient, admin: None) -> None:
    """Unknown clients get 401 with a challenge; bad grants get 400."""
    unknown = client.post(
        "/oauth/token", data={"grant_type": "authorization_code", "client_id": "x"}
    )
    bad_grant = client.post("/oauth/token", data={"grant_type": "password"})

    assert unknown.status_code == 401
    assert unknown.get_json()["error"] == "invalid_client"
    assert "WWW-Authenticate" in unknown.headers
    assert bad_grant.status_code == 400
    assert bad_grant.get_json()["error"] == "unsupported_grant_type"
