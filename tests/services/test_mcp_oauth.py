"""Tests for the MCP OAuth authorization server (Decision #031)."""

from __future__ import annotations

from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from knuckles.core import pkce
from knuckles.core.state_jwt import issue_state
from knuckles.services import console, mcp_oauth

ADMIN_TOKEN = "mcp-oauth-admin-token"
REDIRECT = "http://localhost:33418/callback"
VERIFIER = pkce.new_verifier()


@pytest.fixture(autouse=True)
def _admin(monkeypatch: pytest.MonkeyPatch) -> None:
    """Enable the admin surface.

    Args:
        monkeypatch: pytest's monkeypatch helper.
    """
    monkeypatch.setenv("KNUCKLES_ADMIN_TOKEN", ADMIN_TOKEN)


def _operator() -> console.ConsoleSession:
    """Return a token-signed-in console operator.

    Returns:
        The session.
    """
    session = console.read_session(
        console.login_with_token(provided=ADMIN_TOKEN, client_key="t")
    )
    assert session is not None
    return session


def _register(**overrides: Any) -> dict[str, Any]:
    """Register a client with valid defaults.

    Args:
        **overrides: Metadata to replace.

    Returns:
        The registration response.
    """
    body = {"redirect_uris": [REDIRECT], "client_name": "Claude Code", **overrides}
    return mcp_oauth.register_client(body)


def _authorize_params(client_id: str, **overrides: str) -> dict[str, str]:
    """Build valid authorize parameters.

    Args:
        client_id: Registered client id.
        **overrides: Parameters to replace.

    Returns:
        Query parameters.
    """
    return {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": REDIRECT,
        "state": "abc",
        "code_challenge": pkce.s256(VERIFIER),
        "code_challenge_method": "S256",
        "scope": mcp_oauth.SCOPE,
        "resource": mcp_oauth.resource_url(),
        **overrides,
    }


def _query(url: str) -> dict[str, str]:
    """Parse a URL query.

    Args:
        url: URL.

    Returns:
        Single-valued parameters.
    """
    return {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}


def _approved_code(client_id: str) -> str:
    """Run authorize + approve and return the code.

    Args:
        client_id: Registered client id.

    Returns:
        The authorization code.
    """
    outcome = mcp_oauth.validate_authorize(_authorize_params(client_id))
    assert outcome.request is not None
    return _query(mcp_oauth.approve(outcome.request, _operator()))["code"]


def test_metadata_documents() -> None:
    """Both metadata documents point at each other correctly."""
    resource = mcp_oauth.protected_resource_metadata()
    server = mcp_oauth.authorization_server_metadata()

    assert resource["resource"] == "http://localhost:5001/v1/mcp"
    assert resource["authorization_servers"] == [server["issuer"]]
    assert server["code_challenge_methods_supported"] == ["S256"]
    assert server["registration_endpoint"].endswith("/oauth/register")
    assert mcp_oauth.resource_metadata_url().endswith(
        "/.well-known/oauth-protected-resource/v1/mcp"
    )


@pytest.mark.parametrize(
    ("overrides", "error"),
    [
        ({"redirect_uris": []}, "invalid_redirect_uri"),
        ({"redirect_uris": ["http://example.com/cb"]}, "invalid_redirect_uri"),
        ({"redirect_uris": ["https://a.test/cb#frag"]}, "invalid_redirect_uri"),
        ({"redirect_uris": "https://a.test/cb"}, "invalid_redirect_uri"),
        (
            {"token_endpoint_auth_method": "client_secret_basic"},
            "invalid_client_metadata",
        ),
        ({"grant_types": ["client_credentials"]}, "invalid_client_metadata"),
    ],
)
def test_register_rejects_bad_metadata(overrides: dict[str, Any], error: str) -> None:
    """Only public clients with HTTPS or loopback redirects register."""
    with pytest.raises(mcp_oauth.OAuthError) as exc:
        _register(**overrides)
    assert exc.value.error == error
    assert exc.value.body()["error"] == error


def test_register_and_load_client() -> None:
    """A stateless client id decodes back to its registration."""
    registered = _register(
        client_name="  ", redirect_uris=[REDIRECT, "https://a.test/cb"]
    )
    client = mcp_oauth.load_client(registered["client_id"])

    assert registered["token_endpoint_auth_method"] == "none"
    assert client.client_name == "MCP client"
    assert client.redirect_uris == (REDIRECT, "https://a.test/cb")


@pytest.mark.parametrize("bad", ["", "nope", mcp_oauth.CLIENT_PREFIX + "forged"])
def test_load_client_rejects_unknown_ids(bad: str) -> None:
    """Forged client ids are invalid_client."""
    with pytest.raises(mcp_oauth.OAuthError) as exc:
        mcp_oauth.load_client(bad)
    assert exc.value.error == "invalid_client"


def test_load_client_rejects_malformed_claims() -> None:
    """A correctly signed id without redirect URIs is still refused."""
    token = issue_state(purpose="mcp_client", payload={"ru": "x"})
    with pytest.raises(mcp_oauth.OAuthError):
        mcp_oauth.load_client(mcp_oauth.CLIENT_PREFIX + token)


def test_validate_authorize_outcomes() -> None:
    """Bad clients/redirects render locally; other errors redirect."""
    client_id = _register()["client_id"]

    assert mcp_oauth.validate_authorize({"client_id": "x"}).error
    assert mcp_oauth.validate_authorize(
        _authorize_params(client_id, redirect_uri="https://evil.test/cb")
    ).error

    for overrides, error in [
        ({"response_type": "token"}, "unsupported_response_type"),
        ({"code_challenge_method": "plain"}, "invalid_request"),
        ({"scope": "openid"}, "invalid_scope"),
        ({"resource": "https://other.test/mcp"}, "invalid_target"),
    ]:
        outcome = mcp_oauth.validate_authorize(
            _authorize_params(client_id, **overrides)
        )
        assert outcome.redirect is not None
        query = _query(outcome.redirect)
        assert query["error"] == error
        assert query["state"] == "abc"
        assert query["iss"] == mcp_oauth.issuer()


def test_loopback_redirect_port_may_vary() -> None:
    """RFC 8252: a loopback redirect matches on any port."""
    client_id = _register()["client_id"]

    ok = mcp_oauth.validate_authorize(
        _authorize_params(client_id, redirect_uri="http://localhost:50000/callback")
    )
    wrong_path = mcp_oauth.validate_authorize(
        _authorize_params(client_id, redirect_uri="http://localhost:50000/other")
    )

    assert ok.request is not None
    assert wrong_path.error is not None


def test_single_redirect_uri_may_be_omitted() -> None:
    """With one registered redirect URI, the parameter is optional."""
    client_id = _register()["client_id"]
    params = _authorize_params(client_id)
    del params["redirect_uri"]

    outcome = mcp_oauth.validate_authorize(params)

    assert outcome.request is not None
    assert outcome.request.redirect_uri == REDIRECT


def test_full_grant_refresh_and_verify() -> None:
    """Code → tokens → bearer verifies → refresh rotates."""
    client_id = _register()["client_id"]
    code = _approved_code(client_id)

    tokens = mcp_oauth.token(
        {
            "grant_type": "authorization_code",
            "client_id": client_id,
            "code": code,
            "redirect_uri": REDIRECT,
            "code_verifier": VERIFIER,
            "resource": mcp_oauth.resource_url(),
        }
    )
    principal = mcp_oauth.verify_access_token(tokens["access_token"])
    assert principal is not None
    assert principal.subject == console.ADMIN_TOKEN_SUBJECT
    assert principal.client_name == "Claude Code"

    refreshed = mcp_oauth.token(
        {
            "grant_type": "refresh_token",
            "client_id": client_id,
            "refresh_token": tokens["refresh_token"],
        }
    )
    assert refreshed["refresh_token"] != tokens["refresh_token"]
    assert mcp_oauth.verify_access_token(refreshed["access_token"]) is not None


@pytest.mark.parametrize(
    ("change", "error"),
    [
        ({"code_verifier": pkce.new_verifier()}, "invalid_grant"),
        ({"redirect_uri": "http://localhost:1/callback"}, "invalid_grant"),
        ({"code": "garbage"}, "invalid_grant"),
        ({"resource": "https://other.test"}, "invalid_target"),
        ({"grant_type": "password"}, "unsupported_grant_type"),
    ],
)
def test_code_grant_failures(change: dict[str, str], error: str) -> None:
    """Every code-grant mismatch is an RFC 6749 error."""
    client_id = _register()["client_id"]
    form = {
        "grant_type": "authorization_code",
        "client_id": client_id,
        "code": _approved_code(client_id),
        "redirect_uri": REDIRECT,
        "code_verifier": VERIFIER,
        **change,
    }
    with pytest.raises(mcp_oauth.OAuthError) as exc:
        mcp_oauth.token(form)
    assert exc.value.error == error


def test_code_for_other_client_is_refused() -> None:
    """A code is bound to the client it was issued to."""
    first = _register()["client_id"]
    second = _register()["client_id"]
    with pytest.raises(mcp_oauth.OAuthError):
        mcp_oauth.token(
            {
                "grant_type": "authorization_code",
                "client_id": second,
                "code": _approved_code(first),
                "redirect_uri": REDIRECT,
                "code_verifier": VERIFIER,
            }
        )


def test_rotating_admin_token_revokes_everything(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Codes, access and refresh tokens all die with the admin token."""
    client_id = _register()["client_id"]
    code = _approved_code(client_id)
    tokens = mcp_oauth.token(
        {
            "grant_type": "authorization_code",
            "client_id": client_id,
            "code": _approved_code(client_id),
            "redirect_uri": REDIRECT,
            "code_verifier": VERIFIER,
        }
    )
    monkeypatch.setenv("KNUCKLES_ADMIN_TOKEN", "rotated")

    assert mcp_oauth.verify_access_token(tokens["access_token"]) is None
    for form in (
        {
            "grant_type": "refresh_token",
            "client_id": client_id,
            "refresh_token": tokens["refresh_token"],
        },
        {
            "grant_type": "authorization_code",
            "client_id": client_id,
            "code": code,
            "redirect_uri": REDIRECT,
            "code_verifier": VERIFIER,
        },
    ):
        with pytest.raises(mcp_oauth.OAuthError) as exc:
            mcp_oauth.token(form)
        assert exc.value.error == "invalid_grant"


def test_refresh_failures() -> None:
    """Garbage, cross-client and wrong-resource refreshes fail."""
    client_id = _register()["client_id"]
    other = _register()["client_id"]
    tokens = mcp_oauth.token(
        {
            "grant_type": "authorization_code",
            "client_id": client_id,
            "code": _approved_code(client_id),
            "redirect_uri": REDIRECT,
            "code_verifier": VERIFIER,
        }
    )
    for form in (
        {"grant_type": "refresh_token", "client_id": client_id, "refresh_token": "x"},
        {
            "grant_type": "refresh_token",
            "client_id": other,
            "refresh_token": tokens["refresh_token"],
        },
        {
            "grant_type": "refresh_token",
            "client_id": client_id,
            "refresh_token": tokens["refresh_token"],
            "resource": "https://other.test",
        },
    ):
        with pytest.raises(mcp_oauth.OAuthError):
            mcp_oauth.token(form)


def test_verify_rejects_foreign_tokens() -> None:
    """Garbage and tokens for another resource are not accepted."""
    other_resource = issue_state(
        purpose="mcp_access",
        payload={"res": "https://other.test", "scope": mcp_oauth.SCOPE},
    )
    assert mcp_oauth.verify_access_token("garbage") is None
    assert mcp_oauth.verify_access_token(other_resource) is None


def test_deny_and_read_request() -> None:
    """Deny redirects with access_denied; the consent token round-trips."""
    client_id = _register()["client_id"]
    outcome = mcp_oauth.validate_authorize(_authorize_params(client_id))
    assert outcome.request is not None

    again = mcp_oauth.read_request(outcome.request.token)
    denied = _query(mcp_oauth.deny(again))

    assert denied["error"] == "access_denied"
    assert denied["state"] == "abc"
    with pytest.raises(mcp_oauth.OAuthError):
        mcp_oauth.read_request("expired-or-forged")


def test_consent_flags_non_loopback_redirects() -> None:
    """The consent page can warn when access goes to a website."""
    local = _register()["client_id"]
    remote = _register(redirect_uris=["https://agent.example/cb"])["client_id"]

    local_req = mcp_oauth.validate_authorize(_authorize_params(local)).request
    remote_req = mcp_oauth.validate_authorize(
        _authorize_params(remote, redirect_uri="https://agent.example/cb")
    ).request

    assert local_req is not None and local_req.returns_to_this_computer
    assert remote_req is not None and not remote_req.returns_to_this_computer
