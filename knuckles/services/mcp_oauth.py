"""OAuth authorization server for the hosted MCP endpoint (Decision #031).

Implements what the MCP authorization spec asks of a server:

* RFC 9728 protected-resource metadata and RFC 8414 server metadata.
* RFC 7591 dynamic client registration — stateless: the ``client_id``
  is a signed token carrying the registered redirect URIs.
* Authorization code + PKCE (S256), public clients only.
* ``refresh_token`` grant with rotation.

Every token is an HS256 state JWT that only Knuckles verifies. Each
carries the admin-token fingerprint, so rotating
``KNUCKLES_ADMIN_TOKEN`` revokes every agent at once.
"""

from __future__ import annotations

import hmac
import secrets
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode, urlsplit

from knuckles.core import pkce
from knuckles.core.admin_auth import admin_token_fingerprint
from knuckles.core.config import get_settings
from knuckles.core.logging import get_logger
from knuckles.core.state_jwt import issue_state, verify_state
from knuckles.services import console

SCOPE = "knuckles:admin"
ACCESS_TTL_SECONDS = 3600
REFRESH_TTL_SECONDS = 30 * 24 * 3600
CODE_TTL_SECONDS = 60
REQUEST_TTL_SECONDS = 10 * 60
CLIENT_PREFIX = "kmcp_"

_CLIENT_PURPOSE = "mcp_client"
_REQUEST_PURPOSE = "mcp_authz_request"
_CODE_PURPOSE = "mcp_code"
_ACCESS_PURPOSE = "mcp_access"
_REFRESH_PURPOSE = "mcp_refresh"
_CLIENT_TTL_SECONDS = 10 * 365 * 24 * 3600
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_MAX_REDIRECT_URIS = 10
_MAX_NAME_LENGTH = 100

_audit = get_logger("audit")


class OAuthError(Exception):
    """An RFC 6749 error response.

    Attributes:
        error: The OAuth ``error`` code (``invalid_request`` …).
        description: Human-readable ``error_description``.
        status_code: HTTP status for the JSON response.
    """

    def __init__(self, error: str, description: str, status_code: int = 400) -> None:
        """Build the error.

        Args:
            error: OAuth error code.
            description: Human-readable description.
            status_code: HTTP status. Defaults to 400.
        """
        super().__init__(description)
        self.error = error
        self.description = description
        self.status_code = status_code

    def body(self) -> dict[str, str]:
        """Return the JSON body for this error.

        Returns:
            ``{"error": …, "error_description": …}``.
        """
        return {"error": self.error, "error_description": self.description}


@dataclass(frozen=True)
class RegisteredClient:
    """A dynamically registered MCP client.

    Attributes:
        client_id: The signed client id.
        client_name: Display name shown on the consent page.
        redirect_uris: Registered redirect URIs.
    """

    client_id: str
    client_name: str
    redirect_uris: tuple[str, ...]


@dataclass(frozen=True)
class AuthorizeRequest:
    """A validated ``/oauth/authorize`` request.

    Attributes:
        client: The registered client.
        redirect_uri: The redirect URI (one of the registered ones).
        state: Opaque state echoed back.
        code_challenge: PKCE S256 challenge.
        token: Signed encoding of this request for the consent form.
    """

    client: RegisteredClient
    redirect_uri: str
    state: str
    code_challenge: str
    token: str

    @property
    def returns_to_this_computer(self) -> bool:
        """Whether the grant goes back to a local (loopback) agent.

        Registration is open, so the consent page warns when access
        would be sent to a website instead.

        Returns:
            True for an HTTP loopback redirect URI.
        """
        return _is_loopback(self.redirect_uri)


@dataclass(frozen=True)
class McpPrincipal:
    """Who an MCP access token acts for.

    Attributes:
        subject: ``admin-token`` or an admin email.
        method: ``token`` or ``email`` (how they signed in).
        client_name: The agent the grant was made to.
    """

    subject: str
    method: str
    client_name: str


def issuer() -> str:
    """Return the authorization-server issuer identifier.

    Returns:
        ``KNUCKLES_BASE_URL`` without a trailing slash.
    """
    return get_settings().knuckles_base_url.rstrip("/")


def resource_url() -> str:
    """Return the canonical URI of the protected MCP resource.

    Returns:
        ``{issuer}/v1/mcp``.
    """
    return f"{issuer()}/v1/mcp"


def resource_metadata_url() -> str:
    """Return where the protected-resource metadata is published.

    Returns:
        The RFC 9728 path-suffixed well-known URL for ``/v1/mcp``.
    """
    return f"{issuer()}/.well-known/oauth-protected-resource/v1/mcp"


def protected_resource_metadata() -> dict[str, Any]:
    """Build the RFC 9728 protected-resource metadata document.

    Returns:
        The metadata dict.
    """
    return {
        "resource": resource_url(),
        "authorization_servers": [issuer()],
        "scopes_supported": [SCOPE],
        "bearer_methods_supported": ["header"],
        "resource_name": "Knuckles admin (MCP)",
    }


def authorization_server_metadata() -> dict[str, Any]:
    """Build the RFC 8414 authorization-server metadata document.

    Returns:
        The metadata dict.
    """
    base = issuer()
    return {
        "issuer": base,
        "authorization_endpoint": f"{base}/oauth/authorize",
        "token_endpoint": f"{base}/oauth/token",
        "registration_endpoint": f"{base}/oauth/register",
        "scopes_supported": [SCOPE],
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": ["none"],
        "code_challenge_methods_supported": ["S256"],
        "authorization_response_iss_parameter_supported": True,
    }


def _is_loopback(uri: str) -> bool:
    """Whether a redirect URI is an HTTP loopback address (RFC 8252).

    Args:
        uri: Candidate redirect URI.

    Returns:
        True for ``http://localhost``, ``127.0.0.1`` or ``[::1]``.
    """
    parts = urlsplit(uri)
    return parts.scheme == "http" and (parts.hostname or "") in _LOOPBACK_HOSTS


def _valid_redirect_uri(uri: str) -> bool:
    """Whether a URI is acceptable to register.

    Args:
        uri: Candidate redirect URI.

    Returns:
        True for HTTPS URIs and HTTP loopback URIs without fragments
        or credentials.
    """
    parts = urlsplit(uri)
    if parts.fragment or parts.username or parts.password or not parts.hostname:
        return False
    return parts.scheme == "https" or _is_loopback(uri)


def register_client(body: Mapping[str, Any]) -> dict[str, Any]:
    """Register an MCP client (RFC 7591), statelessly.

    Args:
        body: The registration request JSON.

    Returns:
        The client information response (HTTP 201 body).

    Raises:
        OAuthError: ``invalid_redirect_uri`` or
            ``invalid_client_metadata`` for unacceptable metadata.
    """
    uris = body.get("redirect_uris")
    if (
        not isinstance(uris, list)
        or not uris
        or len(uris) > _MAX_REDIRECT_URIS
        or not all(isinstance(u, str) and _valid_redirect_uri(u) for u in uris)
    ):
        raise OAuthError(
            "invalid_redirect_uri",
            "redirect_uris must list 1-10 HTTPS or http://localhost URIs.",
        )
    method = body.get("token_endpoint_auth_method", "none")
    if method != "none":
        raise OAuthError(
            "invalid_client_metadata",
            "Only public clients are supported (token_endpoint_auth_method=none).",
        )
    grant_types = body.get("grant_types", ["authorization_code", "refresh_token"])
    allowed_grants = {"authorization_code", "refresh_token"}
    if not isinstance(grant_types, list) or not set(grant_types) <= allowed_grants:
        raise OAuthError(
            "invalid_client_metadata",
            "grant_types may only include authorization_code and refresh_token.",
        )
    name_raw = body.get("client_name")
    name = name_raw.strip() if isinstance(name_raw, str) and name_raw.strip() else ""
    name = name[:_MAX_NAME_LENGTH] or "MCP client"
    now = int(time.time())
    client_id = CLIENT_PREFIX + issue_state(
        purpose=_CLIENT_PURPOSE,
        payload={"ru": list(uris), "n": name, "jti": secrets.token_urlsafe(8)},
        ttl_seconds=_CLIENT_TTL_SECONDS,
    )
    _audit.info("mcp_client_registered name=%s", name)
    return {
        "client_id": client_id,
        "client_id_issued_at": now,
        "client_name": name,
        "redirect_uris": list(uris),
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
        "scope": SCOPE,
    }


def load_client(client_id: str) -> RegisteredClient:
    """Decode a client id issued by :func:`register_client`.

    Args:
        client_id: The client id presented by the agent.

    Returns:
        The registered client.

    Raises:
        OAuthError: ``invalid_client`` for an unknown or forged id.
    """
    if not client_id.startswith(CLIENT_PREFIX):
        raise OAuthError("invalid_client", "Unknown client_id.", 401)
    try:
        claims = verify_state(client_id[len(CLIENT_PREFIX) :], purpose=_CLIENT_PURPOSE)
    except ValueError as exc:
        raise OAuthError("invalid_client", "Unknown client_id.", 401) from exc
    uris = claims.get("ru")
    if not isinstance(uris, list):
        raise OAuthError("invalid_client", "Unknown client_id.", 401)
    return RegisteredClient(
        client_id=client_id,
        client_name=str(claims.get("n", "MCP client")),
        redirect_uris=tuple(str(u) for u in uris),
    )


def _redirect_matches(client: RegisteredClient, redirect_uri: str) -> bool:
    """Match a redirect URI against the registered list.

    Exact match, except that loopback URIs may use any port (RFC 8252
    section 7.3), since native apps pick a free port per run.

    Args:
        client: The registered client.
        redirect_uri: Requested redirect URI.

    Returns:
        Whether the URI is registered.
    """
    if redirect_uri in client.redirect_uris:
        return True
    if not _is_loopback(redirect_uri):
        return False
    wanted = urlsplit(redirect_uri)
    for registered in client.redirect_uris:
        have = urlsplit(registered)
        if (
            _is_loopback(registered)
            and have.hostname == wanted.hostname
            and have.path == wanted.path
            and have.query == wanted.query
        ):
            return True
    return False


def _resource_ok(resource: str) -> bool:
    """Whether an RFC 8707 ``resource`` parameter names ``/v1/mcp``.

    Args:
        resource: The parameter value (may be empty).

    Returns:
        True when absent or equal to the MCP resource URI.
    """
    return not resource or resource.rstrip("/") == resource_url()


def _scope_ok(scope: str) -> bool:
    """Whether a requested scope is satisfiable.

    Args:
        scope: Space-separated scopes (may be empty).

    Returns:
        True when empty or only ``knuckles:admin`` is requested.
    """
    return all(s == SCOPE for s in scope.split())


def redirect_with(redirect_uri: str, params: Mapping[str, str]) -> str:
    """Append query parameters to a redirect URI.

    Args:
        redirect_uri: Base URI (may already have a query).
        params: Parameters to add; ``iss`` is always included.

    Returns:
        The full redirect URL.
    """
    merged = {**params, "iss": issuer()}
    separator = "&" if "?" in redirect_uri else "?"
    return f"{redirect_uri}{separator}{urlencode(merged)}"


@dataclass(frozen=True)
class AuthorizeOutcome:
    """Result of validating an authorize request.

    Exactly one field is set: ``request`` to show the consent page,
    ``redirect`` to send an error back to the client, or ``error`` to
    render locally (the redirect URI itself was not trustworthy).

    Attributes:
        request: Validated request.
        redirect: Error redirect URL.
        error: Local error message.
    """

    request: AuthorizeRequest | None = None
    redirect: str | None = None
    error: str | None = None


def validate_authorize(params: Mapping[str, str]) -> AuthorizeOutcome:
    """Validate an ``/oauth/authorize`` query.

    Args:
        params: Query parameters.

    Returns:
        An :class:`AuthorizeOutcome`.
    """
    try:
        client = load_client(params.get("client_id", ""))
    except OAuthError:
        return AuthorizeOutcome(error="This app is not registered with Knuckles.")
    redirect_uri = params.get("redirect_uri", "")
    if not redirect_uri and len(client.redirect_uris) == 1:
        redirect_uri = client.redirect_uris[0]
    if not _redirect_matches(client, redirect_uri):
        return AuthorizeOutcome(error="The redirect URI is not registered.")
    state = params.get("state", "")

    def fail(error: str, description: str) -> AuthorizeOutcome:
        """Build an error redirect.

        Args:
            error: OAuth error code.
            description: Human-readable description.

        Returns:
            An outcome carrying the redirect.
        """
        out = {"error": error, "error_description": description}
        if state:
            out["state"] = state
        return AuthorizeOutcome(redirect=redirect_with(redirect_uri, out))

    if params.get("response_type") != "code":
        return fail("unsupported_response_type", "response_type must be code.")
    challenge = params.get("code_challenge", "")
    if params.get("code_challenge_method") != "S256" or not pkce.is_valid_challenge(
        challenge
    ):
        return fail("invalid_request", "PKCE with S256 is required.")
    if not _scope_ok(params.get("scope", "")):
        return fail("invalid_scope", f"Only the {SCOPE} scope is available.")
    if not _resource_ok(params.get("resource", "")):
        return fail("invalid_target", f"resource must be {resource_url()}.")
    token = issue_state(
        purpose=_REQUEST_PURPOSE,
        payload={
            "cid": client.client_id,
            "ru": redirect_uri,
            "st": state,
            "cc": challenge,
        },
        ttl_seconds=REQUEST_TTL_SECONDS,
    )
    return AuthorizeOutcome(
        request=AuthorizeRequest(
            client=client,
            redirect_uri=redirect_uri,
            state=state,
            code_challenge=challenge,
            token=token,
        )
    )


def read_request(token: str) -> AuthorizeRequest:
    """Decode the consent form's signed request.

    Args:
        token: The ``request`` form field.

    Returns:
        The authorize request.

    Raises:
        OAuthError: ``invalid_request`` when expired or forged.
    """
    try:
        claims = verify_state(token, purpose=_REQUEST_PURPOSE)
    except ValueError as exc:
        raise OAuthError(
            "invalid_request", "This approval page expired. Start again."
        ) from exc
    client = load_client(str(claims.get("cid", "")))
    return AuthorizeRequest(
        client=client,
        redirect_uri=str(claims.get("ru", "")),
        state=str(claims.get("st", "")),
        code_challenge=str(claims.get("cc", "")),
        token=token,
    )


def approve(request: AuthorizeRequest, operator: console.ConsoleSession) -> str:
    """Grant the agent access and return the redirect carrying the code.

    Args:
        request: The validated request.
        operator: The signed-in console operator approving it.

    Returns:
        The redirect URL.
    """
    code = issue_state(
        purpose=_CODE_PURPOSE,
        payload={
            "cid": request.client.client_id,
            "ru": request.redirect_uri,
            "cc": request.code_challenge,
            "sub": operator.subject,
            "m": operator.method,
            "fp": admin_token_fingerprint(),
        },
        ttl_seconds=CODE_TTL_SECONDS,
    )
    _audit.info(
        "mcp_grant_approved client=%s subject=%s",
        request.client.client_name,
        operator.subject,
    )
    params = {"code": code}
    if request.state:
        params["state"] = request.state
    return redirect_with(request.redirect_uri, params)


def deny(request: AuthorizeRequest) -> str:
    """Refuse the agent and return the error redirect.

    Args:
        request: The validated request.

    Returns:
        The redirect URL carrying ``error=access_denied``.
    """
    params = {"error": "access_denied", "error_description": "The admin declined."}
    if request.state:
        params["state"] = request.state
    return redirect_with(request.redirect_uri, params)


def _token_response(
    *, subject: str, method: str, client: RegisteredClient
) -> dict[str, Any]:
    """Mint an access/refresh pair for an approved principal.

    Args:
        subject: ``admin-token`` or an admin email.
        method: ``token`` or ``email``.
        client: The agent the grant belongs to.

    Returns:
        The RFC 6749 token response body.
    """
    fingerprint = admin_token_fingerprint()
    access = issue_state(
        purpose=_ACCESS_PURPOSE,
        payload={
            "sub": subject,
            "m": method,
            "fp": fingerprint,
            "res": resource_url(),
            "scope": SCOPE,
            "cn": client.client_name,
        },
        ttl_seconds=ACCESS_TTL_SECONDS,
    )
    refresh = issue_state(
        purpose=_REFRESH_PURPOSE,
        payload={
            "sub": subject,
            "m": method,
            "fp": fingerprint,
            "cid": client.client_id,
            "jti": secrets.token_urlsafe(12),
        },
        ttl_seconds=REFRESH_TTL_SECONDS,
    )
    return {
        "access_token": access,
        "token_type": "Bearer",
        "expires_in": ACCESS_TTL_SECONDS,
        "refresh_token": refresh,
        "scope": SCOPE,
    }


def _code_grant(form: Mapping[str, str]) -> dict[str, Any]:
    """Handle ``grant_type=authorization_code``.

    Args:
        form: Token request form.

    Returns:
        The token response.

    Raises:
        OAuthError: ``invalid_grant`` / ``invalid_client`` /
            ``invalid_target`` on any problem.
    """
    client = load_client(form.get("client_id", ""))
    try:
        claims = verify_state(form.get("code", ""), purpose=_CODE_PURPOSE)
    except ValueError as exc:
        raise OAuthError("invalid_grant", "The code is invalid or expired.") from exc
    if claims.get("cid") != client.client_id or claims.get("ru") != form.get(
        "redirect_uri", ""
    ):
        raise OAuthError("invalid_grant", "The code was issued to another client.")
    if not pkce.verify(form.get("code_verifier", ""), str(claims.get("cc", ""))):
        raise OAuthError("invalid_grant", "PKCE verification failed.")
    if not _resource_ok(form.get("resource", "")):
        raise OAuthError("invalid_target", f"resource must be {resource_url()}.")
    subject, method = str(claims.get("sub", "")), str(claims.get("m", ""))
    if not console.principal_still_valid(
        method=method, subject=subject, fingerprint=str(claims.get("fp", ""))
    ):
        raise OAuthError("invalid_grant", "The approving admin is no longer valid.")
    return _token_response(subject=subject, method=method, client=client)


def _refresh_grant(form: Mapping[str, str]) -> dict[str, Any]:
    """Handle ``grant_type=refresh_token``.

    Args:
        form: Token request form.

    Returns:
        The token response (with a rotated refresh token).

    Raises:
        OAuthError: ``invalid_grant`` / ``invalid_client`` on any problem.
    """
    client = load_client(form.get("client_id", ""))
    try:
        claims = verify_state(form.get("refresh_token", ""), purpose=_REFRESH_PURPOSE)
    except ValueError as exc:
        raise OAuthError(
            "invalid_grant", "The refresh token is invalid or expired."
        ) from exc
    if not hmac.compare_digest(str(claims.get("cid", "")), client.client_id):
        raise OAuthError(
            "invalid_grant", "The refresh token belongs to another client."
        )
    if not _resource_ok(form.get("resource", "")):
        raise OAuthError("invalid_target", f"resource must be {resource_url()}.")
    subject, method = str(claims.get("sub", "")), str(claims.get("m", ""))
    if not console.principal_still_valid(
        method=method, subject=subject, fingerprint=str(claims.get("fp", ""))
    ):
        raise OAuthError("invalid_grant", "This grant has been revoked.")
    return _token_response(subject=subject, method=method, client=client)


def token(form: Mapping[str, str]) -> dict[str, Any]:
    """Handle a ``/oauth/token`` request.

    Args:
        form: The form-encoded request body.

    Returns:
        The token response body.

    Raises:
        OAuthError: For an unsupported grant or any grant failure.
    """
    grant = form.get("grant_type", "")
    if grant == "authorization_code":
        return _code_grant(form)
    if grant == "refresh_token":
        return _refresh_grant(form)
    raise OAuthError(
        "unsupported_grant_type", "Use authorization_code or refresh_token."
    )


def verify_access_token(access_token: str) -> McpPrincipal | None:
    """Validate a bearer token presented at ``/v1/mcp``.

    Args:
        access_token: The bearer token.

    Returns:
        The principal, or ``None`` when the token is invalid, expired,
        for another resource, or revoked.
    """
    try:
        claims = verify_state(access_token, purpose=_ACCESS_PURPOSE)
    except ValueError:
        return None
    if claims.get("res") != resource_url() or claims.get("scope") != SCOPE:
        return None
    subject, method = str(claims.get("sub", "")), str(claims.get("m", ""))
    if not console.principal_still_valid(
        method=method, subject=subject, fingerprint=str(claims.get("fp", ""))
    ):
        return None
    return McpPrincipal(
        subject=subject, method=method, client_name=str(claims.get("cn", ""))
    )
