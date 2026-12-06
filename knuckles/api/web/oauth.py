"""OAuth authorization server routes for the hosted MCP endpoint (Decision #031).

Metadata, dynamic client registration, the consent page and the token
endpoint. All of it is part of the admin surface and 404s unless
``KNUCKLES_ADMIN_TOKEN`` is set.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlencode

from flask import jsonify, redirect, render_template, request
from flask.wrappers import Response
from werkzeug.wrappers import Response as BaseResponse

from knuckles.api.web import web
from knuckles.api.web.console import client_key
from knuckles.core.exceptions import RATE_LIMITED, AppError
from knuckles.core.rate_limit import oauth_register_limiter
from knuckles.services import console, mcp_oauth


def _json(body: dict[str, Any], status: int = 200) -> tuple[Response, int]:
    """Return a JSON response for the OAuth endpoints.

    Args:
        body: Response body.
        status: HTTP status.

    Returns:
        JSON response and status.
    """
    return jsonify(body), status


@web.get("/.well-known/oauth-protected-resource")
@web.get("/.well-known/oauth-protected-resource/v1/mcp")
def oauth_protected_resource() -> tuple[Response, int]:
    """Publish RFC 9728 metadata for ``/v1/mcp``.

    Returns:
        JSON metadata and 200.

    Raises:
        NotFoundError: When the admin surface is off.
    """
    console.require_enabled()
    return _json(mcp_oauth.protected_resource_metadata())


@web.get("/.well-known/oauth-authorization-server")
def oauth_authorization_server() -> tuple[Response, int]:
    """Publish RFC 8414 authorization-server metadata.

    Returns:
        JSON metadata and 200.

    Raises:
        NotFoundError: When the admin surface is off.
    """
    console.require_enabled()
    return _json(mcp_oauth.authorization_server_metadata())


@web.post("/oauth/register")
def oauth_register() -> tuple[Response, int]:
    """Register an MCP client (RFC 7591).

    Returns:
        The client information (201) or an RFC 7591 error (400).

    Raises:
        NotFoundError: When the admin surface is off.
        AppError: ``RATE_LIMITED`` past the per-IP budget.
    """
    console.require_enabled()
    key = client_key()
    if not oauth_register_limiter.allow(key):
        raise AppError(
            code=RATE_LIMITED,
            message="Too many registrations. Try again later.",
            status_code=429,
            headers={
                "Retry-After": str(oauth_register_limiter.seconds_until_allowed(key))
            },
        )
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return _json(
            {
                "error": "invalid_client_metadata",
                "error_description": "Body must be a JSON object.",
            },
            400,
        )
    try:
        return _json(mcp_oauth.register_client(body), 201)
    except mcp_oauth.OAuthError as exc:
        return _json(exc.body(), exc.status_code)


def _consent_operator() -> console.ConsoleSession | None:
    """Return the signed-in console operator, if any.

    Returns:
        The session or ``None``.
    """
    return console.read_session(request.cookies.get(console.SESSION_COOKIE))


@web.get("/oauth/authorize")
def oauth_authorize() -> BaseResponse | tuple[str, int]:
    """Show the consent page for an MCP client.

    Returns:
        The consent page, a redirect to console sign-in, an error
        redirect to the client, or a local error page.

    Raises:
        NotFoundError: When the admin surface is off.
    """
    console.require_enabled()
    outcome = mcp_oauth.validate_authorize(request.args.to_dict())
    if outcome.error is not None:
        page = render_template(
            "error.html",
            title="Can't continue",
            message=outcome.error,
            code="invalid_request",
            request_id=None,
        )
        return page, 400
    if outcome.redirect is not None:
        return redirect(outcome.redirect)
    operator = _consent_operator()
    if operator is None:
        target = request.full_path.rstrip("?")
        return redirect(f"/admin/login?{urlencode({'next': target})}")
    assert outcome.request is not None
    page = render_template(
        "oauth_consent.html",
        authz=outcome.request,
        operator=operator,
        csrf=console.csrf_token(operator),
    )
    return page, 200


@web.post("/oauth/authorize")
def oauth_authorize_decide() -> BaseResponse | tuple[str, int]:
    """Record the operator's approve/deny decision.

    Returns:
        A redirect to the client with a code or an error.

    Raises:
        NotFoundError: When the admin surface is off.
        AppError: ``CSRF_FAILED`` for a forged form.
    """
    console.require_enabled()
    operator = _consent_operator()
    if operator is None:
        return redirect("/admin/login", code=303)
    console.check_csrf(operator, request.form.get("csrf"))
    try:
        authz = mcp_oauth.read_request(request.form.get("request", ""))
    except mcp_oauth.OAuthError as exc:
        page = render_template(
            "error.html",
            title="Can't continue",
            message=exc.description,
            code=exc.error,
            request_id=None,
        )
        return page, 400
    if request.form.get("decision") == "approve":
        return redirect(mcp_oauth.approve(authz, operator), code=303)
    return redirect(mcp_oauth.deny(authz), code=303)


@web.post("/oauth/token")
def oauth_token() -> tuple[Response, int]:
    """Issue MCP access tokens (``authorization_code`` / ``refresh_token``).

    Returns:
        The token response (200) or an RFC 6749 error.

    Raises:
        NotFoundError: When the admin surface is off.
    """
    console.require_enabled()
    try:
        return _json(mcp_oauth.token(request.form.to_dict()))
    except mcp_oauth.OAuthError as exc:
        response, status = _json(exc.body(), exc.status_code)
        if status == 401:
            response.headers["WWW-Authenticate"] = 'Bearer error="invalid_client"'
        return response, status
