"""Hosted MCP endpoint, ``/v1/mcp`` (Decision #028).

Streamable HTTP transport, stateless and JSON-only: every JSON-RPC
message is a ``POST``; requests get a JSON response, notifications get
``202 Accepted`` with no body. ``GET`` (server-sent event stream) and
``DELETE`` (session teardown) answer 405 because this server keeps no
sessions and sends no unsolicited messages.

Part of the admin surface: it 404s unless ``KNUCKLES_ADMIN_TOKEN`` is
set. Callers authenticate with ``X-Admin-Token`` or, since Decision
#031, an OAuth bearer token from Knuckles' own authorization server;
an unauthenticated call gets a 401 whose ``WWW-Authenticate`` header
points at the protected-resource metadata. Protocol handling and tools
live in :mod:`knuckles.services.mcp`.
"""

from __future__ import annotations

from collections.abc import Callable
from functools import wraps
from typing import ParamSpec, TypeVar, cast

from flask import jsonify, request
from flask.wrappers import Response

from knuckles.api.v1 import api_v1
from knuckles.core import database
from knuckles.core.admin_auth import admin_surface_enabled, admin_token_matches
from knuckles.core.app_client_auth import _origin_of
from knuckles.core.config import get_settings
from knuckles.core.exceptions import (
    METHOD_NOT_ALLOWED,
    NOT_FOUND,
    AppError,
    ForbiddenError,
    NotFoundError,
)
from knuckles.services import mcp as mcp_service
from knuckles.services import mcp_oauth

_P = ParamSpec("_P")
_T = TypeVar("_T")


def _unauthorized(message: str, *, invalid_token: bool) -> AppError:
    """Build a 401 that tells MCP clients where to get a token.

    Args:
        message: Human-readable message.
        invalid_token: Whether a bearer token was presented and rejected.

    Returns:
        An ``AppError`` with a ``WWW-Authenticate`` challenge.
    """
    challenge = f'Bearer resource_metadata="{mcp_oauth.resource_metadata_url()}"'
    if invalid_token:
        challenge += ', error="invalid_token"'
    return AppError(
        code="UNAUTHORIZED",
        message=message,
        status_code=401,
        headers={"WWW-Authenticate": challenge},
    )


def require_mcp_auth(view: Callable[_P, _T]) -> Callable[_P, _T]:  # noqa: UP047
    """Accept ``X-Admin-Token`` or an MCP OAuth bearer token.

    Args:
        view: The view to wrap.

    Returns:
        The wrapped view.
    """

    @wraps(view)
    def wrapper(*args: _P.args, **kwargs: _P.kwargs) -> _T:
        """Authenticate the caller, then delegate.

        Raises:
            NotFoundError: When the admin surface is disabled.
            AppError: 401 with a ``WWW-Authenticate`` challenge.
        """
        if not admin_surface_enabled():
            raise NotFoundError(code=NOT_FOUND, message="Not found.")
        admin_header = request.headers.get("X-Admin-Token", "")
        if admin_header:
            if not admin_token_matches(admin_header):
                raise _unauthorized("Invalid admin token.", invalid_token=False)
            return view(*args, **kwargs)
        scheme, _, bearer = request.headers.get("Authorization", "").partition(" ")
        if scheme.lower() == "bearer" and bearer.strip():
            if mcp_oauth.verify_access_token(bearer.strip()) is None:
                raise _unauthorized(
                    "The access token is invalid, expired or revoked.",
                    invalid_token=True,
                )
            return view(*args, **kwargs)
        raise _unauthorized("Authentication required.", invalid_token=False)

    return cast("Callable[_P, _T]", wrapper)


def _reject_foreign_origin() -> None:
    """Refuse browser requests from origins other than this server's.

    The Streamable HTTP spec requires servers to validate ``Origin`` to
    block DNS-rebinding attacks. Agents send no ``Origin`` header; a
    browser always does.

    Raises:
        ForbiddenError: If an ``Origin`` header is present and is not
            the origin of ``KNUCKLES_BASE_URL``.
    """
    origin = request.headers.get("Origin")
    if origin is None:
        return
    if _origin_of(origin) != _origin_of(get_settings().knuckles_base_url):
        raise ForbiddenError("Cross-origin requests to /v1/mcp are not allowed.")


@api_v1.post("/mcp")
@require_mcp_auth
def mcp_post_route() -> tuple[Response, int] | tuple[str, int]:
    """Handle one JSON-RPC message.

    Returns:
        The JSON-RPC response with HTTP 200 (400 when the message could
        not be parsed or identified), or an empty 202 for notifications.

    Raises:
        ForbiddenError: For a cross-origin browser request.
    """
    _reject_foreign_origin()
    body = request.get_json(silent=True)
    if body is None:
        error = mcp_service.error_response(
            None, mcp_service.PARSE_ERROR, "Body must be a JSON-RPC message."
        )
        return jsonify(error), 400

    response = mcp_service.handle_message(database.get_db(), body)
    if response is None:
        return "", 202
    status = 400 if "error" in response and response["id"] is None else 200
    return jsonify(response), status


@api_v1.route("/mcp", methods=["GET", "DELETE"])
@require_mcp_auth
def mcp_unsupported_route() -> Response:
    """Refuse the SSE stream and session teardown this server does not offer.

    Returns:
        Never returns normally.

    Raises:
        AppError: Always, ``METHOD_NOT_ALLOWED`` (405) with ``Allow: POST``.
    """
    raise AppError(
        code=METHOD_NOT_ALLOWED,
        message="This MCP endpoint is stateless and JSON-only; use POST.",
        status_code=405,
        headers={"Allow": "POST"},
    )
