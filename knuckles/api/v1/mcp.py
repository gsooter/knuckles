"""Hosted MCP endpoint, ``/v1/mcp`` (Decision #028).

Streamable HTTP transport, stateless and JSON-only: every JSON-RPC
message is a ``POST``; requests get a JSON response, notifications get
``202 Accepted`` with no body. ``GET`` (server-sent event stream) and
``DELETE`` (session teardown) answer 405 because this server keeps no
sessions and sends no unsolicited messages.

Part of the admin surface: gated by
:func:`knuckles.core.admin_auth.require_admin`, so it 404s unless
``KNUCKLES_ADMIN_TOKEN`` is set. Protocol handling and tools live in
:mod:`knuckles.services.mcp`.
"""

from __future__ import annotations

from flask import jsonify, request
from flask.wrappers import Response

from knuckles.api.v1 import api_v1
from knuckles.core import database
from knuckles.core.admin_auth import require_admin
from knuckles.core.app_client_auth import _origin_of
from knuckles.core.config import get_settings
from knuckles.core.exceptions import METHOD_NOT_ALLOWED, AppError, ForbiddenError
from knuckles.services import mcp as mcp_service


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
@require_admin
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
@require_admin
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
