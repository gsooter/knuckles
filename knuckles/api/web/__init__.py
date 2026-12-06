"""Browser-facing blueprint: hosted login, admin console, OAuth for MCP.

These routes render server-side HTML (Decisions #029-#031). Like the
JSON API they only validate input and call services. Every response
gets strict security headers; ``AppError`` raised here renders as an
HTML page (or JSON for the few ``fetch`` endpoints) instead of the
API error envelope.
"""

from __future__ import annotations

from typing import Any

from flask import Blueprint, jsonify, render_template, request
from flask.wrappers import Response

from knuckles.core.exceptions import AppError
from knuckles.core.observability import get_request_id

web = Blueprint("web", __name__)

_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data:; connect-src 'self'; base-uri 'none'; "
    "frame-ancestors 'none'"
)


@web.after_request
def _security_headers(response: Response) -> Response:
    """Attach browser security headers to every web response.

    Args:
        response: The outgoing response.

    Returns:
        The response with CSP, framing, referrer and cache headers.
    """
    response.headers["Content-Security-Policy"] = _CSP
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    # Codes and sign-in context travel in URLs; never leak them.
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    return response


def wants_json() -> bool:
    """Whether the current request is a ``fetch`` call expecting JSON.

    Returns:
        True for JSON-bodied requests and the OAuth JSON endpoints.
    """
    return request.is_json or request.path.startswith(
        ("/oauth/token", "/oauth/register", "/.well-known/")
    )


@web.errorhandler(AppError)
def _render_app_error(error: AppError) -> tuple[Any, int, dict[str, str]]:
    """Render an ``AppError`` as an HTML page (or JSON for fetch calls).

    Args:
        error: The raised error.

    Returns:
        Response body, status and the error's extra headers.
    """
    if wants_json():
        body = {
            "error": {"code": error.code, "message": error.message},
            "meta": {"request_id": get_request_id()},
        }
        return jsonify(body), error.status_code, error.headers
    page = render_template(
        "error.html",
        title="Something went wrong" if error.status_code >= 500 else "Can't continue",
        message=error.message,
        code=error.code,
        request_id=get_request_id(),
    )
    return page, error.status_code, error.headers


from knuckles.api.web import console as _console  # noqa: E402, F401
from knuckles.api.web import login as _login  # noqa: E402, F401
from knuckles.api.web import oauth as _oauth  # noqa: E402, F401
