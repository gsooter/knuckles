"""Hosted-login code exchange, ``POST /v1/auth/hosted/complete`` (Decision #029).

After a user signs in on Knuckles' hosted pages, the browser lands on
the app's ``redirect_uri`` with ``code`` and ``state``. The app's
backend posts the code here with its PKCE verifier and gets the same
token pair every other ceremony returns.
"""

from __future__ import annotations

from typing import Any

from flask import jsonify, request
from flask.wrappers import Response

from knuckles.api.v1 import api_v1
from knuckles.core import database
from knuckles.core.app_client_auth import get_current_app_client, require_app_client
from knuckles.core.exceptions import ValidationError
from knuckles.services import hosted_login


def _require(body: dict[str, Any], field: str) -> str:
    """Pull a required non-empty string field from the body.

    Args:
        body: Parsed JSON body.
        field: Field name.

    Returns:
        The value.

    Raises:
        ValidationError: When missing or not a non-empty string.
    """
    value = body.get(field)
    if not isinstance(value, str) or not value:
        raise ValidationError(f"'{field}' is required.")
    return value


@api_v1.post("/auth/hosted/complete")
@require_app_client
def hosted_complete_route() -> tuple[Response, int]:
    """Exchange a hosted-login authorization code for a token pair.

    Returns:
        Tuple of JSON body (same shape as ``/v1/token/refresh``) and 200.

    Raises:
        ValidationError: When ``code``, ``code_verifier`` or
            ``redirect_uri`` is missing.
        AppError: ``AUTHORIZATION_CODE_INVALID`` for a bad, expired,
            mismatched or replayed code.
    """
    body = request.get_json(silent=True) or {}
    if not isinstance(body, dict):
        raise ValidationError("Request body must be a JSON object.")
    pair = hosted_login.exchange_code(
        database.get_db(),
        code=_require(body, "code"),
        code_verifier=_require(body, "code_verifier"),
        redirect_uri=_require(body, "redirect_uri"),
        app_client_id=get_current_app_client().client_id,
    )
    data = {
        "access_token": pair.access_token,
        "access_token_expires_at": pair.access_token_expires_at.isoformat(),
        "refresh_token": pair.refresh_token,
        "refresh_token_expires_at": pair.refresh_token_expires_at.isoformat(),
        "token_type": "Bearer",
    }
    return jsonify({"data": data}), 200
