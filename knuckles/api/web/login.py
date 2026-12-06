"""Hosted login pages (Decision #029).

``GET /login`` renders the sign-in page for an OAuth-style
authorization request; each method's routes finish by redirecting the
browser to the app with an authorization code. The app redeems it at
``POST /v1/auth/hosted/complete`` (see :mod:`knuckles.api.v1.hosted`).
"""

from __future__ import annotations

from typing import Any

from flask import jsonify, redirect, render_template, request
from flask.wrappers import Response
from werkzeug.wrappers import Response as BaseResponse

from knuckles.api.web import web
from knuckles.core import database
from knuckles.core.exceptions import ValidationError
from knuckles.services import hosted_login


def _render_page(login: hosted_login.LoginRequest, *, error: str | None = None) -> str:
    """Render the sign-in page for a validated request.

    Args:
        login: The validated login request.
        error: Optional message shown above the methods.

    Returns:
        Rendered HTML.
    """
    methods = hosted_login.available_methods(database.get_db(), login.client_id)
    return render_template(
        "login.html",
        login=login,
        methods=methods,
        error=error,
    )


@web.get("/login")
def login_page() -> str:
    """Show the sign-in page.

    Accepts either a fresh authorization request (``client_id``,
    ``redirect_uri``, ``state``, ``code_challenge``,
    ``code_challenge_method``) or ``ctx``, a context from an earlier
    step, to return to the page.

    Returns:
        Rendered HTML.

    Raises:
        AppError: ``LOGIN_REQUEST_INVALID`` for a bad request.
    """
    session = database.get_db()
    args = request.args
    if args.get("ctx"):
        login = hosted_login.read_context(session, args["ctx"])
    else:
        login = hosted_login.start(
            session,
            client_id=args.get("client_id", ""),
            redirect_uri=args.get("redirect_uri", ""),
            state=args.get("state", ""),
            code_challenge=args.get("code_challenge", ""),
            code_challenge_method=args.get("code_challenge_method", ""),
            response_type=args.get("response_type", ""),
        )
    return _render_page(login)


@web.post("/login/email")
def login_email() -> str:
    """Send a hosted magic link and show "check your email".

    Returns:
        Rendered HTML.

    Raises:
        AppError: ``LOGIN_REQUEST_INVALID`` or ``RATE_LIMITED``.
    """
    session = database.get_db()
    login = hosted_login.read_context(session, request.form.get("ctx", ""))
    email = request.form.get("email", "")
    hosted_login.send_email_link(session, request=login, email=email)
    return render_template("login_email_sent.html", login=login, email=email.strip())


@web.get("/login/email/callback")
def login_email_confirm() -> str:
    """Show a "Continue" button for a clicked magic link.

    Mail scanners prefetch links with ``GET``; requiring a ``POST``
    keeps them from redeeming the one-time token.

    Returns:
        Rendered HTML.

    Raises:
        AppError: ``LOGIN_REQUEST_INVALID`` for an expired context.
    """
    login = hosted_login.read_context(database.get_db(), request.args.get("ctx", ""))
    return render_template(
        "login_email_confirm.html", login=login, token=request.args.get("token", "")
    )


@web.post("/login/email/callback")
def login_email_finish() -> BaseResponse:
    """Redeem a hosted magic link and redirect to the app.

    Returns:
        A redirect carrying the authorization code.

    Raises:
        AppError: Magic-link or login-request errors.
    """
    session = database.get_db()
    login = hosted_login.read_context(session, request.form.get("ctx", ""))
    url = hosted_login.finish_email(
        session, request=login, token=request.form.get("token", "")
    )
    return redirect(url, code=303)


@web.get("/login/google")
def login_google() -> BaseResponse:
    """Redirect to Google's consent screen.

    Returns:
        A redirect to Google.

    Raises:
        AppError: ``LOGIN_REQUEST_INVALID`` when Google is not set up.
    """
    session = database.get_db()
    login = hosted_login.read_context(session, request.args.get("ctx", ""))
    return redirect(hosted_login.google_redirect(session, request=login))


@web.get("/login/google/callback")
def login_google_callback() -> BaseResponse:
    """Finish a hosted Google sign-in.

    Returns:
        A redirect to the app carrying the authorization code.

    Raises:
        ValidationError: When Google returned an error or no code.
        AppError: ``GOOGLE_AUTH_FAILED`` or ``LOGIN_REQUEST_INVALID``.
    """
    if request.args.get("error") or not request.args.get("code"):
        raise ValidationError("Google sign-in was cancelled. Go back and try again.")
    url = hosted_login.finish_google(
        database.get_db(),
        code=request.args["code"],
        state=request.args.get("state", ""),
    )
    return redirect(url)


@web.get("/login/apple")
def login_apple() -> BaseResponse:
    """Redirect to Apple's consent screen.

    Returns:
        A redirect to Apple.

    Raises:
        AppError: ``LOGIN_REQUEST_INVALID`` when Apple is not set up.
    """
    session = database.get_db()
    login = hosted_login.read_context(session, request.args.get("ctx", ""))
    return redirect(hosted_login.apple_redirect(session, request=login))


@web.post("/login/apple/callback")
def login_apple_callback() -> BaseResponse:
    """Finish a hosted Apple sign-in (Apple uses ``form_post``).

    Returns:
        A redirect to the app carrying the authorization code.

    Raises:
        ValidationError: When Apple returned an error or no code.
        AppError: ``APPLE_AUTH_FAILED`` or ``LOGIN_REQUEST_INVALID``.
    """
    if request.form.get("error") or not request.form.get("code"):
        raise ValidationError("Apple sign-in was cancelled. Go back and try again.")
    url = hosted_login.finish_apple(
        database.get_db(),
        code=request.form["code"],
        state=request.form.get("state", ""),
        user_json=request.form.get("user"),
    )
    return redirect(url, code=303)


def _json_body() -> dict[str, Any]:
    """Return the JSON object body of a ``fetch`` request.

    Returns:
        The parsed body.

    Raises:
        ValidationError: When the body is not a JSON object.
    """
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        raise ValidationError("Request body must be a JSON object.")
    return body


@web.post("/login/passkey/begin")
def login_passkey_begin() -> Response:
    """Return WebAuthn options for a hosted passkey sign-in.

    Returns:
        JSON ``{"data": {"options": …, "state": …}}``.

    Raises:
        AppError: ``LOGIN_REQUEST_INVALID`` when passkeys are unavailable.
    """
    session = database.get_db()
    login = hosted_login.read_context(session, str(_json_body().get("ctx", "")))
    return jsonify({"data": hosted_login.passkey_begin(session, request=login)})


@web.post("/login/passkey/complete")
def login_passkey_complete() -> Response:
    """Verify a hosted passkey assertion.

    Returns:
        JSON ``{"data": {"redirect": url}}``; the page navigates there.

    Raises:
        ValidationError: When ``credential`` is missing.
        AppError: ``PASSKEY_AUTH_FAILED`` or ``LOGIN_REQUEST_INVALID``.
    """
    body = _json_body()
    credential = body.get("credential")
    if not isinstance(credential, dict):
        raise ValidationError("'credential' is required.")
    session = database.get_db()
    login = hosted_login.read_context(session, str(body.get("ctx", "")))
    url = hosted_login.passkey_finish(
        session,
        request=login,
        state=str(body.get("state", "")),
        credential=credential,
    )
    return jsonify({"data": {"redirect": url}})
