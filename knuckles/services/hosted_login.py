"""Hosted login: Knuckles-served sign-in pages (Decision #029).

The consuming app redirects the browser to ``/login`` with an OAuth
2.1 authorization request (PKCE S256 mandatory). This module validates
the request, carries it through every sign-in method as a signed
*login context*, and on success mints a short-lived authorization code
that the app's backend redeems at ``POST /v1/auth/hosted/complete``.

Nothing here is stored server-side except what the existing ceremonies
already store: the login context and the code are HS256 state JWTs.
Single use of a code is enforced through ``refresh_tokens`` — the
session's refresh token is derived from the code's ``jti``, so a
replayed code finds its token already issued.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import uuid
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode, urlsplit

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from knuckles.core import pkce
from knuckles.core.config import get_settings
from knuckles.core.exceptions import (
    AUTHORIZATION_CODE_INVALID,
    LOGIN_REQUEST_INVALID,
    RATE_LIMITED,
    AppError,
)
from knuckles.core.rate_limit import magic_link_limiter
from knuckles.core.state_jwt import issue_state, verify_state
from knuckles.data.models import User
from knuckles.data.repositories import auth as repo
from knuckles.services import (
    apple_oauth,
    google_oauth,
    magic_link,
    passkey,
    tokens,
)

CONTEXT_PURPOSE = "hosted_login"
CONTEXT_TTL_SECONDS = 30 * 60
CODE_PURPOSE = "hosted_code"
CODE_TTL_SECONDS = 60
_LOGIN_CTX_CLAIM = "login_ctx"
_MAX_STATE_LENGTH = 1024


@dataclass(frozen=True)
class LoginRequest:
    """A validated authorization request, carried through sign-in.

    Attributes:
        client_id: ``app_clients.client_id`` of the requesting app.
        app_name: Display name shown on the page.
        redirect_uri: Where the code is delivered; already checked
            against the tenant's ``allowed_origins``.
        state: Opaque value echoed back to the app (may be empty).
        code_challenge: PKCE S256 challenge.
        context: The signed login-context token that encodes all of
            the above for the next browser round trip.
    """

    client_id: str
    app_name: str
    redirect_uri: str
    state: str
    code_challenge: str
    context: str


@dataclass(frozen=True)
class LoginMethods:
    """Which sign-in methods the page offers for a tenant.

    Attributes:
        email: Magic-link email.
        google: Sign in with Google.
        apple: Sign in with Apple.
        passkey: Passkeys (only when the tenant's rp_id fits the
            Knuckles host).
    """

    email: bool
    google: bool
    apple: bool
    passkey: bool

    @property
    def any(self) -> bool:
        """Whether at least one method is available.

        Returns:
            True when the page has something to offer.
        """
        return self.email or self.google or self.apple or self.passkey


def _invalid(message: str) -> AppError:
    """Build the error for a malformed or unauthorized login request.

    Args:
        message: Human-readable reason shown on the error page.

    Returns:
        An ``AppError`` with code ``LOGIN_REQUEST_INVALID`` (HTTP 400).
    """
    return AppError(code=LOGIN_REQUEST_INVALID, message=message, status_code=400)


def _origin(url: str) -> str | None:
    """Canonical ``scheme://host[:port]`` of a URL, default ports dropped.

    Args:
        url: Absolute URL.

    Returns:
        The origin, or ``None`` for a non-http(s) or host-less URL.
    """
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        return None
    port = parts.port
    default = {"http": 80, "https": 443}[parts.scheme]
    if port is None or port == default:
        return f"{parts.scheme}://{parts.hostname}"
    return f"{parts.scheme}://{parts.hostname}:{port}"


def _base_url() -> str:
    """Return the configured Knuckles base URL without a trailing slash.

    Returns:
        ``KNUCKLES_BASE_URL`` normalized.
    """
    return get_settings().knuckles_base_url.rstrip("/")


def _check_redirect(client_allowed: list[str], redirect_uri: str) -> None:
    """Require the redirect URI's origin to be registered for the tenant.

    Args:
        client_allowed: The tenant's ``allowed_origins``.
        redirect_uri: Candidate redirect URI.

    Raises:
        AppError: ``LOGIN_REQUEST_INVALID`` when the URI is malformed
            or its origin is not registered.
    """
    origin = _origin(redirect_uri)
    if origin is None:
        raise _invalid("redirect_uri must be an absolute http(s) URL.")
    if urlsplit(redirect_uri).fragment:
        raise _invalid("redirect_uri must not contain a fragment.")
    if origin not in {o.rstrip("/") for o in client_allowed}:
        raise _invalid(
            f"redirect_uri origin {origin} is not registered for this app. "
            "Add it with `knuckles apps set-origins`."
        )


def start(
    session: Session,
    *,
    client_id: str,
    redirect_uri: str,
    state: str,
    code_challenge: str,
    code_challenge_method: str,
    response_type: str,
) -> LoginRequest:
    """Validate an incoming authorization request.

    Args:
        session: Active SQLAlchemy session.
        client_id: ``client_id`` query parameter.
        redirect_uri: ``redirect_uri`` query parameter.
        state: ``state`` query parameter (may be empty).
        code_challenge: ``code_challenge`` query parameter.
        code_challenge_method: Must be ``S256``.
        response_type: Must be ``code`` (or empty, defaulting to it).

    Returns:
        The validated :class:`LoginRequest`, with its signed context.

    Raises:
        AppError: ``LOGIN_REQUEST_INVALID`` for any problem. The caller
            renders it as a page and never redirects, because the
            redirect URI may be the thing that failed.
    """
    if not client_id:
        raise _invalid("client_id is required.")
    client = repo.get_app_client(session, client_id)
    if client is None:
        raise _invalid("Unknown client_id.")
    _check_redirect(list(client.allowed_origins), redirect_uri)
    if response_type not in {"", "code"}:
        raise _invalid("response_type must be 'code'.")
    if code_challenge_method != "S256":
        raise _invalid("code_challenge_method must be 'S256' (PKCE is required).")
    if not pkce.is_valid_challenge(code_challenge):
        raise _invalid("code_challenge must be a base64url S256 challenge.")
    if len(state) > _MAX_STATE_LENGTH:
        raise _invalid("state is too long.")
    context = issue_state(
        purpose=CONTEXT_PURPOSE,
        payload={
            "cid": client.client_id,
            "ru": redirect_uri,
            "st": state,
            "cc": code_challenge,
        },
        ttl_seconds=CONTEXT_TTL_SECONDS,
    )
    return LoginRequest(
        client_id=client.client_id,
        app_name=client.app_name,
        redirect_uri=redirect_uri,
        state=state,
        code_challenge=code_challenge,
        context=context,
    )


def read_context(session: Session, context: str) -> LoginRequest:
    """Verify a login-context token and re-check its tenant.

    The tenant's origins are re-checked so removing an origin takes
    effect even for a sign-in already in progress.

    Args:
        session: Active SQLAlchemy session.
        context: Signed context from a form field or state claim.

    Returns:
        The :class:`LoginRequest` the context encodes.

    Raises:
        AppError: ``LOGIN_REQUEST_INVALID`` when the context is
            forged, expired, or its tenant/redirect is no longer valid.
    """
    try:
        claims = verify_state(context, purpose=CONTEXT_PURPOSE)
    except ValueError as exc:
        raise _invalid(
            "This sign-in link has expired. Go back to the app and start again."
        ) from exc
    client = repo.get_app_client(session, str(claims.get("cid", "")))
    if client is None:
        raise _invalid("Unknown client_id.")
    redirect_uri = str(claims.get("ru", ""))
    _check_redirect(list(client.allowed_origins), redirect_uri)
    return LoginRequest(
        client_id=client.client_id,
        app_name=client.app_name,
        redirect_uri=redirect_uri,
        state=str(claims.get("st", "")),
        code_challenge=str(claims.get("cc", "")),
        context=context,
    )


def _passkey_fits(rp_id: str | None) -> bool:
    """Whether a relying-party id can be used on a Knuckles-hosted page.

    Args:
        rp_id: The tenant's resolved WebAuthn rp_id.

    Returns:
        True when the rp_id is the Knuckles host or a parent domain.
    """
    host = urlsplit(_base_url()).hostname or ""
    if not rp_id or not host:
        return False
    return host == rp_id or host.endswith("." + rp_id)


def available_methods(session: Session, client_id: str) -> LoginMethods:
    """Work out which sign-in methods the page offers a tenant.

    Args:
        session: Active SQLAlchemy session.
        client_id: ``app_clients.client_id`` of the requesting app.

    Returns:
        A :class:`LoginMethods` flag set.
    """
    return LoginMethods(
        email=magic_link.email_available(session, client_id),
        google=google_oauth.is_configured(session, client_id),
        apple=apple_oauth.is_configured(session, client_id),
        passkey=_passkey_fits(passkey.relying_party_id(session, client_id)),
    )


def _require_method(enabled: bool, name: str) -> None:
    """Refuse a sign-in method the tenant has not configured.

    Args:
        enabled: Whether the method is available.
        name: Method name for the message.

    Raises:
        AppError: ``LOGIN_REQUEST_INVALID`` when it is not available.
    """
    if not enabled:
        raise _invalid(f"{name} sign-in is not set up for this app.")


def _code_redirect(request: LoginRequest, user: User) -> str:
    """Mint an authorization code for a signed-in user and build the redirect.

    Args:
        request: The validated login request.
        user: The authenticated user.

    Returns:
        ``redirect_uri`` with ``code``, ``state`` (when given) and
        ``iss`` (RFC 9207) appended.
    """
    code = issue_state(
        purpose=CODE_PURPOSE,
        payload={
            "sub": str(user.id),
            "cid": request.client_id,
            "ru": request.redirect_uri,
            "cc": request.code_challenge,
            "jti": secrets.token_urlsafe(16),
        },
        ttl_seconds=CODE_TTL_SECONDS,
    )
    params = {"code": code}
    if request.state:
        params["state"] = request.state
    params["iss"] = _base_url()
    separator = "&" if "?" in request.redirect_uri else "?"
    return f"{request.redirect_uri}{separator}{urlencode(params)}"


def email_callback_url(request: LoginRequest) -> str:
    """Return the Knuckles URL a hosted magic link points at.

    Args:
        request: The validated login request.

    Returns:
        ``/login/email/callback?ctx=…``; the magic-link service adds
        ``&token=…``.
    """
    return f"{_base_url()}/login/email/callback?{urlencode({'ctx': request.context})}"


def send_email_link(session: Session, *, request: LoginRequest, email: str) -> None:
    """Email a hosted-login magic link.

    Args:
        session: Active SQLAlchemy session.
        request: The validated login request.
        email: Address typed on the page.

    Raises:
        AppError: ``LOGIN_REQUEST_INVALID`` for a malformed address or
            when email sign-in is not set up; ``RATE_LIMITED`` (429)
            past the shared per-email budget.
    """
    _require_method(magic_link.email_available(session, request.client_id), "Email")
    address = email.strip().lower()
    if "@" not in address or len(address) > 320 or " " in address:
        raise _invalid("Enter a valid email address.")
    bucket = f"{request.client_id}:{address}"
    if not magic_link_limiter.allow(bucket):
        raise AppError(
            code=RATE_LIMITED,
            message="Too many sign-in emails for this address. Try again later.",
            status_code=429,
            headers={
                "Retry-After": str(magic_link_limiter.seconds_until_allowed(bucket))
            },
        )
    magic_link.start_magic_link(
        session,
        email=address,
        app_client_id=request.client_id,
        redirect_url=email_callback_url(request),
    )


def finish_email(session: Session, *, request: LoginRequest, token: str) -> str:
    """Redeem a hosted magic link and return the app redirect.

    Args:
        session: Active SQLAlchemy session.
        request: Login request from the link's context.
        token: Raw magic-link token.

    Returns:
        The redirect URL carrying the authorization code.

    Raises:
        AppError: Propagated from :func:`magic_link.authenticate_magic_link`.
    """
    user = magic_link.authenticate_magic_link(
        session, token=token, app_client_id=request.client_id
    )
    return _code_redirect(request, user)


def google_redirect(session: Session, *, request: LoginRequest) -> str:
    """Build the Google consent URL for a hosted sign-in.

    Args:
        session: Active SQLAlchemy session.
        request: The validated login request.

    Returns:
        The Google authorize URL; Google returns to
        ``/login/google/callback``.

    Raises:
        AppError: ``LOGIN_REQUEST_INVALID`` when Google is not set up.
    """
    _require_method(google_oauth.is_configured(session, request.client_id), "Google")
    issued = google_oauth.build_authorize_url(
        session,
        redirect_uri=f"{_base_url()}/login/google/callback",
        app_client_id=request.client_id,
        extra_state={_LOGIN_CTX_CLAIM: request.context},
    )
    return issued.authorize_url


def finish_google(session: Session, *, code: str, state: str) -> str:
    """Complete a hosted Google sign-in and return the app redirect.

    Args:
        session: Active SQLAlchemy session.
        code: Code Google returned.
        state: State Google echoed back.

    Returns:
        The redirect URL carrying the authorization code.

    Raises:
        AppError: ``GOOGLE_AUTH_FAILED`` or ``LOGIN_REQUEST_INVALID``.
    """
    claims = google_oauth.peek_state(state)
    request = read_context(session, str(claims.get(_LOGIN_CTX_CLAIM, "")))
    user = google_oauth.authenticate(
        session, code=code, state=state, app_client_id=request.client_id
    )
    return _code_redirect(request, user)


def apple_redirect(session: Session, *, request: LoginRequest) -> str:
    """Build the Apple consent URL for a hosted sign-in.

    Args:
        session: Active SQLAlchemy session.
        request: The validated login request.

    Returns:
        The Apple authorize URL; Apple POSTs back to
        ``/login/apple/callback``.

    Raises:
        AppError: ``LOGIN_REQUEST_INVALID`` when Apple is not set up.
    """
    _require_method(apple_oauth.is_configured(session, request.client_id), "Apple")
    issued = apple_oauth.build_authorize_url(
        session,
        redirect_uri=f"{_base_url()}/login/apple/callback",
        app_client_id=request.client_id,
        extra_state={_LOGIN_CTX_CLAIM: request.context},
    )
    return issued.authorize_url


def finish_apple(
    session: Session, *, code: str, state: str, user_json: str | None
) -> str:
    """Complete a hosted Apple sign-in and return the app redirect.

    Args:
        session: Active SQLAlchemy session.
        code: Code Apple POSTed back.
        state: State Apple echoed back.
        user_json: Apple's ``user`` form field (first sign-in only).

    Returns:
        The redirect URL carrying the authorization code.

    Raises:
        AppError: ``APPLE_AUTH_FAILED`` or ``LOGIN_REQUEST_INVALID``.
    """
    claims = apple_oauth.peek_state(state)
    request = read_context(session, str(claims.get(_LOGIN_CTX_CLAIM, "")))
    user_data: dict[str, Any] | None = None
    if user_json:
        try:
            parsed = json.loads(user_json)
        except ValueError:
            parsed = None
        user_data = parsed if isinstance(parsed, dict) else None
    user = apple_oauth.authenticate(
        session,
        code=code,
        state=state,
        app_client_id=request.client_id,
        user_data=user_data,
    )
    return _code_redirect(request, user)


def passkey_begin(session: Session, *, request: LoginRequest) -> dict[str, Any]:
    """Start a hosted passkey sign-in.

    Args:
        session: Active SQLAlchemy session.
        request: The validated login request.

    Returns:
        ``{"options": …, "state": …}`` for ``navigator.credentials.get``.

    Raises:
        AppError: ``LOGIN_REQUEST_INVALID`` when passkeys cannot be used
            on the Knuckles host for this tenant.
    """
    _require_method(
        _passkey_fits(passkey.relying_party_id(session, request.client_id)),
        "Passkey",
    )
    started = passkey.authenticate_begin(session, app_client_id=request.client_id)
    return {"options": started.options, "state": started.state}


def passkey_finish(
    session: Session,
    *,
    request: LoginRequest,
    state: str,
    credential: dict[str, Any],
) -> str:
    """Finish a hosted passkey sign-in and return the app redirect.

    Args:
        session: Active SQLAlchemy session.
        request: The validated login request.
        state: State from :func:`passkey_begin`.
        credential: Assertion JSON from the browser.

    Returns:
        The redirect URL carrying the authorization code.

    Raises:
        AppError: ``PASSKEY_AUTH_FAILED`` or ``LOGIN_REQUEST_INVALID``.
    """
    _require_method(
        _passkey_fits(passkey.relying_party_id(session, request.client_id)),
        "Passkey",
    )
    user = passkey.authenticate_user(
        session,
        credential=credential,
        state=state,
        app_client_id=request.client_id,
        expected_origin=_origin(_base_url()),
    )
    return _code_redirect(request, user)


def _bad_code() -> AppError:
    """Build the single error every failed code exchange returns.

    Returns:
        An ``AppError`` with code ``AUTHORIZATION_CODE_INVALID`` (400).
    """
    return AppError(
        code=AUTHORIZATION_CODE_INVALID,
        message="Authorization code is invalid, expired, or already used.",
        status_code=400,
    )


def _verify_code(
    code: str, *, code_verifier: str, redirect_uri: str, app_client_id: str
) -> dict[str, Any]:
    """Check an authorization code's signature, binding and PKCE proof.

    Args:
        code: The code from the redirect.
        code_verifier: PKCE verifier held by the app.
        redirect_uri: Must equal the URI the code was issued for.
        app_client_id: Must equal the client the code was issued to.

    Returns:
        The verified code claims.

    Raises:
        AppError: ``AUTHORIZATION_CODE_INVALID`` on any mismatch.
    """
    try:
        claims = verify_state(code, purpose=CODE_PURPOSE)
    except ValueError as exc:
        raise _bad_code() from exc
    if claims.get("cid") != app_client_id or claims.get("ru") != redirect_uri:
        raise _bad_code()
    if not pkce.verify(code_verifier, str(claims.get("cc", ""))):
        raise _bad_code()
    return claims


def _active_user(session: Session, claims: dict[str, Any]) -> User:
    """Load the still-active user a code was issued for.

    Args:
        session: Active SQLAlchemy session.
        claims: Verified code claims.

    Returns:
        The user.

    Raises:
        AppError: ``AUTHORIZATION_CODE_INVALID`` when the user is gone
            or deactivated.
    """
    try:
        user_id = uuid.UUID(str(claims.get("sub", "")))
    except ValueError as exc:
        raise _bad_code() from exc
    user = repo.get_user_by_id(session, user_id)
    if user is None or not user.is_active:
        raise _bad_code()
    return user


def _derived_refresh_token(jti: str) -> str:
    """Derive the session refresh token for a code from its ``jti``.

    Args:
        jti: The code's unique id.

    Returns:
        A 43-character URL-safe token only Knuckles can compute.
    """
    mac = hmac.new(
        get_settings().knuckles_state_secret.encode("utf-8"),
        b"hosted-code:" + jti.encode("utf-8"),
        hashlib.sha256,
    ).digest()
    return base64.urlsafe_b64encode(mac).rstrip(b"=").decode("ascii")


def exchange_code(
    session: Session,
    *,
    code: str,
    code_verifier: str,
    redirect_uri: str,
    app_client_id: str,
) -> tokens.TokenPair:
    """Redeem an authorization code for a Knuckles session (single use).

    Args:
        session: Active SQLAlchemy session.
        code: The code from the redirect.
        code_verifier: PKCE verifier held by the app.
        redirect_uri: The exact redirect URI used at ``/login``.
        app_client_id: The authenticated calling client.

    Returns:
        A fresh :class:`~knuckles.services.tokens.TokenPair`.

    Raises:
        AppError: ``AUTHORIZATION_CODE_INVALID`` for a bad, expired,
            mismatched or replayed code. A replay also revokes the
            session the code first minted.
    """
    claims = _verify_code(
        code,
        code_verifier=code_verifier,
        redirect_uri=redirect_uri,
        app_client_id=app_client_id,
    )
    user = _active_user(session, claims)
    refresh = _derived_refresh_token(str(claims.get("jti", "")))
    if tokens.refresh_token_exists(session, refresh):
        # Handled errors still commit (core/database.py), so the
        # revocation persists even though this request fails.
        tokens.revoke_issued_token(session, refresh)
        raise _bad_code()
    try:
        return tokens.issue_session(
            session,
            user_id=user.id,
            app_client_id=app_client_id,
            email=user.email,
            refresh_token_plaintext=refresh,
        )
    except IntegrityError as exc:
        # A concurrent exchange of the same code won the insert.
        session.rollback()
        raise _bad_code() from exc


def redeem_code_internally(
    session: Session,
    *,
    code: str,
    code_verifier: str,
    redirect_uri: str,
    app_client_id: str,
) -> User:
    """Verify a code for Knuckles' own use and return its user.

    The admin console (Decision #030) signs operators in through a
    tenant's hosted login but needs only the identity, not a tenant
    session, so no refresh token is minted.

    Args:
        session: Active SQLAlchemy session.
        code: The code from the redirect.
        code_verifier: PKCE verifier the console generated.
        redirect_uri: The console callback URI.
        app_client_id: The console tenant's client id.

    Returns:
        The signed-in, active user.

    Raises:
        AppError: ``AUTHORIZATION_CODE_INVALID`` on any problem.
    """
    claims = _verify_code(
        code,
        code_verifier=code_verifier,
        redirect_uri=redirect_uri,
        app_client_id=app_client_id,
    )
    return _active_user(session, claims)


def login_url(
    *, client_id: str, redirect_uri: str, state: str, code_challenge: str
) -> str:
    """Build a ``/login`` URL (used by the console to sign itself in).

    Args:
        client_id: Tenant whose hosted login to use.
        redirect_uri: Where the code should go.
        state: Opaque state echoed back.
        code_challenge: PKCE S256 challenge.

    Returns:
        Absolute ``/login`` URL.
    """
    query = urlencode(
        {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "response_type": "code",
        }
    )
    return f"{_base_url()}/login?{query}"
