"""Google OAuth 2.0 + OIDC sign-in for Knuckles.

Two service entrypoints:

* :func:`build_authorize_url` mints a state JWT that binds the consuming
  app's chosen ``redirect_uri`` and ``app_client_id`` to the ceremony,
  then returns Google's consent URL with that state embedded.
* :func:`complete` verifies the state, exchanges Google's authorization
  code for tokens, fetches the userinfo profile, upserts the
  ``users`` + ``user_oauth_providers`` rows, and mints a Knuckles
  :class:`~knuckles.services.tokens.TokenPair` for the calling app.

Network calls funnel through :func:`_post_token` and :func:`_get_profile`
so tests can monkeypatch a single seam per direction without touching
:mod:`requests` globals.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlencode

import requests
from sqlalchemy.orm import Session

from knuckles.core.config import get_settings
from knuckles.core.exceptions import GOOGLE_AUTH_FAILED, AppError
from knuckles.core.logging import get_logger
from knuckles.core.observability import log_and_raise
from knuckles.core.state_jwt import issue_state, verify_state
from knuckles.data.models import OAuthProvider, User
from knuckles.data.repositories import auth as repo
from knuckles.services import tokens
from knuckles.services._oauth_upsert import upsert_oauth_user
from knuckles.services._tenant_config import resolve_tenant_fields

_logger = get_logger("services.google_oauth")

_AUTHORIZE_URL = "https://accounts.google.com/o/oauth2/v2/auth"
_TOKEN_URL = "https://oauth2.googleapis.com/token"
_USERINFO_URL = "https://openidconnect.googleapis.com/v1/userinfo"
_SCOPES = "openid email profile"
_STATE_PURPOSE = "google_oauth"
_STATE_TTL_SECONDS = 10 * 60
_HTTP_TIMEOUT_SECONDS = 10


@dataclass(frozen=True)
class GoogleAuthorizeStart:
    """Return value from :func:`build_authorize_url`.

    Attributes:
        authorize_url: The fully-qualified Google consent URL the
            browser must navigate to.
        state: The signed state JWT the frontend must echo back on the
            redirect callback.
    """

    authorize_url: str
    state: str


@dataclass(frozen=True)
class _GoogleConfig:
    """Resolved Google OAuth client config for one consuming app.

    Reads each field from the ``app_clients`` row when set, falling
    back to the operator-level env var per Decision #017.
    """

    client_id: str
    client_secret: str


def _resolve_config(session: Session, app_client_id: str) -> _GoogleConfig:
    """Look up the tenant's Google OAuth client, falling back to env.

    The two fields are an atomic group: a tenant that sets one must
    set both, so a tenant client id never pairs with the operator's
    client secret (see :mod:`knuckles.services._tenant_config`).

    Args:
        session: Active SQLAlchemy session for the AppClient lookup.
        app_client_id: ``app_clients.client_id`` of the caller.

    Returns:
        A :class:`_GoogleConfig` populated from the per-tenant columns,
        with operator env vars filling in a fully-NULL group.

    Raises:
        AppError: With code ``TENANT_CONFIG_INCOMPLETE`` when the
            group is partially configured or the env fallback has
            been retired.
    """
    settings = get_settings()
    client = repo.get_app_client(session, app_client_id)
    resolved = resolve_tenant_fields(
        client,
        group="google_oauth",
        fields={
            "google_oauth_client_id": settings.google_oauth_client_id,
            "google_oauth_client_secret": settings.google_oauth_client_secret,
        },
    )
    return _GoogleConfig(
        client_id=resolved["google_oauth_client_id"],
        client_secret=resolved["google_oauth_client_secret"],
    )


def is_configured(session: Session, app_client_id: str) -> bool:
    """Report whether a tenant has usable Google sign-in credentials.

    Args:
        session: Active SQLAlchemy session.
        app_client_id: ``app_clients.client_id`` to check.

    Returns:
        True when the tenant's Google group resolves (its own columns
        or the operator fallback) to a non-empty client id.
    """
    try:
        config = _resolve_config(session, app_client_id)
    except AppError:
        return False
    return bool(config.client_id)


def build_authorize_url(
    session: Session,
    *,
    redirect_uri: str,
    app_client_id: str,
    extra_state: dict[str, Any] | None = None,
) -> GoogleAuthorizeStart:
    """Mint a state JWT and assemble the Google consent URL.

    Args:
        session: Active SQLAlchemy session used to load the tenant's
            Google OAuth config from ``app_clients``.
        redirect_uri: Where Google should send the browser after the
            consent screen. Must be pre-registered in the Google Cloud
            Console for the configured Knuckles client.
        app_client_id: The ``app_clients.client_id`` initiating the
            flow. Embedded in state so :func:`complete` can verify the
            same app is finishing the ceremony.

    extra_state: Optional extra claims to embed in the state JWT
            (hosted login carries its ceremony context here). Read
            them back with :func:`peek_state`.

    Returns:
        A :class:`GoogleAuthorizeStart` carrying the consent URL and
        the state JWT.
    """
    config = _resolve_config(session, app_client_id)
    state = issue_state(
        purpose=_STATE_PURPOSE,
        payload={
            **(extra_state or {}),
            "redirect_uri": redirect_uri,
            "app_client_id": app_client_id,
        },
        ttl_seconds=_STATE_TTL_SECONDS,
    )
    params = {
        "client_id": config.client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": _SCOPES,
        "state": state,
        "access_type": "offline",
        "prompt": "consent",
    }
    return GoogleAuthorizeStart(
        authorize_url=f"{_AUTHORIZE_URL}?{urlencode(params)}",
        state=state,
    )


def authenticate(
    session: Session,
    *,
    code: str,
    state: str,
    app_client_id: str,
) -> User:
    """Finish the Google OAuth flow and return the signed-in user.

    Verifies identity and upserts the user without minting a session;
    :func:`complete` (and hosted login, Decision #029) build on it.

    Args:
        session: Active SQLAlchemy session.
        code: Authorization code from Google's redirect query string.
        state: State JWT minted by :func:`build_authorize_url` and
            echoed back by Google.
        app_client_id: ``app_clients.client_id`` of the caller. Must
            match the ``app_client_id`` baked into ``state``.

    Returns:
        The authenticated, active :class:`User`.

    Raises:
        AppError: With code ``GOOGLE_AUTH_FAILED`` for a forged or
            expired state, an app-client mismatch, an unverified email,
            a missing email/sub claim, or any failure exchanging the
            code or fetching the profile.
    """
    claims = _verify_state(state, app_client_id=app_client_id)
    redirect_uri = claims["redirect_uri"]

    config = _resolve_config(session, app_client_id)
    google_tokens = _post_token(config, code, redirect_uri)
    access_token = google_tokens.get("access_token")
    if not isinstance(access_token, str) or not access_token:
        raise AppError(
            code=GOOGLE_AUTH_FAILED,
            message="Google did not return an access token.",
            status_code=400,
        )

    profile = _get_profile(access_token)
    if not profile.get("email_verified"):
        raise AppError(
            code=GOOGLE_AUTH_FAILED,
            message="Google reported this email as unverified.",
            status_code=400,
        )

    sub = profile.get("sub")
    email_raw = profile.get("email")
    if not isinstance(sub, str) or not sub:
        raise AppError(
            code=GOOGLE_AUTH_FAILED,
            message="Google did not return a stable user id.",
            status_code=400,
        )
    if not isinstance(email_raw, str) or not email_raw:
        raise AppError(
            code=GOOGLE_AUTH_FAILED,
            message="Google did not return an email address.",
            status_code=400,
        )

    expires_at: datetime | None = None
    expires_in = google_tokens.get("expires_in")
    if isinstance(expires_in, int):
        expires_at = datetime.now(tz=UTC) + timedelta(seconds=expires_in)

    user = upsert_oauth_user(
        session,
        provider=OAuthProvider.GOOGLE,
        provider_user_id=sub,
        email=email_raw.lower(),
        display_name=profile.get("name"),
        avatar_url=profile.get("picture"),
        access_token=access_token,
        refresh_token=google_tokens.get("refresh_token"),
        token_expires_at=expires_at,
        scopes=_SCOPES,
        raw_profile=profile,
        fail_code=GOOGLE_AUTH_FAILED,
    )

    return user


def complete(
    session: Session,
    *,
    code: str,
    state: str,
    app_client_id: str,
    scopes: list[str] | None = None,
) -> tokens.TokenPair:
    """Finish the Google OAuth flow and mint a Knuckles session.

    Args:
        session: Active SQLAlchemy session.
        code: Authorization code from Google's redirect query string.
        state: State JWT minted by :func:`build_authorize_url`.
        app_client_id: Calling ``app_clients.client_id``. Must match
            the ``app_client_id`` baked into ``state``.
        scopes: Optional Knuckles access-token scopes to embed.

    Returns:
        A :class:`~knuckles.services.tokens.TokenPair` for the user.

    Raises:
        AppError: With code ``GOOGLE_AUTH_FAILED``; see :func:`authenticate`.
    """
    user = authenticate(
        session,
        code=code,
        state=state,
        app_client_id=app_client_id,
    )
    return tokens.issue_session(
        session,
        user_id=user.id,
        app_client_id=app_client_id,
        scopes=scopes,
        email=user.email,
    )


def peek_state(state: str) -> dict[str, Any]:
    """Verify a Google state JWT and return its claims without a tenant check.

    Hosted login (Decision #029) needs the ``app_client_id`` and its
    ceremony context out of the state before it knows which tenant is
    finishing; :func:`authenticate` re-verifies with the tenant bound.

    Args:
        state: State token echoed back by Google.

    Returns:
        The decoded claims.

    Raises:
        AppError: With code ``GOOGLE_AUTH_FAILED`` when the state is forged, expired,
            or for another flow.
    """
    try:
        return verify_state(state, purpose=_STATE_PURPOSE)
    except ValueError as exc:
        raise AppError(
            code=GOOGLE_AUTH_FAILED,
            message="Google sign-in state is invalid or expired.",
            status_code=400,
        ) from exc


def _verify_state(state: str, *, app_client_id: str) -> dict[str, Any]:
    """Decode and validate a Google-OAuth state JWT.

    Args:
        state: State token echoed back by Google.
        app_client_id: ``app_clients.client_id`` of the caller. Must
            match the ``app_client_id`` baked into the state payload.

    Returns:
        The decoded state claims dictionary.

    Raises:
        AppError: With code ``GOOGLE_AUTH_FAILED`` if the state is
            forged, expired, has the wrong purpose, or was minted for
            a different app-client.
    """
    try:
        claims = verify_state(state, purpose=_STATE_PURPOSE)
    except ValueError as exc:
        raise AppError(
            code=GOOGLE_AUTH_FAILED,
            message="Google OAuth state is invalid or expired.",
            status_code=400,
        ) from exc
    if claims.get("app_client_id") != app_client_id:
        raise AppError(
            code=GOOGLE_AUTH_FAILED,
            message="Google OAuth state was issued for a different app.",
            status_code=400,
        )
    if not isinstance(claims.get("redirect_uri"), str):
        raise AppError(
            code=GOOGLE_AUTH_FAILED,
            message="Google OAuth state is missing a redirect URI.",
            status_code=400,
        )
    return claims


def _post_token(config: _GoogleConfig, code: str, redirect_uri: str) -> dict[str, Any]:
    """Exchange an authorization code for Google access + refresh tokens.

    Args:
        config: Resolved Google OAuth credentials — supplies
            ``client_id`` and ``client_secret`` for the POST.
        code: Authorization code from Google's redirect.
        redirect_uri: Same value passed to :func:`build_authorize_url`.

    Returns:
        Token JSON body returned by Google.

    Raises:
        AppError: With code ``GOOGLE_AUTH_FAILED`` on any non-200
            response or network failure.
    """
    try:
        response = requests.post(
            _TOKEN_URL,
            data={
                "code": code,
                "client_id": config.client_id,
                "client_secret": config.client_secret,
                "redirect_uri": redirect_uri,
                "grant_type": "authorization_code",
            },
            timeout=_HTTP_TIMEOUT_SECONDS,
        )
    except requests.RequestException as exc:  # pragma: no cover — network path
        log_and_raise(
            AppError(
                code=GOOGLE_AUTH_FAILED,
                message=f"Could not reach Google to exchange the code: {exc}",
                status_code=502,
            ),
            logger=_logger,
            detail="network_failure",
            redirect_uri=redirect_uri,
        )
    if response.status_code != 200:
        # Google's token endpoint surfaces a useful machine-readable
        # ``error`` plus a free-form ``error_description``. Pass them
        # through to the caller so a stale/already-redeemed code says
        # so instead of just "Google rejected".
        google_error, google_desc = _parse_oauth_error(response)
        log_and_raise(
            AppError(
                code=GOOGLE_AUTH_FAILED,
                message=(
                    f"Google rejected the authorization code: "
                    f"{google_error or 'unknown'}"
                    + (f" — {google_desc}" if google_desc else "")
                ),
                status_code=400,
            ),
            logger=_logger,
            detail=google_error or "unknown",
            google_status=response.status_code,
            google_description=google_desc,
            redirect_uri=redirect_uri,
        )
    return dict(response.json())


def _parse_oauth_error(response: requests.Response) -> tuple[str | None, str | None]:
    """Pull ``error`` and ``error_description`` from a Google error body.

    Google's OAuth 2.0 endpoints return JSON of the form
    ``{"error": "invalid_grant", "error_description": "Code was already
    redeemed."}`` on failure. We parse defensively because an upstream
    proxy or LB can intercept and return non-JSON.

    Args:
        response: The :class:`requests.Response` from Google.

    Returns:
        Tuple of ``(error, error_description)``. Either may be
        ``None`` if the body was not parseable JSON or did not carry
        the expected fields.
    """
    try:
        body = response.json()
    except ValueError:
        return None, None
    if not isinstance(body, dict):
        return None, None
    err = body.get("error")
    desc = body.get("error_description")
    return (
        err if isinstance(err, str) else None,
        desc if isinstance(desc, str) else None,
    )


def _get_profile(access_token: str) -> dict[str, Any]:
    """Fetch the Google userinfo payload for an access token.

    Args:
        access_token: Google OAuth access token.

    Returns:
        Userinfo JSON body returned by Google.

    Raises:
        AppError: With code ``GOOGLE_AUTH_FAILED`` on any non-200
            response or network failure.
    """
    try:
        response = requests.get(
            _USERINFO_URL,
            headers={"Authorization": f"Bearer {access_token}"},
            timeout=_HTTP_TIMEOUT_SECONDS,
        )
    except requests.RequestException as exc:  # pragma: no cover — network path
        log_and_raise(
            AppError(
                code=GOOGLE_AUTH_FAILED,
                message=f"Could not reach Google to load the profile: {exc}",
                status_code=502,
            ),
            logger=_logger,
            detail="network_failure",
        )
    if response.status_code != 200:
        google_error, google_desc = _parse_oauth_error(response)
        log_and_raise(
            AppError(
                code=GOOGLE_AUTH_FAILED,
                message=(
                    f"Could not load Google profile: "
                    f"HTTP {response.status_code}"
                    + (f" ({google_error})" if google_error else "")
                    + (f" — {google_desc}" if google_desc else "")
                ),
                status_code=400,
            ),
            logger=_logger,
            detail=google_error or f"http_{response.status_code}",
            google_status=response.status_code,
        )
    return dict(response.json())
