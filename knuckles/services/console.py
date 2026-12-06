"""Admin console sessions and form handling (Decision #030).

The console is part of the admin surface: nothing here works unless
``KNUCKLES_ADMIN_TOKEN`` is set. Operators sign in either by pasting
the admin token or, when configured, through a tenant's hosted login
restricted to ``KNUCKLES_ADMIN_EMAILS``. Either way the session is a
signed cookie carrying the admin-token fingerprint, so rotating the
token signs everyone out.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from knuckles.core import pkce
from knuckles.core.admin_auth import (
    admin_surface_enabled,
    admin_token_fingerprint,
    admin_token_matches,
)
from knuckles.core.config import get_settings
from knuckles.core.exceptions import (
    CSRF_FAILED,
    NOT_FOUND,
    RATE_LIMITED,
    AppError,
    NotFoundError,
    UnauthorizedError,
    ValidationError,
)
from knuckles.core.logging import get_logger
from knuckles.core.rate_limit import console_login_limiter
from knuckles.core.state_jwt import issue_state, verify_state
from knuckles.data.models import AppClient
from knuckles.services import app_clients, hosted_login

SESSION_COOKIE = "knuckles_console"
PENDING_COOKIE = "knuckles_console_pending"
SESSION_TTL_SECONDS = 12 * 3600
PENDING_TTL_SECONDS = 15 * 60
_SESSION_PURPOSE = "console_session"
_PENDING_PURPOSE = "console_pending"
METHOD_TOKEN = "token"
METHOD_EMAIL = "email"
ADMIN_TOKEN_SUBJECT = "admin-token"

_audit = get_logger("audit")

# Form field names accepted for each provider group. Secret fields
# left blank keep their stored value (the console never shows them).
_PROVIDER_FIELDS: dict[str, tuple[str, ...]] = {
    "email": ("resend_api_key", "resend_from_email"),
    "google": ("google_oauth_client_id", "google_oauth_client_secret"),
    "apple": (
        "apple_oauth_client_id",
        "apple_oauth_team_id",
        "apple_oauth_key_id",
        "apple_oauth_private_key",
    ),
}


@dataclass(frozen=True)
class ConsoleSession:
    """A signed-in console operator.

    Attributes:
        subject: ``admin-token`` or the operator's email.
        method: ``token`` or ``email``.
        session_id: Random id of this session, used to derive CSRF.
    """

    subject: str
    method: str
    session_id: str


def require_enabled() -> None:
    """404 the console when the admin surface is off.

    Raises:
        NotFoundError: When ``KNUCKLES_ADMIN_TOKEN`` is empty.
    """
    if not admin_surface_enabled():
        raise NotFoundError(code=NOT_FOUND, message="Not found.")


def admin_emails() -> frozenset[str]:
    """Return the configured admin email allowlist, lower-cased.

    Returns:
        The set of addresses from ``KNUCKLES_ADMIN_EMAILS``.
    """
    raw = get_settings().knuckles_admin_emails
    return frozenset(e.strip().lower() for e in raw.split(",") if e.strip())


def email_login_available() -> bool:
    """Whether "Sign in with Knuckles" is configured.

    Returns:
        True when a console tenant and at least one admin email are set.
    """
    return bool(get_settings().knuckles_console_client_id and admin_emails())


def principal_still_valid(*, method: str, subject: str, fingerprint: str) -> bool:
    """Re-check a console or MCP principal against current settings.

    Args:
        method: ``token`` or ``email``.
        subject: ``admin-token`` or an email.
        fingerprint: Admin-token fingerprint recorded at sign-in.

    Returns:
        True while the admin token is unchanged and, for email
        principals, the email is still on the allowlist.
    """
    current = admin_token_fingerprint()
    if not current or not hmac.compare_digest(current, fingerprint):
        return False
    if method == METHOD_TOKEN:
        return subject == ADMIN_TOKEN_SUBJECT
    if method == METHOD_EMAIL:
        return email_login_available() and subject in admin_emails()
    return False


def _issue_session(*, subject: str, method: str) -> str:
    """Sign a console session cookie value.

    Args:
        subject: Operator identity.
        method: How they signed in.

    Returns:
        The cookie value.
    """
    _audit.info("console_sign_in method=%s subject=%s", method, subject)
    return issue_state(
        purpose=_SESSION_PURPOSE,
        payload={
            "sub": subject,
            "m": method,
            "fp": admin_token_fingerprint(),
            "sid": secrets.token_urlsafe(16),
        },
        ttl_seconds=SESSION_TTL_SECONDS,
    )


def read_session(cookie: str | None) -> ConsoleSession | None:
    """Decode a console session cookie, if it is still valid.

    Args:
        cookie: The cookie value, or ``None``.

    Returns:
        The session, or ``None`` when absent, expired, forged, or
        invalidated by an admin-token rotation or allowlist change.
    """
    if not cookie:
        return None
    try:
        claims = verify_state(cookie, purpose=_SESSION_PURPOSE)
    except ValueError:
        return None
    subject = str(claims.get("sub", ""))
    method = str(claims.get("m", ""))
    if not principal_still_valid(
        method=method, subject=subject, fingerprint=str(claims.get("fp", ""))
    ):
        return None
    return ConsoleSession(
        subject=subject, method=method, session_id=str(claims.get("sid", ""))
    )


def login_with_token(*, provided: str, client_key: str) -> str:
    """Sign in with the admin token.

    Args:
        provided: Token typed into the form.
        client_key: Rate-limit key (the client IP).

    Returns:
        A session cookie value.

    Raises:
        AppError: ``RATE_LIMITED`` (429) after too many attempts.
        UnauthorizedError: When the token is wrong.
    """
    if not console_login_limiter.allow(client_key):
        raise AppError(
            code=RATE_LIMITED,
            message="Too many sign-in attempts. Try again later.",
            status_code=429,
            headers={
                "Retry-After": str(
                    console_login_limiter.seconds_until_allowed(client_key)
                )
            },
        )
    if not admin_token_matches(provided):
        _audit.warning("console_sign_in_failed method=token")
        raise UnauthorizedError(message="That admin token is not valid.")
    return _issue_session(subject=ADMIN_TOKEN_SUBJECT, method=METHOD_TOKEN)


def safe_next(next_url: str | None) -> str:
    """Restrict a post-login destination to a same-site path.

    Args:
        next_url: Requested destination.

    Returns:
        ``next_url`` when it is a local absolute path, else ``/admin``.
    """
    if not next_url or not next_url.startswith("/") or next_url.startswith("//"):
        return "/admin"
    if "\\" in next_url or urlsplit(next_url).netloc:
        return "/admin"
    return next_url


def _callback_uri() -> str:
    """Return the console's hosted-login callback URI.

    Returns:
        ``{KNUCKLES_BASE_URL}/admin/callback``.
    """
    return f"{get_settings().knuckles_base_url.rstrip('/')}/admin/callback"


def start_email_login(*, next_url: str | None) -> tuple[str, str]:
    """Begin "Sign in with Knuckles" through the console tenant.

    Args:
        next_url: Where to land after sign-in.

    Returns:
        ``(login_url, pending_cookie)`` — redirect the browser to the
        first and set the second as a short-lived cookie.

    Raises:
        NotFoundError: When email sign-in is not configured.
    """
    if not email_login_available():
        raise NotFoundError(code=NOT_FOUND, message="Not found.")
    verifier = pkce.new_verifier()
    state = secrets.token_urlsafe(16)
    pending = issue_state(
        purpose=_PENDING_PURPOSE,
        payload={"v": verifier, "s": state, "n": safe_next(next_url)},
        ttl_seconds=PENDING_TTL_SECONDS,
    )
    url = hosted_login.login_url(
        client_id=get_settings().knuckles_console_client_id,
        redirect_uri=_callback_uri(),
        state=state,
        code_challenge=pkce.s256(verifier),
    )
    return url, pending


def finish_email_login(
    session: Session, *, code: str, state: str, pending_cookie: str | None
) -> tuple[str, str]:
    """Complete "Sign in with Knuckles" and admit allowlisted operators.

    Args:
        session: Active SQLAlchemy session.
        code: Authorization code from the hosted login redirect.
        state: State echoed back.
        pending_cookie: The cookie set by :func:`start_email_login`.

    Returns:
        ``(session_cookie, next_url)``.

    Raises:
        UnauthorizedError: For a missing/expired pending cookie, a
            state mismatch, or an email not on the allowlist.
        AppError: ``AUTHORIZATION_CODE_INVALID`` from code redemption.
    """
    if not email_login_available():
        raise NotFoundError(code=NOT_FOUND, message="Not found.")
    try:
        pending = verify_state(pending_cookie or "", purpose=_PENDING_PURPOSE)
    except ValueError as exc:
        raise UnauthorizedError(
            message="Sign-in took too long or was started elsewhere. Try again."
        ) from exc
    if not hmac.compare_digest(str(pending.get("s", "")), state):
        raise UnauthorizedError(message="Sign-in state did not match. Try again.")
    user = hosted_login.redeem_code_internally(
        session,
        code=code,
        code_verifier=str(pending.get("v", "")),
        redirect_uri=_callback_uri(),
        app_client_id=get_settings().knuckles_console_client_id,
    )
    email = user.email.lower()
    if email not in admin_emails():
        _audit.warning("console_sign_in_refused email=%s", email)
        raise UnauthorizedError(
            message=f"{email} is not an admin of this Knuckles deployment."
        )
    cookie = _issue_session(subject=email, method=METHOD_EMAIL)
    return cookie, safe_next(str(pending.get("n", "")))


def csrf_token(console_session: ConsoleSession) -> str:
    """Derive the CSRF token for a session's forms.

    Args:
        console_session: The signed-in session.

    Returns:
        An HMAC of the session id; changes with every new session.
    """
    return hmac.new(
        get_settings().knuckles_state_secret.encode("utf-8"),
        b"console-csrf:" + console_session.session_id.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def check_csrf(console_session: ConsoleSession, provided: str | None) -> None:
    """Reject a form post without the session's CSRF token.

    Args:
        console_session: The signed-in session.
        provided: The ``csrf`` form field.

    Raises:
        AppError: ``CSRF_FAILED`` (403) on a missing or wrong token.
    """
    if not provided or not hmac.compare_digest(csrf_token(console_session), provided):
        raise AppError(
            code=CSRF_FAILED,
            message="This form expired. Reload the page and try again.",
            status_code=403,
        )


@dataclass(frozen=True)
class TenantSummary:
    """One row of the console's tenant list.

    Attributes:
        client: The tenant row.
        fails: Number of failing checks.
        warns: Number of warnings.
    """

    client: AppClient
    fails: int
    warns: int


def tenant_summaries(session: Session) -> list[TenantSummary]:
    """List tenants with their check counts for the console home page.

    Args:
        session: Active SQLAlchemy session.

    Returns:
        One :class:`TenantSummary` per tenant.
    """
    summaries = []
    for client in app_clients.list_clients(session):
        checks = app_clients.diagnose(client)
        summaries.append(
            TenantSummary(
                client=client,
                fails=sum(1 for c in checks if c["status"] == "fail"),
                warns=sum(1 for c in checks if c["status"] == "warn"),
            )
        )
    return summaries


def parse_origins(text: str) -> list[str]:
    """Split the console's origins textarea into a list.

    Args:
        text: One origin per line (commas also accepted).

    Returns:
        Non-empty, stripped origins in order.
    """
    parts = text.replace(",", "\n").splitlines()
    return [p.strip() for p in parts if p.strip()]


def apply_provider_form(
    session: Session,
    *,
    client_id: str,
    group: str,
    form: Mapping[str, str],
) -> AppClient:
    """Save one sign-in method's settings from a console form.

    Blank fields keep their stored value, so a secret never has to be
    re-entered to change a non-secret field next to it.

    Args:
        session: Active SQLAlchemy session.
        client_id: Tenant to update.
        group: ``email``, ``google``, ``apple`` or ``passkey``.
        form: Submitted form fields.

    Returns:
        The updated tenant.

    Raises:
        ValidationError: For an unknown group, an empty form, or
            values the service rejects.
    """
    if group == "passkey":
        updates = app_clients.passkey_fields(
            origin=form.get("webauthn_origin", "").strip(),
            rp_name=form.get("webauthn_rp_name", "").strip(),
            rp_id=form.get("webauthn_rp_id", "").strip() or None,
        )
        return app_clients.update_config(
            session,
            client_id=client_id,
            updates=updates,
            force_webauthn_rp_id=form.get("force_rp_id") == "on",
        )
    fields = _PROVIDER_FIELDS.get(group)
    if fields is None:
        raise ValidationError(f"Unknown sign-in method {group!r}.")
    updates_any: dict[str, str | None] = {
        name: form[name].strip() for name in fields if form.get(name, "").strip()
    }
    if not updates_any:
        raise ValidationError("Fill in at least one field.")
    return app_clients.update_config(session, client_id=client_id, updates=updates_any)


def clear_provider(
    session: Session, *, client_id: str, group: str, force_rp_id: bool
) -> AppClient:
    """Clear one sign-in method's settings from a tenant.

    Args:
        session: Active SQLAlchemy session.
        client_id: Tenant to update.
        group: A key of :data:`app_clients.PROVIDER_GROUPS`.
        force_rp_id: Confirm clearing a passkey rp_id.

    Returns:
        The updated tenant.

    Raises:
        ValidationError: For an unknown group or the rp_id guardrail.
    """
    provider = app_clients.PROVIDER_GROUPS.get(group)
    if provider is None:
        raise ValidationError(f"Unknown sign-in method {group!r}.")
    return app_clients.update_config(
        session,
        client_id=client_id,
        updates={c: None for c in provider.columns},
        force_webauthn_rp_id=force_rp_id,
    )
