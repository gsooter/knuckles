"""Admin console pages (Decision #030).

Server-rendered tenant management for operators. Every route 404s
unless ``KNUCKLES_ADMIN_TOKEN`` is set; every page except sign-in
needs a console session; every form post needs the session's CSRF
token. Tenant operations call the same services as the admin API.
"""

from __future__ import annotations

from collections.abc import Callable
from functools import wraps
from typing import ParamSpec, TypeVar, cast
from urllib.parse import urlencode

from flask import g, redirect, render_template, request
from werkzeug.wrappers import Response as BaseResponse

from knuckles.api.web import web
from knuckles.core import database
from knuckles.core.config import get_settings
from knuckles.core.exceptions import AppError, UnauthorizedError
from knuckles.services import app_clients, console

_P = ParamSpec("_P")
_T = TypeVar("_T")


def _secure_cookies() -> bool:
    """Whether cookies should carry ``Secure`` (HTTPS deployments).

    Returns:
        True when ``KNUCKLES_BASE_URL`` is HTTPS.
    """
    return get_settings().knuckles_base_url.startswith("https://")


def client_key() -> str:
    """Return the client IP used to rate-limit sign-in attempts.

    Railway terminates TLS at a proxy that appends the connecting
    address to ``X-Forwarded-For``. The right-most hop is the one the
    proxy added; earlier hops come from the client and can be forged
    to dodge the limiter.

    Returns:
        A best-effort client address.
    """
    forwarded = request.headers.get("X-Forwarded-For", "")
    hops = [h.strip() for h in forwarded.split(",") if h.strip()]
    return hops[-1] if hops else (request.remote_addr or "unknown")


def _login_redirect() -> BaseResponse:
    """Send the browser to the console sign-in page, keeping its destination.

    Returns:
        A redirect to ``/admin/login?next=…``.
    """
    full_path = request.full_path.rstrip("?")
    return redirect(f"/admin/login?{urlencode({'next': full_path})}")


def console_page(view: Callable[_P, _T]) -> Callable[_P, _T | BaseResponse]:
    """Require the console to be enabled and an operator signed in.

    POST requests must also carry the session's CSRF token.

    Args:
        view: The view to wrap.

    Returns:
        The wrapped view; ``g.operator`` holds the session.
    """

    @wraps(view)
    def wrapper(*args: _P.args, **kwargs: _P.kwargs) -> _T | BaseResponse:
        """Check enablement, session and CSRF, then delegate.

        Returns:
            The view's response, or a redirect to sign-in.
        """
        console.require_enabled()
        operator = console.read_session(request.cookies.get(console.SESSION_COOKIE))
        if operator is None:
            return _login_redirect()
        if request.method == "POST":
            console.check_csrf(operator, request.form.get("csrf"))
        g.operator = operator
        return view(*args, **kwargs)

    return cast("Callable[_P, _T | BaseResponse]", wrapper)


def _render(template: str, status: int = 200, **context: object) -> tuple[str, int]:
    """Render a console template with the operator and CSRF token.

    Args:
        template: Template file name.
        status: HTTP status.
        **context: Extra template variables.

    Returns:
        Rendered HTML and status.
    """
    operator: console.ConsoleSession = g.operator
    return (
        render_template(
            template,
            operator=operator,
            csrf=console.csrf_token(operator),
            **context,
        ),
        status,
    )


def _signed_in_response(cookie: str, next_url: str) -> BaseResponse:
    """Redirect after sign-in and set the session cookie.

    Args:
        cookie: Session cookie value.
        next_url: Destination path.

    Returns:
        The redirect with ``Set-Cookie``.
    """
    response = redirect(next_url, code=303)
    response.set_cookie(
        console.SESSION_COOKIE,
        cookie,
        max_age=console.SESSION_TTL_SECONDS,
        httponly=True,
        secure=_secure_cookies(),
        samesite="Lax",
        path="/",
    )
    response.delete_cookie(console.PENDING_COOKIE, path="/admin")
    return response


@web.get("/admin/login")
def console_login_page() -> str:
    """Show the console sign-in page.

    Returns:
        Rendered HTML.

    Raises:
        NotFoundError: When the admin surface is off.
    """
    console.require_enabled()
    return render_template(
        "console_login.html",
        next=console.safe_next(request.args.get("next")),
        email_login=console.email_login_available(),
        error=None,
    )


@web.post("/admin/login")
def console_login() -> BaseResponse | tuple[str, int]:
    """Sign in with the admin token.

    Returns:
        A redirect into the console, or the form again with an error.

    Raises:
        AppError: ``RATE_LIMITED`` after too many attempts.
    """
    console.require_enabled()
    next_url = console.safe_next(request.form.get("next"))
    try:
        cookie = console.login_with_token(
            provided=request.form.get("token", ""), client_key=client_key()
        )
    except UnauthorizedError as exc:
        page = render_template(
            "console_login.html",
            next=next_url,
            email_login=console.email_login_available(),
            error=exc.message,
        )
        return page, 401
    return _signed_in_response(cookie, next_url)


@web.get("/admin/login/knuckles")
def console_login_knuckles() -> BaseResponse:
    """Start "Sign in with Knuckles" via the console tenant's hosted login.

    Returns:
        A redirect to ``/login`` with a pending-sign-in cookie set.

    Raises:
        NotFoundError: When the console or email sign-in is off.
    """
    console.require_enabled()
    url, pending = console.start_email_login(next_url=request.args.get("next"))
    response = redirect(url)
    response.set_cookie(
        console.PENDING_COOKIE,
        pending,
        max_age=console.PENDING_TTL_SECONDS,
        httponly=True,
        secure=_secure_cookies(),
        samesite="Lax",
        path="/admin",
    )
    return response


@web.get("/admin/callback")
def console_callback() -> BaseResponse:
    """Finish "Sign in with Knuckles".

    Returns:
        A redirect into the console with the session cookie set.

    Raises:
        UnauthorizedError: For a non-admin email or a stale sign-in.
        AppError: ``AUTHORIZATION_CODE_INVALID``.
    """
    console.require_enabled()
    cookie, next_url = console.finish_email_login(
        database.get_db(),
        code=request.args.get("code", ""),
        state=request.args.get("state", ""),
        pending_cookie=request.cookies.get(console.PENDING_COOKIE),
    )
    return _signed_in_response(cookie, next_url)


@web.post("/admin/logout")
@console_page
def console_logout() -> BaseResponse:
    """Sign out of the console.

    Returns:
        A redirect to the sign-in page with the cookie cleared.
    """
    response = redirect("/admin/login", code=303)
    response.delete_cookie(console.SESSION_COOKIE, path="/")
    return response


@web.get("/admin")
@console_page
def console_home() -> tuple[str, int]:
    """List tenants with their check results.

    Returns:
        Rendered HTML.
    """
    return _render(
        "console_home.html", tenants=console.tenant_summaries(database.get_db())
    )


@web.get("/admin/apps/new")
@console_page
def console_new_app() -> tuple[str, int]:
    """Show the new-tenant form.

    Returns:
        Rendered HTML.
    """
    return _render("console_new.html", error=None, form={})


@web.post("/admin/apps")
@console_page
def console_create_app() -> tuple[str, int]:
    """Create a tenant and show its client secret once.

    Returns:
        The one-time secret page, or the form again with an error.
    """
    form = request.form
    try:
        client, secret = app_clients.register(
            database.get_db(),
            client_id=form.get("client_id", "").strip(),
            app_name=form.get("app_name", "").strip(),
            allowed_origins=console.parse_origins(form.get("origins", "")),
        )
    except AppError as exc:
        if exc.status_code >= 500:
            raise
        return _render("console_new.html", 400, error=exc.message, form=form)
    return _render(
        "console_secret.html",
        client=client,
        secret=secret,
        base_url=get_settings().knuckles_base_url.rstrip("/"),
        created=True,
    )


def _detail(client_id: str, status: int = 200, **extra: object) -> tuple[str, int]:
    """Render a tenant's detail page.

    Args:
        client_id: Tenant to show.
        status: HTTP status.
        **extra: Extra template variables (``error``, ``saved``).

    Returns:
        Rendered HTML and status.

    Raises:
        NotFoundError: When the tenant does not exist.
    """
    client = app_clients.get_client(database.get_db(), client_id=client_id)
    context: dict[str, object] = {"error": None, "saved": None, **extra}
    return _render(
        "console_app.html",
        status,
        client=client,
        app=app_clients.serialize(client),
        checks=app_clients.diagnose(client),
        base_url=get_settings().knuckles_base_url.rstrip("/"),
        **context,
    )


@web.get("/admin/apps/<client_id>")
@console_page
def console_app(client_id: str) -> tuple[str, int]:
    """Show one tenant: config, checks and edit forms.

    Args:
        client_id: Tenant id from the URL.

    Returns:
        Rendered HTML.
    """
    return _detail(client_id, saved=request.args.get("saved"))


def _saved(client_id: str, what: str) -> BaseResponse:
    """Redirect back to the tenant page after a successful change.

    Args:
        client_id: Tenant id.
        what: Short description of what was saved.

    Returns:
        A 303 redirect (post/redirect/get).
    """
    return redirect(f"/admin/apps/{client_id}?{urlencode({'saved': what})}", code=303)


@web.post("/admin/apps/<client_id>/origins")
@console_page
def console_set_origins(client_id: str) -> BaseResponse | tuple[str, int]:
    """Replace a tenant's allowed origins.

    Args:
        client_id: Tenant id from the URL.

    Returns:
        A redirect on success, or the page with an error.
    """
    try:
        app_clients.set_origins(
            database.get_db(),
            client_id=client_id,
            allowed_origins=console.parse_origins(request.form.get("origins", "")),
        )
    except AppError as exc:
        if exc.status_code >= 500 or exc.status_code == 404:
            raise
        return _detail(client_id, 400, error=exc.message)
    return _saved(client_id, "origins")


@web.post("/admin/apps/<client_id>/providers/<group>")
@console_page
def console_set_provider(client_id: str, group: str) -> BaseResponse | tuple[str, int]:
    """Save one sign-in method's settings.

    Args:
        client_id: Tenant id from the URL.
        group: ``email``, ``google``, ``apple`` or ``passkey``.

    Returns:
        A redirect on success, or the page with an error.
    """
    try:
        console.apply_provider_form(
            database.get_db(),
            client_id=client_id,
            group=group,
            form=request.form.to_dict(),
        )
    except AppError as exc:
        if exc.status_code >= 500 or exc.status_code == 404:
            raise
        return _detail(client_id, 400, error=exc.message)
    return _saved(client_id, group)


@web.post("/admin/apps/<client_id>/providers/<group>/clear")
@console_page
def console_clear_provider(
    client_id: str, group: str
) -> BaseResponse | tuple[str, int]:
    """Clear one sign-in method's settings.

    Args:
        client_id: Tenant id from the URL.
        group: Provider group to clear.

    Returns:
        A redirect on success, or the page with an error.
    """
    try:
        console.clear_provider(
            database.get_db(),
            client_id=client_id,
            group=group,
            force_rp_id=request.form.get("force_rp_id") == "on",
        )
    except AppError as exc:
        if exc.status_code >= 500 or exc.status_code == 404:
            raise
        return _detail(client_id, 400, error=exc.message)
    return _saved(client_id, f"{group} cleared")


@web.post("/admin/apps/<client_id>/rotate-secret")
@console_page
def console_rotate_secret(client_id: str) -> tuple[str, int]:
    """Rotate a tenant's client secret and show the new one once.

    Args:
        client_id: Tenant id from the URL.

    Returns:
        The one-time secret page.
    """
    session = database.get_db()
    secret = app_clients.rotate_secret(session, client_id=client_id)
    client = app_clients.get_client(session, client_id=client_id)
    return _render(
        "console_secret.html",
        client=client,
        secret=secret,
        base_url=get_settings().knuckles_base_url.rstrip("/"),
        created=False,
    )
