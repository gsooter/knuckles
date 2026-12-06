"""Tenant operations shared by the ``knuckles`` CLI and ``knuckles-mcp``.

Each function takes a :class:`~knuckles_cli.api.KnucklesAPI` plus plain
arguments and returns plain data. None of them parse arguments, read
stdin, or print, so both the command line and the MCP server can call
them (Decision #027).

Secrets are passed in already read: how a secret is obtained (a file,
an env var, a prompt) is the caller's concern. Functions that receive
a new tenant secret from the server write it to an ``.env`` file when
one is given and drop it from the returned data.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from knuckles_cli.doctor import Check, check_app, check_server
from knuckles_cli.envfile import check_env, write_env
from knuckles_cli.errors import EMAIL_DOMAIN_UNVERIFIED, INVALID_INPUT, CliError
from knuckles_cli.providers import (
    CONFIG_GROUPS,
    apple_key_id_from_filename,
    check_resend_domain,
    email_address_of,
    origin_of,
    passkey_config,
    validate_apple_identifier,
    validate_apple_private_key,
    validate_services_id,
)

if TYPE_CHECKING:
    from collections.abc import Iterable
    from pathlib import Path

    from knuckles_cli.api import KnucklesAPI


@dataclass
class ProviderResult:
    """Outcome of a provider update.

    Attributes:
        row: The updated, redacted app-client row.
        warnings: Non-fatal problems the operator should see.
    """

    row: dict[str, Any]
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize for JSON output.

        Returns:
            ``{"app": row, "warnings": [...]}``.
        """
        return {"app": self.row, "warnings": self.warnings}


@dataclass
class DoctorReport:
    """Every doctor check plus a status tally.

    Attributes:
        checks: Checks in the order they ran.
    """

    checks: list[Check]

    @property
    def summary(self) -> dict[str, int]:
        """Count checks by status.

        Returns:
            ``{"ok": n, "warn": n, "fail": n}``.
        """
        return {
            s: sum(c.status == s for c in self.checks) for s in ("ok", "warn", "fail")
        }

    @property
    def failed(self) -> bool:
        """Whether any check failed.

        Returns:
            ``True`` if at least one check has status ``fail``.
        """
        return self.summary["fail"] > 0

    def to_dict(self) -> dict[str, Any]:
        """Serialize for JSON output.

        Returns:
            ``{"checks": [...], "summary": {...}}``.
        """
        return {"checks": [c.to_dict() for c in self.checks], "summary": self.summary}


def _write_credentials(
    path: Path, *, url: str, client_id: str, secret: str, force: bool
) -> None:
    """Write the three consuming-app variables into a ``.env`` file.

    Args:
        path: The ``.env`` file.
        url: Knuckles base URL.
        client_id: Tenant ``client_id``.
        secret: Plaintext client secret.
        force: Overwrite differing values.
    """
    write_env(
        path,
        {
            "KNUCKLES_URL": url,
            "KNUCKLES_CLIENT_ID": client_id,
            "KNUCKLES_CLIENT_SECRET": secret,
        },
        force=force,
    )


def create_app(
    api: KnucklesAPI,
    *,
    client_id: str,
    name: str,
    origins: Iterable[str],
    env_file: Path | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Create a tenant, optionally writing its credentials to ``.env``.

    The ``.env`` file is checked for conflicts before the tenant is
    created, so a refusal leaves the server untouched.

    Args:
        api: Admin API client.
        client_id: New tenant id.
        name: Human-readable app name.
        origins: Allowed browser origins (normalized to bare origins).
        env_file: ``.env`` to receive the credentials, or ``None`` to
            return the secret instead.
        force: Overwrite differing values already in ``env_file``.

    Returns:
        The created row. It carries ``client_secret`` only when no
        ``env_file`` was given; otherwise it carries ``env_file``.
    """
    normalized = [origin_of(o) for o in origins]
    if env_file:
        check_env(
            env_file,
            {
                "KNUCKLES_URL": api.base_url,
                "KNUCKLES_CLIENT_ID": client_id,
                "KNUCKLES_CLIENT_SECRET": None,
            },
            force=force,
        )
    created = api.create_app(
        client_id=client_id, app_name=name, allowed_origins=normalized
    )
    if env_file:
        secret = str(created.pop("client_secret"))
        _write_credentials(
            env_file,
            url=api.base_url,
            client_id=client_id,
            secret=secret,
            force=force,
        )
        created["env_file"] = str(env_file)
    return created


def next_steps(client_id: str, origin: str | None) -> list[str]:
    """List the CLI commands that finish setting up a new tenant.

    Args:
        client_id: The tenant id.
        origin: The tenant's primary origin, if any.

    Returns:
        Shell commands in the order an operator would run them.
    """
    return [
        f"knuckles providers email {client_id} --from 'Your App <signin@your-domain>'",
        f"knuckles providers google {client_id} "
        "--client-secret-json client_secret.json",
        f"knuckles providers apple {client_id} --services-id com.example.web "
        "--team-id TEAMID --p8 AuthKey_KEYID.p8",
        f"knuckles providers passkey {client_id} --origin {origin or '<origin>'}",
        f"knuckles doctor {client_id}",
        "pip install knuckles-client   # or: npm install @knuckles/client",
    ]


def rotate_secret(
    api: KnucklesAPI,
    client_id: str,
    *,
    env_file: Path | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Mint a new client secret; the old one stops working immediately.

    Args:
        api: Admin API client.
        client_id: The tenant id.
        env_file: ``.env`` to receive the new secret, or ``None`` to
            return it instead.
        force: Replace a ``KNUCKLES_CLIENT_SECRET`` already in
            ``env_file``.

    Returns:
        The rotation result, carrying ``client_secret`` only when no
        ``env_file`` was given; otherwise it carries ``env_file``.
    """
    if env_file:
        check_env(env_file, {"KNUCKLES_CLIENT_SECRET": None}, force=force)
    data = api.rotate_secret(client_id)
    if env_file:
        write_env(
            env_file,
            {"KNUCKLES_CLIENT_SECRET": str(data.pop("client_secret"))},
            force=True,
        )
        data["env_file"] = str(env_file)
    return data


def set_origins(
    api: KnucklesAPI, client_id: str, origins: Iterable[str]
) -> dict[str, Any]:
    """Replace a tenant's allowed origins.

    Args:
        api: Admin API client.
        client_id: The tenant id.
        origins: New origin list (normalized to bare origins).

    Returns:
        The updated row.
    """
    return api.set_origins(client_id, [origin_of(o) for o in origins])


def configure_google(
    api: KnucklesAPI,
    app: str,
    *,
    client_id: str,
    client_secret: str,
    redirect_origins: Iterable[str] = (),
) -> ProviderResult:
    """Store a tenant's Google OAuth client.

    Args:
        api: Admin API client.
        app: The tenant id.
        client_id: Google OAuth client id.
        client_secret: Google OAuth client secret.
        redirect_origins: Origins of the redirect URIs registered in
            Google Cloud Console, used to warn about ones the tenant
            would reject.

    Returns:
        The updated row and a warning per redirect origin that is not
        an allowed origin of the tenant.
    """
    allowed = {o.lower() for o in api.get_app(app)["allowed_origins"]}
    warnings = [
        f"Google redirect origin {o} is not an allowed origin of {app}; "
        "add it with `knuckles apps set-origins` or sign-in starts will be rejected."
        for o in redirect_origins
        if o not in allowed
    ]
    row = api.update_app(
        app,
        {
            "google_oauth_client_id": client_id,
            "google_oauth_client_secret": client_secret,
        },
    )
    return ProviderResult(row, warnings)


def configure_apple(
    api: KnucklesAPI,
    app: str,
    *,
    services_id: str,
    team_id: str,
    p8_path: Path,
    key_id: str | None = None,
) -> ProviderResult:
    """Store a tenant's Sign in with Apple credentials from a ``.p8`` file.

    Args:
        api: Admin API client.
        app: The tenant id.
        services_id: Apple Services ID for the website.
        team_id: Apple Developer team id.
        p8_path: Path to the ``AuthKey_<KEYID>.p8`` file.
        key_id: Key id, if the file was renamed.

    Returns:
        The updated row.

    Raises:
        CliError: ``INVALID_INPUT`` if the key id cannot be determined
            or any value is malformed.
    """
    pem = p8_path.read_text()
    validate_apple_private_key(pem)
    resolved_key_id = key_id or apple_key_id_from_filename(str(p8_path))
    if not resolved_key_id:
        raise CliError(
            INVALID_INPUT,
            "Could not read the key id from the filename; pass the key id.",
        )
    fields = {
        "apple_oauth_client_id": validate_services_id(services_id),
        "apple_oauth_team_id": validate_apple_identifier(team_id, "team id"),
        "apple_oauth_key_id": validate_apple_identifier(resolved_key_id, "key id"),
        "apple_oauth_private_key": pem,
    }
    return ProviderResult(api.update_app(app, fields))


def configure_email(
    api: KnucklesAPI,
    app: str,
    *,
    from_email: str,
    api_key: str,
    verify: bool = True,
) -> ProviderResult:
    """Store a tenant's Resend sender, checking the domain first.

    Args:
        api: Admin API client.
        app: The tenant id.
        from_email: From address, e.g. ``"My App <signin@mail.example.com>"``.
        api_key: Resend API key.
        verify: Check with Resend that the sending domain is verified.

    Returns:
        The updated row and any verification warning.

    Raises:
        CliError: ``EMAIL_DOMAIN_UNVERIFIED`` when Resend reports the
            sending domain is missing or unverified.
    """
    domain = email_address_of(from_email).rsplit("@", 1)[1].lower()
    warnings: list[str] = []
    if verify:
        status, detail = check_resend_domain(api_key, domain)
        if status == "fail":
            raise CliError(EMAIL_DOMAIN_UNVERIFIED, detail)
        if status == "warn":
            warnings.append(detail)
    row = api.update_app(
        app, {"resend_api_key": api_key, "resend_from_email": from_email}
    )
    return ProviderResult(row, warnings)


def configure_passkey(
    api: KnucklesAPI,
    app: str,
    *,
    origin: str,
    rp_id: str | None = None,
    rp_name: str | None = None,
    force_rp_id: bool = False,
) -> ProviderResult:
    """Store a tenant's WebAuthn relying party.

    Args:
        api: Admin API client.
        app: The tenant id.
        origin: The site origin passkeys are used on.
        rp_id: Relying-party id; defaults to the origin's host.
        rp_name: Name shown in the passkey prompt; defaults to the
            tenant's app name.
        force_rp_id: Allow changing an rp_id existing passkeys use.

    Returns:
        The updated row.
    """
    name = rp_name or str(api.get_app(app)["app_name"])
    fields: dict[str, Any] = passkey_config(origin=origin, rp_id=rp_id, rp_name=name)
    fields["force_webauthn_rp_id"] = force_rp_id
    return ProviderResult(api.update_app(app, fields))


def clear_provider(
    api: KnucklesAPI, app: str, group: str, *, force_rp_id: bool = False
) -> dict[str, Any]:
    """Reset one config group to NULL (the operator env fallback).

    Args:
        api: Admin API client.
        app: The tenant id.
        group: ``email``, ``google``, ``apple`` or ``passkey``.
        force_rp_id: Required to clear a passkey rp_id that registered
            passkeys depend on.

    Returns:
        The updated row.

    Raises:
        CliError: ``INVALID_INPUT`` for an unknown group.
    """
    if group not in CONFIG_GROUPS:
        raise CliError(
            INVALID_INPUT,
            f"Unknown group {group!r}; use one of {', '.join(CONFIG_GROUPS)}.",
        )
    spec = CONFIG_GROUPS[group]
    fields: dict[str, Any] = dict.fromkeys(spec.columns)
    if spec.name == "passkey":
        fields["force_webauthn_rp_id"] = force_rp_id
    return api.update_app(app, fields)


def doctor(api: KnucklesAPI, client_id: str | None = None) -> DoctorReport:
    """Check the server and its tenants.

    Args:
        api: API client; tenant checks need an admin token.
        client_id: Check only this tenant, or every tenant if ``None``.

    Returns:
        Every check that ran.
    """
    checks = check_server(api)
    if not api.has_admin_token:
        checks.append(Check("admin", "warn", "No admin token; tenant checks skipped."))
        return DoctorReport(checks)
    try:
        ids = [client_id] if client_id else [r["client_id"] for r in api.list_apps()]
        # The single-tenant route carries the server's own checks.
        rows = [api.get_app(i) for i in ids]
    except CliError as exc:
        checks.append(Check("admin", "fail", f"{exc.code}: {exc.message}"))
    else:
        for row in rows:
            checks.extend(check_app(row))
    return DoctorReport(checks)
