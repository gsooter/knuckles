"""The ``knuckles-mcp`` stdio server (Decision #027).

Every tool wraps a :mod:`knuckles_cli.ops` function. The server finds
its Knuckles deployment the same way the CLI does: ``KNUCKLES_URL`` and
``KNUCKLES_ADMIN_TOKEN`` in its environment, else the profile stored by
``knuckles login`` (``KNUCKLES_PROFILE``, default ``default``).

Secrets never pass through tool arguments or results. Tenant secrets
go straight into an ``.env`` file; provider secrets are read from files
on this machine or from the server's own environment; rows come back
redacted.
"""

from __future__ import annotations

import argparse
import os
import sys
from contextlib import contextmanager
from importlib import resources
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from knuckles_cli import ops
from knuckles_cli.api import KnucklesAPI
from knuckles_cli.config import config_path, resolve_profile
from knuckles_cli.errors import INVALID_INPUT, CliError
from knuckles_cli.providers import parse_google_client_secret
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

from knuckles_mcp import __version__

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping

INSTRUCTIONS = """\
Tools for setting up sign-in with a Knuckles identity server: create a
tenant (app client) for an app, configure its sign-in methods, and
check the result with knuckles_doctor.

Secrets never go in tool arguments. Tenant credentials are written to
the .env file you name. Provider secrets are read from files on this
machine: Google's client_secret_*.json, Apple's AuthKey_<KEYID>.p8, or
a file holding the Resend API key. Ask the user for those file paths;
never ask them to paste a secret into the chat. Prefer absolute paths.

Run knuckles_doctor after any change. Changing a passkey rp_id that
users already registered passkeys under signs all of them out, so
never pass force_rp_id unless the user explicitly asks.
"""

READ_ONLY = ToolAnnotations(read_only_hint=True, open_world_hint=True)
WRITES = ToolAnnotations(
    read_only_hint=False, destructive_hint=False, open_world_hint=True
)
DESTRUCTIVE = ToolAnnotations(
    read_only_hint=False, destructive_hint=True, open_world_hint=True
)

ProviderGroup = Literal["email", "google", "apple", "passkey"]


@contextmanager
def _tool_errors() -> Iterator[None]:
    """Turn CLI and file errors into MCP tool errors.

    Yields:
        Nothing; wraps the body of a tool.

    Raises:
        ToolError: ``CODE: message`` for a :class:`CliError`, or
            ``INVALID_INPUT`` for an unreadable file.
    """
    try:
        yield
    except CliError as exc:
        raise ToolError(f"{exc.code}: {exc.message}") from exc
    except OSError as exc:
        raise ToolError(f"{INVALID_INPUT}: {exc}") from exc


def _path(value: str) -> Path:
    """Resolve a path argument against the server's working directory.

    Args:
        value: Path as the agent gave it; ``~`` is expanded.

    Returns:
        An absolute path.
    """
    path = Path(value).expanduser()
    return path if path.is_absolute() else Path.cwd() / path


def _read_secret(
    file: str | None, *, env_var: str, label: str, env: Mapping[str, str]
) -> str:
    """Read a secret from a file, else from the server's environment.

    Args:
        file: Path to a file holding the secret, or ``None``.
        env_var: Server environment variable to fall back to.
        label: Human name of the secret for errors.
        env: The server's environment.

    Returns:
        The secret, whitespace-trimmed.

    Raises:
        CliError: ``INVALID_INPUT`` if neither source has a value.
    """
    if file:
        value = _path(file).read_text()
    elif env.get(env_var):
        value = env[env_var]
    else:
        raise CliError(
            INVALID_INPUT,
            f"No {label}. Ask the user for the path of a file holding it, or "
            f"set {env_var} in this MCP server's environment.",
        )
    value = value.strip()
    if not value:
        raise CliError(INVALID_INPUT, f"The {label} is empty.")
    return value


def _next_steps(client_id: str, origin: str | None) -> list[str]:
    """Describe the tool calls that finish setting up a new tenant.

    Args:
        client_id: The new tenant id.
        origin: Its primary origin, if any.

    Returns:
        One line per remaining step.
    """
    return [
        f"knuckles_configure_email(client_id={client_id!r}, from_email=..., "
        "api_key_file=...) for magic links",
        f"knuckles_configure_google(client_id={client_id!r}, "
        "client_secret_json=...) for Google",
        f"knuckles_configure_apple(client_id={client_id!r}, services_id=..., "
        "team_id=..., p8_file=...) for Apple",
        f"knuckles_configure_passkey(client_id={client_id!r}, "
        f"origin={origin or '...'!r}) for passkeys",
        f"knuckles_doctor(client_id={client_id!r})",
        "Install the SDK in the app: pip install knuckles-client "
        "(or npm install @knuckles/client)",
    ]


def build_server(env: Mapping[str, str] | None = None) -> MCPServer[Any]:
    """Create the MCP server with every Knuckles tool registered.

    Args:
        env: Environment to read configuration and fallback secrets
            from; defaults to the process environment, read per call.

    Returns:
        A server ready to ``run()``.
    """
    environ: Mapping[str, str] = os.environ if env is None else env
    server: MCPServer[Any] = MCPServer(
        name="knuckles",
        title="Knuckles",
        instructions=INSTRUCTIONS,
        version=__version__,
    )

    def api() -> KnucklesAPI:
        """Build an admin API client from the effective profile.

        Returns:
            A client for the configured server.
        """
        profile = resolve_profile(
            path=config_path(environ),
            name=environ.get("KNUCKLES_PROFILE") or "default",
            env=environ,
        )
        return KnucklesAPI(profile.url, admin_token=profile.admin_token)

    @server.tool(annotations=READ_ONLY)
    def knuckles_doctor(client_id: str | None = None) -> dict[str, Any]:
        """Check the Knuckles server and its tenants' sign-in configuration.

        Args:
            client_id: Check only this tenant; omit to check every tenant.

        Returns:
            Each check (name, status ok/warn/fail, detail) and a tally.
        """
        with _tool_errors():
            return ops.doctor(api(), client_id).to_dict()

    @server.tool(annotations=READ_ONLY)
    def knuckles_list_apps() -> dict[str, Any]:
        """List every tenant (app client) on the Knuckles server.

        Returns:
            ``{"apps": [...]}`` with redacted rows.
        """
        with _tool_errors():
            return {"apps": api().list_apps()}

    @server.tool(annotations=READ_ONLY)
    def knuckles_show_app(client_id: str) -> dict[str, Any]:
        """Show one tenant's configuration (secrets appear as booleans).

        Args:
            client_id: The tenant id.

        Returns:
            The redacted row.
        """
        with _tool_errors():
            return api().get_app(client_id)

    @server.tool(annotations=WRITES)
    def knuckles_create_app(
        client_id: str,
        name: str,
        origins: list[str],
        env_file: str,
        overwrite: bool = False,
    ) -> dict[str, Any]:
        """Create a tenant and write its credentials into the app's .env file.

        Writes KNUCKLES_URL, KNUCKLES_CLIENT_ID and KNUCKLES_CLIENT_SECRET.
        The client secret is shown only once and goes only to that file.

        Args:
            client_id: New tenant id, e.g. ``my-site``.
            name: Human-readable app name.
            origins: Browser origins the app runs on, including local dev,
                e.g. ``["https://my-site.com", "http://localhost:3000"]``.
            env_file: Path of the consuming app's .env file.
            overwrite: Replace differing KNUCKLES_* values already there.

        Returns:
            The created row, the .env path, and the remaining setup steps.
        """
        with _tool_errors():
            created = ops.create_app(
                api(),
                client_id=client_id,
                name=name,
                origins=origins,
                env_file=_path(env_file),
                force=overwrite,
            )
        created.pop("client_secret", None)
        primary = created["allowed_origins"][0] if created["allowed_origins"] else None
        created["next_steps"] = _next_steps(client_id, primary)
        return created

    @server.tool(annotations=WRITES)
    def knuckles_set_origins(client_id: str, origins: list[str]) -> dict[str, Any]:
        """Replace a tenant's allowed browser origins.

        Args:
            client_id: The tenant id.
            origins: The complete new list of origins.

        Returns:
            The updated row.
        """
        with _tool_errors():
            return ops.set_origins(api(), client_id, origins)

    @server.tool(annotations=DESTRUCTIVE)
    def knuckles_rotate_secret(
        client_id: str, env_file: str, overwrite: bool = False
    ) -> dict[str, Any]:
        """Mint a new client secret and write it into the app's .env file.

        The old secret stops working immediately, so every deployment of
        the app needs the new value.

        Args:
            client_id: The tenant id.
            env_file: Path of the consuming app's .env file.
            overwrite: Required to replace a KNUCKLES_CLIENT_SECRET already
                in the file.

        Returns:
            The tenant id and the .env path.
        """
        with _tool_errors():
            data = ops.rotate_secret(
                api(), client_id, env_file=_path(env_file), force=overwrite
            )
        data.pop("client_secret", None)
        return data

    @server.tool(annotations=WRITES)
    def knuckles_configure_email(
        client_id: str,
        from_email: str,
        api_key_file: str | None = None,
        verify_domain: bool = True,
    ) -> dict[str, Any]:
        """Turn on magic-link email for a tenant, sent through Resend.

        The sending domain must already show Verified in Resend.

        Args:
            client_id: The tenant id.
            from_email: From address, e.g. ``My App <signin@mail.my-app.com>``.
            api_key_file: Path of a file holding the Resend API key. If
                omitted, the server's KNUCKLES_RESEND_API_KEY is used.
            verify_domain: Check with Resend that the domain is verified.

        Returns:
            The updated row and any warnings.
        """
        with _tool_errors():
            key = _read_secret(
                api_key_file,
                env_var="KNUCKLES_RESEND_API_KEY",
                label="Resend API key",
                env=environ,
            )
            return ops.configure_email(
                api(),
                client_id,
                from_email=from_email,
                api_key=key,
                verify=verify_domain,
            ).to_dict()

    @server.tool(annotations=WRITES)
    def knuckles_configure_google(
        client_id: str,
        client_secret_json: str | None = None,
        google_client_id: str | None = None,
        client_secret_file: str | None = None,
    ) -> dict[str, Any]:
        """Turn on Sign in with Google for a tenant.

        Preferred: the client_secret_*.json that Google Cloud Console
        downloads for a "Web application" OAuth client. Otherwise give the
        Google client id plus a file holding its secret.

        Args:
            client_id: The tenant id.
            client_secret_json: Path of Google's downloaded JSON file.
            google_client_id: Google OAuth client id, for manual entry.
            client_secret_file: With google_client_id, path of a file
                holding the client secret. If omitted, the server's
                KNUCKLES_GOOGLE_CLIENT_SECRET is used.

        Returns:
            The updated row and a warning per redirect URI whose origin
            the tenant does not allow.
        """
        with _tool_errors():
            redirect_origins: list[str] = []
            if client_secret_json:
                creds = parse_google_client_secret(
                    _path(client_secret_json).read_text()
                )
                google_id, secret = creds.client_id, creds.client_secret
                redirect_origins = creds.redirect_origins
            elif google_client_id:
                google_id = google_client_id
                secret = _read_secret(
                    client_secret_file,
                    env_var="KNUCKLES_GOOGLE_CLIENT_SECRET",
                    label="Google client secret",
                    env=environ,
                )
            else:
                raise CliError(
                    INVALID_INPUT,
                    "Give client_secret_json (preferred) or google_client_id.",
                )
            return ops.configure_google(
                api(),
                client_id,
                client_id=google_id,
                client_secret=secret,
                redirect_origins=redirect_origins,
            ).to_dict()

    @server.tool(annotations=WRITES)
    def knuckles_configure_apple(
        client_id: str,
        services_id: str,
        team_id: str,
        p8_file: str,
        key_id: str | None = None,
    ) -> dict[str, Any]:
        """Turn on Sign in with Apple for a tenant.

        Args:
            client_id: The tenant id.
            services_id: The Apple Services ID for the website.
            team_id: The 10-character Apple Developer team id.
            p8_file: Path of the downloaded ``AuthKey_<KEYID>.p8`` key file.
            key_id: The key id, only if the file was renamed.

        Returns:
            The updated row.
        """
        with _tool_errors():
            return ops.configure_apple(
                api(),
                client_id,
                services_id=services_id,
                team_id=team_id,
                p8_path=_path(p8_file),
                key_id=key_id,
            ).to_dict()

    @server.tool(annotations=WRITES)
    def knuckles_configure_passkey(
        client_id: str,
        origin: str,
        rp_id: str | None = None,
        rp_name: str | None = None,
        force_rp_id: bool = False,
    ) -> dict[str, Any]:
        """Turn on passkeys for a tenant by setting its WebAuthn relying party.

        Args:
            client_id: The tenant id.
            origin: The production origin passkeys are used on.
            rp_id: Relying-party id; defaults to the origin's host. A parent
                domain works too, to share passkeys across subdomains.
            rp_name: Name shown in the passkey prompt; defaults to the
                tenant's app name.
            force_rp_id: Allow changing an rp_id existing passkeys use,
                which invalidates every one of them. Only on explicit
                user request.

        Returns:
            The updated row.
        """
        with _tool_errors():
            return ops.configure_passkey(
                api(),
                client_id,
                origin=origin,
                rp_id=rp_id,
                rp_name=rp_name,
                force_rp_id=force_rp_id,
            ).to_dict()

    @server.tool(annotations=DESTRUCTIVE)
    def knuckles_clear_provider(
        client_id: str, group: ProviderGroup, force_rp_id: bool = False
    ) -> dict[str, Any]:
        """Remove one sign-in method's configuration from a tenant.

        With the operator env fallback off, this turns the method off.

        Args:
            client_id: The tenant id.
            group: ``email``, ``google``, ``apple`` or ``passkey``.
            force_rp_id: Required to clear a passkey rp_id that registered
                passkeys depend on.

        Returns:
            The updated row.
        """
        with _tool_errors():
            row = ops.clear_provider(api(), client_id, group, force_rp_id=force_rp_id)
        return {"app": row}

    return server


def install_skill(dest: Path, *, force: bool = False) -> Path:
    """Copy the bundled ``knuckles-setup`` Claude Code skill into ``dest``.

    Args:
        dest: Skills directory, e.g. ``~/.claude/skills``.
        force: Replace a local copy that differs from the bundled one.

    Returns:
        Path of the installed ``SKILL.md``.

    Raises:
        CliError: ``INVALID_INPUT`` if a different copy exists and
            ``force`` is not set.
    """
    bundled = resources.files("knuckles_mcp").joinpath("skill/SKILL.md").read_text()
    target = dest / "knuckles-setup" / "SKILL.md"
    if target.exists() and target.read_text() != bundled and not force:
        raise CliError(
            INVALID_INPUT,
            f"{target} exists and differs from the bundled skill; "
            "pass --force to replace it.",
        )
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(bundled)
    return target


def main(argv: list[str] | None = None) -> int:
    """Entry point of the ``knuckles-mcp`` console script.

    With no arguments it serves MCP over stdio, which is how MCP
    clients launch it. ``install-skill`` copies the bundled skill.

    Args:
        argv: Arguments after the program name; defaults to ``sys.argv``.

    Returns:
        Process exit status.
    """
    parser = argparse.ArgumentParser(
        prog="knuckles-mcp", description="Knuckles MCP server (stdio)."
    )
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command")
    skill = sub.add_parser("install-skill", help="Install the Claude Code skill.")
    skill.add_argument(
        "--dest",
        default=str(Path.home() / ".claude" / "skills"),
        help="Skills directory (default: ~/.claude/skills).",
    )
    skill.add_argument("--force", action="store_true", help="Replace local edits.")
    args = parser.parse_args(argv)

    if args.command == "install-skill":
        try:
            path = install_skill(Path(args.dest).expanduser(), force=args.force)
        except CliError as exc:
            print(f"error: {exc.message}", file=sys.stderr)
            return 1
        print(f"Installed the knuckles-setup skill at {path}")
        return 0
    build_server().run()
    return 0
