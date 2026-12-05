"""Hosted MCP endpoint: JSON-RPC dispatch and tools (Decision #028).

``POST /v1/mcp`` hands each JSON-RPC message to :func:`handle_message`.
The endpoint is stateless and answers with plain JSON (no SSE stream,
no ``Mcp-Session-Id``), implementing the handshake-era methods:
``initialize``, ``ping``, ``tools/list``, ``tools/call`` and
notifications.

The tools wrap :mod:`knuckles.services.app_clients` and carry the
same names as the local ``knuckles-mcp`` server so one agent skill
works against either. None of them takes or returns a secret: the
hosted server cannot write the caller's ``.env`` or read key files,
so secret-bearing steps are answered with the local CLI command that
does them.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from dataclasses import dataclass
from importlib.metadata import PackageNotFoundError, version
from typing import Any

from sqlalchemy.orm import Session

from knuckles.core.config import get_settings
from knuckles.core.exceptions import AppError, ValidationError
from knuckles.services import app_clients

_log = logging.getLogger(__name__)

# Newest first; the first entry is offered when a client asks for a
# version we do not speak.
PROTOCOL_VERSIONS: tuple[str, ...] = ("2025-11-25", "2025-06-18", "2025-03-26")

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602

_LOCAL_CLI = "uvx --from knuckles-cli knuckles"

INSTRUCTIONS = f"""\
Knuckles is a sign-in service. These tools manage its tenants (one per
consuming app): create one, set its allowed origins, configure passkeys,
and check its configuration with knuckles_check_app.

This hosted server never handles secrets, so it cannot deliver a tenant's
client secret or store provider credentials. Do those steps on the user's
machine, where the secret goes straight from a file into the server and
never through the conversation (requires KNUCKLES_URL and
KNUCKLES_ADMIN_TOKEN in the environment, or `knuckles login`):

- Client secret into .env: {_LOCAL_CLI} apps rotate-secret <client_id> --env-file .env
- Email: {_LOCAL_CLI} providers email <client_id> --from "App <signin@domain>" \
--api-key-file <file>
- Google: {_LOCAL_CLI} providers google <client_id> --client-secret-json <file>
- Apple: {_LOCAL_CLI} providers apple <client_id> --services-id <id> \
--team-id <id> --p8 <file>

Never ask the user to paste a secret into the chat.
"""

_SECRET_ONLY_TOOLS: dict[str, str] = {
    "knuckles_rotate_secret": f"{_LOCAL_CLI} apps rotate-secret <client_id> "
    "--env-file .env",
    "knuckles_configure_email": f"{_LOCAL_CLI} providers email <client_id> "
    '--from "App <signin@domain>" --api-key-file <file>',
    "knuckles_configure_google": f"{_LOCAL_CLI} providers google <client_id> "
    "--client-secret-json <file>",
    "knuckles_configure_apple": f"{_LOCAL_CLI} providers apple <client_id> "
    "--services-id <id> --team-id <id> --p8 <file>",
}


@dataclass(frozen=True)
class _Tool:
    """One hosted tool: its MCP metadata and its handler.

    Attributes:
        name: Tool name.
        title: Short human-readable title.
        description: What the tool does, for the model.
        properties: JSON Schema ``properties`` for the arguments.
        required: Required argument names.
        read_only: Whether the tool only reads.
        destructive: Whether the tool can remove configuration.
        handler: ``(session, arguments) -> structured result``.
    """

    name: str
    title: str
    description: str
    properties: dict[str, Any]
    required: tuple[str, ...]
    read_only: bool
    destructive: bool
    handler: Callable[[Session, dict[str, Any]], dict[str, Any]]

    def describe(self) -> dict[str, Any]:
        """Render the tool as a ``tools/list`` entry.

        Returns:
            The MCP tool definition.
        """
        return {
            "name": self.name,
            "title": self.title,
            "description": self.description,
            "inputSchema": {
                "type": "object",
                "properties": self.properties,
                "required": list(self.required),
                "additionalProperties": False,
            },
            "annotations": {
                "title": self.title,
                "readOnlyHint": self.read_only,
                "destructiveHint": self.destructive,
                "idempotentHint": self.read_only,
                "openWorldHint": False,
            },
        }


# ---------------------------------------------------------------------------
# Argument helpers
# ---------------------------------------------------------------------------


def _string(args: dict[str, Any], key: str, *, required: bool = True) -> str | None:
    """Read a string argument.

    Args:
        args: The tool arguments.
        key: Argument name.
        required: Whether the argument must be present.

    Returns:
        The non-empty string, or ``None`` when optional and absent.

    Raises:
        ValidationError: If a required argument is missing, or the
            value is not a non-empty string.
    """
    value = args.get(key)
    if value is None and not required:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"'{key}' must be a non-empty string.")
    return value.strip()


def _required_string(args: dict[str, Any], key: str) -> str:
    """Read a required string argument.

    Args:
        args: The tool arguments.
        key: Argument name.

    Returns:
        The non-empty string.

    Raises:
        ValidationError: If the argument is missing or not a string.
    """
    value = _string(args, key)
    assert value is not None  # _string raises for missing required args.
    return value


def _string_list(args: dict[str, Any], key: str) -> list[str]:
    """Read a required list-of-strings argument.

    Args:
        args: The tool arguments.
        key: Argument name.

    Returns:
        The list of strings.

    Raises:
        ValidationError: If the argument is missing or not a list of
            strings.
    """
    value = args.get(key)
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ValidationError(f"'{key}' must be a list of strings.")
    return value


def _flag(args: dict[str, Any], key: str) -> bool:
    """Read an optional boolean argument (default ``False``).

    Args:
        args: The tool arguments.
        key: Argument name.

    Returns:
        The boolean value.

    Raises:
        ValidationError: If the value is present but not a boolean.
    """
    value = args.get(key, False)
    if not isinstance(value, bool):
        raise ValidationError(f"'{key}' must be a boolean.")
    return value


# ---------------------------------------------------------------------------
# Tool handlers
# ---------------------------------------------------------------------------


def _list_apps(session: Session, args: dict[str, Any]) -> dict[str, Any]:
    """List every tenant, redacted.

    Args:
        session: Active SQLAlchemy session.
        args: No arguments.

    Returns:
        ``{"apps": [...]}``.
    """
    return {
        "apps": [app_clients.serialize(c) for c in app_clients.list_clients(session)]
    }


def _show_app(session: Session, args: dict[str, Any]) -> dict[str, Any]:
    """Show one tenant, redacted.

    Args:
        session: Active SQLAlchemy session.
        args: ``client_id``.

    Returns:
        ``{"app": {...}}``.
    """
    client = app_clients.get_client(
        session, client_id=_required_string(args, "client_id")
    )
    return {"app": app_clients.serialize(client)}


def _check_app(session: Session, args: dict[str, Any]) -> dict[str, Any]:
    """Run configuration checks for one tenant or all of them.

    Args:
        session: Active SQLAlchemy session.
        args: Optional ``client_id``.

    Returns:
        ``{"checks": [...], "summary": {"ok": n, "warn": n, "fail": n}}``.
    """
    client_id = _string(args, "client_id", required=False)
    clients = (
        [app_clients.get_client(session, client_id=client_id)]
        if client_id
        else app_clients.list_clients(session)
    )
    checks = [check for c in clients for check in app_clients.diagnose(c)]
    summary = {
        s: sum(1 for c in checks if c["status"] == s) for s in ("ok", "warn", "fail")
    }
    return {"checks": checks, "summary": summary}


def _create_app(session: Session, args: dict[str, Any]) -> dict[str, Any]:
    """Create a tenant without exposing its client secret.

    Args:
        session: Active SQLAlchemy session.
        args: ``client_id``, ``name``, ``origins``.

    Returns:
        The redacted row, the non-secret ``env`` values for the app,
        ``client_secret_delivered: false`` and the steps that finish
        setup locally.
    """
    client_id = _required_string(args, "client_id")
    client, _discarded = app_clients.register(
        session,
        client_id=client_id,
        app_name=_required_string(args, "name"),
        allowed_origins=_string_list(args, "origins"),
    )
    env = {
        "KNUCKLES_URL": get_settings().knuckles_base_url,
        "KNUCKLES_CLIENT_ID": client_id,
    }
    return {
        "app": app_clients.serialize(client),
        "env": env,
        "client_secret_delivered": False,
        "next_steps": [
            "Add the 'env' values to the app's .env (they are not secret).",
            "In the app's repo, mint the client secret straight into .env (the "
            "secret never enters this conversation): "
            f"{_LOCAL_CLI} apps rotate-secret {client_id} --env-file .env",
            f"Passkeys: knuckles_configure_passkey with client_id {client_id!r}.",
            "Email, Google, Apple: run the local commands in this server's "
            "instructions; they read the secret from a file.",
            f"Finish with knuckles_check_app for {client_id!r}.",
        ],
    }


def _set_origins(session: Session, args: dict[str, Any]) -> dict[str, Any]:
    """Replace a tenant's allowed origins.

    Args:
        session: Active SQLAlchemy session.
        args: ``client_id``, ``origins``.

    Returns:
        ``{"app": {...}}``.
    """
    client = app_clients.set_origins(
        session,
        client_id=_required_string(args, "client_id"),
        allowed_origins=_string_list(args, "origins"),
    )
    return {"app": app_clients.serialize(client)}


def _configure_passkey(session: Session, args: dict[str, Any]) -> dict[str, Any]:
    """Store a tenant's WebAuthn relying party.

    Args:
        session: Active SQLAlchemy session.
        args: ``client_id``, ``origin``, optional ``rp_id``, ``rp_name``,
            ``force_rp_id``.

    Returns:
        ``{"app": {...}, "warnings": [...]}``.
    """
    client_id = _required_string(args, "client_id")
    current = app_clients.get_client(session, client_id=client_id)
    fields = app_clients.passkey_fields(
        origin=_required_string(args, "origin"),
        rp_id=_string(args, "rp_id", required=False),
        rp_name=_string(args, "rp_name", required=False) or current.app_name,
    )
    client = app_clients.update_config(
        session,
        client_id=client_id,
        updates=fields,
        force_webauthn_rp_id=_flag(args, "force_rp_id"),
    )
    warnings = []
    if fields["webauthn_origin"] not in client.allowed_origins:
        warnings.append(
            f"{fields['webauthn_origin']} is not one of the allowed origins; add it "
            "with knuckles_set_origins or passkey sign-in will be refused."
        )
    return {"app": app_clients.serialize(client), "warnings": warnings}


def _clear_provider(session: Session, args: dict[str, Any]) -> dict[str, Any]:
    """Clear one sign-in method's config from a tenant.

    Args:
        session: Active SQLAlchemy session.
        args: ``client_id``, ``group``, optional ``force_rp_id``.

    Returns:
        ``{"app": {...}}``.

    Raises:
        ValidationError: If ``group`` is not a provider group.
    """
    group = _required_string(args, "group")
    if group not in app_clients.PROVIDER_GROUPS:
        raise ValidationError(
            f"'group' must be one of {', '.join(app_clients.PROVIDER_GROUPS)}."
        )
    client = app_clients.update_config(
        session,
        client_id=_required_string(args, "client_id"),
        updates={c: None for c in app_clients.PROVIDER_GROUPS[group].columns},
        force_webauthn_rp_id=_flag(args, "force_rp_id"),
    )
    return {"app": app_clients.serialize(client)}


_CLIENT_ID = {"type": "string", "description": "The tenant's client id."}
_ORIGINS = {
    "type": "array",
    "items": {"type": "string"},
    "description": "Origins (scheme://host[:port]) the app runs on.",
}
_FORCE_RP_ID = {
    "type": "boolean",
    "description": "Allow changing an rp_id existing passkeys are bound to. "
    "Those passkeys stop working; confirm with the user first.",
}

TOOLS: dict[str, _Tool] = {
    tool.name: tool
    for tool in (
        _Tool(
            "knuckles_list_apps",
            "List tenants",
            "List every tenant (app client), with secrets redacted.",
            {},
            (),
            read_only=True,
            destructive=False,
            handler=_list_apps,
        ),
        _Tool(
            "knuckles_show_app",
            "Show tenant",
            "Show one tenant's configuration, with secrets redacted.",
            {"client_id": _CLIENT_ID},
            ("client_id",),
            read_only=True,
            destructive=False,
            handler=_show_app,
        ),
        _Tool(
            "knuckles_check_app",
            "Check tenant config",
            "Check a tenant's origins and each sign-in method (email, google, "
            "apple, passkey) the way sign-in will resolve them. Omit client_id "
            "to check every tenant.",
            {"client_id": _CLIENT_ID},
            (),
            read_only=True,
            destructive=False,
            handler=_check_app,
        ),
        _Tool(
            "knuckles_create_app",
            "Create tenant",
            "Create a tenant for an app. The client secret is NOT returned: "
            "follow next_steps to mint it into the app's .env locally.",
            {
                "client_id": {
                    "type": "string",
                    "description": "Slug, e.g. 'myapp-prod' (becomes the JWT aud).",
                },
                "name": {"type": "string", "description": "Human-readable app name."},
                "origins": _ORIGINS,
            },
            ("client_id", "name", "origins"),
            read_only=False,
            destructive=False,
            handler=_create_app,
        ),
        _Tool(
            "knuckles_set_origins",
            "Set allowed origins",
            "Replace a tenant's full list of allowed origins.",
            {"client_id": _CLIENT_ID, "origins": _ORIGINS},
            ("client_id", "origins"),
            read_only=False,
            destructive=False,
            handler=_set_origins,
        ),
        _Tool(
            "knuckles_configure_passkey",
            "Configure passkeys",
            "Set a tenant's WebAuthn relying party. The rp_id is effectively "
            "permanent once users register passkeys.",
            {
                "client_id": _CLIENT_ID,
                "origin": {
                    "type": "string",
                    "description": "Site origin for passkeys (https or localhost).",
                },
                "rp_id": {
                    "type": "string",
                    "description": "Relying-party id; defaults to the origin host.",
                },
                "rp_name": {
                    "type": "string",
                    "description": "Passkey prompt name; defaults to the app name.",
                },
                "force_rp_id": _FORCE_RP_ID,
            },
            ("client_id", "origin"),
            read_only=False,
            destructive=False,
            handler=_configure_passkey,
        ),
        _Tool(
            "knuckles_clear_provider",
            "Clear sign-in method",
            "Remove one sign-in method's configuration from a tenant.",
            {
                "client_id": _CLIENT_ID,
                "group": {
                    "type": "string",
                    "enum": list(app_clients.PROVIDER_GROUPS),
                    "description": "The sign-in method to clear.",
                },
                "force_rp_id": _FORCE_RP_ID,
            },
            ("client_id", "group"),
            read_only=False,
            destructive=True,
            handler=_clear_provider,
        ),
    )
}


# ---------------------------------------------------------------------------
# JSON-RPC dispatch
# ---------------------------------------------------------------------------


def _server_version() -> str:
    """Return the installed Knuckles version for ``serverInfo``.

    Returns:
        The package version, or ``"0.0.0"`` when not installed.
    """
    try:
        return version("knuckles")
    except PackageNotFoundError:  # pragma: no cover — always installed in CI.
        return "0.0.0"


def _result(request_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    """Build a JSON-RPC success response.

    Args:
        request_id: The request's id.
        result: The result object.

    Returns:
        The response envelope.
    """
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def error_response(request_id: Any, code: int, message: str) -> dict[str, Any]:
    """Build a JSON-RPC error response.

    Args:
        request_id: The request's id, or ``None`` if unknown.
        code: JSON-RPC error code.
        message: Error description.

    Returns:
        The response envelope.
    """
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {"code": code, "message": message},
    }


def _tool_result(
    data: dict[str, Any] | None, error: str | None = None
) -> dict[str, Any]:
    """Build a ``tools/call`` result.

    Args:
        data: Structured result on success.
        error: ``"CODE: message"`` on failure.

    Returns:
        The MCP ``CallToolResult``.
    """
    if error is not None:
        return {"content": [{"type": "text", "text": error}], "isError": True}
    return {
        "content": [{"type": "text", "text": json.dumps(data, sort_keys=True)}],
        "structuredContent": data,
        "isError": False,
    }


def _initialize(params: dict[str, Any]) -> dict[str, Any]:
    """Answer ``initialize`` with the negotiated version and capabilities.

    Args:
        params: The request params.

    Returns:
        The ``InitializeResult``.
    """
    requested = params.get("protocolVersion")
    negotiated = requested if requested in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0]
    return {
        "protocolVersion": negotiated,
        "capabilities": {"tools": {"listChanged": False}},
        "serverInfo": {
            "name": "knuckles",
            "title": "Knuckles",
            "version": _server_version(),
        },
        "instructions": INSTRUCTIONS,
    }


def _call_tool(
    session: Session, request_id: Any, params: dict[str, Any]
) -> dict[str, Any]:
    """Run ``tools/call``.

    Args:
        session: Active SQLAlchemy session.
        request_id: The request's id.
        params: The request params (``name``, ``arguments``).

    Returns:
        The JSON-RPC response: a tool result (``isError`` set on tool
        failures) or a protocol error for an unknown tool or bad params.
    """
    name = params.get("name")
    arguments = params.get("arguments", {})
    if not isinstance(name, str) or not isinstance(arguments, dict):
        return error_response(
            request_id,
            INVALID_PARAMS,
            "tools/call needs a 'name' and object 'arguments'.",
        )
    tool = TOOLS.get(name)
    if tool is None:
        hint = _SECRET_ONLY_TOOLS.get(name)
        message = f"Unknown tool {name!r}."
        if hint:
            message += f" It handles a secret, so run it locally: {hint}"
        return error_response(request_id, INVALID_PARAMS, message)

    unknown = sorted(set(arguments) - set(tool.properties))
    try:
        if unknown:
            raise ValidationError(f"Unknown argument(s): {', '.join(unknown)}.")
        data = tool.handler(session, arguments)
    except AppError as exc:
        session.rollback()
        return _result(request_id, _tool_result(None, f"{exc.code}: {exc.message}"))
    _log.info("mcp.tools_call tool=%s", name)
    return _result(request_id, _tool_result(data))


def handle_message(session: Session, message: object) -> dict[str, Any] | None:
    """Handle one JSON-RPC message posted to the hosted MCP endpoint.

    Args:
        session: Active SQLAlchemy session.
        message: The decoded JSON body.

    Returns:
        The JSON-RPC response, or ``None`` for notifications and client
        responses (the route answers those with 202 and no body).
    """
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        return error_response(
            None, INVALID_REQUEST, "Expected a single JSON-RPC 2.0 message object."
        )
    if "method" not in message:
        # A response to a server request; this server sends none.
        return None
    method = message["method"]
    request_id = message.get("id")
    if not isinstance(method, str):
        return error_response(request_id, INVALID_REQUEST, "'method' must be a string.")
    if "id" not in message:
        return None

    params = message.get("params") or {}
    if not isinstance(params, dict):
        return error_response(request_id, INVALID_PARAMS, "'params' must be an object.")

    if method == "initialize":
        return _result(request_id, _initialize(params))
    if method == "ping":
        return _result(request_id, {})
    if method == "tools/list":
        return _result(request_id, {"tools": [t.describe() for t in TOOLS.values()]})
    if method == "tools/call":
        return _call_tool(session, request_id, params)
    return error_response(request_id, METHOD_NOT_FOUND, f"Method {method!r} not found.")
