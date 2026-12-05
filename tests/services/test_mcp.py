"""Tests for :mod:`knuckles.services.mcp` (the hosted MCP endpoint, Decision #028).

Drives :func:`handle_message` with raw JSON-RPC messages, the same
shape the ``POST /v1/mcp`` route hands it, and checks both the
protocol envelope and each tool's effect on the database.
"""

from __future__ import annotations

import json
import re
from typing import Any

import pytest
from sqlalchemy.orm import Session

from knuckles.data.repositories import auth as repo
from knuckles.services import app_clients, mcp

_SECRET_KEYS = re.compile(r"secret|private|api_key|password", re.IGNORECASE)


def _rpc(
    db_session: Session, method: str, params: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Send one JSON-RPC request and return the response envelope.

    Args:
        db_session: Active SQLAlchemy session.
        method: JSON-RPC method name.
        params: Optional params object.

    Returns:
        The JSON-RPC response dict.
    """
    message: dict[str, Any] = {"jsonrpc": "2.0", "id": 7, "method": method}
    if params is not None:
        message["params"] = params
    response = mcp.handle_message(db_session, message)
    assert response is not None
    assert response["jsonrpc"] == "2.0"
    assert response["id"] == 7
    return response


def _call(db_session: Session, tool: str, /, **arguments: Any) -> dict[str, Any]:
    """Call a tool and return its ``result`` object.

    Args:
        db_session: Active SQLAlchemy session.
        tool: Tool name.
        **arguments: Tool arguments.

    Returns:
        The ``tools/call`` result (``content``, ``structuredContent``,
        ``isError``).
    """
    response = _rpc(db_session, "tools/call", {"name": tool, "arguments": arguments})
    assert "result" in response, response
    result: dict[str, Any] = response["result"]
    if result["isError"]:
        assert "structuredContent" not in result
    else:
        # Text content mirrors the structured content for older clients.
        assert json.loads(result["content"][0]["text"]) == result["structuredContent"]
    return result


def _register(db_session: Session, client_id: str = "acme-prod") -> None:
    """Register a tenant through the service.

    Args:
        db_session: Active SQLAlchemy session.
        client_id: Client id for the new tenant.
    """
    app_clients.register(
        db_session,
        client_id=client_id,
        app_name=f"App {client_id}",
        allowed_origins=["http://localhost:3000"],
    )


# ---------------------------------------------------------------------------
# Protocol
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("version", ["2025-03-26", "2025-06-18", "2025-11-25"])
def test_initialize_echoes_supported_version(db_session: Session, version: str) -> None:
    """A supported requested version is echoed back."""
    result = _rpc(
        db_session,
        "initialize",
        {"protocolVersion": version, "capabilities": {}, "clientInfo": {"name": "t"}},
    )["result"]

    assert result["protocolVersion"] == version
    assert result["capabilities"] == {"tools": {"listChanged": False}}
    assert result["serverInfo"]["name"] == "knuckles"
    assert "secret" in result["instructions"]


def test_initialize_offers_latest_for_unknown_version(db_session: Session) -> None:
    """An unsupported requested version gets the server's latest."""
    result = _rpc(db_session, "initialize", {"protocolVersion": "1999-01-01"})["result"]

    assert result["protocolVersion"] == mcp.PROTOCOL_VERSIONS[0]


def test_ping(db_session: Session) -> None:
    """Ping returns an empty result."""
    assert _rpc(db_session, "ping")["result"] == {}


def test_notifications_and_responses_get_no_reply(db_session: Session) -> None:
    """Messages without an id (or client responses) produce no body."""
    assert (
        mcp.handle_message(
            db_session, {"jsonrpc": "2.0", "method": "notifications/initialized"}
        )
        is None
    )
    assert (
        mcp.handle_message(db_session, {"jsonrpc": "2.0", "id": 1, "result": {}})
        is None
    )


def test_unknown_method(db_session: Session) -> None:
    """Unknown methods (including 2026 discovery) are method-not-found."""
    error = _rpc(db_session, "server/discover")["error"]

    assert error["code"] == -32601


@pytest.mark.parametrize(
    "message",
    [
        [],
        [{"jsonrpc": "2.0", "id": 1, "method": "ping"}],
        "ping",
        {"id": 1, "method": "ping"},
        {"jsonrpc": "2.0", "id": 1, "method": 5},
    ],
)
def test_malformed_messages_are_invalid_requests(
    db_session: Session, message: object
) -> None:
    """Batches, non-objects and bad envelopes are -32600."""
    response = mcp.handle_message(db_session, message)

    assert response is not None
    assert response["error"]["code"] == -32600


def test_tools_list_matches_the_hosted_surface(db_session: Session) -> None:
    """Exactly the secret-free tools are offered, with schemas and hints."""
    tools = _rpc(db_session, "tools/list")["result"]["tools"]
    by_name = {tool["name"]: tool for tool in tools}

    assert set(by_name) == {
        "knuckles_list_apps",
        "knuckles_show_app",
        "knuckles_check_app",
        "knuckles_create_app",
        "knuckles_set_origins",
        "knuckles_configure_passkey",
        "knuckles_clear_provider",
    }
    for tool in tools:
        assert tool["inputSchema"]["type"] == "object"
        assert tool["description"]
        for param in tool["inputSchema"]["properties"]:
            assert not _SECRET_KEYS.search(param), (tool["name"], param)
    assert by_name["knuckles_list_apps"]["annotations"]["readOnlyHint"] is True
    assert by_name["knuckles_clear_provider"]["annotations"]["destructiveHint"] is True
    assert by_name["knuckles_create_app"]["annotations"]["readOnlyHint"] is False


def test_tools_call_unknown_tool_is_invalid_params(db_session: Session) -> None:
    """Calling a tool that does not exist is a protocol error."""
    error = _rpc(
        db_session, "tools/call", {"name": "knuckles_rotate_secret", "arguments": {}}
    )["error"]

    assert error["code"] == -32602
    assert "knuckles apps rotate-secret" in error["message"]


@pytest.mark.parametrize(
    "params", [None, {"arguments": {}}, {"name": "x", "arguments": []}]
)
def test_tools_call_bad_params(db_session: Session, params: Any) -> None:
    """A tools/call without a name or with non-object arguments is -32602."""
    error = _rpc(db_session, "tools/call", params)["error"]

    assert error["code"] == -32602


# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------


def test_list_and_show_apps(db_session: Session) -> None:
    """Read tools return redacted rows."""
    _register(db_session)

    listed = _call(db_session, "knuckles_list_apps")["structuredContent"]
    shown = _call(db_session, "knuckles_show_app", client_id="acme-prod")

    assert [a["client_id"] for a in listed["apps"]] == ["acme-prod"]
    assert shown["isError"] is False
    assert shown["structuredContent"]["app"]["resend_api_key_configured"] is False


def test_tool_errors_carry_the_error_code(db_session: Session) -> None:
    """Service errors become isError results with the public code."""
    result = _call(db_session, "knuckles_show_app", client_id="missing")

    assert result["isError"] is True
    assert result["content"][0]["text"].startswith("APP_CLIENT_NOT_FOUND:")


@pytest.mark.parametrize(
    "arguments",
    [{}, {"client_id": 5}, {"client_id": "acme-prod", "surprise": True}],
)
def test_tool_argument_validation(db_session: Session, arguments: Any) -> None:
    """Missing, mistyped or unknown arguments are tool errors the model can fix."""
    result = _call(db_session, "knuckles_show_app", **arguments)

    assert result["isError"] is True
    assert result["content"][0]["text"].startswith("VALIDATION_ERROR:")


def test_create_app_never_returns_a_secret(db_session: Session) -> None:
    """The tenant is created, but its secret is discarded, not returned."""
    result = _call(
        db_session,
        "knuckles_create_app",
        client_id="acme-prod",
        name="Acme",
        origins=["http://localhost:3000"],
    )

    data = result["structuredContent"]
    assert result["isError"] is False
    assert repo.get_app_client(db_session, "acme-prod") is not None
    assert data["client_secret_delivered"] is False
    assert data["env"] == {
        "KNUCKLES_URL": "http://localhost:5001",
        "KNUCKLES_CLIENT_ID": "acme-prod",
    }
    assert "client_secret" not in data["app"]
    assert any(
        "knuckles apps rotate-secret acme-prod --env-file .env" in step
        for step in data["next_steps"]
    )
    row = repo.get_app_client(db_session, "acme-prod")
    assert row is not None
    assert row.client_secret_hash not in json.dumps(data)


def test_create_app_rejects_duplicates(db_session: Session) -> None:
    """Service validation surfaces as a tool error."""
    _register(db_session)

    result = _call(
        db_session, "knuckles_create_app", client_id="acme-prod", name="X", origins=[]
    )

    assert result["isError"] is True
    assert "already exists" in result["content"][0]["text"]


def test_set_origins(db_session: Session) -> None:
    """Origins are replaced and normalized."""
    _register(db_session)

    app = _call(
        db_session,
        "knuckles_set_origins",
        client_id="acme-prod",
        origins=["https://acme.test:443", "http://localhost:3000"],
    )["structuredContent"]["app"]

    assert app["allowed_origins"] == ["https://acme.test", "http://localhost:3000"]


def test_configure_passkey_defaults_and_warns(db_session: Session) -> None:
    """rp_name defaults to the app name; an unlisted origin warns."""
    _register(db_session)

    data = _call(
        db_session,
        "knuckles_configure_passkey",
        client_id="acme-prod",
        origin="https://acme.test",
    )["structuredContent"]

    assert data["app"]["webauthn_rp_id"] == "acme.test"
    assert data["app"]["webauthn_rp_name"] == "App acme-prod"
    assert any("allowed origins" in w for w in data["warnings"])


def test_configure_passkey_rejects_insecure_origin(db_session: Session) -> None:
    """Passkeys need https (or localhost)."""
    _register(db_session)

    result = _call(
        db_session,
        "knuckles_configure_passkey",
        client_id="acme-prod",
        origin="http://acme.test",
    )

    assert result["isError"] is True


def test_clear_provider(db_session: Session) -> None:
    """Clearing a group NULLs every column in it."""
    _register(db_session)
    _call(
        db_session,
        "knuckles_configure_passkey",
        client_id="acme-prod",
        origin="http://localhost:3000",
    )

    app = _call(
        db_session, "knuckles_clear_provider", client_id="acme-prod", group="passkey"
    )["structuredContent"]["app"]

    assert app["webauthn_rp_id"] is None
    assert app["webauthn_origin"] is None


def test_clear_provider_rejects_unknown_group(db_session: Session) -> None:
    """Only the four provider groups can be cleared."""
    _register(db_session)

    result = _call(
        db_session, "knuckles_clear_provider", client_id="acme-prod", group="spotify"
    )

    assert result["isError"] is True


def test_check_app_one_and_all(db_session: Session) -> None:
    """Checks run for one tenant or all, with a summary."""
    _register(db_session, "acme-prod")
    _register(db_session, "beta-prod")

    one = _call(db_session, "knuckles_check_app", client_id="acme-prod")
    every = _call(db_session, "knuckles_check_app")["structuredContent"]

    names = {c["name"] for c in one["structuredContent"]["checks"]}
    assert names == {
        f"acme-prod: {g}" for g in ("origins", "email", "google", "apple", "passkey")
    }
    assert len(every["checks"]) == 10
    assert sum(every["summary"].values()) == 10


def test_failed_write_rolls_back(
    db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A tool error rolls the session back so nothing half-done commits."""
    _register(db_session)
    rolled_back: list[bool] = []
    monkeypatch.setattr(db_session, "rollback", lambda: rolled_back.append(True))

    _call(db_session, "knuckles_show_app", client_id="missing")

    assert rolled_back == [True]


@pytest.mark.parametrize(
    ("tool", "arguments"),
    [
        ("knuckles_set_origins", {"client_id": "acme-prod", "origins": "x"}),
        (
            "knuckles_clear_provider",
            {"client_id": "acme-prod", "group": "email", "force_rp_id": "yes"},
        ),
    ],
)
def test_mistyped_list_and_flag_arguments(
    db_session: Session, tool: str, arguments: dict[str, Any]
) -> None:
    """Lists and booleans are type-checked like strings."""
    _register(db_session)

    result = _call(db_session, tool, **arguments)

    assert result["isError"] is True
    assert result["content"][0]["text"].startswith("VALIDATION_ERROR:")


def test_non_object_params_are_invalid(db_session: Session) -> None:
    """A request whose params is not an object is -32602."""
    response = mcp.handle_message(
        db_session, {"jsonrpc": "2.0", "id": 1, "method": "ping", "params": [1]}
    )

    assert response is not None
    assert response["error"]["code"] == -32602
