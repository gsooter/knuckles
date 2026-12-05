"""Tests for the hosted MCP endpoint, ``/v1/mcp`` (Decision #028).

Covers the HTTP layer only: the admin-token gate, the Origin guard,
method handling, and the JSON-vs-202 response shapes. Protocol and
tool behavior are covered in ``tests/services/test_mcp.py``.
"""

from __future__ import annotations

from typing import Any

import pytest
from flask.testing import FlaskClient

_ADMIN_TOKEN = "mcp-route-test-token"
_INIT = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {"protocolVersion": "2025-11-25", "capabilities": {}},
}


@pytest.fixture()
def admin_headers(monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    """Enable the admin surface and return matching MCP request headers.

    Args:
        monkeypatch: pytest's monkeypatch helper.

    Returns:
        Headers carrying the admin token and the MCP Accept header.
    """
    monkeypatch.setenv("KNUCKLES_ADMIN_TOKEN", _ADMIN_TOKEN)
    return {
        "X-Admin-Token": _ADMIN_TOKEN,
        "Accept": "application/json, text/event-stream",
    }


def _post(client: FlaskClient, body: Any, headers: dict[str, str]) -> Any:
    """POST a JSON body to the MCP endpoint.

    Args:
        client: Flask test client.
        body: JSON-serializable body.
        headers: Request headers.

    Returns:
        The test response.
    """
    return client.post("/v1/mcp", json=body, headers=headers)


def test_mcp_404_when_admin_surface_disabled(
    client: FlaskClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without KNUCKLES_ADMIN_TOKEN the endpoint does not exist."""
    monkeypatch.delenv("KNUCKLES_ADMIN_TOKEN", raising=False)

    response = _post(client, _INIT, {"X-Admin-Token": "anything"})

    assert response.status_code == 404


def test_mcp_401_with_wrong_token(
    client: FlaskClient, admin_headers: dict[str, str]
) -> None:
    """A wrong admin token is rejected before any protocol handling."""
    response = _post(client, _INIT, {**admin_headers, "X-Admin-Token": "nope"})

    assert response.status_code == 401
    assert response.get_json()["error"]["code"] == "UNAUTHORIZED"


def test_mcp_initialize_returns_json(
    client: FlaskClient, admin_headers: dict[str, str]
) -> None:
    """A request gets a JSON-RPC response as application/json."""
    response = _post(client, _INIT, admin_headers)

    assert response.status_code == 200
    assert response.mimetype == "application/json"
    body = response.get_json()
    assert body["id"] == 1
    assert body["result"]["protocolVersion"] == "2025-11-25"
    assert "Mcp-Session-Id" not in response.headers


def test_mcp_notification_returns_202(
    client: FlaskClient, admin_headers: dict[str, str]
) -> None:
    """Notifications are accepted with no body."""
    response = _post(
        client, {"jsonrpc": "2.0", "method": "notifications/initialized"}, admin_headers
    )

    assert response.status_code == 202
    assert response.data == b""


def test_mcp_tool_call_round_trip(
    client: FlaskClient, admin_headers: dict[str, str]
) -> None:
    """A tool call reaches the service and commits through the request."""
    created = _post(
        client,
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "knuckles_create_app",
                "arguments": {
                    "client_id": "acme-prod",
                    "name": "Acme",
                    "origins": ["http://localhost:3000"],
                },
            },
        },
        admin_headers,
    ).get_json()
    listed = _post(
        client,
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "knuckles_list_apps", "arguments": {}},
        },
        admin_headers,
    ).get_json()

    assert created["result"]["isError"] is False
    apps = listed["result"]["structuredContent"]["apps"]
    assert [a["client_id"] for a in apps] == ["acme-prod"]


def test_mcp_rejects_non_json_body(
    client: FlaskClient, admin_headers: dict[str, str]
) -> None:
    """A body that is not JSON is a JSON-RPC parse error."""
    response = client.post(
        "/v1/mcp",
        data="{not json",
        headers={**admin_headers, "Content-Type": "application/json"},
    )

    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == -32700


def test_mcp_rejects_foreign_browser_origin(
    client: FlaskClient, admin_headers: dict[str, str]
) -> None:
    """Browser requests from another origin are refused (DNS rebinding guard)."""
    response = _post(client, _INIT, {**admin_headers, "Origin": "https://evil.test"})

    assert response.status_code == 403


def test_mcp_allows_own_origin(
    client: FlaskClient, admin_headers: dict[str, str]
) -> None:
    """The server's own origin (KNUCKLES_BASE_URL) is allowed."""
    response = _post(
        client, _INIT, {**admin_headers, "Origin": "http://localhost:5001"}
    )

    assert response.status_code == 200


@pytest.mark.parametrize("method", ["get", "delete"])
def test_mcp_get_and_delete_not_allowed(
    client: FlaskClient, admin_headers: dict[str, str], method: str
) -> None:
    """No SSE stream and no sessions: GET and DELETE answer 405."""
    response = getattr(client, method)("/v1/mcp", headers=admin_headers)

    assert response.status_code == 405
    assert response.headers["Allow"] == "POST"
