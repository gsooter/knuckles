"""Shared fixtures for the knuckles-mcp test suite."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
import responses
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from mcp.server.mcpserver import MCPServer

from knuckles_mcp.server import build_server

BASE_URL = "https://auth.example.com"
ADMIN = f"{BASE_URL}/v1/admin/app-clients"
ADMIN_TOKEN = "admin-secret-token"
APP_ORIGIN = "https://app.example.com"

CallTool = Callable[..., dict[str, Any]]


def app_row(**overrides: Any) -> dict[str, Any]:
    """Build a redacted app-client row shaped like the admin API's.

    Args:
        **overrides: Fields to replace on the default row.

    Returns:
        A dict matching the admin API's serialized row.
    """
    row: dict[str, Any] = {
        "client_id": "my-site",
        "app_name": "My Site",
        "allowed_origins": [APP_ORIGIN],
        "created_at": "2026-12-05T00:00:00+00:00",
        "resend_from_email": None,
        "google_oauth_client_id": None,
        "apple_oauth_client_id": None,
        "apple_oauth_team_id": None,
        "apple_oauth_key_id": None,
        "webauthn_rp_id": None,
        "webauthn_rp_name": None,
        "webauthn_origin": None,
        "resend_api_key_configured": False,
        "google_oauth_client_secret_configured": False,
        "apple_oauth_private_key_configured": False,
    }
    row.update(overrides)
    return row


@pytest.fixture()
def env(tmp_path: Path) -> dict[str, str]:
    """Return a server environment pointing at the mock Knuckles.

    Args:
        tmp_path: Per-test temporary directory.

    Returns:
        Environment mapping handed to :func:`build_server`.
    """
    return {
        "KNUCKLES_URL": BASE_URL,
        "KNUCKLES_ADMIN_TOKEN": ADMIN_TOKEN,
        "KNUCKLES_CONFIG": str(tmp_path / "config.json"),
    }


@pytest.fixture()
def mocked() -> Iterator[responses.RequestsMock]:
    """Yield an active ``responses`` mock per test.

    Yields:
        An active :class:`responses.RequestsMock`.
    """
    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        yield rsps


@pytest.fixture()
def server(env: dict[str, str]) -> MCPServer[Any]:
    """Build the MCP server against the test environment.

    Args:
        env: The server environment.

    Returns:
        A configured server.
    """
    return build_server(env=env)


@pytest.fixture()
def call(server: MCPServer[Any]) -> CallTool:
    """Return a helper that calls a tool and returns its structured result.

    Args:
        server: The server under test.

    Returns:
        A callable taking a tool name and keyword arguments.
    """

    def _call(tool: str, /, **arguments: Any) -> dict[str, Any]:
        """Invoke one tool synchronously.

        Args:
            tool: Tool name.
            **arguments: Tool arguments.

        Returns:
            The tool's structured content.
        """
        result = asyncio.run(server.call_tool(tool, arguments))
        structured = getattr(result, "structured_content", None)
        assert isinstance(structured, dict), result
        return structured

    return _call


@pytest.fixture()
def apple_p8(tmp_path: Path) -> Path:
    """Write a valid P-256 PKCS#8 key named like Apple's download.

    Args:
        tmp_path: Per-test temporary directory.

    Returns:
        Path to ``AuthKey_ABCDE12345.p8``.
    """
    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    path = tmp_path / "AuthKey_ABCDE12345.p8"
    path.write_bytes(pem)
    return path


@pytest.fixture()
def google_json(tmp_path: Path) -> Path:
    """Write a Google Cloud ``client_secret_*.json`` web-client file.

    Its one redirect URI is on an origin the tenant does not allow.

    Args:
        tmp_path: Per-test temporary directory.

    Returns:
        Path to the JSON file.
    """
    path = tmp_path / "client_secret_123.apps.googleusercontent.com.json"
    path.write_text(
        json.dumps(
            {
                "web": {
                    "client_id": "123.apps.googleusercontent.com",
                    "client_secret": "GOCSPX-test",
                    "redirect_uris": ["https://other.example.com/auth/callback"],
                }
            }
        )
    )
    return path
