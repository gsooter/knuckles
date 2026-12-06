"""Behavior of the knuckles-mcp tools against a mocked Knuckles server."""

from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path
from typing import Any

import pytest
import responses
from knuckles_cli.providers import RESEND_DOMAINS_URL
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from knuckles_mcp.server import build_server

from .conftest import ADMIN, APP_ORIGIN, BASE_URL, CallTool, app_row

SECRET_WORDS = re.compile(r"secret|password|token|api_key|private")


def _body(call: responses.Call) -> dict[str, Any]:
    """Decode a recorded request's JSON body.

    Args:
        call: A request recorded by ``responses``.

    Returns:
        The parsed body.
    """
    raw = call.request.body
    assert raw is not None
    return dict(json.loads(raw))


def _mock_server(mocked: responses.RequestsMock) -> None:
    """Register healthy discovery endpoints.

    Args:
        mocked: The active responses mock.
    """
    mocked.get(f"{BASE_URL}/health", json={"status": "ok", "database": "ok"})
    mocked.get(
        f"{BASE_URL}/.well-known/openid-configuration",
        json={"issuer": BASE_URL, "jwks_uri": f"{BASE_URL}/.well-known/jwks.json"},
    )
    mocked.get(
        f"{BASE_URL}/.well-known/jwks.json",
        json={"keys": [{"kty": "RSA", "alg": "RS256", "kid": "k1", "e": "AQAB"}]},
    )


class TestToolSurface:
    """The tool list itself."""

    def test_no_tool_accepts_a_secret_value(self, server: MCPServer[Any]) -> None:
        """Secret-looking parameters are file paths, never the secret itself."""
        tools = asyncio.run(server.list_tools())
        assert len(tools) == 11
        for tool in tools:
            for prop in tool.input_schema.get("properties", {}):
                if SECRET_WORDS.search(prop):
                    assert prop.endswith(("_file", "_json")), (tool.name, prop)

    def test_read_only_tools_are_annotated(self, server: MCPServer[Any]) -> None:
        """Lookups advertise themselves as read-only to the client."""
        tools = {t.name: t for t in asyncio.run(server.list_tools())}
        for name in ("knuckles_doctor", "knuckles_list_apps", "knuckles_show_app"):
            annotations = tools[name].annotations
            assert annotations is not None
            assert annotations.read_only_hint is True
        rotate = tools["knuckles_rotate_secret"].annotations
        assert rotate is not None
        assert rotate.destructive_hint is True


class TestLookups:
    """Doctor, list and show."""

    def test_doctor_checks_server_and_tenants(
        self, call: CallTool, mocked: responses.RequestsMock
    ) -> None:
        """Doctor reports server checks plus one block per tenant."""
        _mock_server(mocked)
        mocked.get(ADMIN, json={"data": [app_row()]})
        mocked.get(f"{ADMIN}/my-site", json={"data": app_row()})
        result = call("knuckles_doctor")
        names = [c["name"] for c in result["checks"]]
        assert "health" in names
        assert "my-site: origins" in names
        assert result["summary"]["fail"] == 0

    def test_list_and_show_apps(
        self, call: CallTool, mocked: responses.RequestsMock
    ) -> None:
        """List wraps rows under ``apps``; show returns one row."""
        mocked.get(ADMIN, json={"data": [app_row()]})
        mocked.get(f"{ADMIN}/my-site", json={"data": app_row()})
        assert call("knuckles_list_apps")["apps"][0]["client_id"] == "my-site"
        assert call("knuckles_show_app", client_id="my-site")["app_name"] == "My Site"

    def test_not_logged_in_is_a_tool_error(self, tmp_path: Path) -> None:
        """Without a server configured, tools fail with the CLI's error code."""
        server = build_server(env={"KNUCKLES_CONFIG": str(tmp_path / "none.json")})
        with pytest.raises(ToolError, match="NOT_LOGGED_IN"):
            asyncio.run(server.call_tool("knuckles_list_apps", {}))

    def test_server_error_codes_pass_through(
        self, call: CallTool, mocked: responses.RequestsMock
    ) -> None:
        """An API error surfaces with its code."""
        mocked.get(
            f"{ADMIN}/nope",
            status=404,
            json={"error": {"code": "APP_CLIENT_NOT_FOUND", "message": "No such app."}},
        )
        with pytest.raises(ToolError, match="APP_CLIENT_NOT_FOUND"):
            call("knuckles_show_app", client_id="nope")


class TestTenantSecrets:
    """Create and rotate keep the client secret out of the result."""

    def test_create_writes_env_and_hides_secret(
        self, call: CallTool, mocked: responses.RequestsMock, tmp_path: Path
    ) -> None:
        """The secret lands in the .env file and nowhere in the result."""
        mocked.post(
            ADMIN,
            status=201,
            json={"data": {**app_row(), "client_secret": "s3cret-value"}},
        )
        env_file = tmp_path / ".env"
        result = call(
            "knuckles_create_app",
            client_id="my-site",
            name="My Site",
            origins=["https://app.example.com/some/path"],
            env_file=str(env_file),
        )
        assert "s3cret-value" not in json.dumps(result)
        assert result["env_file"] == str(env_file)
        assert any("knuckles_configure_passkey" in s for s in result["next_steps"])
        text = env_file.read_text()
        assert "KNUCKLES_CLIENT_SECRET=s3cret-value" in text
        assert f"KNUCKLES_URL={BASE_URL}" in text
        assert _body(mocked.calls[0])["allowed_origins"] == [APP_ORIGIN]

    def test_create_requires_an_env_file(self, call: CallTool) -> None:
        """There is no way to have the secret returned instead."""
        with pytest.raises(ToolError):
            call("knuckles_create_app", client_id="x", name="X", origins=[APP_ORIGIN])

    def test_create_refuses_a_conflicting_env_before_creating(
        self, call: CallTool, mocked: responses.RequestsMock, tmp_path: Path
    ) -> None:
        """A different client id already in .env stops the call untouched."""
        env_file = tmp_path / ".env"
        env_file.write_text("KNUCKLES_CLIENT_ID=other-app\n")
        with pytest.raises(ToolError, match="ENV_FILE_CONFLICT"):
            call(
                "knuckles_create_app",
                client_id="my-site",
                name="My Site",
                origins=[APP_ORIGIN],
                env_file=str(env_file),
            )
        assert len(mocked.calls) == 0

    def test_rotate_writes_only_to_env(
        self, call: CallTool, mocked: responses.RequestsMock, tmp_path: Path
    ) -> None:
        """Rotation replaces the secret in .env when overwrite is set."""
        env_file = tmp_path / ".env"
        env_file.write_text("KNUCKLES_CLIENT_SECRET=old\n")
        mocked.post(
            f"{ADMIN}/my-site/rotate-secret",
            json={"data": {"client_id": "my-site", "client_secret": "new-secret"}},
        )
        result = call(
            "knuckles_rotate_secret",
            client_id="my-site",
            env_file=str(env_file),
            overwrite=True,
        )
        assert "new-secret" not in json.dumps(result)
        assert "KNUCKLES_CLIENT_SECRET=new-secret" in env_file.read_text()

    def test_set_origins(self, call: CallTool, mocked: responses.RequestsMock) -> None:
        """Origins are normalized before being sent."""
        mocked.put(f"{ADMIN}/my-site/origins", json={"data": app_row()})
        call(
            "knuckles_set_origins",
            client_id="my-site",
            origins=["https://app.example.com/login"],
        )
        assert _body(mocked.calls[0])["allowed_origins"] == [APP_ORIGIN]


class TestProviders:
    """Provider tools read secrets from files or the server's env."""

    def _patch(self, mocked: responses.RequestsMock, **row: Any) -> None:
        """Register the tenant GET and PATCH endpoints.

        Args:
            mocked: The active responses mock.
            **row: Overrides for the returned row.
        """
        mocked.get(f"{ADMIN}/my-site", json={"data": app_row()})
        mocked.patch(f"{ADMIN}/my-site", json={"data": app_row(**row)})

    def test_email_reads_key_from_file(
        self, call: CallTool, mocked: responses.RequestsMock, tmp_path: Path
    ) -> None:
        """The key file's content is sent to Knuckles, not returned."""
        key_file = tmp_path / "resend.key"
        key_file.write_text("re_file_key\n")
        mocked.get(
            RESEND_DOMAINS_URL,
            json={"data": [{"name": "mail.example.com", "status": "verified"}]},
        )
        self._patch(mocked, resend_api_key_configured=True)
        result = call(
            "knuckles_configure_email",
            client_id="my-site",
            from_email="My Site <signin@mail.example.com>",
            api_key_file=str(key_file),
        )
        assert "re_file_key" not in json.dumps(result)
        patch = _body(mocked.calls[-1])
        assert patch["resend_api_key"] == "re_file_key"
        assert result["warnings"] == []

    def test_email_falls_back_to_server_env(
        self, env: dict[str, str], mocked: responses.RequestsMock
    ) -> None:
        """``KNUCKLES_RESEND_API_KEY`` in the server env supplies the key."""
        env["KNUCKLES_RESEND_API_KEY"] = "re_env_key"
        self._patch(mocked)
        asyncio.run(
            build_server(env=env).call_tool(
                "knuckles_configure_email",
                {
                    "client_id": "my-site",
                    "from_email": "signin@mail.example.com",
                    "verify_domain": False,
                },
            )
        )
        assert _body(mocked.calls[-1])["resend_api_key"] == "re_env_key"

    def test_email_without_a_key_explains_how(self, call: CallTool) -> None:
        """No file and no env var is an INVALID_INPUT error naming both."""
        with pytest.raises(ToolError, match="KNUCKLES_RESEND_API_KEY"):
            call(
                "knuckles_configure_email",
                client_id="my-site",
                from_email="signin@mail.example.com",
            )

    def test_unverified_domain_is_refused(
        self, call: CallTool, mocked: responses.RequestsMock, tmp_path: Path
    ) -> None:
        """Resend reporting the domain pending stops the update."""
        key_file = tmp_path / "resend.key"
        key_file.write_text("re_key")
        mocked.get(
            RESEND_DOMAINS_URL,
            json={"data": [{"name": "mail.example.com", "status": "pending"}]},
        )
        with pytest.raises(ToolError, match="EMAIL_DOMAIN_UNVERIFIED"):
            call(
                "knuckles_configure_email",
                client_id="my-site",
                from_email="signin@mail.example.com",
                api_key_file=str(key_file),
            )

    def test_google_from_console_json_warns_on_redirect(
        self, call: CallTool, mocked: responses.RequestsMock, google_json: Path
    ) -> None:
        """A redirect URI outside the allowed origins produces a warning."""
        self._patch(mocked, google_oauth_client_id="123.apps.googleusercontent.com")
        result = call(
            "knuckles_configure_google",
            client_id="my-site",
            client_secret_json=str(google_json),
        )
        assert "GOCSPX-test" not in json.dumps(result)
        assert _body(mocked.calls[-1])["google_oauth_client_secret"] == "GOCSPX-test"
        assert "https://other.example.com" in result["warnings"][0]

    def test_google_manual_reads_secret_file(
        self, call: CallTool, mocked: responses.RequestsMock, tmp_path: Path
    ) -> None:
        """Manual entry takes the id inline and the secret from a file."""
        secret = tmp_path / "google.secret"
        secret.write_text("GOCSPX-manual")
        self._patch(mocked)
        call(
            "knuckles_configure_google",
            client_id="my-site",
            google_client_id="abc.apps.googleusercontent.com",
            client_secret_file=str(secret),
        )
        body = _body(mocked.calls[-1])
        assert body["google_oauth_client_id"] == "abc.apps.googleusercontent.com"
        assert body["google_oauth_client_secret"] == "GOCSPX-manual"

    def test_google_needs_json_or_client_id(self, call: CallTool) -> None:
        """Calling with neither source is an INVALID_INPUT error."""
        with pytest.raises(ToolError, match="INVALID_INPUT"):
            call("knuckles_configure_google", client_id="my-site")

    def test_apple_from_p8(
        self, call: CallTool, mocked: responses.RequestsMock, apple_p8: Path
    ) -> None:
        """The key id comes from the filename; the key is never returned."""
        self._patch(mocked, apple_oauth_private_key_configured=True)
        result = call(
            "knuckles_configure_apple",
            client_id="my-site",
            services_id="com.example.web",
            team_id="AB12CD34EF",
            p8_file=str(apple_p8),
        )
        body = _body(mocked.calls[-1])
        assert body["apple_oauth_key_id"] == "ABCDE12345"
        assert "PRIVATE KEY" not in json.dumps(result)

    def test_missing_file_is_invalid_input(
        self, call: CallTool, tmp_path: Path
    ) -> None:
        """A path that does not exist is reported, not raised raw."""
        with pytest.raises(ToolError, match="INVALID_INPUT"):
            call(
                "knuckles_configure_apple",
                client_id="my-site",
                services_id="com.example.web",
                team_id="AB12CD34EF",
                p8_file=str(tmp_path / "AuthKey_NOPE123456.p8"),
            )

    def test_passkey(self, call: CallTool, mocked: responses.RequestsMock) -> None:
        """The rp_id defaults to the origin host and rp_name to the app name."""
        self._patch(mocked)
        call("knuckles_configure_passkey", client_id="my-site", origin=APP_ORIGIN)
        body = _body(mocked.calls[-1])
        assert body["webauthn_rp_id"] == "app.example.com"
        assert body["webauthn_rp_name"] == "My Site"
        assert body["force_webauthn_rp_id"] is False

    def test_clear_provider(
        self, call: CallTool, mocked: responses.RequestsMock
    ) -> None:
        """Clearing nulls every column of the group."""
        mocked.patch(f"{ADMIN}/my-site", json={"data": app_row()})
        call("knuckles_clear_provider", client_id="my-site", group="google")
        assert _body(mocked.calls[-1]) == {
            "google_oauth_client_id": None,
            "google_oauth_client_secret": None,
        }
