"""The ``knuckles-mcp`` command line: run the server or install the skill."""

from __future__ import annotations

from pathlib import Path

import pytest

import knuckles_mcp.server as server_mod
from knuckles_mcp.server import main


def test_install_skill_copies_the_bundled_skill(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The skill lands at <dest>/knuckles-setup/SKILL.md."""
    assert main(["install-skill", "--dest", str(tmp_path)]) == 0
    installed = tmp_path / "knuckles-setup" / "SKILL.md"
    assert installed.read_text().startswith("---\nname: knuckles-setup\n")
    assert str(installed) in capsys.readouterr().out


def test_install_skill_refuses_to_overwrite_edits(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A changed local copy is kept unless --force is given."""
    target = tmp_path / "knuckles-setup" / "SKILL.md"
    target.parent.mkdir()
    target.write_text("my edits")
    assert main(["install-skill", "--dest", str(tmp_path)]) == 1
    assert target.read_text() == "my edits"
    assert "--force" in capsys.readouterr().err
    assert main(["install-skill", "--dest", str(tmp_path), "--force"]) == 0
    assert target.read_text() != "my edits"


def test_no_arguments_runs_the_stdio_server(monkeypatch: pytest.MonkeyPatch) -> None:
    """Bare ``knuckles-mcp`` (how MCP clients launch it) starts the server."""
    ran: list[bool] = []

    class _Fake:
        """Stand-in server recording ``run``."""

        def run(self) -> None:
            """Record that the server was started."""
            ran.append(True)

    monkeypatch.setattr(server_mod, "build_server", lambda env=None: _Fake())
    assert main([]) == 0
    assert ran == [True]
