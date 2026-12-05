# Changelog

All notable changes to `knuckles-mcp` are recorded here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
the project adheres to [Semantic Versioning](https://semver.org/).
0.x releases are pre-stable.

## [Unreleased]

## [0.1.0]

### Added

- Stdio MCP server with eleven tools: `knuckles_doctor`,
  `knuckles_list_apps`, `knuckles_show_app`, `knuckles_create_app`,
  `knuckles_set_origins`, `knuckles_rotate_secret`,
  `knuckles_configure_email`, `knuckles_configure_google`,
  `knuckles_configure_apple`, `knuckles_configure_passkey`,
  `knuckles_clear_provider`.
- No tool takes or returns a secret: tenant credentials go to an
  `.env` file, provider secrets are read from local files or the
  server's environment.
- Bundled `knuckles-setup` Claude Code skill, installed with
  `knuckles-mcp install-skill`.

Built on `knuckles-cli` 0.2's `knuckles_cli.ops` (Decision #027).
