# knuckles-mcp

An [MCP](https://modelcontextprotocol.io) server that lets a coding
agent (Claude Code, Cursor, any MCP client) set up sign-in with your
[Knuckles](https://github.com/gsooter/knuckles) server: create a tenant
for an app, turn on Google, Apple, email magic links and passkeys, and
check the result, all from a conversation.

It ships with a Claude Code skill, `knuckles-setup`, that walks the
agent through the whole job, including wiring the SDK into the app.

```bash
uvx --from knuckles-cli knuckles login --url https://auth.example.com   # once; prompts for the admin token
claude mcp add knuckles -- uvx knuckles-mcp
uvx knuckles-mcp install-skill                  # optional: the setup skill
```

Then ask your agent: *"Add Knuckles sign-in with Google and passkeys to
this app."*

No uv? `pip install knuckles-mcp` gives you both commands; drop the
`uvx` prefixes.

Your Knuckles server needs `KNUCKLES_ADMIN_TOKEN` set (Decision #021).

Prefer nothing installed? Your Knuckles server also serves a smaller,
secret-free MCP endpoint at `/v1/mcp`; see the
[MCP guide](https://gsooter.github.io/knuckles/mcp#or-connect-by-url-hosted).

## How it finds your server

The same way the `knuckles` CLI does (it's installed alongside):

1. `KNUCKLES_URL` and `KNUCKLES_ADMIN_TOKEN` in the server's
   environment, e.g. `claude mcp add knuckles -e KNUCKLES_URL=... -- uvx knuckles-mcp`.
2. Otherwise the profile saved by `knuckles login`
   (`KNUCKLES_PROFILE` picks one; default `default`).

## Secrets stay out of the conversation

No tool takes a secret as an argument or returns one, so nothing
sensitive ends up in the agent's transcript or tool logs:

- `knuckles_create_app` and `knuckles_rotate_secret` write the client
  secret straight into the `.env` file you name. They won't run
  without one.
- Provider secrets are read from files on your machine: Google's
  `client_secret_*.json`, Apple's `AuthKey_<KEYID>.p8`, or a file
  holding your Resend API key. You can also set
  `KNUCKLES_RESEND_API_KEY` / `KNUCKLES_GOOGLE_CLIENT_SECRET` in the
  server's environment.
- Tenant rows come back redacted: secrets show as `*_configured`
  booleans.

## Tools

| Tool | What it does |
|---|---|
| `knuckles_doctor` | Checks the server (health, issuer, JWKS, HTTPS) and each tenant's config. Read-only. |
| `knuckles_list_apps` / `knuckles_show_app` | List tenants or show one. Read-only. |
| `knuckles_create_app` | Creates a tenant and writes `KNUCKLES_URL` / `KNUCKLES_CLIENT_ID` / `KNUCKLES_CLIENT_SECRET` into an `.env`. |
| `knuckles_set_origins` | Replaces a tenant's allowed origins. |
| `knuckles_rotate_secret` | Mints a new client secret into the `.env`; the old one stops working. |
| `knuckles_configure_email` | Resend magic-link email. Checks that the domain is verified first. |
| `knuckles_configure_google` | Google sign-in from the console's downloaded JSON. Warns about redirect URIs on disallowed origins. |
| `knuckles_configure_apple` | Sign in with Apple from the `.p8` key. Reads the key id from the filename. |
| `knuckles_configure_passkey` | WebAuthn relying party. Refuses to change an rp_id in use unless forced. |
| `knuckles_clear_provider` | Removes one sign-in method's config from a tenant. |

Errors carry the same codes as the CLI and the API
(`NOT_LOGGED_IN`, `ADMIN_API_DISABLED`, `APP_CLIENT_NOT_FOUND`,
`ENV_FILE_CONFLICT`, `EMAIL_DOMAIN_UNVERIFIED`, ...).

## Other clients

Any MCP client that launches stdio servers works. For example, in a
JSON config:

```json
{
  "mcpServers": {
    "knuckles": { "command": "uvx", "args": ["knuckles-mcp"] }
  }
}
```

## Development

```bash
pip install -e ../knuckles-cli -e ".[dev]"
pytest --cov=knuckles_mcp
```

See Decision #027 in the repo's `DECISIONS.md` for the design.

## Releasing

Bump the version in `pyproject.toml` and `__init__.py`, add a
CHANGELOG entry, merge, then push a tag:

```bash
git tag knuckles-mcp-vX.Y.Z && git push origin knuckles-mcp-vX.Y.Z
```

`.github/workflows/release-mcp.yml` tests, builds and publishes to PyPI
via Trusted Publishing.

knuckles-mcp depends on knuckles-cli, so tag the matching knuckles-cli release first.
