---
name: knuckles-setup
description: Add sign-in (Google, Apple, email magic link, passkeys) to an app using a Knuckles identity server, end to end — create the tenant, configure each sign-in method, wire the SDK into the app, and verify with doctor. Use when the user asks to add login, sign-in, auth, or Knuckles to an app, or to set up or fix a Knuckles tenant. Needs the knuckles MCP server (knuckles-mcp).
---

# Set up Knuckles sign-in for an app

Knuckles is a self-hosted identity server. An app (a "tenant", or app
client) sends people to it to sign in and gets back an RS256 access
token plus a rotating refresh token. The app verifies access tokens
locally against Knuckles' JWKS, so there's no per-request call.

You drive setup through the `knuckles_*` MCP tools. If they aren't
available, tell the user to install the server (see "Install" below)
and stop.

## Rules

- **Never handle a secret in the conversation.** Don't ask the user to
  paste a client secret, API key, or private key, and never put one in
  a tool argument, a shell command, or a file you write by hand. The
  tools take *file paths* for secrets and write tenant credentials to
  `.env` themselves. If the user pastes a secret anyway, don't repeat
  it; suggest they rotate it.
- **The client secret is server-side only.** It belongs in the app's
  backend environment, never in a browser bundle or a `NEXT_PUBLIC_*` /
  `VITE_*` variable.
- **Check before you change.** Call `knuckles_list_apps` before
  creating a tenant, and `knuckles_show_app` before reconfiguring one.
- **Passkey rp_id is permanent in practice.** Changing it signs out
  every registered passkey. Never pass `force_rp_id` unless the user
  explicitly asks after you've explained that.
- **Finish with `knuckles_doctor`.** Fix every `fail`; explain every
  `warn`.

## Steps

**Hosted server?** If the `knuckles` tools include `knuckles_check_app`
but not `knuckles_doctor`, you are connected to the hosted endpoint
(`/v1/mcp`), which never handles secrets. (Connect it by URL; the user
approves it once in the browser.) Follow the same steps with these
swaps:
- Use `knuckles_check_app` wherever this skill says `knuckles_doctor`.
- `knuckles_create_app` takes no `env_file` and returns no secret. Add
  its `env` values to the app's `.env`, then run the `rotate-secret`
  command from its `next_steps` in the user's terminal to put the
  client secret into `.env`.
- Email, Google and Apple: run the `knuckles providers ...` commands
  from the server's instructions in the user's terminal, pointing at
  the files the user downloaded. Passkeys work through
  `knuckles_configure_passkey` as usual.

### 1. Look at the app and the server

1. Work out the app's stack (Python: Flask / FastAPI / Django;
   TypeScript: Next.js / Express / Hono), where its backend `.env`
   lives, and every origin it runs on (production URL plus local dev,
   e.g. `http://localhost:3000`).
2. Call `knuckles_doctor` with no arguments. If it fails with
   `NOT_LOGGED_IN` or `ADMIN_API_DISABLED`, see "Troubleshooting".
3. Call `knuckles_list_apps`. If a tenant for this app already exists,
   reuse it rather than creating a duplicate.

### 2. Create the tenant

Confirm the tenant id, display name, and origins with the user, then
call `knuckles_create_app` with the absolute path of the app's backend
`.env`. It writes `KNUCKLES_URL`, `KNUCKLES_CLIENT_ID`, and
`KNUCKLES_CLIENT_SECRET` there. Make sure that `.env` is gitignored.

If it fails with `ENV_FILE_CONFLICT`, the file already holds different
Knuckles values. Ask the user before retrying with `overwrite: true`.

### 3. Turn on sign-in methods

Ask which methods the user wants. Each needs something only the user
can get from a provider console; tell them exactly what to fetch, then
ask for the **file path**.

**Email magic links (Resend)**
- The user adds their sending domain at resend.com/domains and waits
  for **Verified**, then saves an API key to a file (e.g.
  `~/.config/knuckles/resend.key`).
- Call `knuckles_configure_email` with `from_email` (e.g.
  `"My App <signin@mail.my-app.com>"`) and `api_key_file`.
- `EMAIL_DOMAIN_UNVERIFIED` means the DNS records aren't verified yet.

**Sign in with Google**
- In Google Cloud Console → APIs & Services → Credentials, the user
  creates an OAuth client of type **Web application**, adds the app's
  callback URL (e.g. `https://my-app.com/auth/google/callback`, plus
  the localhost one) as an authorized redirect URI, and clicks
  **Download JSON**.
- Call `knuckles_configure_google` with `client_secret_json`.
- A warning about a redirect origin means that origin isn't allowed on
  the tenant; add it with `knuckles_set_origins` (pass the full list).

**Sign in with Apple**
- In the Apple Developer portal the user needs: the **team id**; a
  **Services ID** for the website with Sign in with Apple enabled and
  the app's domain and return URL registered; and a **key** with Sign
  in with Apple enabled, downloaded once as `AuthKey_<KEYID>.p8`.
- Call `knuckles_configure_apple` with `services_id`, `team_id`, and
  `p8_file`. The key id is read from the filename.

**Passkeys**
- Call `knuckles_configure_passkey` with the production `origin`. The
  rp_id defaults to its host. To share passkeys across subdomains, use
  the parent domain as `rp_id`. Passkeys only work on HTTPS and on
  `localhost`.

### 4. Wire the app

Install the SDK in the backend:
- Python: `pip install knuckles-client`
- TypeScript: `@knuckles/client` isn't on npm yet; vendor it from
  `packages/knuckles-client-ts` in the Knuckles repo, or call the HTTP
  API directly.

Build one client from the three env vars:

```python
from knuckles_client import KnucklesClient

knuckles = KnucklesClient(
    base_url=os.environ["KNUCKLES_URL"],
    client_id=os.environ["KNUCKLES_CLIENT_ID"],
    client_secret=os.environ["KNUCKLES_CLIENT_SECRET"],
)
```

Then add, following the app's existing conventions:
1. **Ceremony routes** on the backend for each enabled method. They
   call `knuckles.<method>.start(...)` and `.complete(...)` (or
   `magic_link.start` / `magic_link.verify`; `passkey.sign_in_begin` /
   `sign_in_complete`), and return the token pair. Callback URLs must
   be on an allowed origin and match what's registered with
   Google/Apple.
2. **Auth middleware** that reads `Authorization: Bearer <token>`,
   calls `knuckles.verify_access_token(token)`, and uses `claims["sub"]`
   as the user id. Treat `KnucklesTokenExpiredError` as "refresh and
   retry", any other `KnucklesTokenError` as 401.
3. **Refresh**: `knuckles.refresh(refresh_token)` returns a new pair.
   **Always store the new refresh token**; the old one is consumed.
4. **Logout**: `knuckles.logout(refresh_token)`.

Key the app's own user records by `sub`, not email (email can change).
The SDK READMEs have middleware recipes for Flask, FastAPI, Django,
Express, Hono, and Next.js.

### 5. Verify

1. Call `knuckles_doctor` with the tenant's `client_id`.
2. Start the app and try one sign-in per enabled method, or ask the
   user to.
3. Summarize what's configured, what's still a warning, and where the
   credentials were written.

## Troubleshooting

| Error | Meaning | Fix |
|---|---|---|
| `NOT_LOGGED_IN` | The MCP server doesn't know which Knuckles to use. | The user runs `knuckles login --url https://<their-knuckles>` once (the `knuckles` CLI installs alongside `knuckles-mcp`), or sets `KNUCKLES_URL` and `KNUCKLES_ADMIN_TOKEN` in the MCP server's environment. |
| `ADMIN_API_DISABLED` | The server has no `KNUCKLES_ADMIN_TOKEN` set. | The operator sets it on the Knuckles deployment and redeploys. |
| `HTTP_ERROR` 401 on admin calls | Wrong admin token. | Re-run `knuckles login`. |
| `APP_CLIENT_NOT_FOUND` | Typo in `client_id`. | `knuckles_list_apps`. |
| `ENV_FILE_CONFLICT` | `.env` already has other Knuckles values. | Confirm with the user, then `overwrite: true`. |
| `EMAIL_DOMAIN_UNVERIFIED` | Resend hasn't verified the domain. | Finish DNS at resend.com/domains, then retry. |

## Install

```bash
uvx --from knuckles-cli knuckles login --url https://auth.example.com   # once; prompts for the admin token
claude mcp add knuckles -- uvx knuckles-mcp
uvx knuckles-mcp install-skill                  # copies this skill to ~/.claude/skills
# or: pip install knuckles-mcp, then the same commands without `uvx`
```
