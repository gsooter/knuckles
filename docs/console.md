---
title: Admin console
layout: default
nav_order: 12
description: "Manage Knuckles apps in the browser."
---

# Admin console

Knuckles serves an admin console at `/admin` for everything the CLI
does: list and check apps, create an app, edit allowed origins,
configure email, Google, Apple and passkeys, clear a method, and
rotate a client secret. (Decision #030.)

Like the admin API, the console exists only when
`KNUCKLES_ADMIN_TOKEN` is set on the server.

## Signing in

**Admin token.** Paste `KNUCKLES_ADMIN_TOKEN` into the sign-in form.
Sessions last 12 hours. Rotating the admin token signs everyone out.

**Sign in with Knuckles (optional).** Let admins sign in with email,
Google, Apple or a passkey instead of pasting the token. Knuckles uses
its own hosted login for this:

1. Create an app for the console and allow the Knuckles origin:

   ```bash
   knuckles init knuckles-console --name "Knuckles console" \
     --origin https://auth.example.com
   ```

2. Set up at least one sign-in method on it (for example
   `knuckles providers email knuckles-console ...`).
3. Set two env vars on the server and redeploy:

   ```
   KNUCKLES_CONSOLE_CLIENT_ID=knuckles-console
   KNUCKLES_ADMIN_EMAILS=you@example.com,teammate@example.com
   ```

   On Railway, also add both names to `VARIABLES` in
   `.railway/railway.ts`, or the next `railway config apply` removes
   them.

Only listed emails get in. Removing an email ends that person's
console sessions and agent grants.

## Secrets

Secret fields (Resend key, Google client secret, Apple private key)
are write-only: the console shows whether one is stored, never its
value. Leave a secret field blank to keep the stored value. A new or
rotated client secret is shown once.

## Connecting agents

The console is also where you approve AI agents that connect to the
hosted MCP endpoint by URL. See [MCP](mcp).
