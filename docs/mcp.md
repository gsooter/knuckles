---
title: MCP server
layout: default
nav_order: 10
description: "Let a coding agent set up Knuckles sign-in for your app."
---

# Set up sign-in from your coding agent

`knuckles-mcp` is an MCP server that gives coding agents (Claude Code,
Cursor, any MCP client) the same powers as the [CLI](cli): create a
tenant, turn on sign-in methods, and run `doctor`. A bundled Claude
Code skill, `knuckles-setup`, walks the agent through the rest,
including adding the SDK, the sign-in routes and the auth middleware
to your app.

{: .note }
Your Knuckles server needs `KNUCKLES_ADMIN_TOKEN` set.

## Install

```bash
uvx --from knuckles-cli knuckles login --url https://auth.example.com   # once; prompts for the admin token
claude mcp add knuckles -- uvx knuckles-mcp
uvx knuckles-mcp install-skill
```

[`uvx`](https://docs.astral.sh/uv/) fetches and caches the packages on
first use. Without uv, `pip install knuckles-mcp` installs both the
`knuckles` and `knuckles-mcp` commands; drop the `uvx` prefixes.

Then, in your app's repo, ask:

> Add Knuckles sign-in with Google, email links and passkeys to this app.

The agent checks the server, creates the tenant (writing its
credentials into your `.env`), asks you for the provider files it
needs, configures each method, wires the app, and finishes with
`doctor`.

## What the agent will ask you for

The agent never asks you to paste a secret. It asks for **file
paths**:

| Method | What to get | Where |
|---|---|---|
| Email | A Resend API key saved to a file, and a verified sending domain | resend.com |
| Google | The `client_secret_*.json` for a **Web application** OAuth client | Google Cloud Console |
| Apple | Team id, Services ID, and the `AuthKey_<KEYID>.p8` key | Apple Developer portal |
| Passkeys | Nothing; just the site's origin | — |

The step-by-step walkthroughs for each provider are in the
[setup guide](ONBOARDING).

## Using another MCP client

Point it at the `knuckles-mcp` command over stdio. To skip
`knuckles login`, set `KNUCKLES_URL` and `KNUCKLES_ADMIN_TOKEN` in the
server's environment instead. The tool reference is in the
[package README](https://github.com/gsooter/knuckles/tree/main/packages/knuckles-mcp).
