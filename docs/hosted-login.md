---
title: Hosted login
layout: default
nav_order: 11
description: "Send users to Knuckles' own sign-in pages instead of building them."
---

# Hosted login

Instead of building sign-in screens for email, Google, Apple and
passkeys, redirect users to Knuckles. Knuckles shows a sign-in page
with every method your app has set up, then sends the user back to
your app with a one-time code. Your backend exchanges the code for the
usual access and refresh tokens. (Decision #029.)

It is the standard OAuth authorization-code flow with PKCE, so it
works like any other identity provider you've used.

## 1. Allow your callback

The callback URL's origin must be one of the app's allowed origins:

```bash
knuckles apps set-origins my-app https://app.example.com
```

## 2. Redirect to Knuckles

Python:

```python
start = knuckles.hosted.start(redirect_uri="https://app.example.com/auth/callback")
session["knuckles_state"] = start.state
session["knuckles_verifier"] = start.code_verifier   # server-side only
return redirect(start.url)
```

TypeScript:

```ts
const start = await knuckles.hosted.start({
  redirectUri: 'https://app.example.com/auth/callback',
})
req.session.knucklesState = start.state
req.session.knucklesVerifier = start.codeVerifier  // server-side only
res.redirect(start.url)
```

Without an SDK, redirect to:

```
https://auth.example.com/login
  ?client_id=my-app
  &redirect_uri=https://app.example.com/auth/callback
  &response_type=code
  &state=<random>
  &code_challenge=<BASE64URL(SHA256(verifier))>
  &code_challenge_method=S256
```

## 3. Handle the callback

Knuckles redirects to `redirect_uri?code=…&state=…&iss=…`. Check
`state`, then exchange the code within 60 seconds:

```python
if request.args["state"] != session.pop("knuckles_state"):
    abort(400)
pair = knuckles.hosted.complete(
    code=request.args["code"],
    code_verifier=session.pop("knuckles_verifier"),
    redirect_uri="https://app.example.com/auth/callback",
)
```

```ts
if (req.query.state !== req.session.knucklesState) throw new Error('state')
const pair = await knuckles.hosted.complete({
  code: String(req.query.code),
  codeVerifier: req.session.knucklesVerifier,
  redirectUri: 'https://app.example.com/auth/callback',
})
```

Or call `POST /v1/auth/hosted/complete` with your client credentials
and `{"code", "code_verifier", "redirect_uri"}`. The response is the
same token pair every other sign-in returns. A code works once; a
second exchange fails with `AUTHORIZATION_CODE_INVALID` and revokes
the session the code first created.

## Which methods appear

| Method | Shown when |
|---|---|
| Email link | The app has Resend set up (`knuckles providers email`). |
| Google | The app has Google set up. Also add `https://auth.example.com/login/google/callback` as an authorized redirect URI in Google Cloud. |
| Apple | The app has Apple set up. Also add `https://auth.example.com/login/apple/callback` as a return URL on the Services ID. |
| Passkeys | The app's passkey relying-party id is the Knuckles host or a parent domain of it (passkeys are bound to a domain). |

Email links open a "Continue" page on Knuckles, so mail scanners that
preview links can't use them up.
