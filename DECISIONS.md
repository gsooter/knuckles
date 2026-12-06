# DECISIONS.md — Knuckles

Architectural decisions log. Every significant choice is recorded here
with its rationale and the alternatives considered. Check this before
making structural changes — if something is documented here, don't
reverse it without discussion.

---

## Decision Log

---

### 001 — Knuckles Is Identity-Only; Music Services Live In Greenroom

**Date:** 2026-04-19
**Status:** Decided

**Decision:** Knuckles handles user identity (magic-link, Google,
Apple, WebAuthn passkey), token issuance + refresh, JWKS, and app
clients — and nothing else. Music-service connections (Spotify, Apple
Music, Tidal, and any future equivalent) do not exist in Knuckles. They
are a Greenroom-level concern: Greenroom owns its own
`music_service_connections` table, its own OAuth routes under
`api/v1/music/`, and its own settings UI for connect/disconnect.
Knuckles has no knowledge of what services a user has connected
inside any consuming app.

**Rationale:**
A centralized auth service is only valuable if its surface stays small
and universal across consumers. The moment Knuckles knows about
"Spotify," every future consuming app has to reason about "does my app
use Spotify or not" when asking Knuckles for a user. That couples
Knuckles to a specific product's data model and turns it from
identity-infrastructure into a leaky shared backend. Music-service
tokens also have a fundamentally different lifecycle: they refresh
frequently, they carry per-app scopes, and the data they gate
(listening history, library) is only meaningful inside the consuming
app's feature set. Keeping them in Greenroom means one app owns the
full picture of one concern, rather than two apps sharing an awkward
split.

**Alternatives considered:**
- **Knuckles handles every OAuth provider** including music services —
  rejected. Bakes Greenroom-specific concepts (music listening) into
  the identity service and blocks every future app from making its own
  decisions about which music services to integrate.
- **Knuckles handles OAuth, Greenroom handles the data** — rejected.
  Half-split: Knuckles owns the tokens, Greenroom wants them. Requires
  a server-to-server handoff that adds a failure mode without removing
  any coupling (Knuckles still knows Spotify exists).
- **Greenroom continues to handle all identity AND music services** —
  rejected separately (see Greenroom DECISIONS.md #028): auth belongs
  in a shared service.

**Consequences:**
- Knuckles has no `services/connected_services.py`, no
  `api/v1/services.py` route file, no `/v1/services/*` endpoints, no
  `SPOTIFY_*` / `TIDAL_*` / `APPLE_MUSIC_*` environment variables.
- `user_oauth_providers.provider` enum is exactly `{google, apple}`.
  Adding `spotify`, `apple_music`, `tidal`, or any music-service value
  is a violation of this decision and must be rejected at review.
- CLAUDE.md encodes this as a hard rule so future sessions don't
  accidentally re-add music services when the prompt doesn't mention
  them.
- Greenroom adds a local `music_service_connections` table keyed by
  Knuckles `user_id`. Greenroom never needs to call Knuckles to
  enumerate or refresh music-service credentials.

---

### 002 — RS256 + JWKS Is The Trust Model

**Date:** 2026-04-19
**Status:** Decided

**Decision:** Knuckles signs access tokens with an RSA-2048 private
key (RS256) held only by Knuckles. Every consuming app validates
tokens by fetching `GET /.well-known/jwks.json` once, caching the
public key locally, and verifying RS256 signatures per request without
calling Knuckles. Each signing key has a stable `kid` and the JWKS
can serve multiple keys at once so rotation is a config change.

**Rationale:**
The whole point of extracting auth into a separate service is that
apps should not be able to mint tokens — only Knuckles should. A
shared HMAC secret (HS256) gives every consuming app the ability to
both validate *and* issue tokens, which means a leak of any app's
environment compromises every other app on the same secret. RS256
keeps signing authority in Knuckles alone; a compromise of a consuming
app lets an attacker validate tokens (fine) but not mint them (the
thing that matters). Consuming apps validating offline against JWKS
also means Knuckles is not on the request path for every API call in
every consuming app — which is good both for latency and for blast
radius if Knuckles is down.

**Alternatives considered:**
- **HS256 with a shared secret** — rejected per above.
- **RS256 but proxy every validation through a Knuckles
  `/introspect` endpoint** — rejected. Adds a hop to every request in
  every consuming app, and tokens expire anyway so the "fresh
  revocation" story isn't meaningfully improved.
- **Per-app asymmetric keys** — considered. Rejected because it's the
  same trust property with more operational overhead (N keys to
  rotate, N JWKS to publish). One issuer, one JWKS, `aud` per app is
  the standard pattern.

**Consequences:**
- Private key is stored as a base64-encoded PEM in a Knuckles env var.
  Never in source control, never in any consuming app.
- Every consuming app fetches JWKS on boot and caches it on disk so a
  Knuckles outage does not take down validation. Hardening phase adds
  a graceful-degradation path for expired disk cache.
- Key rotation: issue a new `kid`, start signing with the new key,
  publish both in JWKS until all outstanding tokens expire, then
  retire the old `kid`. No coordinated consuming-app deploy needed.

---

### 003 — App Clients Are Explicit From Day One

**Date:** 2026-04-19
**Status:** Decided

**Decision:** Every consuming application registers as a row in
`app_clients` with a public `client_id` and a hashed `client_secret`.
Every access token carries `aud = client_id`. Consuming apps reject
tokens whose audience is not their own. Server-to-server Knuckles
endpoints (refresh, logout) authenticate the app via `client_id +
client_secret`; user-facing endpoints authenticate the user via the
access token.

**Rationale:**
Multi-tenancy has to be first-class or it's never added. Today we
have Greenroom as the only consumer, but the whole point of
extracting auth is to serve future apps. Shaping the schema, token
claims, and middleware around app_clients now is cheap; retrofitting
once a second app exists is painful (every existing token has to be
re-minted; every existing row has to be backfilled).

**Alternatives considered:**
- **Implicit single-tenant at launch, multi-tenant later** — rejected
  on the cost-of-retrofit argument above.
- **OAuth 2.0 dynamic client registration (RFC 7591)** — deferred.
  Manual registration via a migration is fine while consumers are a
  handful; dynamic registration is there when it's not.

**Consequences:**
- Adding a new consuming app is a single migration row plus giving
  the app its client credentials out-of-band.
- Consuming apps must use `audience` verification when decoding JWTs.
  A missing audience check is a bug at the consuming-app layer.
- Client secrets are hashed with SHA-256 (high-entropy strings; no
  password-hashing algorithm needed).

---

### 004 — Refresh Tokens Are Rotated And One-Shot

**Date:** 2026-04-19
**Status:** Decided

**Decision:** Refresh tokens are opaque 32-byte random strings, stored
only as SHA-256 hashes in `refresh_tokens.token_hash`, with a 30-day
TTL. Every call to `POST /v1/auth/token/refresh` invalidates the
presented refresh token (`used_at` set) and issues a brand new
refresh token. A token presented twice (after being used) is treated
as a compromise signal: all active refresh tokens for that user are
revoked.

**Rationale:**
Static long-lived refresh tokens are the weakest link in a modern
token setup — any leak gives an attacker indefinite session renewal.
Rotation keeps the window to 30 days *between* uses, and reuse
detection turns any copy of a stolen-then-rotated token into an alarm
instead of a foothold. This is the refresh-token pattern OAuth 2.1
codifies for public clients.

**Alternatives considered:**
- **Static refresh tokens** — rejected per above.
- **Refresh tokens as JWTs** — rejected. Revocation requires a server-
  side check anyway (a JWT can't be invalidated client-side), so
  storing them as rows avoids the pretense.
- **No refresh tokens, just long-lived access tokens** — rejected.
  Long-lived access tokens can't be revoked cheaply (would require
  token-introspection on every request), and the whole RS256+JWKS
  pattern depends on tokens being short-lived.

**Consequences:**
- `refresh_tokens` table has `used_at` instead of `revoked_at` alone,
  so the reuse case is distinguishable from the revoke case.
- Logout deletes or revokes the current refresh token but not the
  user's other sessions; explicit "sign out everywhere" revokes all
  active refresh tokens for that user.
- Clients must be prepared to swap in the rotated refresh token each
  time they call `/token/refresh`.

---

### 005 — Ceremony State Lives In Signed JWTs, Not Redis

**Date:** 2026-04-19
**Status:** Decided

**Decision:** OAuth `state` and WebAuthn challenge state are
short-lived HS256 JWTs signed with `KNUCKLES_STATE_SECRET`. They
carry a `purpose` claim (e.g. `google_oauth`, `passkey_register`) that
is verified on the return leg so a state token for one flow can't be
replayed into another. No Redis, no server-side session table.

**Rationale:**
State tokens are carried by the user's browser across a redirect and
then handed back. Making Knuckles stateless for these flows removes
Redis from the hot path, simplifies deployment, and means a Knuckles
replica restart doesn't drop in-flight ceremonies. The HMAC secret is
separate from the RS256 signing key because state tokens never leave
Knuckles — rotating the state secret doesn't require touching any
consuming app.

**Alternatives considered:**
- **Redis with a short TTL** — rejected. Adds a dependency for
  no additional safety; a leaked Redis key gets an attacker the same
  state an HMAC leak would.
- **DB row per ceremony** — rejected. Write amplification on a
  per-login path, plus a cleanup Celery task for the noise.

**Consequences:**
- `KNUCKLES_STATE_SECRET` is a required env var. Treat it like any
  other session-signing key.
- State token TTLs are measured in minutes (5 default) because they
  exist only for the round trip.

---

### 006 — Magic-Link Tokens Are Hashed At Rest

**Date:** 2026-04-19
**Status:** Decided (inherited from Greenroom Decision 027)

**Decision:** `magic_link_tokens.token_hash` stores only the SHA-256
hex digest of the raw token. The raw token exists in the outgoing
email URL and in memory during the verify request. Verification
hashes the incoming value and looks it up by the hash column.

**Rationale:**
A magic-link token is a short-lived password-equivalent. If the
database is compromised, an attacker with plaintext tokens has a
15-minute window to sign in as any user with a pending link. Storing
the hash reduces that to "hash must be inverted before the TTL
expires," which is computationally infeasible for a 32-byte random
secret.

**Alternatives considered:**
- **Encrypt with an app-level key** — rejected. Key lives in the same
  environment; a DB breach typically reads the key too.
- **Plaintext with short TTL alone** — rejected. TTL defends against
  replay, not against concurrent disclosure.

**Consequences:**
- `generate_magic_link(email)` returns the raw token (for the email
  body) and inserts only the hash.
- `verify_magic_link(token)` hashes the incoming token and does an
  equality check against the hash column.
- A nightly cleanup task deletes rows whose `expires_at` is more
  than 24 hours old so the table stays small.

---

### 007 — App-Client Authentication via X-Client-Id + X-Client-Secret

**Date:** 2026-04-19
**Status:** Decided

**Decision:** Every Knuckles endpoint that mutates session state
(`/v1/token/refresh`, `/v1/logout`, and future ceremony-completion
endpoints) requires the calling app to prove its identity with
`X-Client-Id` and `X-Client-Secret` headers. The secret is stored as
a SHA-256 hex digest and checked with `hmac.compare_digest` to defeat
timing attacks. The resolved `AppClient` row is attached to `flask.g`
so downstream code can read it without another query.

**Rationale:**
The refresh-token rotation endpoint is the single most attractive
target in the service — a leaked refresh token combined with an
unauthenticated rotation endpoint would let any holder mint arbitrary
access tokens. Requiring the caller to also present its client secret
reduces the blast radius to "attacker who has *both* the refresh token
*and* the shared client secret" — a far harder bar to clear than
stealing a token from browser storage alone.

The client-secret model also gives us per-consumer audit trails and
the ability to rotate a compromised app's credentials without
invalidating every user session.

**Alternatives considered:**
- **Public client with refresh-token-only auth** — rejected. That
  works for confidential OAuth clients operating entirely in the
  browser, but browser-side secrets are effectively public. A
  server-side client with a secret is the right fit for consuming
  apps that run a backend (Greenroom does).
- **mTLS between services** — rejected for now. Operational overhead
  is high relative to the benefit at our current scale; header-based
  auth is sufficient and upgrade-compatible.

**Consequences:**
- Every consuming app ships its client secret in an env var, not
  the frontend bundle.
- `AppClient.client_secret_hash` is mandatory; there is no "public
  client" escape hatch.
- Rotating a compromised secret is a database update plus redeploy
  — no mass session invalidation required.

---

### 008 — Refresh-Token Reuse Detection Revokes All User Tokens

**Date:** 2026-04-19
**Status:** Decided

**Decision:** When a refresh token that has already been consumed
(`used_at IS NOT NULL`) is presented again, Knuckles marks every
still-active refresh token for the same user as used before returning
`REFRESH_TOKEN_REUSED`. The legitimate client's still-outstanding
token is invalidated along with the attacker's copy.

**Rationale:**
If two parties present the same consumed token, one of them is an
attacker — and we cannot tell which. The industry-standard response
(OAuth 2.0 Security BCP §4.14.2) is to assume both copies are
compromised and force re-authentication on every session for that
user. The user's re-login re-establishes trust; the attacker's copy
becomes inert.

**Alternatives considered:**
- **Revoke only the reused token's lineage** — rejected. Distinguishing
  lineages requires a parent-pointer chain, and the attacker's
  rotations would sever it on the legitimate user's next refresh.
  The blanket revoke is simpler and strictly safer.
- **Flag suspicious activity and let the user log in to confirm** —
  rejected as premature. No UX for this exists yet; a hard revoke
  with a clear error code is the right starting point.

**Consequences:**
- A reuse event logs every user out of every device, across every
  consuming app. User must re-authenticate everywhere.
- Any future suspicious-activity UI would layer on top of this
  behavior, not replace it.

---

### 009 — Magic-Link Email Backend Is a Protocol, Not a Class Hierarchy

**Date:** 2026-04-19
**Status:** Decided

**Decision:** The email-sender seam is defined by
:class:`knuckles.services.email.EmailSender`, a `typing.Protocol` with
a single ``send(*, to, subject, body)`` method. Concrete senders
(:class:`ResendEmailSender`, the in-process test fake) implement
the protocol structurally — no inheritance, no shared base class.
Service-layer functions accept ``EmailSender | None`` and fall back
to :func:`get_default_sender` when the caller passes nothing.

**Rationale:**
A Protocol gives the service layer typed dependency injection without
forcing tests to import the HTTP client used by the production sender.
Tests hand-roll a recorder class with `send` and a `sent` list;
production makes a direct HTTP call to Resend. Both pass the same
type check.

**Alternatives considered:**
- **Abstract base class** — rejected. Inheritance ties tests to the
  abstract type's import graph (and any side effects in that module).
  A Protocol is structurally typed, so the test fake never has to
  import the production sender.
- **Function-based seam (pass a `Callable`)** — rejected. The
  surface is a single method today but will grow (multipart bodies,
  attachments, idempotency keys) and a class is the cleaner shape
  for that growth.

**Consequences:**
- Adding a new email backend (e.g., a queue-backed asynchronous
  sender) means writing a new class with `send` — no registration,
  no config switch, no plugin registry.
- The service layer never imports the production sender — only
  :func:`get_default_sender` does, which keeps the dependency graph
  shallow for tests. The 2026-04-20 swap from SendGrid to Resend was
  a single-file change because of this seam.

---

### 010 — OAuth State Carries Redirect URI and App-Client Binding

**Date:** 2026-04-19
**Status:** Decided

**Decision:** The state JWT minted by Knuckles for an OAuth ceremony
embeds two fields beyond the boilerplate ``purpose``/``iat``/``exp``:
the consuming app's ``redirect_uri`` and the calling
``app_client_id``. :func:`google_oauth.complete` (and Apple's coming
sibling) re-derives both from the state and rejects any mismatch
between the state's ``app_client_id`` and the caller's
``X-Client-Id``.

**Rationale:**
- The OAuth provider requires the same ``redirect_uri`` on the token
  exchange as on the authorize step. Storing it server-side requires
  Redis or DB; embedding it in the signed state JWT keeps Knuckles
  stateless without weakening security (HMAC + 10-minute TTL).
- Embedding ``app_client_id`` prevents an attacker who steals an
  in-flight state token from completing the ceremony against a
  different app's session-issuance.

**Alternatives considered:**
- **Server-side state in Redis** — rejected. Adds an operational
  dependency for a single-roundtrip value that a JWT solves cleanly.
- **Trust the caller's claimed redirect_uri at complete time** —
  rejected. Allows a malicious caller to pivot a leaked code by
  mismatching the redirect_uri.
- **Single global ``redirect_uri`` baked into config** — rejected.
  Each consuming app needs its own callback path; per-app
  pre-registration in Google Cloud Console is operationally cleaner
  than forcing every app to share Knuckles' frontend.

**Consequences:**
- Each consuming app must pre-register its callback URL with the
  Knuckles Google OAuth client in the Google Cloud Console.
- Apple's flow will use the same shape (purpose discriminator +
  embedded ``redirect_uri`` + ``app_client_id``).
- State TTL is 10 minutes — long enough for a slow user, short enough
  to bound replay risk if the signing secret is later rotated.

---

### 011 — Single-Service Boot: Migrate Then Gunicorn

**Date:** 2026-04-19
**Status:** Decided

**Decision:** ``scripts/start.sh`` runs ``alembic upgrade head`` then
``exec`` s gunicorn. Knuckles ships as a single Railway service whose
container CMD is that script — no separate release-phase container,
no out-of-band migration runner.

**Rationale:**
- The Knuckles schema is small (six tables) and migrations are
  expected to be quick. The cost of a brief startup migration is
  measured in seconds.
- Coupling migration to boot makes deploys atomic per-service. If the
  migration fails, the container exits non-zero and Railway's restart
  policy backs off — exactly the failure mode we want, and visible in
  Railway's deploy logs.
- A separate release-phase container would require a second Railway
  service, env-var duplication, and ordering logic in the deploy
  pipeline — operational weight Knuckles doesn't have headcount for.

**Alternatives considered:**
- **Release-phase migration container** (à la Heroku): rejected for
  the operational weight reason above.
- **Manual migrations via Railway CLI**: rejected — easy to forget,
  can't be enforced in CI, hostile to CI/CD.
- **In-process migrations triggered from ``create_app``**: rejected.
  Multi-worker gunicorn would race on the migration table; running
  in the entrypoint guarantees a single execution per deploy.

**Consequences:**
- Knuckles boot time on a deploy that includes a migration is
  dominated by the migration; non-migrating deploys boot in under
  a second.
- Long-running migrations in the future will need a separate
  release-phase container or pre-deploy migration script. Revisit
  this decision when a single migration crosses ~10 seconds.

---

### 012 — Redirect URLs Must Match A Registered App-Client Origin

**Date:** 2026-04-26
**Status:** Decided

**Decision:** Every Knuckles ceremony that accepts a caller-supplied
``redirect_url`` (magic-link ``/start``, Google ``/start``, Apple
``/start``) validates that the URL's origin
(``scheme://host[:port]``, default 80/443 dropped) appears in the
calling app-client's ``allowed_origins`` list. A mismatch raises
``VALIDATION_ERROR`` with HTTP 422.

**Rationale:**
``app_clients.allowed_origins`` was always collected at registration
but never consulted, which let any holder of a valid client_secret
inject any URL into a magic-link email or pivot a leaked OAuth
authorization code to an attacker-controlled callback. The check is
free (origin parsing + a set lookup), every consuming app already
has the data registered, and it closes the most obvious abuse path
without changing the public API shape for legitimate callers.

**Alternatives considered:**
- **Compare full redirect URL strings** — rejected. Forces operators
  to register every callback path, including future additions.
  Origin-only is the standard OAuth2 pattern.
- **Per-app-client redirect-URL allowlist (a separate column)** —
  rejected. ``allowed_origins`` already exists and is the right
  granularity; adding a parallel list doubles the registration
  surface for no extra safety.

**Consequences:**
- Operators must register every origin a consuming app uses (prod,
  staging, local-dev) before that app can drive a ceremony from it.
- An origin registered with a trailing ``/`` still matches the
  origin form without — see ``_origin_of`` in
  ``knuckles/core/app_client_auth.py``.
- The CORS allow-list helper (Decision #013) reuses the same
  origin-normalization logic.

---

### 013 — Strict CORS Is Opt-In, Backed By The App-Client Origin Set

**Date:** 2026-04-26
**Status:** Decided

**Decision:** When ``KNUCKLES_STRICT_CORS=true``, Knuckles emits
``Access-Control-Allow-Origin`` only when the request's ``Origin``
header appears in the union of every registered app-client's
``allowed_origins`` (with a 60s in-process cache). Default is
``false``, which keeps the wildcard ``Allow-Origin: *`` behavior
that was in place when consuming apps were proxying every Knuckles
call from their backend (so CORS was not on the request path).

**Rationale:**
A flag-gated rollout lets the production deploy ship the code and
flip it on per-environment after observing logs, instead of forcing
a coordinated cutover. The default-off behavior preserves existing
integrations (Greenroom proxies from its backend; CORS does not
matter to those calls). Once strict mode is on, browser-direct
requests from unknown origins get no ``Allow-Origin`` header — the
browser refuses the response, which is the right failure mode.

**Alternatives considered:**
- **Always-strict, no env flag** — rejected. Couples the rollout
  to a code deploy with no rollback that doesn't require another
  deploy.
- **Per-app-client CORS configuration on the request path** —
  rejected. There is no app-client context on routes like ``/health``
  or the JWKS endpoint, so a per-client lookup would need a
  fallback anyway. The union approach is simpler and equally safe.

**Consequences:**
- The cache TTL (60s) is the maximum delay between
  ``register_app_client.py`` and a new origin being honored by CORS.
- A future Redis-backed implementation would replace
  ``knuckles/core/cors.py`` without changing the
  ``is_origin_allowed`` signature.

---

### 014 — Magic-Link Sends Are Per-Email Rate-Limited In-Process

**Date:** 2026-04-26
**Status:** Decided

**Decision:** ``POST /v1/auth/magic-link/start`` is throttled by an
in-process sliding-window counter keyed by
``(app_client_id, email)``. Default budget: 5 sends per hour. Excess
calls return HTTP 429 with code ``RATE_LIMITED`` and no email is
sent.

**Rationale:**
Without a limit, anyone holding valid app-client credentials could
loop a victim's address through Resend, weaponizing Knuckles into
an email bomb. Per-IP limits are not useful because consuming apps
proxy from a single backend IP — per-email is the right axis, scoped
per app-client so two apps' budgets don't collide. In-process
counters are intentionally minimal: each gunicorn worker keeps its
own state (effective limit ≈ ``WEB_CONCURRENCY × 5/hour``), which
is plenty until traffic justifies a Redis-backed limiter.

**Alternatives considered:**
- **Redis-backed precise distributed limiter** — deferred. Adds an
  operational dependency for a problem that the in-process counter
  bounds adequately at current scale. The ``RateLimiter.allow``
  signature is stable so a future swap is a one-file change.
- **Per-IP rate limiting** — rejected for the proxy-architecture
  reason above. Could be added in addition without conflict.

**Consequences:**
- A user who genuinely needs more than 5 magic-link emails in an
  hour for the same app gets blocked. The 429 carries a clear
  message — the consuming app can surface it as a friendly retry
  prompt.
- Tests reset the limiter via the autouse
  ``_reset_rate_and_cors_caches`` fixture so ordering is hermetic.

---

### 015 — Client SDKs Live In The Knuckles Repo, Not Separate Repos

**Date:** 2026-04-26
**Status:** Decided

**Decision:** Two first-party SDKs ship inside the Knuckles repo:
``packages/knuckles-client-py/`` (Python, ``pip install knuckles-client``)
and ``packages/knuckles-client-ts/`` (TypeScript, ``npm install
@knuckles/client``). Both expose a single ``KnucklesClient`` class
with sub-clients per ceremony, JWKS-cached local token verification,
and a typed exception hierarchy mapped to the Knuckles error-code
vocabulary. An OpenAPI 3.1 contract lives at ``docs/openapi.yaml``
for any consumer outside those two ecosystems.

**Rationale:**
The most common integration mistakes are: forgetting ``audience``
verification, forgetting to swap in the rotated refresh token, and
treating ``REFRESH_TOKEN_REUSED`` as a generic 401. An SDK encodes
those once and removes them as failure modes for every consumer.
Co-locating the SDKs with the service keeps drift impossible —
adding a new endpoint server-side is paired with the SDK addition
in the same change.

**Alternatives considered:**
- **Separate repos per SDK** — rejected. Releases would lag the
  service; PRs touching both surfaces would span repos. With one
  consuming app today (Greenroom) the coupling is a feature.
- **Generate the SDK from OpenAPI** — deferred. Hand-written gives
  ergonomic method names (``client.google.start(...)`` vs
  ``client.googleStart(...)``) and proper async-first shapes.
  Consider a generator if a third or fourth SDK ecosystem becomes
  necessary.

**Consequences:**
- Adding a Knuckles endpoint requires adding the matching SDK method
  in the same PR. Both SDK READMEs list the full method surface so
  the gap is visible at review.
- The OpenAPI spec is the contract for non-Python/TS consumers; it
  must stay in sync with the routes (``docs/openapi.yaml`` covers
  every path in ``knuckles/api/v1/``).
- The TypeScript SDK targets Node 18+ (native ``fetch``, ``jose`` for
  JWKS). It runs unchanged in browsers but must not — the
  ``client_secret`` must stay server-side.

### 016 — Library Mode Is Roadmap, Not Current State

**Status:** Accepted (planned, not implemented)

**Decision:**
The first shipping release of Knuckles is **service mode only** — a
self-hosted Flask service with a separate database, called over HTTP
by consuming apps via the ``knuckles-client`` SDK. A planned future
release will add **library mode**: a ``pip install knuckles`` Flask
extension (``Knuckles(app, db)``) that registers auth routes onto a
host app and stores its tables (``knuckles_users`` etc.) in the
host's database.

**The HTTP API and SDK shape stay frozen across this transition.**
Apps integrating today (Greenroom is the first) will keep working
unchanged when library mode lands.

**Rationale:**
The market for new hosted-SaaS auth providers is crowded
(Auth0/Clerk/Stytch/WorkOS are heavily VC-funded; Supabase Auth and
Clerk's free tier cover indie devs). The market for a **modern,
passwordless-first, drop-in auth library for Python** is genuinely
underserved — Flask-Login is password-shaped, Authlib requires
hand-wiring every provider, python-social-auth is dated. The closest
TypeScript analog is `Lucia <https://lucia-auth.com/>`_ /
`Better-Auth <https://better-auth.com/>`_, both well-loved and
free-forever libraries.

The library-mode play is the right shape for adoption-as-influence
because:

- Distribution cost is zero — PyPI, no hosting fees.
- Adoption surface is large — every Python web app is a potential
  user.
- The path from Greenroom-as-reference-deployment to library-mode is
  additive; current users don't break.
- Future monetization stays open via brand/trademark + a separate
  ``knuckles-enterprise`` package or a hosted offering, decided on
  evidence (observed adoption, inbound interest) rather than now.

**Why this is deferred, not done:**
Library mode is a real refactor (~3–4 days of focused work) that
touches ``knuckles/app.py``, ``knuckles/core/database.py``,
``knuckles/core/config.py``, the Alembic migration story (table
prefix), and the entire docs site. Doing it well requires the
maintainer to not be in the middle of shipping a different product.
At the time this decision was recorded, the maintainer's primary
focus is shipping Greenroom; pulling on library mode now would delay
that. Service mode is a complete, secure, deployed system — it is
not a stopgap, it is one of two supported architectures.

**Alternatives considered:**

- **Hosted SaaS pivot** — rejected for now. The TAM exists but the
  buildout (signup, billing, dashboards, support, SOC 2) is months
  of work for unvalidated demand. The maintainer is a builder, not
  a SaaS founder. Preserves optionality: today's service-mode
  architecture is the right primitive to grow into a hosted product
  later if signal appears.
- **Open-core (OSS library + paid hosted tier from day one)** —
  rejected for now. Doubles the work surface (two products to
  maintain) before either has traction. Revisit once library mode
  ships and there is observed demand for hosting.
- **Drop service mode entirely once library mode ships** — rejected.
  Service mode genuinely fits multi-app shops and non-Python
  backends. Both architectures are first-class going forward.

**Implementation plan (when work resumes):**

The refactor is sequenceable into independently shippable phases so
work can pause cleanly between any two:

1. **Decouple package from app/db ownership** — split
   ``knuckles/app.py`` into ``create_app()`` (service mode, current
   behavior unchanged) and ``_register(app, get_session, config)``
   (library primitive). Make ``Settings`` constructible from a dict.
   Add ``knuckles/extension.py`` defining
   ``Knuckles(app, db, config)``.
2. **Public model exports** — ``knuckles/models.py`` re-exports
   ``User``, ``RefreshToken``, ``AppClient``, ``Passkey``,
   ``MagicLinkToken``, ``UserOAuthProvider`` so library callers can
   query via their own session.
3. **Table prefix + migrations** — all tables prefixed
   ``knuckles_`` (configurable via ``Knuckles(app, db, prefix=...)``).
   Alembic migration handles the rename for the existing
   service-mode deployment. New ``flask knuckles upgrade`` CLI.
4. **Helpers** — ``knuckles.verify_access_token``,
   ``knuckles.require_signed_in`` decorator,
   ``knuckles.current_user`` proxy. Mirrors the SDK surface
   in-process.
5. **PyPI release** as ``knuckles`` (claim the name when ready;
   fallback ``knuckles-flask`` if taken).
6. **Docs rewrite** — library mode becomes the default Quickstart;
   service mode moves to a "multi-app / advanced" page.

**Consequences:**

- The current docs at ``docs/`` describe service mode (with a
  roadmap pointer to this decision). Apple/Google/Resend setup
  walkthroughs in ``docs/ONBOARDING.md`` are valid for both modes —
  the env vars and provider configs don't change between
  architectures.
- The repo structure already accommodates both modes: ``knuckles/``
  is the importable package source today, and
  ``packages/knuckles-client-py/`` is an independent release
  schedule for the HTTP SDK.
- Greenroom keeps using service mode + ``knuckles-client``. Its
  integration is stable, will not break when library mode lands,
  and migrating Greenroom to library mode is optional, separately
  scheduled work.
- The brand name "Knuckles" and the GitHub repo are commercially
  valuable independent of the code license. MIT-licensing the code
  preserves adoption optionality without giving away the option to
  build a paid offering later.

---

### 017 — Tenant-Shaped Config Lives On `app_clients`, Encrypted At Rest

**Date:** 2026-05-11
**Status:** Decided (schema + decisions entry); service refactor pending

**Decision:**
Per-tenant configuration — Resend API key + from-address, Google
OAuth client id/secret, Apple Services ID + team id + key id +
private key, WebAuthn rp_id + rp_name + origin — moves out of
process-global env vars and onto nullable columns of `app_clients`.
Secret-bearing columns (`resend_api_key`, `google_oauth_client_secret`,
`apple_oauth_private_key`) hold Fernet ciphertext at rest; the
symmetric key lives in a new `KNUCKLES_SECRETS_KEY` env var so a
database-only compromise (rogue backup, replica read access, accidental
`pg_dump` checked into a wiki) yields no usable credentials. Non-secret
columns (client ids, team id, key id, rp_id, rp_name, origin,
from-address) hold plaintext.

Service-layer code resolves each value as `app_client.<field> ??
settings.<field>` — a NULL column inherits the operator-level env var.
The env-var fallback is a **transition mechanism**: it retires once a
second tenant is provisioned, and the operator-level env vars are
removed from `Settings` at that point. The fallback is not a permanent
dual-mode design.

This is a documented exception to CLAUDE.md Rule 5 ("All configuration
comes from environment variables"). The rule is preserved in spirit —
configuration still arrives from outside source control — but extended
in scope: tenant-shaped configuration arrives via the database (loaded
out-of-band via the registration CLI), while Knuckles-operator
configuration (DB URL, JWT signing key, state secret, secrets-encryption
key) stays in env.

**Rationale:**

- **Brand isolation is the load-bearing requirement.** With config
  global, every tenant's Google consent screen says "Knuckles wants
  access to your Google account," every Apple sign-in says
  "Continue to Knuckles," every magic-link email arrives from a
  Knuckles-owned address. For a single-consumer deployment that's
  fine; for a credible multi-tenant identity service it's a
  non-starter. The proof that the current architecture is one column
  short of working is that `app_client_id` is already plumbed through
  every relevant service entrypoint — the data flow exists, just not
  the storage.

- **Env vars don't shard.** Adding a second tenant under the current
  shape requires deploying a second Knuckles instance with a different
  `.env`, which abandons the multi-tenant story Decision #003 paid
  for.

- **Fernet beats plaintext-in-DB for secret storage.** A bare-secret
  column treats DB-read access as equivalent to env-read access, which
  collapses two separate trust boundaries (operations: who can read
  env; data: who can read tables) into one. Fernet with a key in env
  keeps both boundaries — an attacker needs the DB *and* the env to
  decrypt. The cryptography library is already a direct dependency
  (used by PyJWT for RS256), so adding Fernet is zero new dependency
  surface. AES-GCM via `cryptography.hazmat` is technically lighter
  than Fernet's AES-CBC+HMAC, but Fernet's high-level API is the
  right ergonomic for a column-level seam — no nonce management in
  application code.

- **Fallback retires on schedule, not forever.** The env-var fallback
  is the cheapest way to ship the schema and service refactor without
  forcing every existing tenant (Greenroom is the only one today) to
  re-provision in lockstep. But a permanent dual-mode design has two
  code paths to test, two failure modes to reason about, and a
  CLAUDE.md rule that drifts further from reality every quarter.
  Treating fallback as a migration tool with a sunset preserves the
  test-and-document property.

**Alternatives considered:**

- **Status quo: env vars only, deploy Knuckles per tenant.**
  Rejected. Decision #003 made multi-tenancy first-class; this would
  walk that back.
- **Plaintext columns, no encryption.** Rejected — see Fernet
  argument above. The proposal that landed at this design originally
  said "plaintext or Fernet, decide later," which is the kind of
  decision that doesn't get revisited unless forced.
- **External secrets manager (Vault / AWS Secrets Manager).**
  Rejected for now. Adds a runtime dependency (network call to fetch
  every secret on every service-layer entrypoint, or an aggressive
  in-process cache that re-introduces stale-secret hazards), plus
  operational weight (one more thing to provision, monitor, rotate
  out-of-band). Fernet-in-DB gives the same compromise-isolation
  property with zero new infrastructure. The seam being column-level
  means swapping Fernet for a secrets-manager indirection later is a
  single-module change.
- **Encrypt all columns, not just secrets.** Rejected. The non-secret
  columns (rp_id, origins, sender address, Google client_id) are
  visible on every sign-in flow anyway — encryption adds operational
  weight (one more reason to need the secrets key) for no security
  benefit.
- **Carry `resend_from_name` on the same migration.** Rejected.
  Sender display name is a net-new feature (the current `EmailSender`
  protocol passes the From string as a single value); bundling it
  with a relocation diff makes the change harder to review. Ships
  separately if and when it's needed.

**Open question — WebAuthn rp_id immutability:**

WebAuthn cryptographically binds `rp_id` into every credential at
registration. Changing an app-client's `webauthn_rp_id` after a
passkey has been registered against it invalidates that passkey:
the browser will refuse to surface the credential on the next sign-in
attempt because the relying-party id doesn't match. This needs an
application-layer guardrail; the DB schema can't express it directly
because `passkey_credentials` is user-scoped, not app-client-scoped
(a single user can sign in through multiple app clients).

Three candidate approaches, to be resolved before the service refactor
lands:

1. **Track `rp_id` on `passkey_credentials` at creation time.** Add
   a column recording which rp_id the credential was registered
   against. `configure_app_client.py` refuses to update
   `webauthn_rp_id` if any passkey rows still reference the old
   value. Most explicit; adds a column to a high-value table.
2. **Scope passkeys to app-clients.** Add an `app_client_id` FK on
   `passkey_credentials`. A user who signs in through both app A and
   app B keeps separate passkey sets per app. Cleanest model, but
   reshapes the data model in a way that affects the existing
   passkey list/delete UX.
3. **Document, do not enforce.** The CLI warns loudly on
   `webauthn_rp_id` change; the consequence (broken passkeys) is the
   tenant's problem to coordinate. Cheapest; weakest guardrail.

Default recommendation: option (1). Option (2) is the right answer
if a future feature needs per-app passkey scoping for reasons beyond
this guardrail. Option (3) is acceptable only if the operator is
also the only consuming-app maintainer in practice.

**Consequences:**

- New required env var: `KNUCKLES_SECRETS_KEY` — a 32-byte URL-safe
  base64 string (generated by `cryptography.fernet.Fernet.generate_key()`).
  Loss of this key permanently bricks every encrypted column; it must
  be backed up out-of-band. Rotation requires re-encrypting every
  affected row, which is a one-off CLI invocation.
- New `knuckles.core.secrets` module wrapping Fernet load + encrypt +
  decrypt. Column-level type decorator (`EncryptedText` SQLAlchemy
  TypeDecorator) handles transparent encryption on write and
  decryption on read so the service layer sees plaintext.
- Migration `20260511_tenant_config` adds the columns. All NULL on
  existing rows; no data backfill required at migration time.
- Service refactor (separate PR): `services/email.py`,
  `services/magic_link.py`, `services/google_oauth.py`,
  `services/apple_oauth.py`, `services/passkey.py` swap
  `settings.<field>` for `app_client.<field> ?? settings.<field>`.
  ~6 functions touched; the bigger time sink is the test refactor
  that replaces `monkeypatch.setattr(settings, ...)` with
  AppClient-row fixtures.
- New `scripts/configure_app_client.py` (or `--update` flag on the
  existing `scripts/register_app_client.py`) sets / rotates the new
  fields without re-issuing the client secret. Encrypts secret
  fields on write.
- Fallback retirement plan: when a second tenant is provisioned and
  the greenroom-prod row is fully populated, the operator-level env
  vars (`RESEND_API_KEY`, `GOOGLE_OAUTH_*`, `APPLE_OAUTH_*`,
  `WEBAUTHN_*`) are removed from `Settings` and the service-layer
  fallback expressions are simplified to plain `app_client.<field>`.
  Tracked separately; do not ship the fallback as permanent
  behavior.
- CLAUDE.md "Environment Variables" section gains a paragraph
  delineating Knuckles-operator config (env, required) from
  per-tenant config (DB column on `app_clients`, populated via CLI).
- Greenroom's parallel work: create Greenroom-owned Apple Services
  ID, Greenroom-owned Google OAuth client (verified publisher →
  "Greenroom" on the consent screen), Greenroom-verified Resend
  sender. Hand credentials to the Knuckles operator for
  population into the `greenroom-prod` row.


### 018 — Dual-Auth Routes Pin Token Audience; logout/all Is Tenant-Scoped

**Date:** 2026-06-12
**Status:** Decided

**Decision:** Every route that authenticates both the calling app
(`X-Client-Id` + `X-Client-Secret`) and the user (bearer access token)
— today `GET /v1/me` and `POST /v1/logout/all` — asserts that the
token's `aud` claim equals the calling client's `client_id`, raising
`INVALID_TOKEN` (401) on mismatch. Additionally,
`POST /v1/logout/all` revokes only the refresh tokens the user holds
**with the calling app client**, not across every tenant.

The reuse-detection response (Decision #008) keeps its deliberately
global blast radius: a re-presented consumed refresh token still
revokes the user's sessions across every consuming app, because that
path signals compromise rather than user intent.

**Rationale:**
Without audience pinning, any registered tenant holding a leaked
access token minted for another tenant could read that user's profile
or destroy their sessions — a confused-deputy hole that only opens
once a second tenant exists, which is exactly when it's hardest to
retrofit. A tenant's own tokens always carry its own `client_id` as
`aud`, so the pin is invisible to correct integrations (Greenroom
included; verified against its SDK call sites).

Scoping logout/all is the right multi-tenant default: "sign out of
all my devices" is something a user asks one app for; silently
destroying their sessions in unrelated apps would be surprising and
would let any single tenant grief a shared identity.

**Alternatives considered:**
- **Verify `aud` inside `verify_access_token` for all routes** —
  rejected. Bearer-only routes (passkey register/list/delete) have no
  client headers to compare against; their tenant context *is* the
  verified `aud`. Pinning belongs where both identities are present.
- **Keep logout/all global and document it** — rejected. The
  cross-tenant revoke is a security response, not a user-facing
  feature; conflating the two makes the blast radius of a UI button
  equal to that of a compromise signal.

**Consequences:**
- `revoke_all_refresh_tokens_for_user` gains an optional
  `app_client_id` filter; reuse detection passes none.
- The route layer calls the new `tokens.revoke_all_sessions` service
  function instead of reaching into the repository (which also fixes
  a layering violation).
- A future cross-tenant "sign out everywhere, everywhere" operation,
  if ever wanted, must be a new deliberate endpoint with its own
  DECISIONS entry.

### 019 — Magic Links Are Bound To Their Issuing App Client

**Date:** 2026-06-12
**Status:** Decided

**Decision:** `magic_link_tokens` gains a nullable `app_client_id`
FK recorded at mint time. `verify_magic_link` rejects redemption
(`MAGIC_LINK_INVALID`) when the row's client differs from the
verifying caller's. Rows with a NULL client (minted before this
landed) verify unscoped until their 15-minute TTL expires, so no
deploy coordination is needed.

**Rationale:**
The raw token is the email recipient's secret, but the verify
endpoint issues a session for whatever `aud` the *calling client*
asserts. Without binding, a link branded and origin-validated for
tenant A could be redeemed through tenant B's client credentials,
minting a tenant-B session — a confused-deputy path between tenants.
The column also gives the cleanup script a per-tenant axis for free.

**Alternatives considered:**
- **Embed the client id in the token itself (signed)** — rejected.
  Doubles the token format's complexity; the DB row already exists
  and the hash lookup already happens on every verify.
- **Make the column non-nullable with a backfill** — rejected.
  Pending rows can't be attributed retroactively; a 15-minute TTL
  makes the legacy window self-closing.

**Consequences:**
- CLAUDE.md's table list now records the column.
- Greenroom is unaffected: it both mints and verifies through the
  same client credentials.

### 020 — Tenant Config Groups Resolve Atomically; Fallback Retirement Is A Flag

**Date:** 2026-06-12
**Status:** Decided (amends #017's resolution semantics)

**Decision:** Per-tenant config resolution moves from four hand-rolled
per-field `(client.X) or settings.X` expressions into one shared
resolver (`knuckles/services/_tenant_config.py`) with two new rules:

1. **Atomic groups.** Google OAuth (`client_id` + `client_secret`),
   Apple OAuth (all four fields), and WebAuthn (`rp_id` + `origin`)
   must be all-tenant or all-env. A partially configured group raises
   `TENANT_CONFIG_INCOMPLETE` (500, new error code) at ceremony start
   instead of silently pairing a tenant client id with the operator's
   secret — a guaranteed provider-side failure that previously
   surfaced as an opaque auth error at sign-in time. Resend stays
   non-atomic (a tenant may override only its From address during the
   transition), and `webauthn_rp_name` is cosmetic — defaulting to
   the tenant's `app_name` when the tenant has its own RP, so the
   operator's brand never appears on another tenant's passkey prompt.

2. **Enforceable retirement.** `KNUCKLES_ALLOW_ENV_TENANT_FALLBACK`
   (default `true`) gates the env fallback. #017 promised the
   fallback "retires once a second tenant is provisioned" but had no
   mechanism; flipping this to `false` once every tenant row is
   populated turns any residual NULL group into a loud error instead
   of a silent run on the operator's (greenroom's) credentials.

**Alternatives considered:**
- **Refuse env fallback whenever an app_clients row exists** —
  rejected. The row always exists (client auth loads it), so this
  would break the legacy greenroom deployment outright.
- **A `requires_own_config` column per tenant** — rejected for now.
  A process-level flag matches the actual rollout (one legacy tenant,
  then a hard cutover); a per-row flag can be added later if tenants
  migrate one at a time.

**Consequences:**
- New error code `TENANT_CONFIG_INCOMPLETE` (HTTP 500) in the public
  vocabulary; the dead `SERVICE_NOT_CONNECTED` constant is removed
  from `exceptions.py` and `docs/openapi.yaml` in the same change.
- Greenroom (all-NULL columns, flag at default) is unaffected.
- The operator playbook for tenant #2: provision its row fully via
  `configure_app_client.py`, populate greenroom's row, then set
  `KNUCKLES_ALLOW_ENV_TENANT_FALLBACK=false` and delete the
  per-tenant env vars.

### 021 — Tenant Provisioning Moves Behind An Opt-In Admin API

**Date:** 2026-06-12
**Status:** Decided (refines #003's deferral of dynamic registration)

**Decision:** Six routes under `/v1/admin/app-clients*` cover the full
tenant lifecycle: create (secret shown exactly once), list, get,
patch tenant config, rotate secret, replace allowed origins. The
surface is gated by a single high-entropy `KNUCKLES_ADMIN_TOKEN`
compared in constant time against the `X-Admin-Token` header — and
when the env var is empty (the default), every admin route returns
404 as if it did not exist, preserving the previous zero-admin-surface
posture for any deployment that doesn't opt in. The operator scripts
(`register_app_client.py`, `configure_app_client.py`) remain as
break-glass wrappers over the same service functions, and gain
`--rotate-secret` / `--set-origin` so secret rotation and origin
changes no longer require hand-written SQL.

Responses never contain decrypted secrets: encrypted columns surface
only as `*_configured` booleans. The Decision #017 rp_id-immutability
open question is now enforced in the service layer — changing
`webauthn_rp_id` while passkeys exist is refused unless explicitly
forced.

**Alternatives considered:**
- **Stay scripts-only** — rejected. "Self-service" cannot mean SSH;
  the host (Railway) doesn't even guarantee shell access to the
  running container.
- **Per-operator admin identities** — rejected for now. One shared
  token matches the single-operator reality; rotation is an env-var
  change. Revisit if a second operator appears.
- **OAuth 2.0 Dynamic Client Registration (RFC 7591)** — still
  deferred; tenants are provisioned by the operator, not
  self-registered by strangers.

**Consequences:**
- New optional env var `KNUCKLES_ADMIN_TOKEN`; CLAUDE.md's API list
  gains the admin column.
- The SDKs grow an `admin` namespace (Decision #015 obligation).
- Audit log lines record every provisioning mutation (names only,
  never secret material).

### 022 — End-User Self-Service: Profile, Sessions, Providers, Deletion

**Date:** 2026-06-12
**Status:** Decided

**Decision:** Users get first-party control of their identity through
the consuming app, via new dual-auth (client + bearer, aud-pinned)
endpoints:

- `PATCH /v1/me` — update / clear `display_name` and `avatar_url`
  (previously NULL forever for magic-link-only users).
- `DELETE /v1/me` — full account deletion: revokes every refresh
  token across all tenants, purges magic-link rows for the email,
  deletes the user row (FK cascades remove providers + passkeys).
  This is the GDPR right-to-erasure path; previously erasure meant
  manual DB surgery.
- `GET /v1/sessions` + `DELETE /v1/sessions/<id>` — list and revoke
  individual active sessions, scoped to the calling app client.
  Session ids are refresh-token row ids and change on rotation; the
  list is a point-in-time view.
- `GET /v1/me/providers` + `DELETE /v1/me/providers/<provider>` —
  see and unlink Google/Apple identities (including links created
  silently by verified-email auto-matching). Provider tokens and raw
  profiles are never exposed. No lockout guard is needed: magic-link
  sign-in always remains available for the email.

**Rationale:** Every consuming app would otherwise build these
against raw tables it doesn't own. They are identity-shaped (not
product-shaped), so they belong in Knuckles — and they are additive,
so no existing consumer changes.

**Consequences:**
- New error codes `SESSION_NOT_FOUND`, `PROVIDER_NOT_FOUND`.
- Account deletion is account-wide by design (an account spans
  tenants); per-tenant "disconnect" is just `logout/all`.
- SDK methods ship for every endpoint (Decision #015).

### 023 — Email Change Is A Verified Two-Step Magic-Link Flow

**Date:** 2026-06-12
**Status:** Decided

**Decision:** `POST /v1/me/email/start` (client + bearer) mints a
magic-link-style token bound to the authenticated user and the NEW
address, recorded with `purpose='email_change'` on
`magic_link_tokens` (new column, default `'sign_in'`), and emails the
new address through the tenant's own sender. `POST /v1/me/email/verify`
(client) consumes it: purpose, tenant, expiry, and single-use checks
mirror sign-in verification; an address already on another account
returns the new `EMAIL_IN_USE` (409). Sign-in verification now
rejects any row whose purpose isn't `sign_in`, so an email-change
token can never mint a session.

Sessions are deliberately NOT revoked on change: outstanding access
tokens carry the old email claim until their next refresh, and
consuming apps must tolerate that staleness window (≤ access-token
TTL).

**Alternatives considered:**
- **Carry the change in a state JWT instead of a row** — rejected;
  single-use enforcement needs server state anyway, and the table,
  hashing, TTL, and cleanup already exist.
- **A native PG enum for purpose** — rejected; a plain string column
  avoids the enum-migration footgun for a two-value vocabulary.

**Consequences:**
- CLAUDE.md's `magic_link_tokens` column list gains `purpose`.
- Greenroom note: it keys users by `sub` and only writes email at
  first provisioning, so a changed email reaches greenroom rows only
  if greenroom adds an email-sync on authenticated requests —
  optional, nothing breaks without it.
---

### 024 — SQLAlchemy Is Capped Below 2.1

_(Shipped to `main` as Decision 018 in the PR #3 hotfix; renumber on merge.)_

**Date:** 2026-10-01
**Status:** Decided

**Decision:**
`pyproject.toml` pins `sqlalchemy>=2.0,<2.1`. SQLAlchemy 2.1 makes
psycopg 3 the default driver for `postgresql://` URLs, but Knuckles
ships `psycopg2-binary`; with 2.1 every database connection fails with
`ModuleNotFoundError: No module named 'psycopg'` — in CI (first seen on
PR #3) and, worse, on the next Railway deploy, which would take sign-in
down for every tenant. Greenroom made the same call (its Decision 135).

**Alternatives considered:** switching to psycopg 3 (`psycopg[binary]`
plus `postgresql+psycopg://` URLs) — the right long-term move, but a
driver migration deserves its own change and a deploy watched on its
own, not a ride-along on an email fix. Lift the cap as part of that
migration.

### 025 — An Operator CLI (`knuckles`) Ships As A Pure Admin-API Client

**Date:** 2026-11-07
**Status:** Decided (Phase 1 of the agent-first setup roadmap)

**Decision:** A new package, `packages/knuckles-cli/` (PyPI
`knuckles-cli`, console script `knuckles`), is the default way to
provision and check tenants. It talks to a running Knuckles over HTTP
only: the public discovery endpoints plus the Decision #021 admin
API. It never imports the `knuckles` service package and never
touches the database, so it works against any deployment with
`KNUCKLES_ADMIN_TOKEN` set, from a laptop or a coding agent.

Commands: `login`/`logout` (profiles stored in
`~/.config/knuckles/config.json`, mode 0600, with `KNUCKLES_URL` /
`KNUCKLES_ADMIN_TOKEN` env overrides); `init` (create a tenant and
write `KNUCKLES_URL` / `KNUCKLES_CLIENT_ID` / `KNUCKLES_CLIENT_SECRET`
into the consuming app's `.env`); `apps list|show|create|rotate-secret|set-origins`;
`providers google|apple|email|passkey|clear`, which accept the files
the provider consoles actually hand you (Google's
`client_secret_*.json`, Apple's `AuthKey_<KEYID>.p8`) and validate
them locally before upload; and `doctor`, which checks the server
(health, discovery `issuer`, JWKS, HTTPS) and each tenant (origins,
atomic config groups per Decision #020, passkey rp_id/origin fit).
Every command takes `--json` and emits the API's `{data}` / `{error}`
envelope so agents can parse results; `doctor` exits non-zero on any
failing check.

Secrets never travel through argv (shell history, `ps`): the admin
token, Resend API key, and Google client secret come from a file,
stdin, an env var, or a hidden prompt.

**Rationale:** Setup friction, not missing features, is what blocks
tenant #2. The operator scripts need a checkout, a `DATABASE_URL`, and
the Fernet key on the operator's machine; the admin API removed that
need but left raw `curl`. A CLI over the admin API is the smallest
step that makes setup scriptable by a coding agent, and it is the
substrate the planned MCP server (Phase 2) wraps.

**Alternatives considered:**
- **Extend `scripts/*.py`** — rejected. They need database access and
  the encryption key locally; that is break-glass, not onboarding.
- **Build the CLI on the `knuckles-client` SDK's `admin` namespace** —
  rejected for now. The SDK requires app-client credentials an
  operator does not have, the admin namespace is unreleased, and
  `doctor` needs unauthenticated discovery calls the SDK does not
  expose. The CLI's HTTP layer is ~100 lines; revisit if it grows.
- **A Node CLI** — rejected. The service, scripts, and primary SDK are
  Python; one toolchain for the operator side.

**Consequences:**
- No new server routes and no new tables: the API surface list in
  CLAUDE.md is unchanged.
- CI gains a `cli` job mirroring the SDK job (black, ruff, mypy
  strict, pytest).
- `doctor` can only see what the admin API exposes: encrypted values
  appear as `*_configured` booleans, and whether a NULL group inherits
  the operator env fallback is server-side state, so empty groups are
  reported as warnings, not failures. Resend domain verification is
  checked once, when `providers email` has the key in hand.

### 026 — Refresh Tokens Last A Year, And A Lost Rotation Can Be Retried

**Date:** 2026-11-24
**Status:** Decided (amends 004)

**Decision:** Refresh tokens live 365 days (`KNUCKLES_REFRESH_TOKEN_TTL_SECONDS=31536000`),
still renewed on every rotation, so a session only ends after a year of
not opening the app. Each rotated token records its successor
(`refresh_tokens.replaced_by_id`). When a used token is presented again
within 7 days of its rotation and its successor has never been used,
Knuckles treats it as a client retrying a response it never received:
it retires the unused successor (atomically, via the conditional
consume) and rotates again. A successor that was used, or revoked by
logout, still means a replay, and the full reuse response from 004
applies.

**Rationale:** Consuming apps (Greenroom's iPhone app above all) were
signing people out at random. An app suspended mid-refresh, or a
dropped connection, leaves the client holding the old token; its next
refresh tripped reuse detection and revoked every session the person
had, across apps (logged twice on 2026-11-20: `greenroom-prod`, then
`covers-prod`). People expect consumer apps to keep them signed in
indefinitely, the way Spotify and Instagram do.

**Trade-off:** someone holding a stolen *pre-rotation* token can use it
while the legitimate client hasn't yet used its successor (at most 7
days). Doing so retires the legitimate client's successor, which signs
that client out — the same outcome as today's reuse response, and
visible. Once the legitimate client rotates again, the stolen copy is
dead and replaying it triggers the full revocation.

**Alternatives considered:**
- **A short time-based grace window** (e.g. 60 s) — rejected: a
  suspended app may not retry for hours.
- **Static (non-rotating) refresh tokens for mobile** — rejected per 004.
- **Storing the successor's plaintext to replay the same response** —
  rejected: plaintext tokens never touch the database.

### 027 — An MCP Server (`knuckles-mcp`) Wraps The CLI's Operations

**Date:** 2026-12-05
**Status:** Decided (Phase 2 of the agent-first setup roadmap)

**Decision:** A new package, `packages/knuckles-mcp/` (PyPI
`knuckles-mcp`, console script `knuckles-mcp`), is a local stdio MCP
server that gives coding agents the operator surface as tools:
`knuckles_doctor`, `knuckles_list_apps`, `knuckles_show_app`,
`knuckles_create_app`, `knuckles_set_origins`,
`knuckles_rotate_secret`, `knuckles_configure_email`,
`knuckles_configure_google`, `knuckles_configure_apple`,
`knuckles_configure_passkey`, and `knuckles_clear_provider`. A Claude
Code skill bundled in the same package (`knuckles-setup`, installed
with `knuckles-mcp install-skill`) walks an agent through adding
Knuckles sign-in to an app end to end.

It depends on `knuckles-cli` and calls the same functions the CLI
does. Those moved out of `knuckles_cli.cli` into a new
`knuckles_cli.ops` module (plain arguments in, dicts out, no argparse,
no stdin), so a fix to provisioning logic lands once. It resolves the
server and admin token exactly like the CLI: `KNUCKLES_URL` /
`KNUCKLES_ADMIN_TOKEN`, else the stored `knuckles login` profile.

**Secrets never enter the model's context.** No tool takes a secret
as an argument or returns one:
- Tenant credentials (`create_app`, `rotate_secret`) are written
  straight to an `.env` file the agent names; the tool refuses to run
  without one and returns only the file path.
- Provider secrets are read by the server from local files the agent
  points at (Google's `client_secret_*.json`, Apple's `.p8`, a file
  holding the Resend key) or from the server's own environment
  (`KNUCKLES_RESEND_API_KEY`, `KNUCKLES_GOOGLE_CLIENT_SECRET`).
- App rows come back redacted, as the admin API already returns them.

**Rationale:** The CLI made setup scriptable; an MCP server makes it
conversational without the agent shelling out, parsing `--json`, or
handling secrets in tool arguments, where they would be logged in the
transcript. Wrapping the CLI's operations rather than calling the
CLI binary keeps errors typed (`CliError.code` becomes the tool
error) and avoids a subprocess per call.

**Alternatives considered:**
- **Have the agent run the CLI through a shell tool** — still works
  and stays documented. Rejected as the primary path: every call needs
  a permission prompt, and the agent tends to paste secrets into
  commands.
- **A remote (HTTP) MCP endpoint inside the Knuckles service** —
  rejected for now. It would need its own auth story (Phase 4 covers
  Knuckles as an OAuth authorization server) and a new route outside
  the CLAUDE.md surface. A local stdio server needs neither.
- **Re-implement the logic in the MCP package** — rejected; two
  copies of the provider validation would drift.

**Consequences:**
- No new server routes and no new tables.
- `knuckles-cli` gains a public `knuckles_cli.ops` module; its
  signatures are now an API the MCP package pins against
  (`knuckles-cli>=0.2,<0.3`).
- CI gains an `mcp` job (black, ruff, mypy strict, pytest).

---

### 028 — A Hosted MCP Endpoint (`POST /v1/mcp`) For Tenant Setup

**Date:** 2026-12-05
**Status:** Decided. Refines the "remote MCP endpoint" alternative
rejected in #027; does not supersede #027 (the local server stays the
full-power path).

**Decision:** Knuckles serves an MCP endpoint at `POST /v1/mcp` using
the Streamable HTTP transport, so an agent can connect by URL with
nothing installed (`claude mcp add --transport http ...`). It is part
of the admin surface (Decision #021): it 404s unless
`KNUCKLES_ADMIN_TOKEN` is set and requires the same `X-Admin-Token`
header.

Tools, named exactly like the local server's so the `knuckles-setup`
skill works against either:

| Tool | Notes |
|---|---|
| `knuckles_list_apps`, `knuckles_show_app` | Read-only, redacted rows. |
| `knuckles_check_app` | Read-only config checks run by the server itself (origins, each provider group, passkey fit). |
| `knuckles_create_app` | Creates the tenant but **does not return its secret** (see below). |
| `knuckles_set_origins` | |
| `knuckles_configure_passkey` | No secret involved. |
| `knuckles_clear_provider` | Destructive; same rp_id guardrail as the admin API. |

**Secrets still never enter the model's context.** A hosted server
cannot write the caller's `.env` or read its key files, so:
- `knuckles_create_app` discards the generated client secret and
  returns the local command that mints one straight into `.env`
  (`knuckles apps rotate-secret <id> --env-file .env`).
- There is no hosted `rotate_secret`, `configure_email`,
  `configure_google`, or `configure_apple`. Their tool results and the
  server instructions point at the matching local CLI command (or the
  local `knuckles-mcp` server), which reads the secret from a file.

**Protocol scope:** stateless, JSON responses only (no SSE stream, no
`Mcp-Session-Id`). Implements the handshake-era methods
(`initialize`, `notifications/*`, `ping`, `tools/list`, `tools/call`)
for protocol versions 2025-03-26, 2025-06-18 and 2025-11-25; current
clients fall back to `initialize` when `server/discover` (2026-07-28)
returns method-not-found. JSON-RPC batches are rejected (removed in
2025-06-18). Requests carrying a browser `Origin` other than
`KNUCKLES_BASE_URL` are refused (the transport spec's DNS-rebinding
guard). Hand-written in Flask rather than mounting the `mcp` SDK's
ASGI app, which would need an ASGI bridge inside gunicorn for six
small tools.

**Rationale:** Connecting by URL removes the last install step for
clients that already hold an admin token, and gives non-local agents
a way to inspect and adjust tenants. Keeping it to the admin token and
to secret-free tools ships it now without the OAuth authorization
server that Phase 4 adds.

**Alternatives considered:**
- **Return the client secret from hosted `create_app`** — rejected;
  it would land in the transcript, the exact leak #027 designed out.
- **One-time reveal links for secrets** — rejected; needs a new table
  (CLAUDE.md allows none) and the link is itself a bearer secret in
  the transcript.
- **Mount the `mcp` SDK (ASGI) via a WSGI bridge** — rejected for now;
  revisit if the endpoint needs server-initiated messages or the
  2026-07-28 stateless protocol.
- **OAuth (MCP authorization spec)** — deferred to Phase 4, when
  Knuckles becomes an MCP authorization server; then the endpoint can
  accept OAuth access tokens instead of the shared admin token.

**Consequences:**
- One new route, `POST /v1/mcp` (`GET`/`DELETE` answer 405). No new
  tables or env vars. Its bodies are JSON-RPC 2.0 messages, not the
  `{data, meta}` envelope, because the MCP transport requires it; auth
  and transport errors (401, 403, 404, 405) still use the standard
  error envelope.
- `services/mcp.py` owns protocol dispatch and the tool table;
  `services/app_clients.py` gains `diagnose()` (the server-side twin of
  the CLI's tenant checks) and `passkey_fields()`.
- A new admin capability now lands in the service, then
  `knuckles_cli.ops`, then the CLI, the local MCP tool, and (if it
  involves no secret) the hosted tool.

---

### 029 — Hosted Login: Knuckles Serves The Sign-In Pages (`/login`)

**Date:** 2026-12-06
**Status:** Decided. Additive; every existing `/v1/auth/*` ceremony
keeps working unchanged.

**Decision:** Knuckles serves server-rendered sign-in pages so a
consuming app can redirect a user to Knuckles instead of building
sign-in UI. The flow is the OAuth 2.1 authorization-code flow with
mandatory PKCE (S256):

1. The app redirects the browser to
   `GET /login?client_id=…&redirect_uri=…&state=…&code_challenge=…&code_challenge_method=S256`.
   `redirect_uri` must be an origin in the tenant's `allowed_origins`
   (the same rule as every other ceremony). Invalid requests render an
   error page; Knuckles never redirects to an unvalidated URL.
2. The page offers only the methods the tenant has configured: email
   magic link, Google, Apple, and passkeys (passkeys only when the
   tenant's `webauthn_rp_id` is the Knuckles host or a parent domain
   of it — a passkey bound to another domain cannot be used on a
   Knuckles page).
3. On success Knuckles redirects to `redirect_uri?code=…&state=…`.
4. The app's backend exchanges the code at
   `POST /v1/auth/hosted/complete` (client auth, body
   `{code, code_verifier, redirect_uri}`) and gets the usual token
   pair in the usual envelope.

Google and Apple redirect back to Knuckles
(`/login/google/callback`, `/login/apple/callback`), so a tenant using
hosted login registers those URIs with its Google/Apple client. The
magic-link email points at `/login/email/callback`, which shows a
"Continue" button that POSTs, so mail scanners that prefetch links do
not burn the token.

**No new tables.** Ceremony context (client, redirect, state, PKCE
challenge) travels in a signed `KNUCKLES_STATE_SECRET` JWT through the
browser, like every other ceremony state. The authorization code is a
60-second signed JWT bound to the user, client, redirect URI and PKCE
challenge. Single use is enforced through the existing
`refresh_tokens` table: the session's refresh token is derived from
the code's `jti` with an HMAC, so a second exchange finds the row
already present (the unique `token_hash` index is the race backstop),
is rejected, and revokes the session the code minted.

**Rationale:** "Almost no click" for app developers means not writing
four sign-in UIs. A redirect-based flow is what every developer
already knows from other identity providers.

**Alternatives considered:**
- **An `authorization_codes` table** — rejected; CLAUDE.md allows no
  new tables and the derived-refresh-token trick gives true single use.
- **A JavaScript widget embedded in the app** — rejected; it needs
  third-party cookies or iframes and breaks passkeys across origins.
- **Full OIDC (id_token, userinfo)** — deferred; apps already validate
  Knuckles access tokens locally, which carry `sub` and `email`.

**Consequences:** New browser routes under `/login/*` and one new API
route, `POST /v1/auth/hosted/complete`. HTML pages send a strict CSP,
`frame-ancestors 'none'`, `Referrer-Policy: no-referrer` and
`Cache-Control: no-store`. `google_oauth`, `apple_oauth`,
`magic_link` and `passkey` each gain an `authenticate_*` function that
verifies identity and returns the user without minting a session; the
existing `complete` functions call it and then mint the session.

---

### 030 — An Admin Console At `/admin`

**Date:** 2026-12-06
**Status:** Decided. Part of the admin surface (Decision #021).

**Decision:** Knuckles serves a server-rendered admin console at
`/admin` for the same operations as the admin API and CLI: list and
check tenants, create a tenant, set origins, configure or clear each
sign-in method, and rotate a secret. It 404s unless
`KNUCKLES_ADMIN_TOKEN` is set. (Not `/console`: Werkzeug's debugger
serves its interactive console there when the dev server runs in debug
mode.)

Sign-in, two ways:
- **Admin token** — paste `KNUCKLES_ADMIN_TOKEN` into the login form.
  Always available; rate-limited per IP.
- **Sign in with Knuckles** — when `KNUCKLES_CONSOLE_CLIENT_ID` names a
  tenant and `KNUCKLES_ADMIN_EMAILS` lists admin addresses, the
  console uses that tenant's hosted login (Decision #029) and admits
  only listed emails. The console redeems the code internally, so the
  console tenant's client secret is never needed. The tenant's
  `allowed_origins` must include the Knuckles origin.

The session is a signed `HttpOnly` cookie (12 hours,
`SameSite=Lax`, `Secure` when the base URL is HTTPS) carrying a
fingerprint of the current admin token: rotating
`KNUCKLES_ADMIN_TOKEN` signs every console session out. Email sessions
are also re-checked against `KNUCKLES_ADMIN_EMAILS` on every request.
Every form carries a CSRF token derived from the session.

Secrets typed into the console (Resend key, Google secret, Apple
private key) go straight to the encrypted columns. A new or rotated
client secret is shown exactly once, on a `no-store` page — the same
contract as the admin API. This differs from the MCP tools (#027,
#028) on purpose: a browser page shown to a person is not a model
transcript.

**Alternatives considered:**
- **A single-page app calling the admin API** — rejected; it needs the
  admin token in browser storage and a JavaScript build. Server
  rendering keeps the token server-side and adds no toolchain.
- **An `admins` table** — rejected; CLAUDE.md allows no new tables and
  an env-var allowlist is enough for a handful of operators.

**Consequences:** New env vars `KNUCKLES_CONSOLE_CLIENT_ID` and
`KNUCKLES_ADMIN_EMAILS` (both optional). New browser routes under
`/admin/*`. `GET /v1/admin/app-clients/<id>` gains a `checks` field
(the server-side `diagnose()` result) so the CLI's `doctor` reports
the same checks as the console.

---

### 031 — Knuckles Is The OAuth Authorization Server For `/v1/mcp`

**Date:** 2026-12-06
**Status:** Decided. Completes the deferral in #028.

**Decision:** The hosted MCP endpoint accepts OAuth access tokens, per
the MCP authorization spec, in addition to `X-Admin-Token`. An agent
can now connect with just the URL; the browser opens, the operator
signs in to the console (#030) and approves the agent.

- `/v1/mcp` without credentials answers 401 with
  `WWW-Authenticate: Bearer resource_metadata="…"`.
- `GET /.well-known/oauth-protected-resource[/v1/mcp]` (RFC 9728)
  names Knuckles as the authorization server.
- `GET /.well-known/oauth-authorization-server` (RFC 8414) advertises
  the endpoints below, S256 PKCE and public clients only.
- `POST /oauth/register` — dynamic client registration (RFC 7591).
  Stateless: the `client_id` is a signed token carrying the
  registered redirect URIs and name. Redirect URIs must be HTTPS or
  HTTP loopback; loopback ports may vary (RFC 8252).
- `GET /oauth/authorize` — requires a console session (redirects to
  the console login otherwise) and shows a consent page.
- `POST /oauth/token` — `authorization_code` and `refresh_token`
  grants; RFC 6749 JSON errors.

Tokens are `KNUCKLES_STATE_SECRET`-signed JWTs that never leave the
Knuckles/agent pair: access tokens last one hour and are bound to the
`/v1/mcp` resource; refresh tokens last 30 days and rotate. All carry
the admin-token fingerprint, so rotating `KNUCKLES_ADMIN_TOKEN`
revokes every agent at once; email-based grants are also re-checked
against `KNUCKLES_ADMIN_EMAILS`. Tenant access tokens (RS256, `aud` =
a client id) are never accepted at `/v1/mcp`.

OAuth grants the same tool set as #028; secrets still never travel
through MCP.

**Alternatives considered:**
- **Client ID Metadata Documents** — deferred; fetching arbitrary
  client URLs from the server adds an SSRF surface, and clients fall
  back to dynamic registration when the server does not advertise it.
- **Tables for clients, codes and refresh tokens** — rejected; signed
  tokens need no storage, and the admin-token fingerprint gives a
  global kill switch.
- **RS256 tokens via the tenant signing key** — rejected; these tokens
  are only ever verified by Knuckles, and keeping them off the tenant
  key means no tenant can be confused into accepting one.

**Consequences:** New routes `/.well-known/oauth-protected-resource`,
`/.well-known/oauth-authorization-server`, `/oauth/register`,
`/oauth/authorize`, `/oauth/token`. No new tables. Individual agent
grants cannot be revoked one by one; rotate the admin token (or remove
the email) to revoke.
