"""Application configuration loaded from environment variables.

All environment variables are defined and validated here using Pydantic
Settings. The app fails loudly at startup if a required variable is missing.
No other module should read ``os.environ`` directly.

**Scope reminder:** Knuckles is identity-only. No Spotify, Apple Music,
Tidal, or any other music-service configuration appears in this file.
Music services are a Greenroom concern — see CLAUDE.md for the full rule.
"""

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Knuckles settings loaded from environment variables.

    Attributes:
        database_url: PostgreSQL connection string for the Knuckles DB.
        knuckles_base_url: Public base URL of the Knuckles service.
            Published in the JWT ``iss`` claim and the JWKS URI.
        frontend_base_url: Default public URL for a consuming-app landing
            page (used when building email links that aren't scoped to a
            specific ``app_client``).
        knuckles_jwt_private_key: Base64-encoded PEM-encoded RS256
            private key used to sign access tokens.
        knuckles_jwt_key_id: Stable ``kid`` published in the JWKS
            alongside the public key.
        knuckles_access_token_ttl_seconds: Lifetime of an issued access
            token before its ``exp`` claim invalidates it.
        knuckles_refresh_token_ttl_seconds: Lifetime of an issued refresh
            token before its ``refresh_tokens.expires_at`` row expires.
        knuckles_state_secret: HMAC secret used for short-lived
            ceremony-state JWTs (OAuth ``state``, passkey challenge
            wrappers). Deliberately separate from the RS256 signing key
            because state tokens never leave Knuckles.
        knuckles_admin_token: Bearer token for the operator
            provisioning API under ``/v1/admin/*``. Compared against
            the ``X-Admin-Token`` request header in constant time.
            Empty (the default) disables the admin surface entirely —
            every admin route 404s as if it did not exist, so existing
            deployments keep a zero admin attack surface.
        knuckles_secrets_key: Fernet key for encrypting per-tenant
            secret-bearing columns on ``app_clients`` (Resend API key,
            Google OAuth client secret, Apple OAuth private key). A
            32-byte URL-safe base64 string — generate with
            ``cryptography.fernet.Fernet.generate_key()``. Loss of this
            key permanently bricks every encrypted column; back it up
            out-of-band. Empty in dev means encrypted columns refuse
            to decrypt (and refuse to be written), which is the right
            failure mode — silently storing plaintext would be worse.
            See Decision #017.
        magic_link_ttl_seconds: How long a magic-link token stays
            redeemable before ``expires_at`` invalidates it.
        resend_api_key: Resend API key for magic-link emails.
        resend_from_email: Sender address used on outgoing magic-link
            emails. Must be a verified Resend sender — typically
            ``Name <noreply@your-domain>``.
        google_oauth_client_id: Google OAuth client id. Empty when
            Google path is not configured.
        google_oauth_client_secret: Google OAuth client secret.
        apple_oauth_client_id: Sign-in-with-Apple services id.
        apple_oauth_team_id: Apple Developer team id used to sign the
            client secret JWT.
        apple_oauth_key_id: Apple private-key id (``*.p8`` filename).
        apple_oauth_private_key: PEM-encoded Apple private key contents.
        webauthn_rp_id: Relying-party id for WebAuthn — normally the
            apex domain shared across consuming apps.
        webauthn_rp_name: Display name on the native passkey prompt.
        webauthn_origin: Expected origin on WebAuthn ceremonies
            (scheme+host, no trailing slash).
        knuckles_console_client_id: Optional ``app_clients.client_id``
            whose hosted login (Decision #029) the admin console uses
            for "Sign in with Knuckles" (Decision #030). Empty means the
            console offers admin-token sign-in only.
        knuckles_admin_emails: Comma-separated email addresses allowed
            into the admin console through the console tenant's hosted
            login. Ignored when ``knuckles_console_client_id`` is empty.
        debug: Enable debug mode. Defaults to False.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
    )

    # Database
    database_url: str

    # App
    knuckles_base_url: str = "http://localhost:5001"
    frontend_base_url: str = "http://localhost:3000"
    debug: bool = False

    # JWT (RS256)
    knuckles_jwt_private_key: str
    knuckles_jwt_key_id: str
    knuckles_access_token_ttl_seconds: int = 3600
    knuckles_refresh_token_ttl_seconds: int = 365 * 24 * 3600

    # Graceful signing-key rotation: comma-separated "kid:base64pem"
    # entries for keys that no longer sign but whose outstanding tokens
    # haven't expired. Each stays published in the JWKS and accepted by
    # verify_access_token until removed. PEM may be the retired private
    # key (its public half is derived) or the public key alone.
    knuckles_jwt_retired_keys: str = ""

    # Ceremony state
    knuckles_state_secret: str

    # Operator provisioning API (empty disables the /v1/admin surface)
    knuckles_admin_token: str = ""

    # Admin console sign-in through hosted login (Decision #030)
    knuckles_console_client_id: str = ""
    knuckles_admin_emails: str = ""

    # Per-tenant secret encryption (Decision #017)
    knuckles_secrets_key: str = ""

    # Magic link
    magic_link_ttl_seconds: int = 15 * 60

    # Resend
    resend_api_key: str = ""
    resend_from_email: str = ""

    # Google OAuth
    google_oauth_client_id: str = ""
    google_oauth_client_secret: str = ""

    # Apple OAuth
    apple_oauth_client_id: str = ""
    apple_oauth_team_id: str = ""
    apple_oauth_key_id: str = ""
    apple_oauth_private_key: str = ""

    # WebAuthn
    webauthn_rp_id: str = "localhost"
    webauthn_rp_name: str = "Knuckles"
    webauthn_origin: str = "http://localhost:3000"

    # Per-tenant config fallback (Decision #017 / #020).
    # When ``True`` (default), an app client whose tenant-config group
    # is entirely NULL inherits the operator-level env vars above —
    # the transition mechanism for the original single-tenant deploy.
    # Flip to ``False`` once every tenant row is fully provisioned:
    # from then on a NULL group is a loud TENANT_CONFIG_INCOMPLETE
    # error instead of a silent run on another tenant's credentials.
    knuckles_allow_env_tenant_fallback: bool = True

    # CORS
    # When ``False`` (default), Knuckles emits ``Access-Control-Allow-Origin: *``
    # — safe in practice because consuming apps proxy from their backend and
    # never embed the client secret in a browser. Flip to ``True`` to restrict
    # CORS to the union of every registered ``app_clients.allowed_origins``,
    # echoing the request's ``Origin`` only when it matches.
    knuckles_strict_cors: bool = False


def get_settings() -> Settings:
    """Create and return a validated ``Settings`` instance.

    Returns:
        A ``Settings`` instance with all environment variables loaded.

    Raises:
        ValidationError: If any required environment variable is missing.
    """
    return Settings()  # type: ignore[call-arg]
