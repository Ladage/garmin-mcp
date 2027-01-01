# garmin-mcp

A remote MCP server for your own Garmin Connect data, for Claude and ChatGPT on web, desktop and mobile. Read-only.

This fork is a single-user OAuth-protected resource server. ChatGPT sends an Auth0
access token; the server verifies its RS256 signature, issuer, audience, expiry,
subject and scope before executing any tool. MCP initialization and catalog discovery
are public metadata only; anonymous tool execution is blocked. The Garmin Personal API key stays
server-side in Vercel. All Garmin tools remain read-only.

## Tools

One tool per endpoint in Garmin's Personal API spec (26), with the spec's parameters and defaults:

- **Activities:** `search_activities` (every search filter), `activity`, `activity_workouts`, `download_activity`
- **Daily wellness:** `daily_user_summary`, `daily_summaries`, `steps`, `stress`, `hydration`, `body_battery`, `heart_rate`, `spo2`, `wellness_activity_summaries`
- **Sleep and HRV:** `sleep`, `sleep_summaries`, `hrv`, `hrv_summaries`
- **Fitness:** `fitness_age`, `heart_rate_zones`
- **Weight and nutrition:** `weight_summaries`, `weight_entries`, `weight_goals`, `food_logs`
- **Women's health:** `menstrual_cycle_summary`, `menstrual_cycle_day_view`
- **Profile:** `profile_settings`

`download_activity` decodes the original FIT file with Garmin's FIT SDK and returns every named message type (session, laps, events, devices, zones...) plus the per-record time series, downsampled to one record per `record_interval_seconds` (default 30; 0 keeps all). Per-second duplicates (`hr_mesgs`, `gps_metadata`) and message types missing from the public FIT profile are counted but not returned; beat-to-beat HRV is opt-in.

## Deployment and ChatGPT connection

This deployment uses the exact resource/audience
`https://garmin-mcp-roan.vercel.app/mcp` and Auth0 issuer
`https://ladage-garmin.eu.auth0.com/`. The resource is deliberately fixed and not
derived from request headers. Preview deployments are not separate OAuth
resources; keep real secrets in Production only.

1. In Auth0, configure a custom API with the resource above as Identifier,
   RS256 signing, and scope `read:garmin`. Grant only user-delegated access
   to the pre-registered ChatGPT Regular Web Application.
2. Keep Authorization Code enabled, with PKCE S256 and token endpoint
   authentication set to **Client Secret (Post)**. Register the exact callback
   URL displayed by ChatGPT (recheck it at connection time). No DCR, M2M or
   Auth0 Management API permissions are needed. Limit the login connection to
   the personal database; disable public signup if available.
3. In Auth0 tenant Settings → Advanced → Settings, set **Resource Parameter
   Compatibility Profile** to Compatibility. This maps the RFC 8707
   `resource` parameter sent by ChatGPT to the Auth0 API audience. Auth0
   handles authorization and token exchange directly, not this server.
4. In Vercel, add **Production-only** environment variables (never commit
   their values): `AUTH0_ALLOWED_SUB` (the sole permitted Auth0 user ID) and
   `GARMIN_API_KEY` (created in Garmin Connect → Personal API Key).
   Redeploy after adding/changing variables. Missing configuration fails
   closed; do not enter a key in Preview or Development.
5. The public discovery document is
   `/.well-known/oauth-protected-resource/mcp` (also available at the root
   variant). Anonymous initialization and tool listing are allowed; all other unauthenticated
   MCP requests return 401 with `WWW-Authenticate` advertising that document and
   `read:garmin`. Every tool declares OAuth and read-only metadata.
   Auth0 publishes its own authorization-server/OIDC metadata. Verify its
   advertised S256 support and `client_secret_post` before connecting.
6. In ChatGPT create a custom MCP server using the resource URL above,
   **OAuth**, User-Defined OAuth Client, the Auth0 app's client ID and secret,
   `client_secret_post` if asked, and `read:garmin` if a scope field is
   offered. Never put secrets in chat or URL query parameters. Sign in as
   the configured user, refresh the tool list, and test a read-only tool such as `hrv`.
   If discovery still fails, inspect the Vercel `garmin_oauth:` diagnostic labels.
   They contain no tokens, personal identifiers or Garmin payloads.
7. If the Garmin key expires or is revoked, replace it in Vercel and redeploy.
   The OAuth client secret belongs in ChatGPT, not Vercel. The existing
   Garmin library temporarily caches the exchanged Garmin access token in
   Vercel's writable /tmp directory. Avoid logging tokens, API keys or
   health responses.

OAuth references:
- [OpenAI MCP authentication](https://developers.openai.com/plugins/build/auth)
- [Auth0 resource parameter compatibility](https://support.auth0.com/center/s/article/mcp-audience-error-with-auth0)
- [Auth0 Free plan compatibility discussion](https://community.auth0.com/t/chatgpt-mcp-rfc-8707-verification-on-auth0-free/206304)
- [Auth0 pricing](https://auth0.com/pricing)

This uses standard API authorization and a manually registered OAuth client,
not paid Token Vault or CIBA features. Auth0's published pricing includes a free
plan and the compatibility profile is documented as available on Free; the
specific tenant's post-trial entitlement and real ChatGPT sign-in still need
acceptance testing. Do not weaken JWT validation to troubleshoot a connection.

## Develop

```sh
uv sync --locked
uv run python -m unittest discover -s tests -v
uv run uvicorn app:app --reload
```

Deployed on Vercel's Python runtime; `app.py` exposes the ASGI `app`.
