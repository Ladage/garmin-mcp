"""OAuth resource-server authentication for this single-user Garmin deployment."""

import os

import anyio.to_thread
import jwt
from starlette.datastructures import Headers
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

ISSUER = "https://ladage-garmin.eu.auth0.com/"
RESOURCE = "https://garmin-mcp-roan.vercel.app/mcp"
READ_SCOPE = "read:garmin"
METADATA_PATH = "/.well-known/oauth-protected-resource/mcp"
METADATA_URL = RESOURCE.removesuffix("/mcp") + METADATA_PATH
JWKS = jwt.PyJWKClient(ISSUER + ".well-known/jwks.json", timeout=5)


def verify_token(token: str) -> dict:
    # Never select the issuer or signing-key URL from untrusted token claims.
    if jwt.get_unverified_header(token).get("alg") != "RS256":
        raise jwt.InvalidAlgorithmError("Unexpected signing algorithm")
    key = JWKS.get_signing_key_from_jwt(token)
    return jwt.decode(
        token,
        key.key,
        algorithms=["RS256"],
        issuer=ISSUER,
        audience=RESOURCE,
        options={"require": ["iss", "aud", "exp", "iat", "sub"]},
    )


def reject(status: int, error: str | None = None) -> JSONResponse:
    headers = {"Cache-Control": "no-store"}
    if status in (401, 403):
        challenge = f'Bearer resource_metadata="{METADATA_URL}", scope="{READ_SCOPE}"'
        if error:
            challenge += f', error="{error}"'
        headers["WWW-Authenticate"] = challenge
    return JSONResponse(
        {"error": error or ("unauthorized" if status == 401 else "service_unavailable")},
        status_code=status,
        headers=headers,
    )


def require_oauth(app: ASGIApp) -> ASGIApp:
    """Expose public discovery only; authenticate before entering any MCP handler."""

    async def guarded(scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await app(scope, receive, send)
            return
        if scope["type"] != "http":
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 1008})
            return
        if scope["path"] in (METADATA_PATH, "/.well-known/oauth-protected-resource") and scope["method"] in ("GET", "HEAD"):
            response = JSONResponse({
                "resource": RESOURCE,
                "authorization_servers": [ISSUER],
                "scopes_supported": [READ_SCOPE],
                "bearer_methods_supported": ["header"],
            })
            await response(scope, receive, send)
            return

        # No anonymous, query-string, cookie or legacy Garmin-key authentication.
        auth = Headers(scope=scope).getlist("authorization")
        parts = auth[0].split() if len(auth) == 1 else []
        if len(parts) != 2 or parts[0].lower() != "bearer":
            await reject(401)(scope, receive, send)
            return

        allowed_sub = os.environ.get("AUTH0_ALLOWED_SUB", "").strip()
        if not allowed_sub or not os.environ.get("GARMIN_API_KEY", "").strip():
            await reject(503)(scope, receive, send)
            return
        try:
            claims = await anyio.to_thread.run_sync(verify_token, parts[1])
        except jwt.PyJWKClientConnectionError:
            await reject(503)(scope, receive, send)
            return
        except (jwt.PyJWTError, ValueError, TypeError):
            await reject(401, "invalid_token")(scope, receive, send)
            return

        if claims["sub"] != allowed_sub:
            await reject(403, "access_denied")(scope, receive, send)
            return
        scopes = claims.get("scope")
        if not isinstance(scopes, str) or READ_SCOPE not in scopes.split():
            await reject(403, "insufficient_scope")(scope, receive, send)
            return

        await app(scope, receive, send)

    return guarded
