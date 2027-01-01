"""OAuth resource-server authentication for this single-user Garmin deployment."""

import json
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

# The 2025 handshake and the 2026 stateless discovery API expose only metadata.
PUBLIC_METHODS = frozenset({
    "initialize", "notifications/initialized", "server/discover", "tools/list", "ping",
})
MAX_DISCOVERY_BYTES = 64 * 1024


def audit(reason: str) -> None:
    # Only caller-selected constant labels (never headers, tokens, claims, IDs or payloads).
    print(f"garmin_oauth: {reason}", flush=True)


def unique_object(pairs: list[tuple]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


async def discovery_body(scope: Scope, receive: Receive) -> tuple[str, bytes] | None:
    """Check a single, bounded JSON-RPC envelope before dispatching it anonymously."""
    if scope["path"] != "/mcp" or scope["method"] != "POST":
        return None
    headers = Headers(scope=scope)
    if headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
        return None
    if headers.get("content-encoding", "identity").lower() != "identity":
        return None
    body = bytearray()
    while True:
        event = await receive()
        if event["type"] != "http.request":
            return None
        chunk = event.get("body", b"")
        if len(body) + len(chunk) > MAX_DISCOVERY_BYTES:
            return None
        body.extend(chunk)
        if not event.get("more_body", False):
            break
    try:
        message = json.loads(body.decode("utf-8"), object_pairs_hook=unique_object)
    except (ValueError, RecursionError):
        return None
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        return None
    if set(message) - {"jsonrpc", "id", "method", "params"}:
        return None
    method = message.get("method")
    if not isinstance(method, str) or method not in PUBLIC_METHODS:
        return None
    # Modern MCP also carries the RPC method in an HTTP header. Never let it
    # contradict the checked body, including with repeated headers.
    method_headers = headers.getlist("mcp-method")
    if method_headers and method_headers != [method]:
        return None
    return method, bytes(body)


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
    """Expose public catalog metadata; authenticate every other MCP request."""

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

        # Only the explicit discovery allowlist may enter the MCP app without a token.
        # All other methods (including tools/call, batches and future RPCs) require OAuth.
        auth = Headers(scope=scope).getlist("authorization")
        if not auth:
            public = await discovery_body(scope, receive)
            if public is not None:
                method, body = public
                audit("public discovery " + method)
                replayed = False

                async def replay():
                    nonlocal replayed
                    if not replayed:
                        replayed = True
                        return {"type": "http.request", "body": body, "more_body": False}
                    return await receive()

                await app(scope, replay, send)
                return
        parts = auth[0].split() if len(auth) == 1 else []
        if len(parts) != 2 or parts[0].lower() != "bearer":
            audit("missing or malformed bearer")
            await reject(401)(scope, receive, send)
            return

        allowed_sub = os.environ.get("AUTH0_ALLOWED_SUB", "").strip()
        if not allowed_sub or not os.environ.get("GARMIN_API_KEY", "").strip():
            audit("missing server configuration")
            await reject(503)(scope, receive, send)
            return
        try:
            claims = await anyio.to_thread.run_sync(verify_token, parts[1])
        except jwt.PyJWKClientConnectionError:
            audit("JWKS unavailable")
            await reject(503)(scope, receive, send)
            return
        except (jwt.PyJWTError, ValueError, TypeError) as error:
            audit("invalid token " + type(error).__name__)
            await reject(401, "invalid_token")(scope, receive, send)
            return

        if claims["sub"] != allowed_sub:
            audit("subject denied")
            await reject(403, "access_denied")(scope, receive, send)
            return
        scopes = claims.get("scope")
        if not isinstance(scopes, str) or READ_SCOPE not in scopes.split():
            audit("scope denied")
            await reject(403, "insufficient_scope")(scope, receive, send)
            return

        audit("authenticated request accepted")
        await app(scope, receive, send)

    return guarded
