import json
import os
import time
import unittest
from unittest.mock import patch

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm
from starlette.responses import JSONResponse

import oauth


class OAuthTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.jwk = json.loads(RSAAlgorithm.to_jwk(cls.key.public_key()))
        cls.jwk.update(kid="test-key", alg="RS256", use="sig")

    def setUp(self):
        self.calls = 0
        self.received = []

        async def handler(scope, receive, send):
            self.calls += 1
            self.received.append((await receive()).get("body"))
            await JSONResponse({"ok": True})(scope, receive, send)

        self.app = oauth.require_oauth(handler)
        self.env = patch.dict(os.environ, {
            "AUTH0_ALLOWED_SUB": "auth0|test-owner",
            "GARMIN_API_KEY": "test-not-a-real-key",
        })
        self.env.start()
        self.addCleanup(self.env.stop)
        # Isolate the real library's JWKS/key caches between tests, especially
        # the simulated outage case (a warm cache can legitimately succeed).
        self.jwks_client = patch.object(oauth, "JWKS", jwt.PyJWKClient(oauth.ISSUER + ".well-known/jwks.json"))
        self.jwks_client.start()
        self.addCleanup(self.jwks_client.stop)
        self.jwks = patch.object(oauth.JWKS, "fetch_data", return_value={"keys": [self.jwk]})
        self.jwks.start()
        self.addCleanup(self.jwks.stop)

    def token(self, *, key=None, kid="test-key", algorithm="RS256", omit=(), **changes):
        now = int(time.time())
        claims = {
            "iss": oauth.ISSUER, "aud": oauth.RESOURCE,
            "sub": "auth0|test-owner", "scope": oauth.READ_SCOPE,
            "iat": now - 5, "exp": now + 300,
        }
        claims.update(changes)
        for claim in omit:
            claims.pop(claim)
        return jwt.encode(claims, key or self.key, algorithm=algorithm, headers={"kid": kid})

    async def request(self, token=None, *, path="/mcp", method="POST", headers=None, query=b"", body=b""):
        sent = []
        raw_headers = list(headers or [])
        if body:
            raw_headers.append((b"content-type", b"application/json"))
        if token is not None:
            raw_headers.append((b"authorization", ("Bearer " + token).encode()))

        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}

        async def send(message):
            sent.append(message)

        await self.app({
            "type": "http", "method": method, "path": path, "headers": raw_headers,
            "query_string": query,
        }, receive, send)
        return sent[0]["status"], dict(sent[0]["headers"]), json.loads(sent[1]["body"])

    async def denied(self, expected, token=None, **kwargs):
        status, headers, body = await self.request(token, **kwargs)
        self.assertEqual(status, expected)
        self.assertEqual(self.calls, 0)
        self.assertNotIn("test-not-a-real-key", str(body))
        return headers, body

    async def test_valid_signed_access_token(self):
        status, _, body = await self.request(self.token())
        self.assertEqual((status, body, self.calls), (200, {"ok": True}, 1))

    async def test_valid_audience_array(self):
        status, _, _ = await self.request(self.token(aud=[oauth.RESOURCE, oauth.ISSUER+"userinfo"]))
        self.assertEqual(status, 200)

    async def test_public_discovery(self):
        for path in (oauth.METADATA_PATH, "/.well-known/oauth-protected-resource"):
            status, _, body = await self.request(path=path, method="GET")
            self.assertEqual(status, 200)
            self.assertEqual(body["resource"], oauth.RESOURCE)
            self.assertEqual(body["authorization_servers"], [oauth.ISSUER])
            self.assertEqual(body["scopes_supported"], [oauth.READ_SCOPE])
        self.assertEqual(self.calls, 0)

    async def test_public_mcp_catalog_and_handshake(self):
        for method in oauth.PUBLIC_METHODS:
            body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method}).encode()
            status, _, _ = await self.request(body=body)
            self.assertEqual(status, 200)
            self.assertEqual(self.received[-1], body)
        self.assertEqual(self.calls, len(oauth.PUBLIC_METHODS))

    async def test_anonymous_data_calls_and_batches_blocked(self):
        call = {"jsonrpc": "2.0", "id": 42, "method": "tools/call",
                "params": {"name": "hrv", "arguments": {"calendar_date": "2027-01-01"}}}
        public = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
        for payload in (call, [public, call], [public], {"jsonrpc": "2.0", "method": "resources/read"},
                        {"jsonrpc": "2.0", "method": "prompts/get"}):
            await self.denied(401, body=json.dumps(payload).encode())

    async def test_discovery_envelope_bypass_attempts_blocked(self):
        for body in (
            b'{"jsonrpc":"2.0","method":"tools/list","method":"tools/call"}',
            b'{"jsonrpc":"2.0","method":"tools/call","method":"tools/list"}',
            b'{"jsonrpc":"2.0","method":"tools/list","result":{}}',
            b'{"jsonrpc":"2.0","method":[]}',
            b'{"jsonrpc":"2.0","method":"tools/list"' + b" "*65536 + b"}",
        ):
            await self.denied(401, body=body)
        valid = b'{"jsonrpc":"2.0","method":"tools/list","id":1}'
        await self.denied(401, body=valid, headers=[(b"mcp-method", b"tools/call")])
        await self.denied(401, body=valid, headers=[(b"mcp-method", b"tools/list"), (b"mcp-method", b"tools/call")])
        await self.denied(401, body=valid, path="/wrong")
        await self.denied(401, body=valid, method="DELETE")

    async def test_public_discovery_does_not_require_secrets(self):
        with patch.dict(os.environ, {"GARMIN_API_KEY": "", "AUTH0_ALLOWED_SUB": ""}):
            status, _, _ = await self.request(body=b'{"jsonrpc":"2.0","method":"tools/list","id":1}')
            self.assertEqual(status, 200)

    async def test_authenticated_tools_call_reaches_handler(self):
        body = b'{"jsonrpc":"2.0","method":"tools/call","id":1,"params":{"name":"hrv","arguments":{}}}'
        status, _, _ = await self.request(self.token(), body=body)
        self.assertEqual(status, 200)
        self.assertEqual(self.received, [body])

    async def test_discovery_challenge(self):
        headers, _ = await self.denied(401)
        self.assertIn(oauth.METADATA_URL.encode(), headers[b"www-authenticate"])
        self.assertIn(b"read:garmin", headers[b"www-authenticate"])

    async def test_missing_and_malformed_credentials(self):
        for token in ("not-a-jwt", "test-not-a-real-key", ""):
            await self.denied(401, token)
        await self.denied(401, query=b"access_token=not-a-jwt")
        await self.denied(401, headers=[(b"authorization", b"Basic abc")])
        await self.denied(401, self.token(), headers=[(b"authorization", b"Bearer another")])

    async def test_wrong_signature_or_unknown_key(self):
        await self.denied(401, self.token(key=self.other_key))
        await self.denied(401, self.token(kid="unknown"))

    async def test_wrong_algorithm(self):
        await self.denied(401, self.token(key="x"*32, algorithm="HS256"))

    async def test_wrong_issuer_audience_expiry_and_not_before(self):
        now = int(time.time())
        for claims in (
            {"iss": "https://other.invalid/"},
            {"aud": "https://another-api.invalid/"},
            {"aud": oauth.RESOURCE + "/"},
            {"exp": now - 1},
            {"nbf": now + 100},
            {"iat": now + 100},
        ):
            with self.subTest(claims=claims):
                await self.denied(401, self.token(**claims))

    async def test_missing_required_claims(self):
        for claim in ("iss", "aud", "exp", "iat", "sub"):
            await self.denied(401, self.token(omit=[claim]))

    async def test_wrong_subject(self):
        await self.denied(403, self.token(sub="auth0|other-user"))
        await self.denied(403, self.token(sub="client@clients"))

    async def test_scope_must_be_exact(self):
        for token in (
            self.token(scope="read:garmin-extra"),
            self.token(scope=["read:garmin"]),
            self.token(omit=["scope"]),
            self.token(scope="openid profile"),
        ):
            headers, _ = await self.denied(403, token)
            self.assertIn(b"insufficient_scope", headers[b"www-authenticate"])

    async def test_missing_configuration_fails_closed(self):
        for name in ("AUTH0_ALLOWED_SUB", "GARMIN_API_KEY"):
            with patch.dict(os.environ, {name: ""}):
                await self.denied(503, self.token())

    async def test_key_service_unavailable(self):
        with patch.object(oauth.JWKS, "fetch_data", side_effect=jwt.PyJWKClientConnectionError("offline")):
            await self.denied(503, self.token())

    async def test_all_other_paths_and_methods_protected(self):
        for method, path in (("GET", "/mcp"), ("DELETE", "/mcp"), ("GET", "/"), ("POST", oauth.METADATA_PATH)):
            await self.denied(401, method=method, path=path)


if __name__ == "__main__":
    unittest.main()
