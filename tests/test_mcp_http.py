"""Integration with the real MCP ASGI app, never with Garmin or Auth0 over the network."""
import os
import unittest
from unittest.mock import patch

import httpx2

import app
import oauth


class MCPHTTPTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_catalog_and_protected_tool_call(self):
        headers = {"Accept": "application/json, text/event-stream",
                   "MCP-Protocol-Version": "2025-11-25"}

        async with app.mcp_app.router.lifespan_context(app.mcp_app):
            async with httpx2.AsyncClient(
                transport=httpx2.ASGITransport(app=app.app),
                base_url="https://garmin-mcp-roan.vercel.app",
                headers=headers,
            ) as client:
                def rpc(method, params=None, request_id=1):
                    payload = {"jsonrpc": "2.0", "id": request_id, "method": method}
                    if params is not None:
                        payload["params"] = params
                    return payload

                # Discover with no configured Garmin credentials, as on a preview.
                with patch.dict(os.environ, {"GARMIN_API_KEY": "", "AUTH0_ALLOWED_SUB": ""}):
                    init = await client.post("/mcp", json=rpc("initialize", {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {},
                        "clientInfo": {"name": "integration-test", "version": "1"},
                    }))
                    self.assertEqual(init.status_code, 200, init.text)
                    self.assertIn("result", init.json())
                    listed = await client.post("/mcp", json=rpc("tools/list"))
                    self.assertEqual(listed.status_code, 200, listed.text)
                    catalog = listed.json()["result"]["tools"]
                    self.assertEqual(len(catalog), 26)
                    self.assertIn("hrv", {tool["name"] for tool in catalog})
                    for tool in catalog:
                        self.assertTrue(tool["annotations"]["readOnlyHint"])
                        self.assertEqual(tool["_meta"]["securitySchemes"], [
                            {"type": "oauth2", "scopes": ["read:garmin"]},
                        ])

                call = rpc("tools/call", {
                    "name": "hrv", "arguments": {"calendar_date": "2027-01-01"},
                })
                with patch.object(app, "fetch", return_value={"sample": 30}) as fetch:
                    denied = await client.post("/mcp", json=call)
                    self.assertEqual(denied.status_code, 401, denied.text)
                    fetch.assert_not_called()

                    # Token cryptography is exercised separately in test_oauth.
                    with patch.dict(os.environ, {"GARMIN_API_KEY": "test-key", "AUTH0_ALLOWED_SUB": "auth0|test-owner"}):
                        with patch.object(oauth, "verify_token", return_value={"sub": "auth0|test-owner", "scope": oauth.READ_SCOPE}):
                            allowed = await client.post("/mcp", json=call,
                                                        headers={"Authorization": "Bearer synthetic-test-token"})
                    self.assertEqual(allowed.status_code, 200, allowed.text)
                    self.assertIn("result", allowed.json(), allowed.text)
                    self.assertFalse(allowed.json()["result"].get("isError"), allowed.text)
                    fetch.assert_called_once()
