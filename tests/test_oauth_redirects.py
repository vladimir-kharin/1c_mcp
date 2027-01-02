"""Проверки OAuth2 без запуска сервера и обращения к 1С."""

import unittest
from unittest.mock import patch

import httpx

from src.py_server.config import Config
from src.py_server.http_server import MCPHttpServer


CALLBACK = "https://client.example/oauth/return?team=1&mode=web"


def make_server(allowed=None):
	config = Config(
		_env_file=None, auth_mode="oauth2", onec_url="https://example.invalid",
		oauth2_allowed_redirect_uris=allowed,
	)
	with patch("src.py_server.http_server.MCPProxy"):
		return MCPHttpServer(config)


class RedirectTests(unittest.TestCase):
	def test_loopback_with_and_without_external_clients(self):
		for setting in (None, " ", CALLBACK):
			server = make_server(setting)
			for uri in ("http://localhost:8787/callback", "http://127.0.0.1:51312/new/path",
						"http://[::1]:3011/cb?client=42", "http://localhost/callback"):
				with self.subTest(setting=setting, uri=uri):
					self.assertTrue(server._is_redirect_uri_allowed(uri))

	def test_default_is_local_only(self):
		server = make_server()
		for uri in (CALLBACK, "http://192.168.1.10/callback", "app:/callback"):
			self.assertFalse(server._is_redirect_uri_allowed(uri))

	def test_external_match_includes_path_port_and_query(self):
		server = make_server(f"{CALLBACK}, app:/callback")
		self.assertTrue(server._is_redirect_uri_allowed(CALLBACK))
		self.assertTrue(server._is_redirect_uri_allowed("app:/callback"))
		for uri in (CALLBACK + "2", CALLBACK.split("?")[0], CALLBACK.replace("return", "Return"),
					CALLBACK.replace(".example", ".example:443")):
			self.assertFalse(server._is_redirect_uri_allowed(uri))

	def test_only_standalone_star_disables_list(self):
		with self.assertLogs("src.py_server.http_server", level="WARNING") as logs:
			server = make_server(" * ")
		self.assertIn("MCP_OAUTH2_ALLOWED_REDIRECT_URIS=*", " ".join(logs.output))
		self.assertTrue(server._is_redirect_uri_allowed(CALLBACK))
		for setting in ("https://client.example/*", "http://localhost:*", f"{CALLBACK},*"):
			with self.assertRaisesRegex(ValueError, "шаблоны"):
				make_server(setting)

	def test_invalid_addresses(self):
		server = make_server()
		for uri in ("", "relative/path", "http://localhost:65536/cb", "http://[::1", "http://localhost/#part"):
			self.assertFalse(server._is_redirect_uri_allowed(uri))
		with self.assertRaisesRegex(ValueError, "MCP_OAUTH2_ALLOWED_REDIRECT_URIS"):
			make_server("relative/path")


class AuthorizationTests(unittest.IsolatedAsyncioTestCase):
	async def test_both_steps_show_same_guidance_before_login(self):
		params = dict(response_type="code", client_id="local", redirect_uri=CALLBACK,
					  code_challenge="test", code_challenge_method="S256")
		transport = httpx.ASGITransport(app=make_server().app)
		async with httpx.AsyncClient(transport=transport, base_url="https://proxy.example") as client:
			with patch("src.py_server.http_server.httpx.AsyncClient") as backend:
				form = await client.get("/authorize", params=params)
				submit = await client.post("/authorize", params=params, data={"username": "test"})
				backend.assert_not_called()
		for response in (form, submit):
			self.assertEqual(response.status_code, 400)
			self.assertNotIn("location", response.headers)
			self.assertIn("team=1&amp;mode=web", response.text)
			self.assertIn("MCP_OAUTH2_ALLOWED_REDIRECT_URIS=https://client.example/", response.text)

	async def test_configured_and_local_clients_see_login(self):
		transport = httpx.ASGITransport(app=make_server(CALLBACK).app)
		async with httpx.AsyncClient(transport=transport, base_url="https://proxy.example") as client:
			for uri in (CALLBACK, "http://localhost:5555/callback"):
				params = dict(response_type="code", client_id="local", redirect_uri=uri,
							  code_challenge="test", code_challenge_method="S256")
				response = await client.get("/authorize", params=params)
				self.assertEqual(response.status_code, 200)
				self.assertIn("<form", response.text)
