"""HTTP-сервер с поддержкой SSE и Streamable HTTP для MCP."""

import asyncio
import json
import logging
from typing import Callable, Dict, Any, List, Optional
from contextlib import asynccontextmanager
from urllib.parse import urlencode, parse_qs, urlparse

from fastapi import FastAPI, Request, Response, HTTPException, Form, Query
from fastapi.responses import StreamingResponse, HTMLResponse, RedirectResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
import uvicorn
import httpx

from mcp.server.sse import SseServerTransport
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.models import InitializationOptions
from starlette.types import Scope, Receive, Send
from starlette.middleware.base import BaseHTTPMiddleware

from .mcp_server import MCPProxy, current_onec_credentials
from .onec_client import mask_unlock_code
from .config import Config
from .auth import OAuth2Service, OAuth2Store


logger = logging.getLogger(__name__)


class OAuth2BearerMiddleware(BaseHTTPMiddleware):
	"""Middleware для проверки Bearer токенов в режиме OAuth2."""
	
	def __init__(self, app, oauth2_service: Optional[OAuth2Service], auth_mode: str, is_own_resource: Callable[[str, Request], bool]):
		super().__init__(app)
		self.oauth2_service = oauth2_service
		self.is_own_resource = is_own_resource
		self.auth_mode = auth_mode
		self.protected_paths = ["/mcp/", "/sse"]
	
	async def dispatch(self, request: Request, call_next):
		"""Проверка авторизации для защищённых путей."""
		# Пропускаем, если auth_mode != oauth2
		if self.auth_mode != "oauth2":
			return await call_next(request)
		
		# Проверяем, является ли путь защищённым
		path = request.url.path
		is_protected = any(path.startswith(protected) for protected in self.protected_paths)
		
		if not is_protected:
			return await call_next(request)
		
		# Извлекаем Bearer token
		auth_header = request.headers.get("Authorization", "")
		if not auth_header.startswith("Bearer "):
			return JSONResponse(
				status_code=401,
				content={"error": "invalid_token"},
				headers={"WWW-Authenticate": 'Bearer error="invalid_token"'}
			)
		
		token = auth_header[7:]  # Убираем "Bearer "
		
		# Валидируем токен только через хранилище OAuth2.
		# Самодостаточные токены вида simple_base64(login:password) больше не принимаются:
		# они не отзываются при логауте и переживают перезапуск прокси.
		creds = self.oauth2_service.validate_access_token(token, lambda resource: self.is_own_resource(resource, request))

		if not creds:
			return JSONResponse(
				status_code=401,
				content={"error": "invalid_token"},
				headers={"WWW-Authenticate": 'Bearer error="invalid_token"'}
			)
		
		# Устанавливаем креденшилы в context var для этой сессии
		login, password = creds
		current_onec_credentials.set((login, password))
		
		# Передаём управление дальше
		response = await call_next(request)
		return response


class MCPHttpServer:
	"""HTTP-сервер для MCP с поддержкой SSE и Streamable HTTP."""
	
	def __init__(self, config: Config):
		"""Инициализация HTTP-сервера.
		
		Args:
			config: Конфигурация сервера
		"""
		self.config = config
		self.mcp_proxy = MCPProxy(config)
		
		# Создаем session manager для Streamable HTTP после создания MCP прокси
		self.streamable_session_manager = StreamableHTTPSessionManager(self.mcp_proxy.server)
		
		# Инициализация OAuth2 (если включено)
		self.oauth2_store: Optional[OAuth2Store] = None
		self.oauth2_service: Optional[OAuth2Service] = None
		if config.auth_mode == "oauth2":
			self.oauth2_store = OAuth2Store()
			self.oauth2_service = OAuth2Service(
				self.oauth2_store,
				code_ttl=config.oauth2_code_ttl,
				access_ttl=config.oauth2_access_ttl,
				refresh_ttl=config.oauth2_refresh_ttl
			)
			logger.info("OAuth2 авторизация включена")
		
		self.app = FastAPI(
			title="1C MCP Proxy",
			description="MCP-прокси для взаимодействия с 1С",
			version=config.server_version,
			lifespan=self._lifespan
		)
		
		# Настройка CORS
		self.app.add_middleware(
			CORSMiddleware,
			allow_origins=config.cors_origins,
			allow_credentials=True,
			allow_methods=["*"],
			allow_headers=["*"],
		)
		
		# Добавляем OAuth2 middleware
		self.app.add_middleware(
			OAuth2BearerMiddleware,
			oauth2_service=self.oauth2_service,
			auth_mode=config.auth_mode,
			is_own_resource=self._is_own_resource
		)
		
		# Монтируем транспорты
		self._mount_transports()
		
		# Регистрация основных маршрутов
		self._register_routes()
	
	@asynccontextmanager
	async def _lifespan(self, app: FastAPI):
		"""Управление жизненным циклом приложения."""
		logger.debug("Запуск HTTP-сервера MCP")
		
		# Запускаем задачу очистки OAuth2 токенов (если включено)
		if self.oauth2_store:
			await self.oauth2_store.start_cleanup_task(interval=60)
		
		# Запускаем session manager для Streamable HTTP
		async with self.streamable_session_manager.run():
			yield
		
		# Останавливаем задачу очистки OAuth2
		if self.oauth2_store:
			await self.oauth2_store.stop_cleanup_task()
		
		logger.debug("Остановка HTTP-сервера MCP")
	
	def _create_sse_asgi(self):
		"""Создание чистого ASGI обработчика для SSE.

		Использует прямую работу с ASGI примитивами (scope/receive/send)
		вместо зависимости от Starlette Request и приватных атрибутов.
		"""
		# Создаем SSE транспорт для обработки сообщений
		sse_transport = SseServerTransport("/messages/")

		async def asgi(scope: Scope, receive: Receive, send: Send) -> None:
			"""ASGI обработчик для SSE соединений."""
			# Обработка lifespan событий
			if scope["type"] == "lifespan":
				while True:
					message = await receive()
					if message["type"] == "lifespan.startup":
						await send({"type": "lifespan.startup.complete"})
					elif message["type"] == "lifespan.shutdown":
						await send({"type": "lifespan.shutdown.complete"})
						return

			# Обработка HTTP запросов
			if scope["type"] != "http":
				return

			# Нормализация пути: убираем префикс /sse
			path = scope["path"]
			if path.startswith("/sse"):
				path = path[4:]  # Убираем "/sse"
			if not path:
				path = "/"
			if path == "/messages":
				path = "/messages/"

			method = scope["method"]

			# Маршрутизация:
			# GET / -> SSE подключение
			# POST /messages -> отправка сообщений
			if method == "GET" and path == "/":
				logger.debug("Новое SSE подключение")
				try:
					# Подключаем SSE с использованием транспорта
					async with sse_transport.connect_sse(scope, receive, send) as streams:
						# Запускаем MCP сервер с потоками
						await self.mcp_proxy.server.run(
							streams[0],
							streams[1],
							self.mcp_proxy.get_initialization_options()
						)
				except Exception as e:
					logger.error(f"Ошибка в SSE обработчике: {e}")
					raise
				finally:
					logger.debug("SSE подключение закрыто")

			elif method == "POST" and path.startswith("/messages"):
				# Обработка POST сообщений через транспорт
				adjusted_scope = dict(scope)
				adjusted_scope["path"] = path
				if "raw_path" in adjusted_scope:
					adjusted_scope["raw_path"] = path.encode("utf-8")
				await sse_transport.handle_post_message(adjusted_scope, receive, send)

			else:
				# Неизвестный маршрут
				await send({
					"type": "http.response.start",
					"status": 404,
					"headers": [[b"content-type", b"text/plain"]],
				})
				await send({
					"type": "http.response.body",
					"body": b"Not Found",
				})

		return asgi
	
	def _create_streamable_http_asgi(self):
		"""Создание ASGI обработчика для Streamable HTTP."""
		
		async def asgi(scope: Scope, receive: Receive, send: Send) -> None:
			"""ASGI обработчик для Streamable HTTP соединений."""
			logger.debug("Новое Streamable HTTP подключение")
			
			try:
				# Используем правильный API handle_request для ASGI
				await self.streamable_session_manager.handle_request(scope, receive, send)
			except Exception as e:
				logger.error(f"Ошибка в Streamable HTTP обработчике: {e}")
				raise
			finally:
				logger.debug("Streamable HTTP подключение закрыто")
		
		return asgi
	
	def _mount_transports(self):
		"""Монтирование транспортов MCP."""

		# Монтируем SSE транспорт на /sse
		sse_app = self._create_sse_asgi()
		self.app.mount("/sse", sse_app)

		# Монтируем Streamable HTTP транспорт на /mcp/ (с trailing slash для устранения 307 редиректов)
		streamable_app = self._create_streamable_http_asgi()
		self.app.mount("/mcp/", streamable_app)
	
	def _register_routes(self):
		"""Регистрация основных маршрутов."""
		
		@self.app.get("/")
		async def root():
			"""Корневой маршрут - перенаправляет на info."""
			endpoints = {
					"info": "/info",
					"health": "/health",
					"sse": "/sse",
					"streamable_http": "/mcp/"
				}
			if self.config.auth_mode == "oauth2":
				endpoints["oauth2"] = {
					"well_known_prm": "/.well-known/oauth-protected-resource",
					"well_known_as": "/.well-known/oauth-authorization-server",
					"register": "/register",
					"authorize": "/authorize",
					"token": "/token"
				}
			return {
				"message": "1C MCP Proxy Server",
				"endpoints": endpoints
			}
		
		@self.app.get("/info")
		async def info():
			"""Информационный маршрут."""
			return {
				"name": self.config.server_name,
				"version": self.config.server_version,
				"description": "MCP-прокси для взаимодействия с 1С",
				"endpoints": {
					"sse": "/sse",
					"messages": "/sse/messages/",
					"streamable_http": "/mcp/",
					"health": "/health",
					"info": "/info"
				},
				"transports": {
					"sse": {
						"endpoint": "/sse",
						"messages": "/sse/messages/"
					},
					"streamable_http": {
						"endpoint": "/mcp/"
					}
				}
			}
		
		@self.app.get("/health")
		async def health():
			"""Проверка здоровья сервера."""
			# Файловый транспорт: health означает доступность ПАПКИ ОБМЕНА, а не самой 1С.
			# Запущен ли 1С-агент — здесь не проверяется (выяснится таймаутом при вызове).
			if self.config.transport == "file":
				from .onec_client import create_onec_client
				temp_client = create_onec_client(self.config, None, None)
				try:
					await temp_client.check_health()
					return {
						"status": "healthy",
						"exchange_dir": "ok",
						"note": "доступна папка обмена; доступность 1С-агента этим не проверяется",
						"auth": {"mode": self.config.auth_mode},
					}
				except Exception as e:
					error_detail = f"{type(e).__name__}: {str(e) or repr(e)}"
					logger.error(f"Папка обмена недоступна: {error_detail}")
					return JSONResponse(
						status_code=503,
						content={
							"status": "unhealthy",
							"exchange_dir": "error",
							"error_details": error_detail,
							"auth": {"mode": self.config.auth_mode},
						},
					)
				finally:
					await temp_client.close()

			try:
				# Проверяем подключение к 1С
				# Используем клиент активной сессии, если есть, иначе создаём временный
				if self.mcp_proxy.session_clients:
					await self.mcp_proxy.session_clients[-1].check_health()
				elif self.config.onec_username is not None:
					# Пароль может быть пустым — в 1С он не всегда задан
					# Нет активной сессии — проверяем 1С напрямую через временный клиент
					from .onec_client import create_onec_client
					temp_client = create_onec_client(
						self.config,
						self.config.onec_username,
						self.config.onec_password or "",
					)
					try:
						await temp_client.check_health()
					finally:
						await temp_client.close()
				else:
					# OAuth2 режим без активной сессии — можем проверить только сам прокси
					return {"status": "healthy", "onec_connection": "not_checked_no_session", "auth": {"mode": self.config.auth_mode}}

				return {"status": "healthy", "onec_connection": "ok", "auth": {"mode": self.config.auth_mode}}
			except Exception as e:
				error_detail = mask_unlock_code(f"{type(e).__name__}: {str(e) or repr(e)}")
				logger.error(f"Ошибка проверки здоровья: {error_detail}")
				return JSONResponse(
					status_code=503,
					content={
						"status": "unhealthy",
						"onec_connection": "error",
						"error_details": error_detail,
						"auth": {"mode": self.config.auth_mode}
					}
				)
		
		# OAuth2 endpoints (если включено)
		if self.config.auth_mode == "oauth2":
			self._register_oauth2_routes()
	
	def _is_redirect_uri_allowed(self, redirect_uri: str) -> bool:
		"""Проверить redirect_uri по списку из MCP_OAUTH2_ALLOWED_REDIRECT_URIS.

		Список не задан (по умолчанию) — принимается любой адрес.
		Элемент списка с '*' на конце — совпадение по префиксу.
		Для loopback-адресов (localhost, 127.0.0.1, ::1) порт игнорируется —
		локальные клиенты слушают случайный порт (RFC 8252).
		"""
		allowed = self.config.oauth2_allowed_redirect_uris
		if not allowed:
			return True

		try:
			requested = urlparse(redirect_uri)
		except ValueError:
			return False

		loopback_hosts = ("localhost", "127.0.0.1", "::1")

		for pattern in (p.strip() for p in allowed.split(",")):
			if not pattern:
				continue
			if pattern.endswith("*"):
				if redirect_uri.startswith(pattern[:-1]):
					return True
			elif redirect_uri == pattern:
				return True
			else:
				try:
					allowed_uri = urlparse(pattern)
				except ValueError:
					continue
				if (allowed_uri.hostname in loopback_hosts
						and requested.hostname == allowed_uri.hostname
						and requested.scheme == allowed_uri.scheme
						and requested.path == allowed_uri.path
						and requested.query == allowed_uri.query):
					return True

		return False

	def _is_own_resource(self, resource: str, request: Request) -> bool:
		"""Проверить, что параметр resource (RFC 8707) указывает на этот прокси.

		Клиенты передают адрес из метаданных или адрес подключения (/mcp/, /sse),
		поэтому сравниваются хост и порт, а путь — только если он есть в MCP_PUBLIC_URL.
		Без MCP_PUBLIC_URL адрес берётся из заголовка Host. Схема тогда не сверяется:
		за reverse-прокси без X-Forwarded-Proto она отличается от внешней.
		"""
		own = self.config.public_url or f"//{request.headers.get('host', '')}"

		def host_and_port(url):
			# 80 и 443 считаем портами по умолчанию: клиенты их опускают
			port = None if url.port in (80, 443) else url.port
			return (url.hostname or "").encode("idna"), port

		try:
			requested, expected = urlparse(resource), urlparse(own)
			if (requested.scheme not in ("http", "https")
					or not requested.hostname
					or host_and_port(requested) != host_and_port(expected)):
				return False
		except ValueError:
			return False

		if expected.scheme and requested.scheme != expected.scheme:
			return False
		base_path = expected.path.rstrip("/")
		return (requested.path.rstrip("/") + "/").startswith(base_path + "/")

	def _are_own_resources(self, resources: Optional[List[str]], request: Request) -> bool:
		"""Проверить все значения resource из запроса кода или токена. Без параметра — успех."""
		foreign = [r for r in resources or [] if r and not self._is_own_resource(r, request)]
		if foreign:
			logger.warning(f"Отклонён запрос токена для другого ресурса: {foreign}")
		return not foreign

	def _register_oauth2_routes(self):
		"""Регистрация OAuth2 маршрутов."""

		@self.app.get("/.well-known/oauth-protected-resource")
		async def well_known_prm(request: Request):
			"""Protected Resource Metadata (RFC 9728)."""
			# Определяем публичный URL
			if self.config.public_url:
				public_url = self.config.public_url
			else:
				# Формируем из текущего запроса
				scheme = request.url.scheme
				netloc = request.headers.get("host", f"{request.client.host}:{request.url.port}")
				public_url = f"{scheme}://{netloc}"
			
			return self.oauth2_service.generate_prm_document(public_url)
		
		@self.app.get("/.well-known/oauth-authorization-server")
		async def well_known_as_metadata(request: Request):
			"""Authorization Server Metadata (RFC 8414)."""
			# Определяем публичный URL
			if self.config.public_url:
				base_url = self.config.public_url
			else:
				# Формируем из текущего запроса
				scheme = request.url.scheme
				netloc = request.headers.get("host", f"{request.client.host}:{request.url.port}")
				base_url = f"{scheme}://{netloc}"
			
			return {
				"issuer": base_url,
				"authorization_endpoint": f"{base_url}/authorize",
				"token_endpoint": f"{base_url}/token",
				"registration_endpoint": f"{base_url}/register",  # Добавляем registration endpoint
				"revocation_endpoint": f"{base_url}/revoke",  # Отзыв токенов при логауте (RFC 7009)
				"grant_types_supported": [
					"authorization_code",
					"refresh_token"
				],
				"response_types_supported": ["code"],
				"code_challenge_methods_supported": ["S256"],
				"token_endpoint_auth_methods_supported": ["none"],  # Публичный клиент, без client_secret
				"revocation_endpoint_auth_methods_supported": ["none"]
			}
		
		@self.app.post("/register")
		async def register_client(request: Request):
			"""Dynamic Client Registration (RFC 7591) - упрощённая версия.
			
			Всегда возвращает фиксированный client_id для публичного клиента.
			Игнорирует параметры регистрации, т.к. у нас нет реальной БД клиентов.
			"""
			try:
				body = await request.json()
				logger.debug(f"Client registration request: {body}")
			except:
				body = {}

			# Возвращаем клиенту ровно те redirect_uris, которые он прислал:
			# клиенты (open-webui и др.) строят ссылку на /authorize из первого
			# элемента ответа, поэтому добавлять сюда свои адреса нельзя
			redirect_uris = [uri for uri in body.get("redirect_uris", []) if uri]

			# Возвращаем фиксированные данные публичного клиента
			client_data = {
				"client_id": "mcp-public-client",
				"client_secret": "",  # Пустой для публичного клиента
				"client_id_issued_at": 1640000000,  # Фиксированная дата
				"grant_types": ["authorization_code", "refresh_token"],
				"response_types": ["code"],
				"redirect_uris": redirect_uris,
				"token_endpoint_auth_method": "none",  # Публичный клиент
				"application_type": "web"
			}

			logger.info(f"Client registration: вернули client_id='mcp-public-client', redirect_uris={redirect_uris}")

			return client_data
		
		@self.app.get("/authorize")
		async def authorize_get(
			request: Request,
			response_type: str = None,
			client_id: str = None,
			redirect_uri: str = None,
			state: str = None,
			code_challenge: str = None,
			code_challenge_method: str = None,
			resource: List[str] = Query(None)
		):
			"""Authorization endpoint - показывает форму логина."""
			# Валидация параметров
			if not all([response_type, client_id, redirect_uri, code_challenge, code_challenge_method]):
				return HTMLResponse(
					content="<html><body><h1>Ошибка</h1><p>Отсутствуют обязательные параметры OAuth2</p></body></html>",
					status_code=400
				)
			
			if response_type != "code":
				return HTMLResponse(
					content="<html><body><h1>Ошибка</h1><p>Поддерживается только response_type=code</p></body></html>",
					status_code=400
				)
			
			if code_challenge_method != "S256":
				return HTMLResponse(
					content="<html><body><h1>Ошибка</h1><p>Поддерживается только code_challenge_method=S256</p></body></html>",
					status_code=400
				)

			if not self._is_redirect_uri_allowed(redirect_uri):
				logger.warning(f"Отклонён redirect_uri, отсутствующий в MCP_OAUTH2_ALLOWED_REDIRECT_URIS: {redirect_uri}")
				return HTMLResponse(
					content="<html><body><h1>Ошибка</h1><p>redirect_uri не входит в список разрешённых</p></body></html>",
					status_code=400
				)

			if not self._are_own_resources(resource, request):
				return HTMLResponse(
					content="<html><body><h1>Ошибка</h1><p>invalid_target: параметр resource указывает не на этот MCP-сервер</p></body></html>",
					status_code=400
				)

			# Сохраняем параметры в query для формы
			query_params = urlencode({
				"redirect_uri": redirect_uri,
				"state": state or "",
				"code_challenge": code_challenge,
				"resource": resource or []
			}, doseq=True)
			
			# HTML форма для ввода креденшилов 1С
			html_content = f"""
			<!DOCTYPE html>
			<html>
			<head>
				<meta charset="utf-8">
				<title>Авторизация 1С MCP</title>
				<style>
					body {{ font-family: Arial, sans-serif; max-width: 400px; margin: 50px auto; padding: 20px; }}
					h1 {{ color: #333; }}
					form {{ display: flex; flex-direction: column; }}
					label {{ margin-top: 10px; color: #666; }}
					input {{ padding: 8px; margin-top: 5px; border: 1px solid #ddd; border-radius: 4px; }}
					button {{ margin-top: 20px; padding: 10px; background: #007bff; color: white; border: none; border-radius: 4px; cursor: pointer; }}
					button:hover {{ background: #0056b3; }}
					.error {{ color: red; margin-top: 10px; }}
				</style>
			</head>
			<body>
				<h1>Вход в 1С</h1>
				<p>Введите учётные данные пользователя 1С:</p>
				<form method="post" action="/authorize?{query_params}">
					<label for="username">Логин:</label>
					<input type="text" id="username" name="username" required autofocus>
					
					<label for="password">Пароль:</label>
					<input type="password" id="password" name="password">

					<button type="submit">Войти</button>
				</form>
			</body>
			</html>
			"""
			return HTMLResponse(content=html_content)
		
		@self.app.post("/authorize")
		async def authorize_post(
			request: Request,
			username: str = Form(...),
			# Пароль необязателен: в 1С он может быть не задан
			password: str = Form(""),
			redirect_uri: str = None,
			state: str = None,
			code_challenge: str = None,
			resource: List[str] = Query(None)
		):
			"""Обработка формы логина и выдача authorization code."""
			if not all([redirect_uri, code_challenge]):
				return HTMLResponse(
					content="<html><body><h1>Ошибка</h1><p>Отсутствуют обязательные параметры</p></body></html>",
					status_code=400
				)

			if not self._is_redirect_uri_allowed(redirect_uri):
				logger.warning(f"Отклонён redirect_uri, отсутствующий в MCP_OAUTH2_ALLOWED_REDIRECT_URIS: {redirect_uri}")
				return HTMLResponse(
					content="<html><body><h1>Ошибка</h1><p>redirect_uri не входит в список разрешённых</p></body></html>",
					status_code=400
				)

			if not self._are_own_resources(resource, request):
				return HTMLResponse(
					content="<html><body><h1>Ошибка</h1><p>invalid_target: параметр resource указывает не на этот MCP-сервер</p></body></html>",
					status_code=400
				)

			# Валидация креденшилов через вызов к 1С health endpoint
			try:
				async with httpx.AsyncClient(timeout=10.0) as client:
					health_url = f"{self.config.onec_url}/hs/{self.config.onec_service_root}/health"
					uc_params = {"uc": self.config.onec_unlock_code} if self.config.onec_unlock_code else None
					response = await client.get(
						health_url,
						auth=httpx.BasicAuth(username, password),
						params=uc_params
					)
					
					if response.status_code == 401:
						error_html = f"""
						<!DOCTYPE html>
						<html>
						<head>
							<meta charset="utf-8">
							<title>Ошибка авторизации</title>
							<style>
								body {{ font-family: Arial, sans-serif; max-width: 400px; margin: 50px auto; padding: 20px; }}
								.error {{ color: red; }}
								a {{ color: #007bff; text-decoration: none; }}
							</style>
						</head>
						<body>
							<h1>Ошибка авторизации</h1>
							<p class="error">Неверный логин или пароль 1С</p>
							<p><a href="javascript:history.back()">← Вернуться назад</a></p>
						</body>
						</html>
						"""
						return HTMLResponse(content=error_html, status_code=401)

					if response.status_code == 403:
						error_html = f"""
						<!DOCTYPE html>
						<html>
						<head>
							<meta charset="utf-8">
							<title>Недостаточно прав</title>
							<style>
								body {{ font-family: Arial, sans-serif; max-width: 400px; margin: 50px auto; padding: 20px; }}
								.error {{ color: red; }}
								.hint {{ color: #555; margin-top: 15px; }}
								a {{ color: #007bff; text-decoration: none; }}
							</style>
						</head>
						<body>
							<h1>Недостаточно прав</h1>
							<p class="error">Пользователь <b>{username}</b> не имеет прав на работу с MCP HTTP-сервисом в 1С.</p>
							<p class="hint">Обратитесь к администратору 1С для назначения роли с доступом к HTTP-сервису «{self.config.onec_service_root}».</p>
							<p><a href="javascript:history.back()">← Вернуться назад</a></p>
						</body>
						</html>
						"""
						return HTMLResponse(content=error_html, status_code=403)

					if response.status_code != 200:
						logger.warning(f"1С вернула статус {response.status_code} при проверке креденшилов пользователя {username}")
						return HTMLResponse(
							content=f"<html><body><h1>Ошибка</h1><p>1С вернула неожиданный статус {response.status_code}</p></body></html>",
							status_code=502
						)
			except Exception as e:
				logger.error(f"Ошибка проверки креденшилов 1С: {e}")
				return HTMLResponse(
					content=f"<html><body><h1>Ошибка</h1><p>Не удалось подключиться к 1С: {e}</p></body></html>",
					status_code=503
				)
			
			# Генерируем authorization code
			code = self.oauth2_service.generate_authorization_code(
				login=username,
				password=password,
				redirect_uri=redirect_uri,
				code_challenge=code_challenge,
				resource=[r for r in resource or [] if r]
			)
			
			# Формируем redirect URL
			params = {"code": code}
			if state:
				params["state"] = state
			
			# У redirect_uri могут быть свои параметры запроса (RFC 6749, п. 3.1.2)
			separator = "&" if "?" in redirect_uri else "?"
			redirect_url = f"{redirect_uri}{separator}{urlencode(params)}"
			
			logger.info(f"Authorization code выдан для пользователя {username}, redirect: {redirect_uri}")
			return RedirectResponse(url=redirect_url, status_code=302)
		
		@self.app.post("/revoke")
		async def revoke_endpoint(
			token: str = Form(None),
			token_type_hint: str = Form(None)
		):
			"""Token Revocation (RFC 7009) — логаут клиента.

			Клиент присылает access либо refresh token; отзываем его вместе с парным.
			По стандарту ответ всегда 200, даже если токен неизвестен.
			"""
			if not token:
				return JSONResponse(
					status_code=400,
					content={"error": "invalid_request", "error_description": "Missing token"}
				)

			revoked = self.oauth2_service.revoke_token(token)
			logger.info(f"Запрос отзыва токена (hint={token_type_hint}): {'отозван' if revoked else 'неизвестен серверу'}")
			return JSONResponse(status_code=200, content={})

		@self.app.post("/token")
		async def token_endpoint(
			request: Request,
			grant_type: str = Form(...),
			code: str = Form(None),
			redirect_uri: str = Form(None),
			code_verifier: str = Form(None),
			refresh_token: str = Form(None),
			resource: List[str] = Form(None),
		):
			"""Token endpoint для обмена code на токены и обновления по refresh token."""

			# До обмена: code и refresh token одноразовые, при отказе они не должны пропасть
			if not self._are_own_resources(resource, request):
				return JSONResponse(
					status_code=400,
					content={"error": "invalid_target", "error_description": "The resource parameter does not match this MCP server"}
				)

			# Password grant удалён: он выдавал неотзываемый токен simple_base64(login:password),
			# который оседал в конфигах клиентов открытым текстом и обходил логаут.
			if grant_type == "password":
				return JSONResponse(
					status_code=400,
					content={"error": "unsupported_grant_type", "error_description": "Password grant is not supported, use authorization_code"}
				)

			# Authorization Code Grant
			if grant_type == "authorization_code":
				# Обмен code на токены
				if not all([code, redirect_uri, code_verifier]):
					return JSONResponse(
						status_code=400,
						content={"error": "invalid_request", "error_description": "Missing required parameters"}
					)
				
				result = self.oauth2_service.exchange_code_for_tokens(code, redirect_uri, code_verifier)
				if not result:
					return JSONResponse(
						status_code=400,
						content={"error": "invalid_grant", "error_description": "Invalid or expired authorization code"}
					)
				
				access_token, token_type, expires_in, refresh = result
				return {
					"access_token": access_token,
					"token_type": token_type,
					"expires_in": expires_in,
					"refresh_token": refresh,
					"scope": "mcp"
				}
			
			elif grant_type == "refresh_token":
				# Обновление токенов
				if not refresh_token:
					return JSONResponse(
						status_code=400,
						content={"error": "invalid_request", "error_description": "Missing refresh_token"}
					)
				
				result = self.oauth2_service.refresh_tokens(refresh_token)
				if not result:
					return JSONResponse(
						status_code=400,
						content={"error": "invalid_grant", "error_description": "Invalid or expired refresh token"}
					)
				
				access_token, token_type, expires_in, new_refresh = result
				return {
					"access_token": access_token,
					"token_type": token_type,
					"expires_in": expires_in,
					"refresh_token": new_refresh,
					"scope": "mcp"
				}
			
			else:
				return JSONResponse(
					status_code=400,
					content={"error": "unsupported_grant_type", "error_description": f"Grant type '{grant_type}' not supported"}
				)
	
	async def start(self):
		"""Запуск HTTP-сервера."""
		config = uvicorn.Config(
			app=self.app,
			host=self.config.host,
			port=self.config.port,
			log_level=self.config.log_level.lower(),
			access_log=True,
			# Доверяем X-Forwarded-Proto/For от любого адреса: по IP клиента и схеме
			# здесь не принимается никаких решений безопасности, а за reverse-прокси
			# это позволяет строить корректные https-ссылки без MCP_PUBLIC_URL
			forwarded_allow_ips="*"
		)
		
		server = uvicorn.Server(config)
		logger.debug(f"Запуск HTTP-сервера на {self.config.host}:{self.config.port}")
		await server.serve()


async def run_http_server(config: Config):
	"""Запуск HTTP-сервера.
	
	Args:
		config: Конфигурация сервера
	"""
	server = MCPHttpServer(config)
	await server.start() 
