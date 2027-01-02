"""Основной MCP-сервер, который проксирует запросы в 1С."""

import base64
import logging
import contextvars
from contextlib import asynccontextmanager
from typing import Any, Dict, List, Optional, AsyncIterator, Tuple

import jsonschema
from mcp import MCPError, types
from mcp.server import Server, ServerRequestContext
from mcp.server.context import CallNext, HandlerResult
from mcp.server.models import InitializationOptions
from mcp.server.lowlevel import NotificationOptions

from .onec_client import OneCClient, create_onec_client, mask_unlock_code
from .config import Config


logger = logging.getLogger(__name__)

# Context var для per-session креденшилов 1С (login, password)
current_onec_credentials: contextvars.ContextVar[Optional[Tuple[str, str]]] = contextvars.ContextVar(
	'current_onec_credentials',
	default=None
)


class MCPProxy:
	"""MCP-прокси сервер для взаимодействия с 1С."""
	
	def __init__(self, config: Config):
		"""Инициализация прокси.
		
		Args:
			config: Конфигурация сервера
		"""
		self.config = config
		# Клиенты активных сессий: MCPProxy один на процесс, а сессий может быть несколько
		self.session_clients: List[OneCClient] = []
		
		# Схемы параметров инструментов по имени, для проверки аргументов
		self.tool_schemas: Dict[str, Dict[str, Any]] = {}
		
		# stdio и SSE: _lifespan выполняется на каждое подключение
		self.server = self._create_server(lifespan=self._lifespan)
		
		# Streamable HTTP: SDK входит в lifespan один раз на процесс,
		# поэтому клиент 1С создаётся при открытии сессии
		self.streamable_server = self._create_server()
		self.streamable_server.middleware.append(self._open_http_session)
	
	def _create_server(self, **kwargs) -> Server:
		"""Создать MCP сервер с обработчиками прокси."""
		return Server(
			self.config.server_name,
			# Без version SDK отдаёт клиенту пустую строку
			version=self.config.server_version,
			on_list_tools=self._handle_list_tools,
			on_call_tool=self._handle_call_tool,
			on_list_resources=self._handle_list_resources,
			on_read_resource=self._handle_read_resource,
			on_list_prompts=self._handle_list_prompts,
			on_get_prompt=self._handle_get_prompt,
			**kwargs
		)
	
	@asynccontextmanager
	async def _lifespan(self, server: Server) -> AsyncIterator[Dict[str, Any]]:
		"""Управление жизненным циклом подключения stdio или SSE."""
		logger.debug(f"Инициализация MCP сервера '{self.config.server_name}' v{self.config.server_version}")
		
		onec_client = self._create_onec_client()
		self.session_clients.append(onec_client)
		
		try:
			# Проверяем подключение к 1С
			await onec_client.check_health()
			logger.debug("Успешное подключение к 1С (проверка health)")
			
			logger.debug("MCP сервер готов к работе")
			yield {"onec_client": onec_client}
		finally:
			# Очистка при завершении
			self.session_clients.remove(onec_client)
			await onec_client.close()
			logger.debug("Соединение с 1С закрыто")
	
	def _create_onec_client(self) -> OneCClient:
		"""Создать клиент 1С с учётными данными текущего подключения."""
		# При auth_mode=oauth2 берём из context var (per-session), иначе из конфигурации
		if self.config.auth_mode == "oauth2":
			session_creds = current_onec_credentials.get()
			if not session_creds:
				logger.error("Отсутствуют сессионные креденшилы OAuth2. Требуется авторизация.")
				raise PermissionError("authorization required")
			username, password = session_creds
			logger.debug(f"Использую per-session креденшилы для пользователя: {username}")
		else:
			# Режим none - используем дефолтные креды
			username = self.config.onec_username
			password = self.config.onec_password
			logger.debug(f"Режим auth_mode=none, использую дефолтные креденшилы: {username}")
		
		logger.debug(f"Подключение к 1С: {self.config.onec_url}")
		logger.debug(f"HTTP-сервис: {self.config.onec_service_root}")
		
		# Транспорт выбирается фабрикой по config.transport
		return create_onec_client(self.config, username, password)
	
	def _get_onec_client(self, ctx: ServerRequestContext) -> OneCClient:
		"""Получить клиент 1С для запроса.
		
		В stdio и SSE клиента создаёт _lifespan. В Streamable HTTP клиент живёт столько же,
		сколько Connection: у прежних ревизий это сессия, с 2026-07-28 - один запрос.
		"""
		onec_client = ctx.lifespan_context.get("onec_client")
		if onec_client is not None:
			return onec_client
		
		# Публичного доступа к Connection из обработчика в mcp 2.3.0 нет
		connection = ctx.session._connection
		onec_client = connection.state.get("onec_client")
		if onec_client is None:
			onec_client = self._create_onec_client()
			connection.state["onec_client"] = onec_client
			connection.exit_stack.push_async_callback(onec_client.close)
		return onec_client
	
	async def _open_http_session(self, ctx: ServerRequestContext, call_next: CallNext) -> HandlerResult:
		"""Middleware: подключиться к 1С при открытии сессии Streamable HTTP.
		
		Клиент создаётся здесь, а не при первом вызове: отказ 1С
		клиент MCP получает сразу, ответом на initialize.
		"""
		if ctx.method == "initialize":
			try:
				onec_client = self._get_onec_client(ctx)
				await onec_client.check_health()
			except Exception as e:
				detail = mask_unlock_code(f"{type(e).__name__}: {str(e) or repr(e)}")
				logger.error(f"Сессия не открыта, 1С недоступна: {detail}")
				raise MCPError(code=types.INTERNAL_ERROR, message=f"1С недоступна: {detail}") from e
			logger.debug("Успешное подключение к 1С (проверка health)")
			
			if onec_client not in self.session_clients:
				self.session_clients.append(onec_client)
				ctx.session._connection.exit_stack.callback(self.session_clients.remove, onec_client)
		
		return await call_next(ctx)
	
	async def _validate_arguments(self, ctx: ServerRequestContext, name: str, arguments: Dict[str, Any]) -> Optional[str]:
		"""Проверить аргументы по inputSchema инструмента (mcp 1.x делал это сам).
		
		Returns:
			Текст ошибки либо None
		"""
		if name not in self.tool_schemas:
			await self._handle_list_tools(ctx, None)
		schema = self.tool_schemas.get(name)
		if schema is None:
			logger.warning(f"Инструмента {name} нет в списке, аргументы не проверяются")
			return None
		try:
			jsonschema.validate(instance=arguments, schema=schema)
		except jsonschema.ValidationError as e:
			return f"Input validation error: {e.message}"
		return None
	
	async def _handle_list_tools(
		self, ctx: ServerRequestContext, params: Optional[types.PaginatedRequestParams]
	) -> types.ListToolsResult:
		"""Получить список доступных инструментов."""
		try:
			tools = await self._get_onec_client(ctx).list_tools()
			logger.debug(f"Получено инструментов: {len(tools)}")
			self.tool_schemas.update({tool.name: tool.input_schema for tool in tools})
			return types.ListToolsResult(tools=tools)
		except Exception as e:
			logger.error(f"Ошибка при получении списка инструментов: {e}")
			return types.ListToolsResult(tools=[])
	
	async def _handle_call_tool(
		self, ctx: ServerRequestContext, params: types.CallToolRequestParams
	) -> types.CallToolResult:
		"""Вызвать инструмент."""
		name = params.name
		arguments = params.arguments or {}
		
		try:
			logger.debug(f"Вызов инструмента: {name} с аргументами: {arguments}")
			error_text = await self._validate_arguments(ctx, name, arguments)
			if error_text:
				return types.CallToolResult(
					is_error=True,
					content=[types.TextContent(type="text", text=error_text)]
				)
			
			result = await self._get_onec_client(ctx).call_tool(name, arguments)
			
			if result.is_error:
				logger.error(f"Ошибка выполнения инструмента {name}")
			
			return result
		except Exception as e:
			# str() у таймаутов httpx пустой — подставляем имя класса и подсказку
			detail = mask_unlock_code(str(e)).strip() or "нет текста ошибки (обычно это таймаут ожидания ответа 1С)"
			logger.error(f"Ошибка при вызове инструмента {name}: {type(e).__name__}: {detail}")
			return types.CallToolResult(
				is_error=True,
				content=[types.TextContent(
					type="text",
					text=f"Ошибка выполнения инструмента {name}: {type(e).__name__}: {detail}"
				)]
			)
	
	async def _handle_list_resources(
		self, ctx: ServerRequestContext, params: Optional[types.PaginatedRequestParams]
	) -> types.ListResourcesResult:
		"""Получить список доступных ресурсов."""
		try:
			resources = await self._get_onec_client(ctx).list_resources()
			logger.debug(f"Получено ресурсов: {len(resources)}")
			return types.ListResourcesResult(resources=resources)
		except Exception as e:
			logger.error(f"Ошибка при получении списка ресурсов: {e}")
			return types.ListResourcesResult(resources=[])
	
	async def _handle_read_resource(
		self, ctx: ServerRequestContext, params: types.ReadResourceRequestParams
	) -> types.ReadResourceResult:
		"""Прочитать ресурс."""
		uri = params.uri
		
		try:
			logger.debug(f"Чтение ресурса: {uri}")
			parts = await self._get_onec_client(ctx).read_resource(uri)
			
			contents = []
			for part in parts:
				if isinstance(part.content, bytes):
					contents.append(types.BlobResourceContents(
						uri=uri,
						mime_type=part.mime_type,
						blob=base64.b64encode(part.content).decode()
					))
				else:
					contents.append(types.TextResourceContents(uri=uri, mime_type=part.mime_type, text=part.content))
			return types.ReadResourceResult(contents=contents)
		except Exception as e:
			detail = mask_unlock_code(str(e)).strip() or type(e).__name__
			logger.error(f"Ошибка при чтении ресурса {uri}: {detail}")
			# Текст любого другого исключения SDK заменяет на "Internal server error"
			raise MCPError(code=types.INTERNAL_ERROR, message=f"Ошибка чтения ресурса: {detail}") from e
	
	async def _handle_list_prompts(
		self, ctx: ServerRequestContext, params: Optional[types.PaginatedRequestParams]
	) -> types.ListPromptsResult:
		"""Получить список доступных промптов."""
		try:
			prompts = await self._get_onec_client(ctx).list_prompts()
			logger.debug(f"Получено промптов: {len(prompts)}")
			return types.ListPromptsResult(prompts=prompts)
		except Exception as e:
			logger.error(f"Ошибка при получении списка промптов: {e}")
			return types.ListPromptsResult(prompts=[])
	
	async def _handle_get_prompt(
		self, ctx: ServerRequestContext, params: types.GetPromptRequestParams
	) -> types.GetPromptResult:
		"""Получить промпт."""
		name = params.name
		
		try:
			logger.debug(f"Получение промпта: {name} с аргументами: {params.arguments}")
			return await self._get_onec_client(ctx).get_prompt(name, params.arguments)
		except Exception as e:
			detail = mask_unlock_code(str(e))
			logger.error(f"Ошибка при получении промпта {name}: {detail}")
			return types.GetPromptResult(
				description=f"Ошибка получения промпта: {detail}",
				messages=[]
			)
	
	def get_capabilities(self) -> Dict[str, Any]:
		"""Получить capabilities сервера."""
		return {
			"tools": {
				"listChanged": True
			},
			"resources": {
				"subscribe": True,
				"listChanged": True
			},
			"prompts": {
				"listChanged": True
			},
			"logging": {}
		}
	
	def get_initialization_options(self) -> InitializationOptions:
		"""Получить опции инициализации."""
		return InitializationOptions(
			server_name=self.config.server_name,
			server_version=self.config.server_version,
			capabilities=self.server.get_capabilities(
				notification_options=NotificationOptions(
					tools_changed=True,
					resources_changed=True,
					prompts_changed=True
				),
				experimental_capabilities={}
			)
		) 
