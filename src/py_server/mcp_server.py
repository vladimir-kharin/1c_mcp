"""Основной MCP-сервер, который проксирует запросы в 1С."""

import asyncio
import logging
import contextvars
from contextlib import asynccontextmanager
from typing import Any, Dict, List, Optional, AsyncIterator, Tuple

from mcp.server import Server
from mcp.server.models import InitializationOptions
from mcp.server.lowlevel import NotificationOptions
from mcp.server.lowlevel.helper_types import ReadResourceContents
from mcp import types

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
		
		# Создаем MCP сервер
		self.server = Server(
			name=config.server_name,
			lifespan=self._lifespan
		)
		
		# Регистрируем обработчики
		self._register_handlers()
	
	@asynccontextmanager
	async def _lifespan(self, server: Server) -> AsyncIterator[Dict[str, Any]]:
		"""Управление жизненным циклом сервера."""
		logger.debug(f"Инициализация MCP сервера '{self.config.server_name}' v{self.config.server_version}")
		
		# Определяем креденшилы для текущей сессии
		# При auth_mode=oauth2 берём из context var (per-session), иначе из конфигурации
		session_creds = None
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
		
		# Инициализация при запуске (транспорт выбирается фабрикой по config.transport)
		onec_client = create_onec_client(self.config, username, password)
		self.session_clients.append(onec_client)
		
		logger.debug(f"Подключение к 1С: {self.config.onec_url}")
		logger.debug(f"HTTP-сервис: {self.config.onec_service_root}")
		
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
	
	def _register_handlers(self):
		"""Регистрация обработчиков MCP."""
		
		@self.server.list_tools()
		async def handle_list_tools() -> List[types.Tool]:
			"""Получить список доступных инструментов."""
			ctx = self.server.request_context
			onec_client: OneCClient = ctx.lifespan_context["onec_client"]
			
			try:
				tools = await onec_client.list_tools()
				logger.debug(f"Получено инструментов: {len(tools)}")
				return tools
			except Exception as e:
				logger.error(f"Ошибка при получении списка инструментов: {e}")
				return []
		
		@self.server.call_tool()
		async def handle_call_tool(name: str, arguments: Dict[str, Any]) -> types.CallToolResult:
			"""Вызвать инструмент."""
			ctx = self.server.request_context
			onec_client: OneCClient = ctx.lifespan_context["onec_client"]
			
			try:
				logger.debug(f"Вызов инструмента: {name} с аргументами: {arguments}")
				result = await onec_client.call_tool(name, arguments)
				
				if result.isError:
					logger.error(f"Ошибка выполнения инструмента {name}")
				
				return result
			except Exception as e:
				# str() у таймаутов httpx пустой — подставляем имя класса и подсказку
				detail = mask_unlock_code(str(e)).strip() or "нет текста ошибки (обычно это таймаут ожидания ответа 1С)"
				logger.error(f"Ошибка при вызове инструмента {name}: {type(e).__name__}: {detail}")
				return types.CallToolResult(
					isError=True,
					content=[types.TextContent(
						type="text",
						text=f"Ошибка выполнения инструмента {name}: {type(e).__name__}: {detail}"
					)]
				)
		
		@self.server.list_resources()
		async def handle_list_resources() -> List[types.Resource]:
			"""Получить список доступных ресурсов."""
			ctx = self.server.request_context
			onec_client: OneCClient = ctx.lifespan_context["onec_client"]
			
			try:
				resources = await onec_client.list_resources()
				logger.debug(f"Получено ресурсов: {len(resources)}")
				return resources
			except Exception as e:
				logger.error(f"Ошибка при получении списка ресурсов: {e}")
				return []
		
		@self.server.read_resource()
		async def handle_read_resource(uri: str) -> List[ReadResourceContents]:
			"""Прочитать ресурс."""
			ctx = self.server.request_context
			onec_client: OneCClient = ctx.lifespan_context["onec_client"]
			
			try:
				logger.debug(f"Чтение ресурса: {uri}")
				result = await onec_client.read_resource(uri)
				return result
			except Exception as e:
				# str() у таймаутов httpx пустой — подставляем имя класса и подсказку
				detail = mask_unlock_code(str(e)).strip() or "нет текста ошибки (обычно это таймаут ожидания ответа 1С)"
				logger.error(f"Ошибка при чтении ресурса {uri}: {type(e).__name__}: {detail}")
				# Признака ошибки в результате resources/read нет, поэтому поднимаем исключение:
				# SDK вернёт клиенту ошибку JSON-RPC с этим текстом
				raise RuntimeError(f"Ошибка чтения ресурса {uri}: {type(e).__name__}: {detail}") from None
		
		@self.server.list_prompts()
		async def handle_list_prompts() -> List[types.Prompt]:
			"""Получить список доступных промптов."""
			ctx = self.server.request_context
			onec_client: OneCClient = ctx.lifespan_context["onec_client"]
			
			try:
				prompts = await onec_client.list_prompts()
				logger.debug(f"Получено промптов: {len(prompts)}")
				return prompts
			except Exception as e:
				logger.error(f"Ошибка при получении списка промптов: {e}")
				return []
		
		@self.server.get_prompt()
		async def handle_get_prompt(name: str, arguments: Optional[Dict[str, str]] = None) -> types.GetPromptResult:
			"""Получить промпт."""
			ctx = self.server.request_context
			onec_client: OneCClient = ctx.lifespan_context["onec_client"]
			
			try:
				logger.debug(f"Получение промпта: {name} с аргументами: {arguments}")
				result = await onec_client.get_prompt(name, arguments)
				return result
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
