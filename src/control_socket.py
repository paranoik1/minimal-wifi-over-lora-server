from __future__ import annotations

import json
import logging
import os
import socket
import threading
from enum import StrEnum

from env import SOCKET_PATH
from user_ids_cache import UserIdsCacheProtocol

logger = logging.getLogger(__name__)


class SocketCommands(StrEnum):
    RELOAD_USERS_CACHE = "reload_users_cache"
    CONFIGURE_LORA_MODULE = "configure_lora_module"


stop_event = threading.Event()


def stop_listen_socket() -> None:
    stop_event.set()


def send_socket_command(
    command: SocketCommands | str,
    payload: dict | None = None,
    timeout: float = 1.0,
) -> str:
    """Отправляет команду на сокет основного процесса и возвращает ответ."""
    command_value = command.value if isinstance(command, SocketCommands) else command
    message = command_value
    if payload is not None:
        message += " " + json.dumps(payload, ensure_ascii=False)

    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(timeout)
    try:
        client.connect(SOCKET_PATH)
        client.sendall(message.encode())
        data = client.recv(4096)
        return data.decode()
    finally:
        client.close()


def _handle_command(
    message: str,
    cache: UserIdsCacheProtocol,
    on_reload=None,
) -> str:
    parts = message.split(maxsplit=1)
    if not parts:
        return "?"

    command = parts[0]
    json_payload = parts[1] if len(parts) > 1 else None

    if command == SocketCommands.RELOAD_USERS_CACHE:
        cache.update_users_ids()
        if on_reload is not None:
            on_reload()
        return "OK"

    if command == SocketCommands.CONFIGURE_LORA_MODULE:
        if not json_payload:
            return "ERROR: отсутствует JSON с настройками LoRa"

        from dataclasses import fields
        from lora.modules.base import LoRaConfig
        import lora.instance as lora_instance

        try:
            data = json.loads(json_payload)
            if not isinstance(data, dict):
                return "ERROR: JSON должен быть объектом"

            allowed_fields = {field.name for field in fields(LoRaConfig)}
            unknown = set(data) - allowed_fields
            if unknown:
                return f"ERROR: неизвестные поля: {', '.join(sorted(unknown))}"

            config = LoRaConfig(**data)
        except (json.JSONDecodeError, TypeError, ValueError) as error:
            return f"ERROR: некорректные настройки LoRa: {error}"

        module = lora_instance.lora_module
        if module is None:
            return "ERROR: LoRa модуль не инициализирован"

        try:
            module.configure(config)
        except Exception as error:
            logger.exception("Ошибка применения настроек LoRa модуля")
            return f"ERROR: не удалось применить настройки: {error}"

        return "OK"

    return "?"


def start_listen_socket(
    cache: UserIdsCacheProtocol,
    on_reload=None,
) -> None:
    if os.path.exists(SOCKET_PATH):
        os.remove(SOCKET_PATH)

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.bind(SOCKET_PATH)
    sock.listen(1)

    try:
        while not stop_event.is_set():
            conn, _ = sock.accept()
            conn.settimeout(3)
            try:
                while True:
                    msg = conn.recv(4096)
                    if not msg:
                        break

                    command = msg.decode()
                    answer = _handle_command(command, cache, on_reload)
                    conn.sendall(answer.encode())
            finally:
                conn.close()
    finally:
        sock.close()
        stop_event.clear()
        if os.path.exists(SOCKET_PATH):
            os.remove(SOCKET_PATH)
