import os
import socket
import logging
import threading
from enum import StrEnum
from typing import Protocol

from database import UserRepository, get_db
from env import SOCKET_CACHE_PATH


class SocketCommands(StrEnum):
    RELOAD_USERS_CACHE = "reload_users_cache"


class UserIdsCacheProtocol(Protocol):
    def __init__(self): ...
    def update_users_ids(self) -> None: ...
    def get_users_ids(self) -> list[int]: ...


class UserIdsCache:
    def __init__(self):
        self._lock = threading.Lock()
        self._logger = logging.getLogger("control_cache_users")

        with get_db() as db_conn:
            user_list = UserRepository(db_conn).get_users()
            self.user_list_ids = [user["user_id"] for user in user_list]

    def update_users_ids(self) -> None:
        with get_db() as db_conn:
            user_list = UserRepository(db_conn).get_users()
            with self._lock:
                self.user_list_ids = [user["user_id"] for user in user_list]

        self._logger.info("Кэш пользоваетелй на сервере обновлен")

    def get_users_ids(self) -> list[int]:
        with self._lock:
            return self.user_list_ids


stop_event = threading.Event()


def stop_listen_socket():
    stop_event.set()

def start_listen_socket(
    cache: UserIdsCache,
    on_reload=None,
):
    if os.path.exists(SOCKET_CACHE_PATH):
        os.remove(SOCKET_CACHE_PATH)

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.bind(SOCKET_CACHE_PATH)
    sock.listen(1)

    while not stop_event.is_set():
        conn, _ = sock.accept()
        conn.settimeout(3)
        try:
            while True:
                msg = conn.recv(1024)
                if not msg:
                    break
                
                command = msg.decode()
                if command == SocketCommands.RELOAD_USERS_CACHE:
                    cache.update_users_ids()
                    if on_reload is not None:
                        on_reload()
                    conn.sendall("OK".encode())
                else:
                    conn.sendall("?".encode())
        finally:
            conn.close()

    stop_event.clear()
    os.remove(SOCKET_CACHE_PATH)
