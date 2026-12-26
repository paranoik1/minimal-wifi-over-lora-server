import logging
import threading
from typing import Protocol

from database import UserRepository, get_db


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
