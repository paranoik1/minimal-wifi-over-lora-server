from __future__ import annotations

import threading
from contextlib import AbstractContextManager
from sqlite3 import Connection
from typing import Callable

from core.packet import MessageType, Packet
from database import UserRepository


class RequestIdGuard:
    """
    Проверяет монотонно растущий req_id клиента для каждого пользователя.

    Значение last_req_id хранится в БД и кэшируется в памяти. Запись в БД
    происходит только при приёме нового логического сообщения (req_id больше
    предыдущего), но не на дубликатах и не на каждом пакете.
    """

    def __init__(
        self,
        connection_db_factory: Callable[
            [], AbstractContextManager[Connection]
        ],
    ):
        self._db_factory = connection_db_factory
        self._lock = threading.Lock()
        self._last_req_ids: dict[int, int | None] = {}

    def clear_cache(self) -> None:
        with self._lock:
            self._last_req_ids.clear()

    def _get_last_req_id(self, user_id: int) -> int | None:
        if user_id not in self._last_req_ids:
            with self._db_factory() as conn:
                last_req_id = UserRepository(conn).get_last_req_id(user_id)
            self._last_req_ids[user_id] = last_req_id

        return self._last_req_ids[user_id]

    def _save_last_req_id(self, user_id: int, req_id: int) -> bool:
        with self._db_factory() as conn:
            updated = UserRepository(conn).set_last_req_id(user_id, req_id)

        if updated:
            self._last_req_ids[user_id] = req_id

        return updated

    def check(self, packet: Packet) -> bool:
        """
        True — пакет можно обрабатывать, False — replay/некорректный req_id.
        """
        with self._lock:
            last_req_id = self._get_last_req_id(packet.user_id)

            if last_req_id is not None and packet.req_id < last_req_id:
                return False

            if last_req_id is None or packet.req_id > last_req_id:
                # Next req_id if user exists.
                return self._save_last_req_id(packet.user_id, packet.req_id)

            # req_id == last_req_id:
            # MSG_REQUEST/FINISH_SESSION состоят из одного пакета, повтор
            # с тем же req_id — дубликат либо replay;
            # REPORT с pkt_id > 0 — продолжение текущего многопакетного отчёта.
            # Точные дубликаты отчётов отсеиваются в UserSession.check_duplicate.
            return (
                packet.msg_type == MessageType.RECEIVED_PACKETS_REPORT
                and packet.pkt_id > 0
            )
