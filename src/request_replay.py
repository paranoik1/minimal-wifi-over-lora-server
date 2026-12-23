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
        # FIXME: self._seen_packets может очень быстро переполниться. А так же похожую информацию уже хранят UserSession объекты (_received_reports_hashes - только репорты). А может и не так критично все таки?
        self._db_factory = connection_db_factory
        self._lock = threading.Lock()
        self._last_req_ids: dict[int, int | None] = {}
        # Пакеты текущего req_id: (msg_type, pkt_id) -> hash пакета.
        # Нужны, чтобы один req_id + pkt_id не могли прийти с другим содержимым
        # (это привело бы к повторному использованию nonce).
        # UserId: { (msg_type, pkt_id): pkt_hash }
        self._seen_packets: dict[int, dict[tuple[int, int], bytes]] = {}

    def clear_cache(self) -> None:
        with self._lock:
            self._last_req_ids.clear()
            self._seen_packets.clear()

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
            self._seen_packets[user_id] = {}

        return updated

    def _check_seen_packet(self, packet: Packet) -> bool:
        key = (int(packet.msg_type), packet.pkt_id)
        pkt_hash = packet.hash()
        seen = self._seen_packets.setdefault(packet.user_id, {})
        previous_hash = seen.get(key)

        if previous_hash is not None and previous_hash != pkt_hash:
            return False

        seen[key] = pkt_hash
        return True

    def check(self, packet: Packet) -> bool:
        """
        True — пакет можно обрабатывать, False — replay/некорректный req_id.
        """
        with self._lock:
            last_req_id = self._get_last_req_id(packet.user_id)

            if last_req_id is not None and packet.req_id < last_req_id:
                return False

            if last_req_id is None or packet.req_id > last_req_id:
                if not self._save_last_req_id(
                    packet.user_id, packet.req_id
                ):
                    return False
                return self._check_seen_packet(packet)

            # req_id == last_req_id: это дубликат или продолжение текущего
            # многопакетного сообщения.
            if packet.msg_type in (
                MessageType.MSG_REQUEST,
                MessageType.FINISH_SESSION,
            ):
                # Эти сообщения состоят из одного пакета, повтор с тем же
                # req_id — дубликат либо replay.
                return False

            return self._check_seen_packet(packet)
