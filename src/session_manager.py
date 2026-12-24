from concurrent.futures import ThreadPoolExecutor
from contextlib import _GeneratorContextManager
from datetime import datetime, timedelta
import logging
from sqlite3 import Connection
from typing import Callable
from core.packet import Packet
from database import UserRepository
from request_replay import RequestIdGuard
from security import SecurityManager
from user_session import UserSession
from env import DEBUG_MODE

UserID = int
SessionID = int

if DEBUG_MODE:
    expire_time_delta = timedelta(seconds=30)
else:
    expire_time_delta = timedelta(minutes=5)


logger = logging.getLogger(__name__)


class UserSessionManager:
    def __init__(self, thread_pool: ThreadPoolExecutor, connection_db_factory: Callable[[], _GeneratorContextManager[Connection]]):
        self.pool = thread_pool
        self.received_control_packets_hashes: dict[bytes, datetime] = {}
        self.user_session_map: dict[UserID, dict[SessionID, UserSession]] = {}
        self.connection_db_factory = connection_db_factory
        self.request_id_guard = RequestIdGuard(connection_db_factory)
        self._security_managers: dict[UserID, SecurityManager] = {}

    def get_security_manager(self, user_id: UserID) -> SecurityManager | None:
        if user_id in self._security_managers:
            return self._security_managers[user_id]

        with self.connection_db_factory() as conn:
            secret_key = UserRepository(conn).get_secret_key(user_id)
        if secret_key is None:
            return None

        security_manager = SecurityManager(secret_key)
        self._security_managers[user_id] = security_manager
        return security_manager

    def decrypt_client_packet(self, packet: Packet) -> bytes | None:
        """
        Проверяет AEAD-тег и AAD пакета ключом пользователя и возвращает
        расшифрованный payload.

        Должно вызываться до любых изменений состояния (req_id, сессии,
        кэши дубликатов), иначе поддельный пакет сможет их испортить.
        """
        security_manager = self.get_security_manager(packet.user_id)
        if security_manager is None:
            return None
        return security_manager.decrypt_payload_packet(packet)

    def check_request_id(self, packet: Packet) -> bool:
        return self.request_id_guard.check(packet)

    def clear_request_id_cache(self) -> None:
        self.request_id_guard.clear_cache()
        self._security_managers.clear()

    def save_control_packet(self, packet: Packet):
        pkt_hash = packet.hash()
        self.received_control_packets_hashes[pkt_hash] = datetime.now() + expire_time_delta

    def check_control_packet_duplicate(self, packet: Packet) -> bool:
        """
        TRUE - дубликат\n
        FALSE - не дубликат
        """
        pkt_hash = packet.hash()
        return pkt_hash in self.received_control_packets_hashes and self.received_control_packets_hashes[pkt_hash] > datetime.now()

    def finish_user_session(self, user_id: UserID, session_id: SessionID) -> None:
        try:
            user_session = self.user_session_map[user_id][session_id]
            user_session.destroy()

            del self.user_session_map[user_id][session_id]
            if not self.user_session_map[user_id]:
                del self.user_session_map[user_id]
        except KeyError:
            logger.warning(
                f"UserSession с {user_id=} и {session_id=} не найден"
            )

    def create_user_session(
        self,
        user_id: UserID,
        session_id: SessionID,
        security_manager: SecurityManager | None = None,
    ) -> UserSession:
        sessions = self.user_session_map.setdefault(user_id, {})

        if session_id in sessions:
            raise RuntimeError("Сессия существует")

        if security_manager is None:
            security_manager = self.get_security_manager(user_id)
        if security_manager is None:
            raise RuntimeError("Пользователь не найден")

        user_session = UserSession(self.pool, user_id, session_id, security_manager)
        sessions[session_id] = user_session
        return user_session

    def exists_user_session(self, user_id: UserID, session_id: SessionID) -> bool:
        return (
            user_id in self.user_session_map
            and session_id in self.user_session_map[user_id]
        )

    def get_user_session(self, user_id: UserID, session_id: SessionID) -> UserSession:
        return self.user_session_map[user_id][session_id]
    
    def destroy_all_sessions(self) -> None:
        for user_id, sessions in list(self.user_session_map.items()):
            for session_id in list(sessions):
                self.finish_user_session(user_id, session_id)
