import os
import logging
import threading

import sys
from concurrent.futures import ThreadPoolExecutor
from logging.handlers import RotatingFileHandler
from hashlib import sha256
from datetime import datetime, timedelta
from config import DEBUG_MODE

from core.packet import MessageType, Packet

from lora.managers import LoraReceiver, LoraSender
from lora.queue_packets import received_packets
from user_session import UserSession
from database import init_db
from control_cache import cache, start_listen_socket, stop_listen_socket


from lora.modules.dx_smart import DxSmartModule, LoRaConfig


logging.basicConfig(
    level=logging.DEBUG,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    handlers=[
        RotatingFileHandler(
            "journal.log",
            encoding="utf-8",
            backupCount=5,
            maxBytes=5242880 * 3,  # 15МБ
        ),
        logging.StreamHandler(sys.stdout),
    ],
)
logger = logging.getLogger(__name__)

logging.getLogger("trafilatura").setLevel(logging.ERROR)
logging.getLogger("hpack").setLevel(logging.ERROR)
logging.getLogger("hcore").setLevel(logging.ERROR)
logging.getLogger("httpcore").setLevel(logging.ERROR)
logging.getLogger("faker").setLevel(logging.ERROR)


init_db()


UserID = int
SessionID = int


lora_thread_pool = ThreadPoolExecutor(4, "LoRa_")
sessions_thread_pool = ThreadPoolExecutor(20, "UserSession_")

tty_usb = os.getenv("UART")
if tty_usb == None:
    raise RuntimeError("не установлен UART порт")

config = LoRaConfig(freq=435.15, power_dbm=10, level_air_rate=0)
lora_module = DxSmartModule(tty_usb, 9600)
lora_module.configure(config)

lora_receiver = LoraReceiver(lora_module, lora_thread_pool)
lora_sender = LoraSender(lora_module, lora_thread_pool)

lora_receiver.start()
lora_sender.start()

if DEBUG_MODE:
    expire_time_delta = timedelta(seconds=30)
else:
    expire_time_delta = timedelta(minutes=5)


class UserSessionManager:
    def __init__(self):
        self.received_control_packets_hashes: dict[bytes, datetime] = {}
        self.user_session_map: dict[UserID, dict[SessionID, UserSession]] = {}

    def save_control_packet(self, packet: Packet):
        pkt_hash = sha256(packet.to_bytes()).digest()
        self.received_control_packets_hashes[pkt_hash] = datetime.now() + expire_time_delta

    def check_control_packet_duplicate(self, packet: Packet) -> bool:
        """
        TRUE - дубликат\n
        FALSE - не дубликат
        """
        pkt_hash = sha256(packet.to_bytes()).digest()
        return pkt_hash in self.received_control_packets_hashes and self.received_control_packets_hashes[pkt_hash] > datetime.now()

    def finish_user_session(self, user_id: UserID, session_id: SessionID) -> None:
        try:
            del self.user_session_map[user_id][session_id]
            if not self.user_session_map[user_id]:
                del self.user_session_map[user_id]
        except KeyError:
            logger.warning(
                f"UserSession с {user_id=} и {session_id=} не найден"
            )

    def create_user_session(
        self, user_id: UserID, session_id: SessionID
    ) -> UserSession:
        sessions = self.user_session_map.setdefault(user_id, {})

        if session_id in sessions:
            raise RuntimeError("Сессия существует")

        user_session = UserSession(sessions_thread_pool, user_id, session_id)
        sessions[session_id] = user_session
        return user_session

    def exists_user_session(self, user_id: UserID, session_id: SessionID) -> bool:
        return (
            user_id in self.user_session_map
            and session_id in self.user_session_map[user_id]
        )

    def get_user_session(self, user_id: UserID, session_id: SessionID) -> UserSession:
        return self.user_session_map[user_id][session_id]


def main_loop():
    user_session_manager = UserSessionManager()

    while True:
        pkt = received_packets.get()

        if pkt.user_id not in cache.get_users_ids():
            logger.info("Получили пакет от неизвестного пользователя...")
            logger.debug(pkt)
            continue

        if pkt.msg_type in [MessageType.FINISH_SESSION, MessageType.MSG_REQUEST]:
            if user_session_manager.check_control_packet_duplicate(pkt):
                logger.info("Получен дубликат управляющего пакета...")
                logger.debug(pkt)
                continue

            user_session_manager.save_control_packet(pkt)

        if pkt.msg_type == MessageType.FINISH_SESSION:
            logger.info(
                f"Получен пакет FINISH_SESSION "
                f"(user_id={pkt.user_id} session_id={pkt.session_id}), "
                "отключаем сессию"
            )
            user_session_manager.finish_user_session(pkt.user_id, pkt.session_id)
            continue

        if pkt.msg_type == MessageType.MSG_REQUEST:
            if user_session_manager.exists_user_session(pkt.user_id, pkt.session_id):
                user_session_manager.finish_user_session(pkt.user_id, pkt.session_id)

            user_session = user_session_manager.create_user_session(
                pkt.user_id, pkt.session_id
            )
        else:
            if not user_session_manager.exists_user_session(pkt.user_id, pkt.session_id):
                logger.info("Пакет несуществующей сессии, отбрасываем...")
                logger.debug(pkt)
                continue

            user_session = user_session_manager.get_user_session(
                pkt.user_id, pkt.session_id
            )

        if user_session.check_duplicate(pkt):
            logger.debug(f"Получен дубликат, пропускаем... {pkt}")
            continue

        user_session.start_process_packet(pkt)

        if pkt.msg_type == MessageType.MSG_REQUEST:
            user_session.send_ack_packet()



socket_listen_thread = threading.Thread(target=start_listen_socket, daemon=True)
socket_listen_thread.start()

try:
    main_loop()
except:
    logger.exception("Произошла ошибка в main loop")
finally:
    print("Отрубаем потоки...")
    lora_thread_pool.shutdown(wait=False)
    sessions_thread_pool.shutdown(wait=False)
    stop_listen_socket()
    socket_listen_thread.join()
