import os
import logging
import queue
import threading

import sys
from concurrent.futures import ThreadPoolExecutor
from logging.handlers import RotatingFileHandler

from core.packet import MessageType

from lora.managers import LoraReceiver, LoraSender, stop_lora_managers
from lora.queue_packets import received_packets
from session_manager import UserSessionManager
from database import get_db, init_db
from control_cache import UserIdsCache, UserIdsCacheProtocol, start_listen_socket, stop_listen_socket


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


def lora_init(thread_pool: ThreadPoolExecutor):
    from dataclasses import replace
    from env import LORA_CONFIG
    from lora.modules.dx_smart import DxSmartModule

    tty_usb = os.getenv("UART")
    if tty_usb == None:
        raise RuntimeError("не установлен UART порт")

    # Настройки, специфичные для DX-SMART
    config = replace(
        LORA_CONFIG,
        level_air_rate=int(os.getenv("LORA_LEVEL_AIR_RATE", "0")),
    )
    lora_module = DxSmartModule(tty_usb, 9600)
    lora_module.configure(config)

    lora_receiver = LoraReceiver(lora_module, thread_pool)
    lora_sender = LoraSender(lora_module, thread_pool)

    lora_receiver.start()
    lora_sender.start()


def main_loop(user_session_manager: UserSessionManager, cache: UserIdsCacheProtocol, *, stop_event: threading.Event | None = None):
    if not stop_event:
        stop_event = threading.Event()

    while not stop_event.is_set():
        try:
            pkt = received_packets.get(timeout=2)
        except queue.Empty:
            continue
        
        if pkt.user_id not in cache.get_users_ids():
            logger.info("Получили пакет от неизвестного пользователя...")
            logger.debug(pkt)
            continue

        # Сначала проверяем подлинность и целостность пакета, и только потом
        # трогаем req_id/сессии/кэши - иначе поддельный пакет с любым req_id
        # сможет сдвинуть счётчик пользователя.
        payload = user_session_manager.decrypt_client_packet(pkt)
        if payload is None:
            logger.info("Отклонён пакет с неверной аутентификацией...")
            logger.debug(pkt)
            continue

        if not user_session_manager.check_request_id(pkt):
            logger.info("Отклонён пакет с повторным или некорректным req_id...")
            logger.debug(pkt)
            continue

        if pkt.msg_type not in [MessageType.FINISH_SESSION, MessageType.MSG_REQUEST]:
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

            user_session.start_process_report(pkt, payload)


        if user_session_manager.check_control_packet_duplicate(pkt):
            logger.info("Получен дубликат управляющего пакета...")
            logger.debug(pkt)
            continue

        user_session_manager.save_control_packet(pkt)

        match (pkt.msg_type):
            case MessageType.FINISH_SESSION:
                logger.info(
                    f"Получен пакет FINISH_SESSION "
                    f"(user_id={pkt.user_id} session_id={pkt.session_id}), "
                    "отключаем сессию"
                )
                user_session_manager.finish_user_session(pkt.user_id, pkt.session_id)
                continue

            case MessageType.MSG_REQUEST:
                if user_session_manager.exists_user_session(pkt.user_id, pkt.session_id):
                    user_session_manager.finish_user_session(pkt.user_id, pkt.session_id)

                security_manager = user_session_manager.get_security_manager(
                    pkt.user_id
                )
                if security_manager is None:
                    continue

                user_session = user_session_manager.create_user_session(
                    pkt.user_id,
                    pkt.session_id,
                    security_manager=security_manager,
                )

                user_session.start_session(pkt, payload)
                user_session.send_ack_packet(pkt.req_id)
                continue


if __name__ == '__main__':
    init_db()

    lora_thread_pool = ThreadPoolExecutor(4, "LoRa_")
    sessions_thread_pool = ThreadPoolExecutor(20, "UserSession_")

    lora_init(lora_thread_pool)
    cache = UserIdsCache()
    user_session_manager = UserSessionManager(sessions_thread_pool, get_db)

    socket_listen_thread = threading.Thread(
        target=start_listen_socket,
        args=[cache],
        kwargs={"on_reload": user_session_manager.clear_request_id_cache},
        daemon=True,
    )
    socket_listen_thread.start()

    try:
        main_loop(user_session_manager, cache)
    except:
        logger.exception("Произошла ошибка в main loop")
    finally:
        print("Отрубаем потоки...")
        stop_lora_managers()
        stop_listen_socket()

        user_session_manager.destroy_all_sessions()

        socket_listen_thread.join()
        lora_thread_pool.shutdown()
        sessions_thread_pool.shutdown()
