from contextlib import contextmanager
import sqlite3
import struct
import time
from core.packet import MessageType, METADATA_PACKET_SIZE, Packet
from database import UserRepository
from main import main_loop
import threading
from security import SecurityManager
from session_manager import UserSessionManager
from concurrent.futures import ThreadPoolExecutor
from lora.queue_packets import received_packets, send_packets, sended_packets_broadcaster


class MockCache:
    def __init__(self, ids: list[int]): 
        self.ids = ids
    
    def update_users_ids(self) -> None: 
        return None
    
    def get_users_ids(self) -> list[int]: 
        return self.ids


def encrypt_from_client(manager: SecurityManager, pkt: Packet) -> Packet:
    pkt.length_payload = len(pkt.payload) + manager.TAG_SIZE
    nonce = manager._get_nonce(pkt, 0)
    header = pkt.to_bytes()[:METADATA_PACKET_SIZE]
    pkt.payload = manager.chacha.encrypt(nonce, pkt.payload, header)
    pkt.crc8 = pkt.calculate_crc8()
    return pkt


def test_main_loop(tmp_path):
    db_path = tmp_path / "test.db"

    @contextmanager
    def maker_connection():
        db = sqlite3.connect(db_path)
        db.row_factory = sqlite3.Row

        try:
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    user1_key = SecurityManager.generate_key()
    user2_key = SecurityManager.generate_key()
    
    with maker_connection() as conn:
        repo = UserRepository(conn)
        repo.init_table()
        user_ids = [ 
            repo.create_user("Test1", user1_key), 
            repo.create_user("Test2", user2_key) 
        ]

    pool = ThreadPoolExecutor(4, "test")
    manager = UserSessionManager(pool, maker_connection)
    cache = MockCache(user_ids)
    event = threading.Event()

    thread = threading.Thread(
        target=main_loop, 
        kwargs={"user_session_manager": manager, "cache": cache, "stop_event": event}, 
        daemon=True
    )
    thread.start()

    manager1 = SecurityManager(user1_key)
    manager2 = SecurityManager(user2_key)

    pkt = Packet(0, 1, 1, b'test', MessageType.MSG_REQUEST, 0, 1)
    pkt2 = Packet(0, 1, 1, b'test', MessageType.MSG_REQUEST, 0, 1)

    encrypt_from_client(manager1, pkt)
    encrypt_from_client(manager1, pkt2)

    received_packets.put(pkt)
    received_packets.put(pkt2)

    ack = send_packets.get(timeout=4)
    assert ack.msg_type == MessageType.ACK_SERVER

    time.sleep(0.5)
    
    max_pkt_id = 0
    while not send_packets.empty():
        pkt = send_packets.get(timeout=4)
        assert pkt.msg_type == MessageType.RESPONSE_SERVER
        sended_packets_broadcaster.push(pkt)
        max_pkt_id = max(max_pkt_id, pkt.pkt_id)

    value = struct.pack(">H", max_pkt_id) + b"1;3"
    report = Packet(0, 1, 1, value, MessageType.RECEIVED_PACKETS_REPORT, 0, 2)
    encrypt_from_client(manager1, report)

    received_packets.put(report)

    pkt = send_packets.get(timeout=4)
    assert pkt.pkt_id == 1
    assert pkt.msg_type == MessageType.RESPONSE_SERVER

    pkt = send_packets.get(timeout=4)
    assert pkt.pkt_id == 3
    assert pkt.msg_type == MessageType.RESPONSE_SERVER

    event.set()
    thread.join()
    manager.destroy_all_sessions()
    pool.shutdown()


def test_forged_packet_does_not_advance_req_id(tmp_path):
    db_path = tmp_path / "forged.db"

    @contextmanager
    def maker_connection():
        db = sqlite3.connect(db_path)
        db.row_factory = sqlite3.Row
        try:
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    user_key = SecurityManager.generate_key()
    with maker_connection() as conn:
        repo = UserRepository(conn)
        repo.init_table()
        user_id = repo.create_user("Test1", user_key)

    pool = ThreadPoolExecutor(4, "test")
    manager = UserSessionManager(pool, maker_connection)
    cache = MockCache([user_id])
    event = threading.Event()

    thread = threading.Thread(
        target=main_loop,
        kwargs={"user_session_manager": manager, "cache": cache, "stop_event": event},
        daemon=True,
    )
    thread.start()

    # Поддельный пакет с максимальным req_id без шифрования.
    forged = Packet(
        0, user_id, 1, b"evil", MessageType.MSG_REQUEST, 0, 65535
    )
    received_packets.put(forged)
    time.sleep(0.3)

    with maker_connection() as conn:
        repo = UserRepository(conn)
        assert repo.get_last_req_id(user_id) is None

    assert not manager.exists_user_session(user_id, 1)
    assert send_packets.empty()

    # Настоящий пакет с меньшим req_id должен пройти.
    client_security = SecurityManager(user_key)
    valid = Packet(0, user_id, 1, b"test", MessageType.MSG_REQUEST, 0, 1)
    encrypt_from_client(client_security, valid)
    received_packets.put(valid)

    ack = send_packets.get(timeout=4)
    assert ack.msg_type == MessageType.ACK_SERVER
    assert ack.req_id == 1

    with maker_connection() as conn:
        repo = UserRepository(conn)
        assert repo.get_last_req_id(user_id) == 1

    event.set()
    thread.join()
    manager.destroy_all_sessions()
    pool.shutdown()
