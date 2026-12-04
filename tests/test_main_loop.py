import struct
import time
from core.packet import MessageType, Packet
from main import main_loop
import threading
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


def test_main_loop():
    pool = ThreadPoolExecutor(4, "test")
    manager = UserSessionManager(pool)
    cache = MockCache([1])
    event = threading.Event()

    thread = threading.Thread(
        target=main_loop, 
        kwargs={"user_session_manager": manager, "cache": cache, "stop_event": event}, 
        daemon=True
    )
    thread.start()

    pkt = Packet(0, 1, 1, b'test', MessageType.MSG_REQUEST, 0)
    pkt2 = Packet(0, 1, 1, b'test', MessageType.MSG_REQUEST, 0)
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
    report = Packet(0, 1, 1, value, MessageType.RECEIVED_PACKETS_REPORT, 0)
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
