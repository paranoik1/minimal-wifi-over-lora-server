import struct
import time

from core.packet import Packet, MessageType, METADATA_PACKET_SIZE
from security import SecurityManager
from user_session import UserSession
import lora.queue_packets as queue_packets


def encrypt_from_client(manager: SecurityManager, pkt: Packet) -> Packet:
    pkt.length_payload = len(pkt.payload) + manager.TAG_SIZE
    nonce = manager._get_nonce(pkt, 0)
    header = pkt.to_bytes()[:METADATA_PACKET_SIZE]
    pkt.payload = manager.chacha.encrypt(nonce, pkt.payload, header)
    pkt.crc8 = pkt.calculate_crc8()
    return pkt


def test_process_received_packets_report():
    while not queue_packets.send_packets.empty():
        queue_packets.send_packets.get_nowait()

    report = struct.pack(">H", 7) + b"1;3-5"

    manager = SecurityManager(SecurityManager.generate_key())
    pkt0 = Packet(0, 0, 0, report, MessageType.RECEIVED_PACKETS_REPORT, 0, 1)
    pkt1 = Packet(1, 0, 0, b"6", MessageType.RECEIVED_PACKETS_REPORT, 0, 1)
    plain0 = pkt0.payload
    plain1 = pkt1.payload
    encrypt_from_client(manager, pkt0)
    encrypt_from_client(manager, pkt1)

    session = UserSession(None, 0, 0, manager) # type: ignore
    
    for i in range(0, 10):
        pkt = Packet(
            i, 0, 0, b"Hello", MessageType.RESPONSE_SERVER, 0, 1
        )
        queue_packets.sended_packets_broadcaster.push(pkt)

    deadline = time.monotonic() + 2
    while len(session._sended_pkts_graph) < 10 and time.monotonic() < deadline:
        time.sleep(0.01)

    session._process_packet(pkt0, plain0)
    session._process_packet(pkt1, plain1)

    for pkt_id in [1] + list(range(3, 6)) + list(range(8, 10)) + [6]:
        pkt = queue_packets.send_packets.get(timeout=1)
        assert pkt.pkt_id == pkt_id

    assert queue_packets.send_packets.empty()
    session.destroy()
