import struct
from core.packet import Packet, MessageType
from user_session import UserSession
import lora.queue_packets as queue_packets


def test_process_received_packets_report():
    report = struct.pack(">H", 7) + b"1;3-5"

    pkt0 = Packet(0, 0, 0, report, MessageType.RECEIVED_PACKETS_REPORT, 0)
    pkt1 = Packet(1, 0, 0, b"6", MessageType.RECEIVED_PACKETS_REPORT, 0)

    session = UserSession(None, 0, 0) # type: ignore
    
    for i in range(0, 10):
        pkt = Packet(i, 0, 0, b"Hello", MessageType.RESPONSE_SERVER, 0)
        queue_packets.sended_packets_broadcaster.push(pkt)
        
    session._process_packet(pkt0)
    session._process_packet(pkt1)

    for pkt_id in [1] + list(range(3, 6)) + list(range(8, 10)) + [6]:
        pkt = queue_packets.send_packets.get(timeout=1)
        assert pkt.pkt_id == pkt_id

    assert queue_packets.send_packets.empty()
    session.destroy()


# def test_write_packet():
#     import serial
#     pkt1 = Packet(1, 1, 0, b"6", MessageType.MSG_REQUEST, 0)
#     ser = serial.Serial("/tmp/ttyV1", baudrate=115200)
#     for i in range(2):
#         ser.write(pkt1.to_bytes())
