import pytest
from core.packet import MessageType, Packet, PacketFlags
from user_session import UserSession, get_compressor
from handlers import ResponseType


@pytest.mark.parametrize("response_type", [ResponseType.MARKDOWN, ResponseType.TEXT])
def test_compress(response_type):
    with open("response_test.md") as fp:
        handler_response = fp.read().encode("cp1251", "xmlcharrefreplace")

    req_pkt = Packet(0, 1, 1, "url".encode(), MessageType.RESPONSE_SERVER, 0)
    
    packets = UserSession(None, 1, 2)._create_response_packets(
        req_pkt,
        handler_response,
        response_type
    )
    compressor = get_compressor(response_type)

    is_full_compressed = bool(req_pkt.flags & PacketFlags.FLAG_RESPONSE_NEEDED_FULL_PAYLOAD_COMPRESSED)

    client_received_response = b""
    compressed_result = b""
    for pkt in packets:
        compressed_result += pkt.payload
        if not is_full_compressed:
            if pkt.flags & PacketFlags.FLAG_COMPRESSED:
                client_received_response += compressor.decompress_frames(pkt.payload)
            else:
                client_received_response += pkt.payload

    if is_full_compressed:
        client_received_response = compressor.decompress(compressed_result)

    print(f"{len(client_received_response) = }\n{len(handler_response) = }\n{len(compressed_result) = }\nis_equal =", client_received_response == handler_response)
    assert client_received_response == handler_response
