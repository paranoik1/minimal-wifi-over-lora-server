import struct
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.exceptions import InvalidTag
from core.packet import Packet, METADATA_PACKET_SIZE, MAX_PACKET_PAYLOAD_SIZE


class _PacketDirection:
    CLIENT_TO_SERVER = 0
    SERVER_TO_CLIENT = 1


class SecurityManager:
    TAG_SIZE = 16

    def __init__(self, key: bytes):
        if len(key) != 32:
            raise KeyError("Ключ должен быть размером в 32 байта")
        
        self.chacha = ChaCha20Poly1305(key)

    @staticmethod
    def generate_key() -> bytes:
        return ChaCha20Poly1305.generate_key()
    
    @classmethod
    def _get_nonce(cls, pkt: Packet, direction: int) -> bytes:
        """
        Получить nonce (12 байт).

        direction: 0 - пакет от клиента, 1 - пакет клиенту.
        crc8 в nonce не входит: он пересчитывается после шифрования.
        length_payload — длина уже зашифрованного payload (одинакова у отправителя
        и получателя).
        """
        return struct.pack(
            ">BBBBHHBBH",
            pkt.user_id,
            pkt.session_id,
            int(pkt.msg_type),
            direction,
            pkt.pkt_id,
            pkt.req_id,
            pkt.length_payload,
            pkt.flags,
            0,
        )

    def encrypt_packet(self, pkt: Packet) -> Packet:
        encrypted_length = len(pkt.payload) + self.TAG_SIZE
        if encrypted_length > MAX_PACKET_PAYLOAD_SIZE:
            raise ValueError(
                f"Зашифрованный payload не должен превышать "
                f"{MAX_PACKET_PAYLOAD_SIZE} байт"
            )

        # length_payload входит в nonce и AAD, поэтому выставляем длину
        # шифротекста ещё до шифрования - получатель увидит именно её.
        pkt.length_payload = encrypted_length
        nonce = self._get_nonce(pkt, _PacketDirection.SERVER_TO_CLIENT)
        header = pkt.to_bytes()[:METADATA_PACKET_SIZE]
        data = self.chacha.encrypt(nonce, pkt.payload, header)

        pkt.payload = data
        pkt.crc8 = pkt.calculate_crc8()
        return pkt

    def decrypt_payload_packet(self, pkt: Packet) -> bytes | None:
        nonce = self._get_nonce(pkt, _PacketDirection.CLIENT_TO_SERVER)
        header = pkt.to_bytes()[:METADATA_PACKET_SIZE]

        try:
            data = self.chacha.decrypt(nonce, pkt.payload, header)
        except InvalidTag:
            return None

        return data
