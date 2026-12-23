import struct
from enum import IntEnum
from hashlib import sha256


MAGIC_BYTES = struct.pack(">H", 0x55AA)

# Максимальный размер пакета
MAX_PACKET_SIZE = 230
# Размер заголовка пакетов в байтах (до начала самого payload)
# MAGIC(2) + user/msg(1) + session/flags(1) + pkt_id(2) + length(1) + req_id(2)
METADATA_PACKET_SIZE = 9
# Кол-во байт после Payload (crc8 пока что только - в будущем может будет rssi)
BYTES_AFTER_PAYLOAD = 1

MAX_PACKET_PAYLOAD_SIZE = MAX_PACKET_SIZE - METADATA_PACKET_SIZE - BYTES_AFTER_PAYLOAD


class MagicBytesMatchedError(Exception):
    ...


class UnknownMessageType(Exception):
    ...


class CRCNotMatchedError(Exception):
    ...


class PacketErrorCodes(IntEnum):
    UNKNOWN_PAYLOAD_COMMAND = 0
    UNKNOWN_MSG_TYPE = 1
    FAILED_CALL_HANDLER_PAYLOAD = 2


# 4 бита - 4 флага
class PacketFlags:
    # сжат ли payload
    FLAG_COMPRESSED = 1
    # сжат только chunk, или абсолютно весь итоговый payload, полученный из всех пришедних пакетов?
    # если флаг активен - необходимо сжать весь итоговый payload (по умолчанию конкретный chunk)
    # это важно, так как если сжат весь итоговый payload, то конкретный полученный payload chunk отдельно от остальных разжать не получится
    FLAG_RESPONSE_NEEDED_FULL_PAYLOAD_COMPRESSED = 1 << 1
    # Нужен для того, чтобы клиент зафикисировал, сколько всего пакетов он должен был получить
    # и если он их не получил, то продолжать отправлять сообщения с типом RECEIVED_PACKETS_REPORT до тех пор, пока не получит пакет с этим флагом (FLAG_FINAL_PACKET) и все недостающие пакеты
    FLAG_FINAL_PACKET = 1 << 2


USER_ID_BITS = 4
MSG_TYPE_BITS = 4
PACKET_ID_BITS = 16
REQ_ID_BITS = 16

# 4 бита - 16 значений
class MessageType(IntEnum):
    # Типы сообщений от клиента
    MSG_REQUEST = 0
    # Тип сообщения, в котором клиент указывает, какие пакеты он ПОЛУЧИЛ
    # (клиент не знает об общем кол-ве пакетов)
    # идентификаторы пакетов перечисляются в payload
    RECEIVED_PACKETS_REPORT = 1

    # Типы сообщений от сервера
    RESPONSE_SERVER = 2
    ERROR_RESPONSE = 3
    # Сервер получил MSG_REQUEST от пользователя и обрабатывает его
    ACK_SERVER = 4

    # Отправляет клиент - Завершить текущую сессию
    # Нужен для очистки ресурсов на сервере
    FINISH_SESSION = 5


class Packet:
    max_user_id = 2 ** USER_ID_BITS
    max_pkt_id = 2 ** PACKET_ID_BITS
    max_req_id = 2 ** REQ_ID_BITS

    def __init__(
        self,
        pkt_id: int,
        user_id: int,
        session_id: int,
        payload: bytes,
        msg_type: MessageType,
        flags: int,
        req_id: int,
        crc8: int | None = None,
    ):
        if not (0 <= user_id < self.max_user_id):
            raise ValueError(
                f"user_id должен быть в диапазоне [0, {self.max_user_id}), "
                f"получено: {user_id}"
            )

        if not (0 <= pkt_id < self.max_pkt_id):
            raise ValueError(
                f"id должен быть в диапазоне [0, {self.max_pkt_id}), " 
                f"получено: {pkt_id}"
            )

        if len(payload) > MAX_PACKET_PAYLOAD_SIZE:
            raise ValueError(
                f"Размер Полезной нагрузки должен быть меньше {MAX_PACKET_PAYLOAD_SIZE}"
            )
        
        if not (0 <= req_id < self.max_req_id):
            raise ValueError(
                f"req_id доожен быть в диапазоне [0, "
                f"{self.max_req_id}], получено: {req_id}"
            )

        # 4 бита - 2^4 значений (16 значений)
        self.user_id = user_id
        # 4 бита - 2^4 значений (16 значений)
        self.msg_type = msg_type
        # 2 байта - 2^16 значений (65536 значений)
        self.pkt_id = pkt_id
        # 4 бита
        self.session_id = session_id
        # 4 бита
        self.flags = flags
        # 1 байт - так как размер всего пакета составляет 255 байт (ограничение LoRa)
        # 1 байт это 8 бит, тоесть 1 байт может хранить 2^8 кол-во значений (256 значений)\
        # этого хватит, что бы хранить размер всей полезной нагрузки
        self.length_payload = len(payload)
        self.req_id = req_id
        self.payload = payload
        # 1 байт
        self.crc8 = crc8 if crc8 is not None else self.calculate_crc8()

    def _to_bytes_without_crc8(self) -> bytes:
        # B - unsigned char - 1 байт
        header = struct.pack("B", (self.user_id << 4) | self.msg_type)
        session_info = struct.pack("B", (self.session_id << 4) | self.flags)
        # >H - unsigned short - 2 байта, в big-edian (по какому порядку размещать байты)
        # (на это указывает стрелочка >)
        # big-endian - старшие байты справа, а младшие слева (в little endian наоборот)
        pkt_id = struct.pack(">H", self.pkt_id)
        length_payload = struct.pack("B", self.length_payload)
        req_id = struct.pack(">H", self.req_id)

        return (
            header
            + session_info
            + pkt_id
            + length_payload
            + req_id
            + self.payload
        )

    @staticmethod
    def unpack_length_payload(pkt_metadata: bytes) -> int:
        # length_payload идёт сразу после magic(2) + header(1) + session(1) + pkt_id(2)
        if len(pkt_metadata) < METADATA_PACKET_SIZE:
            raise ValueError("Недостаточный размер метаданных пакета")
        return pkt_metadata[6]

    def to_bytes(self) -> bytes:
        # Магические байты
        # Нет смысла считать контрольную сумму вместе с магическими байтами
        # Мы сразу поймем, если они не валидны
        crc8 = struct.pack("B", self.crc8)

        return MAGIC_BYTES + self._to_bytes_without_crc8() + crc8

    def __len__(self):
        return len(self.to_bytes())
    
    def hash(self):
        current_pkt_raw = self.to_bytes()
        return sha256(current_pkt_raw).digest()

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Packet):
            raise NotImplementedError
        
        return self.hash() == other.hash()

    def __repr__(self) -> str:
        msg_type = MessageType(self.msg_type)

        return (
            f"Packet(user_id={self.user_id}, msg_type={msg_type.name}, session_id={self.session_id}, "
            f"flags={self.flags:04b}, pkt_id={self.pkt_id}, req_id={self.req_id}, "
            f"len_payload={self.length_payload}, crc8={self.crc8:#02x})"
        )

    def calculate_crc8(self):
        data = self._to_bytes_without_crc8()
        return self.CRC8(data)

    @staticmethod
    def CRC8(data: bytes) -> int:
        """Реализация алгоритма CRC-8-CCITT (Poly=0x07, Init=0x00)"""
        crc = 0x00
        poly = 0x07  # первые 3 бита
        for byte in data:
            crc ^= byte  # ^ исключающее или (XOR)
            for _ in range(8):
                if crc & 0x80:
                    crc = (crc << 1) ^ poly
                else:
                    crc <<= 1
                crc &= 0xFF  # Оставляем только 8 бит
        return crc

    @staticmethod
    def from_bytes(packet: bytes) -> "Packet":
        packet_metdata_length = METADATA_PACKET_SIZE

        magic_bytes = packet[:2]
        if magic_bytes != MAGIC_BYTES:
            raise MagicBytesMatchedError("Магические байты не соответствуют ожидаемым")
        
        header, session_info, pkg_id, length_payload, req_id = struct.unpack(
            ">BBHBH", packet[2:packet_metdata_length]
        )
        user_id = header >> 4

        msg_type_raw = header & 0x0F

        try:
            msg_type = MessageType(msg_type_raw)
        except ValueError:
            raise UnknownMessageType(f"Неизвестный тип сообщения: {msg_type_raw}")

        session_id = session_info >> 4
        flags = session_info & 0x0F

        encrypted_payload = packet[
            packet_metdata_length : packet_metdata_length + length_payload
        ]
        crc8 = packet[packet_metdata_length + length_payload]

        if Packet.CRC8(packet[2:-1]) != crc8:
            raise CRCNotMatchedError("Не прошел проверку целостности")

        return Packet(
            pkt_id=pkg_id,
            user_id=user_id,
            msg_type=msg_type,
            session_id=session_id,
            flags=flags,
            payload=encrypted_payload,
            req_id=req_id,
            crc8=crc8,
        )
