import datetime
import logging
import struct
import html

import threading
from queue import Empty
from concurrent.futures import ThreadPoolExecutor

import lora.queue_packets as queue_packets
from core.compress import CompressionManager, default_compressor, markdown_compressor
from core.packet import MessageType, Packet, PacketErrorCodes, PacketFlags, MAX_PACKET_PAYLOAD_SIZE
from core.security import decrypt_payload, encrypt_payload
from handlers import get_all_handlers, HandlerPayloadError, ResponseType


DELIMETER_PKTS_IDS_REPORT = ';'
COMPRESSORS = {
    ResponseType.MARKDOWN: markdown_compressor,
    ResponseType.TEXT: default_compressor
}


for response_type in ResponseType:
    if response_type not in COMPRESSORS:
        raise RuntimeError(f"Не найден соотвутствующий compressor для {response_type=}")
    

def get_compressor(response_type: ResponseType) -> CompressionManager:
    return COMPRESSORS[response_type]


class UserSession:
    MAX_CHUNK_PAYLOAD_SIZE = MAX_PACKET_PAYLOAD_SIZE

    def __init__(self, thread_pool: ThreadPoolExecutor, user_id: int, session_id: int):
        self.user_id = user_id
        self.session_id = session_id
        self._pool = thread_pool
        self._logger = logging.getLogger(f"user_session")

        self._lock_sended_pkts = threading.Lock()
        self._lock_received_reports_hashes = threading.Lock()

        self._received_reports_hashes: dict[bytes, datetime.datetime] = dict()
        # Пакеты добавляются по очереди => отсортированный список
        self._sended_pkts_graph: dict[int, Packet] = dict()

        self._receive_broadcast_notify_worker = threading.Thread(
            target=self.broadcast_receive_sended_pkts, daemon=True
        )
        self._stop_flag_worker = threading.Event()

        self._receive_broadcast_notify_worker.start()

    def broadcast_receive_sended_pkts(self):
        queue = queue_packets.sended_packets_broadcaster.subscribe(
            self.user_id, self.session_id
        )

        while not self._stop_flag_worker.is_set():
            try:
                sended_pkt = queue.get(timeout=5)
                with self._lock_sended_pkts:
                    self._sended_pkts_graph[sended_pkt.pkt_id] = sended_pkt
            except Empty:
                continue

        queue_packets.sended_packets_broadcaster.unsubscribe(
            self.user_id, self.session_id
        )

    def destroy(self):
        """
        Завершает сессию (отключая ненужные потоки)
        """
        self._stop_flag_worker.set()
        self._receive_broadcast_notify_worker.join()

    @staticmethod
    def _decode_payload(payload: bytes) -> str:
        if not payload:
            return ""
        
        decoded = payload.decode("cp1251", errors="xmlcharrefreplace")
        return html.unescape(decoded)
    
    @staticmethod
    def _encode_payload(text_payload: str) -> bytes:
        encoded = text_payload.encode("cp1251", errors="xmlcharrefreplace")
        return encoded
    
    def _save_received_report(self, packet: Packet):
        pkt_raw_hash = packet.hash()
        expired = datetime.datetime.now() + datetime.timedelta(seconds=25)
        with self._lock_received_reports_hashes:
            self._received_reports_hashes[pkt_raw_hash] = expired

    def check_duplicate(self, packet: Packet) -> bool:
        """
        True - если пакет REPORT уже ранее был получен данным UserSession, иначе False
        """
        pkt_hash = packet.hash()
        expired_cache = self._received_reports_hashes.get(pkt_hash)

        with self._lock_received_reports_hashes:
            return pkt_hash in self._received_reports_hashes and expired_cache is not None and expired_cache > datetime.datetime.now()

    def _call_handler(self, payload: str, pkt: Packet) -> tuple[str, ResponseType]:
        """Возвращает полученный payload от подходящего handler"""
        for check, handler in get_all_handlers().items():
            if check(payload):
                return handler(payload)

        raise ValueError(f"Не найден нужный handler под данный payload: {payload}")

    def _create_response_packets(
        self, request_packet: Packet, response: bytes, response_type: ResponseType
    ) -> list[Packet]:
        # Проверяем флаг FLAG_RESPONSE_NEDDED_FULL_PAYLOAD_COMPRESSED
        # если он активен, то сжимаем весь response сразу
        # иначе - compressed_response = None, что свидетельсвует о том, что флаг не активен
        original_response = response
        compressor = get_compressor(response_type)

        is_full_compress = False
        if (
            request_packet.flags
            & PacketFlags.FLAG_RESPONSE_NEEDED_FULL_PAYLOAD_COMPRESSED
        ):
            response = compressor.compress(response)
            is_full_compress = True

        chunks: list[tuple[bytes, int]] = []
        max_chunk_size = self.MAX_CHUNK_PAYLOAD_SIZE
        if is_full_compress:
            # Весь response уже сжат. Просто режем сжатый поток на пакеты.
            for i in range(0, len(response), max_chunk_size):
                chunks.append((
                    response[i:i + max_chunk_size],
                    PacketFlags.FLAG_COMPRESSED,
                ))
        else:
            offset = 0
            step = 18

            while offset < len(response):
                # Базовый вариант: несжатый чанк, который точно помещается.
                raw = response[offset:offset + max_chunk_size]
                best_chunk = raw
                best_flags = 0

                # Пробуем постепенно увеличить исходный чанк.
                candidate_size = max_chunk_size + step

                while offset + candidate_size <= len(response):
                    candidate = response[offset:offset + candidate_size]
                    compressed = compressor.compress(candidate)

                    if len(compressed) > max_chunk_size:
                        break

                    # Берём сжатый вариант, только если он помещается
                    # и действительно выгоднее исходного.
                    if len(compressed) < len(candidate):
                        best_chunk = compressed
                        best_flags = PacketFlags.FLAG_COMPRESSED
                        candidate_size += 1
                    else:
                        break

                chunks.append((best_chunk, best_flags))

                # Если сохранили сжатый чанк — пропускаем весь его исходный диапазон.
                # Иначе пропускаем только размер несжатого чанка.
                if best_flags & PacketFlags.FLAG_COMPRESSED:
                    offset += candidate_size - 1
                else:
                    offset += len(raw)

        packets = []
        for pkt_id, data in enumerate(chunks):
            chunk, flags = data
            if pkt_id == len(chunks) - 1:
                flags |= PacketFlags.FLAG_FINAL_PACKET
    
            packet = Packet(
                pkt_id,
                self.user_id,
                self.session_id,
                chunk,
                MessageType.RESPONSE_SERVER,
                flags,
            )

            packets.append(packet)

        return packets

    def __process_msg_request_packet(self, payload: bytes, packet: Packet):
        try:
            payload_str = self._decode_payload(payload)
            response_text, response_type = self._call_handler(payload_str, packet)
        except ValueError as ex:
            self._logger.error(f"Ошибка call_handler: {ex}")
            self.send_error_packet(
                self.user_id,
                self.session_id,
                PacketErrorCodes.UNKNOWN_PAYLOAD_COMMAND,
            )
            return
        except HandlerPayloadError as ex:
            self._logger.error(f"Ошибка во время выполнения handler: {ex}")
            self.send_error_packet(
                self.user_id,
                self.session_id,
                PacketErrorCodes.FAILED_CALL_HANDLER_PAYLOAD,
            )
            return
        except:
            self._logger.exception("Произошла непредвиденная ошибка во время обработки пакета")
            return

        try:
            response_packets = self._create_response_packets(
                packet, self._encode_payload(response_text), response_type
            )
        except Exception:
            self._logger.exception("Ошибка: ")

        self._logger.info(f"Кол-во пакетов: {len(response_packets)}")
        for pkt in response_packets:
            queue_packets.send_packets.put(pkt)

    def __process_received_packets_report(self, payload: bytes, packet: Packet):
        # Структура такого пакета - если это первая часть отчета (отчет может быть разбит на несколько пакетов, если информация не влезла в один payload), то первые 2 байта - max_pkt_id, иначе это поле опускается
        # Остальной payload - известные непришедшие пакеты
        _index = 2 if packet.pkt_id == 0 else 0
        missing_packets_raw = self._decode_payload(payload[_index:])
        pkts_range = missing_packets_raw.split(DELIMETER_PKTS_IDS_REPORT)

        self._logger.debug(f"ranges: {pkts_range}")

        def check_sended_and_send_pkt(pkt_id: int):
            """
            Функция для безопасной проверки того, был ли отправлен пакет с pkt_id

            Если нет, то не отправляем пакет по новой, так как он еще не был отправлен основным потоком (`_process_msg_request`)

            Если да - получаем этот пакет из `self._sended_packets` и отправляем повторно 
            """
            with self._lock_sended_pkts:
                if pkt_id in self._sended_pkts_graph:
                    queue_packets.send_packets.put_nowait(self._sended_pkts_graph[pkt_id])

        for pkt_id_or_range in pkts_range:
            if "-" not in pkt_id_or_range:
                try:
                    pkt_id = int(pkt_id_or_range)
                except ValueError:
                    self._logger.error(f"Было получено не числовое значение - pkt_id={pkt_id_or_range}")
                    continue

                check_sended_and_send_pkt(pkt_id)
                continue
            
            pkt_range = pkt_id_or_range
            start_id_raw, finish_id_raw = pkt_range.split("-")
            try:
                start_id = int(start_id_raw)
                finish_id = int(finish_id_raw)
            except ValueError:
                self._logger.error(f"Были получены не числовые данные - {start_id=}, {finish_id=}")
                continue

            for pkt_id in range(start_id, finish_id + 1):
                check_sended_and_send_pkt(pkt_id)

        # если это часть пакета REPORT_RECEIVED_PACKETS => мы уже отправляли пакеты выше max_pkt_id => пропускаем этот шаг 
        if packet.pkt_id != 0:
            return
        
        # Проверяем, отправляли ли мы пакеты, которые стоят выше max_pkt_id
        # Если нет, пропускаем шаг
        # В ином случае отправляем все выше стоящие пакеты по новой
        received_max_pkt_id = struct.unpack(
            ">H", payload[:2]
        )[0]
        with self._lock_sended_pkts:
            sended_max_pkt_id = max(self._sended_pkts_graph.keys())
            if received_max_pkt_id >= sended_max_pkt_id:
                return
            # пакет с pkt_id = max_pkt_id пропускаем (добавляя + 1 к индексу)
            repeat_pkts: list[Packet] = [] 
            for pkt_id, pkt in self._sended_pkts_graph.items():
                if pkt_id > received_max_pkt_id:
                    repeat_pkts.append(pkt)
        
        for repeat_pkt in repeat_pkts:
            queue_packets.send_packets.put_nowait(repeat_pkt)

    def _process_packet(self, packet: Packet):
        self._logger.info(f"Начинаем обработку пакета: {packet}")

        payload = decrypt_payload(packet.payload)
        if packet.flags & PacketFlags.FLAG_COMPRESSED:
            compressor = get_compressor(ResponseType.TEXT)
            payload = compressor.decompress(payload)

        if packet.msg_type == MessageType.MSG_REQUEST:
            return self.__process_msg_request_packet(payload, packet)
        
        if packet.msg_type == MessageType.RECEIVED_PACKETS_REPORT:
            return self.__process_received_packets_report(payload, packet)

        self.send_error_packet(
            self.user_id, self.session_id, PacketErrorCodes.UNKNOWN_MSG_TYPE
        )

    def start_session(self, packet: Packet):
        self._pool.submit(self._process_packet, packet)

    def start_process_report(self, packet: Packet):
        self._save_received_report(packet)
        self._pool.submit(self._process_packet, packet)

    def send_ack_packet(self):
        payload = encrypt_payload(self._encode_payload("OK"))
        ack_packet = Packet(
            0, self.user_id, self.session_id, payload, 
            MessageType.ACK_SERVER, 0
        )
        queue_packets.send_packets.put(ack_packet)

    @staticmethod
    def send_error_packet(user_id: int, session_id: int, error_code: int):
        payload = UserSession._encode_payload(str(error_code))

        error_packet = Packet(
            id=0,
            user_id=user_id,
            session_id=session_id,
            payload=encrypt_payload(payload),
            msg_type=MessageType.ERROR_RESPONSE,
            flags=0,
        )
        queue_packets.send_packets.put(error_packet)
