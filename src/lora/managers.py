from concurrent.futures import Future, ThreadPoolExecutor
import time
from typing import Callable
import logging

import lora.queue_packets as queue_packets
from core.packet import MAX_PACKET_SIZE, Packet
from .modules import LoRaModuleBase


class _LoraBase:
    LOGGER_NAME = "lora_base"

    def __init__(self, lora_module: LoRaModuleBase, thread_pool: ThreadPoolExecutor):
        self._pool = thread_pool
        self._lora_module = lora_module
        self._lora_future: Future | None = None
        self.logger = logging.getLogger(self.LOGGER_NAME)

    def _start(self, fn: Callable, *args, **kwargs):
        if self._lora_future:
            raise RuntimeError(
                "Нельзя дважды вызвать start, пока существует запущенный Future для обработки"
            )

        self._lora_future = self._pool.submit(fn, *args, **kwargs)


class LoraReceiver(_LoraBase):
    LOGGER_NAME = "lora_receiver"

    def _receive_packet(self) -> Packet | None:
        if not self._lora_module.detect_receive_packet():
            return None

        return self._lora_module.read_packet()

    def _loop_receive_packets(self):
        while True:
            packet = self._receive_packet()
            if not packet:
                time.sleep(0.02)
                continue 
            queue_packets.received_packets.put(packet)

    def start(self):
        self._start(self._loop_receive_packets)


class LoraSender(_LoraBase):
    LOGGER_NAME = "lora_sender"
    MAX_RETRIES = 3

    def _loop_send_packets_from_queue(self):
        while True:
            packet = queue_packets.send_packets.get()
            if not packet:
                time.sleep(0.02)
                continue 

            time.sleep(1)

            packet_raw = packet.to_bytes()
            if len(packet_raw) > MAX_PACKET_SIZE:
                raise ValueError(
                    f"Размер пакета не должен быть больше {self.MAX_PACKET_SIZE} байт. Размер пакета: {len(packet_raw)}, пакет: {packet}"
                )

            retries = 0
            success = False
            while self.MAX_RETRIES >= retries:
                success = self._lora_module.send_packet(packet)
                if not success:
                    retries += 1
                    self.logger.warning(f"Пакет не был отправлен, повторяем отправку. Попытка №{retries}")
                    continue

                self.logger.info(f"Успешная отправка. Повторных попыток: {retries}")
                break
            
            if not success:
                self.logger.error("Не удалось отпраить пакет")


    def start(self):
        self._start(self._loop_send_packets_from_queue)
