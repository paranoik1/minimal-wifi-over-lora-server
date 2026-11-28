import time
import logging
import threading

import serial

from core.packet import Packet
from .base import LoRaModuleBase, LoRaConfig

logger = logging.getLogger(__name__)


class DxSmartModule(LoRaModuleBase):
    metadata_size = Packet.get_size_metadata_packet()
    after_payload_size = Packet.get_size_bytes_after_payload()

    def __init__(self, serial_port: str, baudrate: int, **serial_kwargs):
        self._lock_serial = threading.Lock()
        self._ser = serial.Serial(serial_port, baudrate, **serial_kwargs)
        self._ser.timeout = 0.2
        self._ser.reset_input_buffer()

    ########### AT-хелперы

    def _at_line(self, timeout_ms: int = 200) -> str | None:
        """Читает одну строку без CRLF. None — таймаут/ошибка/переполнение буфера."""
        buf = bytearray()
        # Монотонный счетчик вместо time(), так как time() подвержен изменению, 
        # если системные часы будут сброшены или будет изменен часовой пояс системы
        deadline = time.monotonic() + timeout_ms / 1000.0

        while time.monotonic() < deadline:
            chunk = self._ser.read(1)
            if not chunk:
                continue
            c = chunk[0]

            # Пропускаем ведущие CR/NL (LF)
            # 13 и 10 - числовые коды \r и \n соответсвенно
            if c in (13, 10):
                if not buf:
                    continue
                return buf.decode("ascii", errors="replace")

            buf.append(c)

        return buf.decode("ascii", errors="replace") if buf else None

    def _at_cmd(self, cmd: str, timeout_ms: int = 1000) -> tuple[str, str]:
        """Отправляет команду. Возвращает (status, response).
        status: 'OK' | 'ERROR' | 'TIMEOUT'."""
        response_lines: list[str] = []
        counter_lines = 0

        self._ser.reset_input_buffer()
        self._ser.write(cmd.encode("ascii") + b"\r\n")
        logger.debug(">> at_cmd: %s", cmd)

        deadline = time.monotonic() + timeout_ms / 1000.0
        while time.monotonic() < deadline:
            line = self._at_line(timeout_ms=200)
            if not line:
                continue

            counter_lines += 1
            logger.debug("<< at_cmd: %s, count=%d", line, counter_lines)

            response_lines.append(line)

            # Опечатка "EEROR" сохранена — встречается в прошивках DX-SMART
            if "ERROR" in line or "EEROR" in line:
                return "ERROR", "\n".join(response_lines)
            if "OK" in line:
                return "OK", "\n".join(response_lines)
            # Конец многострочного ответа AT+HELP
            if "========" in line and counter_lines > 3:
                return "OK", "\n".join(response_lines)

        return "TIMEOUT", "\n".join(response_lines)

    def _at_mode_toggle(self) -> int:
        """0 — вошли в AT, 1 — вышли из AT, -1 — ошибка."""
        self._ser.reset_input_buffer()
        self._ser.write(b"+++\r\n")
        time.sleep(0.1)  # пауза как в C

        logger.debug(">> at_mode_toggle")
        r = self._at_line(timeout_ms=1000)
        if not r:
            logger.error("<< at_mode_toggle: no response")
            return -1

        logger.debug("at_mode_toggle response = %r", r)
        if r == "Entry AT":
            return 0
        if r == "Exit AT":
            self._ser.reset_input_buffer()
            self._at_line()

            return 1

        logger.error("at_mode_toggle: unexpected response to +++: %r", r)
        return -1

    def _at_enter(self) -> bool:
        while True:
            code = self._at_mode_toggle()
            if code == 0:
                return True
            if code == 1:
                logger.debug("at_enter: was already in AT, re-entering")
                continue
            return False

    def _at_exit(self) -> bool:
        while True:
            code = self._at_mode_toggle()
            if code == 1:
                return True
            if code == 0:
                logger.debug("at_exit: was not in AT, re-exiting")
                continue
            return False

    def _at_set(self, key: str, val: str, timeout_ms: int = 1000) -> None:
        cmd = f"AT+{key}{val}"
        status, resp = self._at_cmd(cmd, timeout_ms=timeout_ms)
        if status != "OK":
            raise RuntimeError(
                f"DxSmartModule: {cmd!r} failed "
                f"(status={status}, response={resp!r})"
            )

    ###### Сеттеры для LoRa

    def _lora_set_freq(self, mhz: float) -> None:
        """Канал = round(freq - 433.15), в hex"""
        n = round(mhz - 433.15)
        if n < 0 or n > 99:
            raise ValueError(
                f"DxSmartModule: frequency {mhz} MHz out of range "
                f"(valid: 433.15..507.15 MHz), channel={n}"
            )
        self._at_set("CHANNEL", f"{n:02X}")

    def _lora_set_power(self, power: int) -> None:
        # ВАЖНО: "POWE", а не "POWER" — опечатка в прошивке DX-SMART
        self._at_set("POWE", str(int(power)))

    def _lora_set_level_air_rate(self, level: int) -> None:
        self._at_set("LEVEL", str(int(level)))
        
    ######### Конфигурация
    def configure(self, config: LoRaConfig) -> None:
        with self._lock_serial:
            if not self._at_enter():
                raise RuntimeError("DxSmartModule: failed to enter AT mode")

            try:
                freq  = config.freq
                power = config.power_dbm
                level = config.level_air_rate

                self._at_set("MODE",    "0")   # transparent
                self._at_set("SLEEP",   "2")   # always RX
                self._at_set("PACKET",  "3")   # 230 B
                self._at_set("KEY",  "0")  
                self._at_set("DRSSI",   "1")   # RSSI последним байтом
                # self._at_set("IQ",      "1")
                # self._at_set("CRC",     "1")
                self._at_set("OPENKEY", "0")   # отключаем проприетарное шифрование

                if level is not None:
                    self._lora_set_level_air_rate(level)  # SF11/BW500/CR4/5
                if power is not None:
                    self._lora_set_power(power)
                if freq is not None:
                    self._lora_set_freq(freq)             # CHANNEL3C при 910.15 МГц

                status, response = self._at_cmd("AT+HELP")
                if status == "OK":
                    logger.info(f"CONFIG: \n{response}")
                else:
                    logger.warning(f"Не удалось получить информацию о конфигурации LoRa: {response!r}")
                # Модулю нужно время после смены настроек
                time.sleep(0.8)
            except Exception:
                logger.exception("Ошибка конфигурации DX-SMART")
            finally:
                self._at_cmd("AT+RESET")
                self._at_line()
                if not self._at_exit():
                    # UART освобождён, но из AT выйти не смогли — это должно быть
                    # видно в логах, но не должно скрывать исходное исключение
                    logger.error("DxSmartModule: failed to exit AT mode")

    ############# Чтение и запись

    def read_packet(self) -> Packet | None:
        # FIXME: нельзя доверять полю length, так как целостность пакета невозможно проверить на данном этапе
        with self._lock_serial:
            pkt_metadata = b""
            while True:
                read_bytes = self._ser.read(self.metadata_size - len(pkt_metadata))
                if not read_bytes:
                    time.sleep(0.2)
                    return None
                
                pkt_metadata += read_bytes
                
                if len(pkt_metadata) < self.metadata_size:
                    continue
                break

            length_payload = Packet.unpack_length_payload(pkt_metadata)
            
            other = self._ser.read(length_payload + self.after_payload_size)
        try:
            print(pkt_metadata + other)
            return Packet.from_bytes(pkt_metadata + other)
        except:
            logger.exception("Oшибка:")
            return None

    def send_packet(self, packet: Packet) -> bool:
        packet_raw = packet.to_bytes()
        with self._lock_serial:
            written = self._ser.write(packet_raw)
        return written == len(packet_raw)

    def detect_receive_packet(self) -> bool:
        return True
