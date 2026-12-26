from copy import deepcopy
import time
import logging
import threading

import serial

from core.packet import MAGIC_BYTES, CRCNotMatchedError, MagicBytesMatchedError, Packet, MAX_PACKET_PAYLOAD_SIZE, METADATA_PACKET_SIZE, BYTES_AFTER_PAYLOAD, UnknownMessageType
from .base import LoRaModuleBase, LoRaConfig
from lora.utils import calculate_time_on_air

logger = logging.getLogger(__name__)


# CR хранится как число: знаменатель минус числитель (например, 4/8 -> 8 - 4 = 4).
CONFIG_TABLE = {
    0: (11, 125, 4),
    1: (11, 250, 1),
    2: (11, 500, 1),
    3: (8, 250, 1),
    4: (8, 500, 2),
    5: (7, 500, 2),
    6: (6, 500, 1),
    7: (5, 500, 1),
}



def get_params(level: int) -> tuple[int, int, int]:
    """Возвращает (SF, BW, CR)."""
    if not isinstance(level, int) or not 0 <= level < len(CONFIG_TABLE):
        raise ValueError("Уровень должен быть целым числом от 0 до 7.")

    return CONFIG_TABLE[level]



class DxSmartModule(LoRaModuleBase):
    metadata_size = METADATA_PACKET_SIZE
    after_payload_size = BYTES_AFTER_PAYLOAD
    preambule_length = 12

    def __init__(self, serial_port: str, baudrate: int, **serial_kwargs):
        self._lock_serial = threading.Lock()
        self._ser = serial.Serial(serial_port, baudrate, **serial_kwargs)
        self._ser.timeout = 0.2
        self._ser.reset_input_buffer()

        # Отличие от bytes в том, что объект изменяем и он не пересоздается при добавлении к нему новых байт (проверяется с помощью id())
        self._rx = bytearray()
        self._config: LoRaConfig | None = None

    def wait_transmit(self, length_payload_transmiting: int) -> None:
        if not self._config:
            raise ValueError("Конфигурация модуля не определена")
        
        if not self._config.cr or not self._config.sf or not self._config.bw:
            raise ValueError('Для расчет time on air необходимо знать SF/BW/CR')
        
        time_sec = calculate_time_on_air(
            sf=self._config.sf, 
            bw=int(self._config.bw), 
            preamble_length=self.preambule_length, 
            payload_len=length_payload_transmiting, 
            cr=self._config.cr,
            crc=0, 
            implicit_header=0, 
            de=1
        )
        time_rounded = round(time_sec, 2)
        # Power dBm не влияет на time on air
        logger.debug(f"time on air (rounded) = {time_rounded}")
        time.sleep(time_rounded + 0.3)

    
    ######### Конфигурация
    def configure(self, config: LoRaConfig) -> None:
        if config.bw is not None or config.cr is not None or config.sf is not None:
            raise ValueError("DX-SMART модуль не позволяет настраивать параметры SF/BW/CR напрямую, используйте level_air_rate")
        
        if config.preambule_length is not None:
            raise ValueError("DX_SMART модуль не позволяет настраивать длину преамбулы")

        self._config = deepcopy(config)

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
                self._at_set("DRSSI",   "0")   # RSSI последним байтом НЕ ставить
                # self._at_set("IQ",      "1")
                # self._at_set("CRC",     "1")
                self._at_set("OPENKEY", "0")   # отключаем проприетарное шифрование

                if level is not None:
                    sf, bw, cr = get_params(level)
                    self._config.bw = bw
                    self._config.cr = cr
                    self._config.sf = sf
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
                time.sleep(0.5)
            except Exception:
                logger.exception("Ошибка конфигурации DX-SMART")
            finally:
                status, _ = self._at_cmd("AT+RESET")
                if status != 'OK':
                    raise RuntimeError("Не удалось применить настройки и войти в режим передачи данных")
                
                self._at_line()
                # if not self._at_exit():
                    # logger.error("DxSmartModule: failed to exit AT mode")


    ############# Чтение и запись
    def _read_at_least(self, size: int) -> bool:
        while len(self._rx) < size:
            data = self._ser.read(size - len(self._rx))
            if not data:
                return False
            self._rx += data
        return True

    def _sync_magic_bytes(self) -> bool:
        while True:
            idx = self._rx.find(MAGIC_BYTES)
            if idx != -1:
                del self._rx[:idx]
                return True
            
            chunk = self._ser.read(self._ser.in_waiting or 1)
            if not chunk:
                return False
            self._rx += chunk

    def read_packet(self) -> Packet | None:
        magic_bytes_len = len(MAGIC_BYTES)
        with self._lock_serial:
            if not self._sync_magic_bytes():
                return None
            if not self._read_at_least(self.metadata_size):
                return None
            
            metadata = bytes(self._rx[:self.metadata_size])
            length_payload = Packet.unpack_length_payload(metadata)
            if length_payload > MAX_PACKET_PAYLOAD_SIZE:
                del self._rx[:1]
                return None
            
            total = self.metadata_size + length_payload + self.after_payload_size
            if not self._read_at_least(total):
                del self._rx[:1]
                return None
            
            pkt_raw = bytes(self._rx[:total])
            if Packet.CRC8(pkt_raw[magic_bytes_len:-1]) != pkt_raw[-1]:
                del self._rx[:1]
                return None

            del self._rx[:total]
            try:
                return Packet.from_bytes(pkt_raw)
            except UnknownMessageType:
                logger.debug("Неизвестный тип пакета")
                return None
            except MagicBytesMatchedError:
                logger.debug("Несовпадение магических байтов")
                return None
            except CRCNotMatchedError:
                logger.debug("Ошибка целостности")
                return None


    def send_packet(self, packet: Packet) -> bool:
        # FIXME: Добавить чтение gpio AUX для проверки 
        packet_raw = packet.to_bytes()
        with self._lock_serial:
            written = self._ser.write(packet_raw)
        if written == len(packet_raw):
            return True
        return False

    def detect_receive_packet(self) -> bool:
        return True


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
