#!/usr/bin/env python3
"""Интерактивная консоль для UART: отправка команд пользователя в serial-порт.

Порт определяется автоматически (если найден один — используется он,
если несколько — предлагается выбрать). По умолчанию 9600 8N1.

Запуск:
    poetry run python scripts/serial_console.py
    poetry run python scripts/serial_console.py --port /dev/ttyUSB0 --baud 9600

Особенности ввода:
    - строки отправляются как есть + CRLF (\\r\\n);
    - префикс "hex:" отправляет байты из hex-строки, например: hex: 41 54 0d 0a;
    - пустая строка отправляет только CRLF;
    - exit / quit / Ctrl+C — выход.
"""

import argparse
import sys
import time
from typing import Iterable

import serial
from serial.tools import list_ports
from serial.tools.list_ports_common import ListPortInfo

DEFAULT_BAUDRATE = 9600
READ_TIMEOUT = 0.2
# Сколько ждать первый байт ответа (если модуль молчит — не ждём весь таймаут)
FIRST_BYTE_TIMEOUT = 1.0
# Сколько ждать тишины на линии, чтобы считать ответ модуля завершённым
RESPONSE_IDLE_TIMEOUT = 0.6
# Максимальное суммарное время ожидания ответа (AT+HELP может отвечать долго)
RESPONSE_TOTAL_TIMEOUT = 11.5


def list_available_ports() -> list[ListPortInfo]:
    """Реальные serial-порты (без фиктивных /dev/ttyS* с hwid='n/a')."""
    ports = [
        p
        for p in list_ports.comports()
        if p.hwid and p.hwid != "n/a" and p.description != "n/a"
    ]
    return sorted(ports, key=lambda p: p.device)


def choose_port(ports: list[ListPortInfo]) -> str:
    if not ports:
        raise RuntimeError("Не найдено ни одного serial-порта")

    if len(ports) == 1:
        print(f"Автоматически выбран порт: {ports[0].device}")
        return ports[0].device

    print("Найдено несколько serial-портов:")
    for i, port in enumerate(ports, start=1):
        description = port.description or "без описания"
        print(f"  {i}) {port.device} — {description}")
    while True:
        try:
            raw = input("Выберите номер порта (Enter — 1): ").strip()
        except EOFError:
            raise RuntimeError("Не удалось выбрать порт (нет ввода)") from None
        if raw == "":
            return ports[0].device
        try:
            idx = int(raw)
        except ValueError:
            print("Введите номер из списка")
            continue
        if 1 <= idx <= len(ports):
            return ports[idx - 1].device
        print(f"Номер должен быть от 1 до {len(ports)}")


def format_bytes(data: bytes) -> str:
    """Печатаемая ASCII-строка + hex для непечатаемых байтов."""
    ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in data)
    hex_part = " ".join(f"{b:02X}" for b in data)
    return f"ASCII: {ascii_part!r}\nHEX  : {hex_part}"


def read_response(ser: serial.Serial) -> bytes:
    """Читает ответ, пока на линии не будет тишины RESPONSE_IDLE_TIMEOUT."""
    response = bytearray()
    started_at = time.monotonic()
    deadline = started_at + RESPONSE_TOTAL_TIMEOUT
    last_byte_at: float | None = None

    while time.monotonic() < deadline:
        chunk = ser.read(ser.in_waiting or 64)
        if chunk:
            response += chunk
            last_byte_at = time.monotonic()
            continue

        now = time.monotonic()
        if last_byte_at is None:
            if now - started_at >= FIRST_BYTE_TIMEOUT:
                break
        elif now - last_byte_at >= RESPONSE_IDLE_TIMEOUT:
            break

    return bytes(response)


def parse_input(line: str, newline: bytes) -> bytes:
    """Преобразует введённую строку в байты для отправки."""
    stripped = line.strip()
    if stripped.lower().startswith("hex:"):
        hex_raw = stripped[4:].replace(" ", "")
        try:
            return bytes.fromhex(hex_raw)
        except ValueError:
            raise ValueError(f"Некорректная hex-строка: {stripped[4:]!r}") from None
    return line.encode("utf-8") + newline


def send_loop(ser: serial.Serial) -> None:
    print(f"Открыт порт {ser.port} ({ser.baudrate} бод, 8N1).")
    print("Введите команду и нажмите Enter. exit / quit / Ctrl+C — выход.")
    print("Для отправки hex-байтов используйте префикс 'hex:'.")

    while True:
        try:
            line = input("> ")
        except EOFError:
            print()
            return
        except KeyboardInterrupt:
            print()
            return

        if line.strip().lower() in ("exit", "quit"):
            return

        try:
            payload = parse_input(line, b"\r\n")
        except ValueError as exc:
            print(f"Ошибка: {exc}")
            continue

        ser.reset_input_buffer()
        ser.write(payload)
        ser.flush()
        print(f"TX ({len(payload)} байт): {format_bytes(payload)}")

        response = read_response(ser)
        if response:
            print(f"RX ({len(response)} байт): {format_bytes(response)}")
        else:
            print("RX: нет ответа (таймаут)")


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Интерактивная UART-консоль")
    parser.add_argument(
        "--port",
        default=None,
        help="serial-порт (по умолчанию определяется автоматически)",
    )
    parser.add_argument(
        "--baud",
        type=int,
        default=DEFAULT_BAUDRATE,
        help=f"скорость порта (по умолчанию {DEFAULT_BAUDRATE})",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        port = args.port or choose_port(list_available_ports())
        with serial.Serial(port, args.baud, timeout=READ_TIMEOUT) as ser:
            send_loop(ser)
    except (serial.SerialException, RuntimeError) as exc:
        print(f"Ошибка работы с портом: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        pass

    print("Порт закрыт.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
