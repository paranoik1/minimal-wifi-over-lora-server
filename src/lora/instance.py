from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import os

from lora.modules.base import LoRaModuleBase

# Глобальный объект LoRa-модуля. Создаётся в lora_init и используется
# основным циклом и обработчиком socket-команд.
lora_module: LoRaModuleBase | None = None


def lora_init(thread_pool: ThreadPoolExecutor) -> None:
    global lora_module

    from dataclasses import replace
    from env import LORA_CONFIG
    from lora.managers import LoraReceiver, LoraSender
    from lora.modules.dx_smart import DxSmartModule

    tty_usb = os.getenv("UART")
    if tty_usb is None:
        raise RuntimeError("не установлен UART порт")

    # Настройки, специфичные для DX-SMART
    config = replace(
        LORA_CONFIG,
        level_air_rate=int(os.getenv("LORA_LEVEL_AIR_RATE", "0")),
    )
    module = DxSmartModule(tty_usb, 9600)
    module.configure(config)
    lora_module = module

    lora_receiver = LoraReceiver(module, thread_pool)
    lora_sender = LoraSender(module, thread_pool)

    lora_receiver.start()
    lora_sender.start()
