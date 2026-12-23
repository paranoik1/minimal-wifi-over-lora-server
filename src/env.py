import os
from pathlib import Path

from dotenv import load_dotenv

from lora.modules import LoRaConfig

load_dotenv()

DB_PATH = Path(__file__).parent / 'users.db'
SOCKET_CACHE_PATH = os.getenv("SOCKET_CACHE_PATH", "")
# Оказывается assert python автоматически может пропустить при вызове с доп опцией cli -O
if not SOCKET_CACHE_PATH:
    raise RuntimeError("Не установлен SOCKET_CACHE_PATH")

# Нужен для шифровании session объекта в куках
FLASK_SECRET_KEY = os.getenv("FLASK_SECRET_KEY")
MASTER_KEY_ACCESS = os.getenv("FLASK_MASTER_KEY_ACCESS")

if not FLASK_SECRET_KEY:
    raise RuntimeError("В .env не установлен FLASK_SECRET_KEY")
if not MASTER_KEY_ACCESS:
    raise RuntimeError("В .env не установлен FLASK_MASTER_KEY_ACCESS")

# Мастер-ключ для шифрования секретных ключей пользователей в БД.
# 64 hex-символа = 32 байта
_user_key_encryption_key_hex = os.getenv("USER_KEY_ENCRYPTION_KEY")
if not _user_key_encryption_key_hex:
    raise RuntimeError("В .env не установлен USER_KEY_ENCRYPTION_KEY")
try:
    USER_KEY_ENCRYPTION_KEY = bytes.fromhex(_user_key_encryption_key_hex)
except ValueError as error:
    raise RuntimeError(
        "USER_KEY_ENCRYPTION_KEY должен быть hex-строкой"
    ) from error
if len(USER_KEY_ENCRYPTION_KEY) != 32:
    raise RuntimeError(
        "USER_KEY_ENCRYPTION_KEY должен быть длиной 32 байта (64 hex-символа)"
    )


DEBUG_MODE = os.getenv("DEBUG_MODE", False)

# Общие параметры радиоканала LoRa.
# Настройки конкретного модуля (например, level_air_rate для DX-SMART)
# подтягиваются внутри lora_init в main.py.
LORA_CONFIG = LoRaConfig(
    freq=float(os.getenv("LORA_FREQ", "435.15")),
    power_dbm=int(os.getenv("LORA_POWER_DBM", "10")),
)
