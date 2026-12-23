from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305


class SecretCipherError(Exception):
    """Базовая ошибка шифрования/расшифровки пользовательских ключей."""


class InvalidSecretBlobError(SecretCipherError):
    """Блоб имеет неверный формат или заголовок."""


class SecretDecryptionError(SecretCipherError):
    """Не удалось расшифровать блоб (неверный ключ, AAD или повреждённые данные)."""


def build_user_secret_context(user_id: int) -> bytes:
    """AAD-контекст, привязывающий секретный ключ к конкретному пользователю."""
    if not 0 <= user_id <= 0xFFFF:
        raise ValueError(f"user_id вне допустимого диапазона: {user_id}")
    return b"mwol:user-secret-key:v1:" + user_id.to_bytes(2, "big")


class SecretKeyCipher:
    """
    AEAD-шифрование пользовательских секретов мастер-ключом из .env.

    Формат блоба: HEADER || nonce || ciphertext+tag.
    Nonce случайный и генерируется заново на каждое шифрование.
    """

    KEY_SIZE = 32
    NONCE_SIZE = 12
    HEADER = b"MWK1"

    def __init__(self, master_key: bytes):
        if len(master_key) != self.KEY_SIZE:
            raise ValueError(
                f"Мастер-ключ должен быть размером {self.KEY_SIZE} байт"
            )

        self._aead = ChaCha20Poly1305(master_key)

    @staticmethod
    def _build_aad(context: bytes) -> bytes:
        return SecretKeyCipher.HEADER + context

    def encrypt(self, plaintext: bytes, context: bytes) -> bytes:
        nonce = os.urandom(self.NONCE_SIZE)
        ciphertext = self._aead.encrypt(
            nonce, plaintext, self._build_aad(context)
        )
        # blob
        return self.HEADER + nonce + ciphertext

    def decrypt(self, blob: bytes, context: bytes) -> bytes:
        min_size = len(self.HEADER) + self.NONCE_SIZE + 16
        if len(blob) < min_size or not blob.startswith(self.HEADER):
            raise InvalidSecretBlobError("Неверный формат зашифрованного ключа")

        nonce_start = len(self.HEADER)
        nonce_end = nonce_start + self.NONCE_SIZE
        nonce = blob[nonce_start:nonce_end]
        ciphertext = blob[nonce_end:]

        try:
            return self._aead.decrypt(
                nonce, ciphertext, self._build_aad(context)
            )
        except InvalidTag:
            raise SecretDecryptionError(
                "Не удалось расшифровать ключ пользователя"
            )
