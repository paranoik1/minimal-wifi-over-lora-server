import pytest

from secret_cipher import (
    InvalidSecretBlobError,
    SecretDecryptionError,
    SecretKeyCipher,
    build_user_secret_context,
)


MASTER_KEY = bytes(range(32))
OTHER_KEY = bytes(range(32, 64))


def make_cipher(key: bytes = MASTER_KEY) -> SecretKeyCipher:
    return SecretKeyCipher(key)


def test_roundtrip():
    cipher = make_cipher()
    plaintext = b"s" * 32
    context = build_user_secret_context(1)

    blob = cipher.encrypt(plaintext, context)

    assert blob.startswith(SecretKeyCipher.HEADER)
    assert plaintext not in blob
    assert cipher.decrypt(blob, context) == plaintext


def test_nonce_is_unique():
    cipher = make_cipher()
    context = build_user_secret_context(1)
    plaintext = b"s" * 32

    first = cipher.encrypt(plaintext, context)
    second = cipher.encrypt(plaintext, context)

    nonce_start = len(SecretKeyCipher.HEADER)
    nonce_end = nonce_start + SecretKeyCipher.NONCE_SIZE
    assert first[nonce_start:nonce_end] != second[nonce_start:nonce_end]
    assert first != second


def test_wrong_context_fails():
    cipher = make_cipher()
    blob = cipher.encrypt(b"s" * 32, build_user_secret_context(1))

    with pytest.raises(SecretDecryptionError):
        cipher.decrypt(blob, build_user_secret_context(2))


def test_wrong_master_key_fails():
    blob = make_cipher().encrypt(b"s" * 32, build_user_secret_context(1))

    with pytest.raises(SecretDecryptionError):
        make_cipher(OTHER_KEY).decrypt(blob, build_user_secret_context(1))


def test_tampered_blob_fails():
    cipher = make_cipher()
    context = build_user_secret_context(1)
    blob = cipher.encrypt(b"s" * 32, context)

    for index in (
        len(SecretKeyCipher.HEADER),
        len(SecretKeyCipher.HEADER) + SecretKeyCipher.NONCE_SIZE,
        len(blob) - 1,
    ):
        tampered = bytearray(blob)
        tampered[index] ^= 0x01
        with pytest.raises(SecretDecryptionError):
            cipher.decrypt(bytes(tampered), context)


def test_invalid_header_or_truncated_blob():
    cipher = make_cipher()
    context = build_user_secret_context(1)

    with pytest.raises(InvalidSecretBlobError):
        cipher.decrypt(b"BAD!" + b"\x00" * 64, context)

    with pytest.raises(InvalidSecretBlobError):
        cipher.decrypt(b"MWK1", context)


def test_invalid_master_key_size():
    with pytest.raises(ValueError):
        SecretKeyCipher(b"short")
