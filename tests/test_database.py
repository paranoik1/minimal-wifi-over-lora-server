import base64
import sqlite3

import pytest

from database import UserRepository
from secret_cipher import SecretDecryptionError, SecretKeyCipher


MASTER_KEY = bytes(range(32))
OTHER_KEY = bytes(range(32, 64))


def make_repo(cipher: SecretKeyCipher | None = None) -> tuple[sqlite3.Connection, UserRepository]:
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    repo = UserRepository(conn, cipher or SecretKeyCipher(MASTER_KEY))
    repo.init_table()
    return conn, repo


def test_create_and_get_secret_key_roundtrip():
    conn, repo = make_repo()
    secret_key = b"k" * 32

    user_id = repo.create_user("alice", secret_key)

    row = conn.execute(
        "SELECT secret_key FROM users WHERE user_id = ?", (user_id,)
    ).fetchone()
    stored = row["secret_key"]
    blob = base64.b64decode(stored)

    assert secret_key not in blob
    assert stored != base64.b64encode(secret_key).decode("ascii")
    assert repo.get_secret_key(user_id) == secret_key


def test_get_missing_user_returns_none():
    _, repo = make_repo()

    assert repo.get_secret_key(1) is None


def test_set_secret_key_roundtrip():
    _, repo = make_repo()
    user_id = repo.create_user("alice", b"a" * 32)
    new_key = b"b" * 32

    assert repo.set_secret_key(user_id, new_key) is True
    assert repo.get_secret_key(user_id) == new_key
    assert repo.set_secret_key(999, new_key) is False


def test_secret_key_cannot_be_moved_between_users():
    conn, repo = make_repo()
    first_id = repo.create_user("alice", b"a" * 32)
    second_id = repo.create_user("bob", b"b" * 32)

    first_stored = conn.execute(
        "SELECT secret_key FROM users WHERE user_id = ?", (first_id,)
    ).fetchone()["secret_key"]
    conn.execute(
        "UPDATE users SET secret_key = ? WHERE user_id = ?",
        (first_stored, second_id),
    )

    with pytest.raises(SecretDecryptionError):
        repo.get_secret_key(second_id)


def test_wrong_master_key_fails():
    conn, repo = make_repo()
    user_id = repo.create_user("alice", b"a" * 32)

    another_repo = UserRepository(conn, SecretKeyCipher(OTHER_KEY))
    with pytest.raises(SecretDecryptionError):
        another_repo.get_secret_key(user_id)


def test_last_req_id_persisted_and_reset_on_key_change():
    _, repo = make_repo()
    user_id = repo.create_user("alice", b"a" * 32)

    assert repo.get_last_req_id(user_id) is None
    assert repo.set_last_req_id(user_id, 42) is True
    assert repo.get_last_req_id(user_id) == 42

    assert repo.set_secret_key(user_id, b"b" * 32) is True
    assert repo.get_last_req_id(user_id) is None
    assert repo.set_last_req_id(999, 1) is False


def test_legacy_plain_base64_key_is_rejected():
    conn, repo = make_repo()
    user_id = repo.create_user("alice", b"a" * 32)
    legacy = base64.b64encode(b"a" * 32).decode("ascii")

    conn.execute(
        "UPDATE users SET secret_key = ? WHERE user_id = ?",
        (legacy, user_id),
    )

    with pytest.raises(RuntimeError, match="старом формате"):
        repo.get_secret_key(user_id)
