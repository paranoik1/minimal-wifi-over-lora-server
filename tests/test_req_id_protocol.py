from contextlib import contextmanager
import sqlite3
import struct

import pytest

from core.packet import (
    MAX_PACKET_PAYLOAD_SIZE,
    METADATA_PACKET_SIZE,
    MessageType,
    Packet,
)
from database import UserRepository
from request_replay import RequestIdGuard
from secret_cipher import SecretKeyCipher
from security import SecurityManager
from session_manager import UserSessionManager


MASTER_KEY = bytes(range(32))


def make_packet(
    pkt_id: int = 0,
    user_id: int = 1,
    session_id: int = 1,
    payload: bytes = b"test",
    msg_type: MessageType = MessageType.MSG_REQUEST,
    flags: int = 0,
    req_id: int = 1,
) -> Packet:
    return Packet(
        pkt_id=pkt_id,
        user_id=user_id,
        session_id=session_id,
        payload=payload,
        msg_type=msg_type,
        flags=flags,
        req_id=req_id,
    )


def test_packet_req_id_serialization_roundtrip():
    pkt = make_packet(
        pkt_id=2,
        user_id=3,
        session_id=4,
        payload=b"hello",
        msg_type=MessageType.RESPONSE_SERVER,
        flags=1,
        req_id=0x1234,
    )

    raw = pkt.to_bytes()

    assert METADATA_PACKET_SIZE == 9
    assert len(raw) == METADATA_PACKET_SIZE + len(b"hello") + 1
    # magic(2) + header(1) + session(1) + pkt_id(2) + length(1) = 7
    assert raw[7:9] == b"\x12\x34"
    assert Packet.unpack_length_payload(raw[:METADATA_PACKET_SIZE]) == len(b"hello")

    restored = Packet.from_bytes(raw)
    assert restored.req_id == 0x1234
    assert restored.pkt_id == 2
    assert restored.user_id == 3
    assert restored.session_id == 4
    assert restored.msg_type == MessageType.RESPONSE_SERVER
    assert restored.flags == 1
    assert restored.payload == b"hello"
    assert restored.length_payload == len(b"hello")
    assert restored.crc8 == pkt.crc8


def test_packet_payload_limit_accounts_for_new_header():
    assert MAX_PACKET_PAYLOAD_SIZE == 220
    make_packet(payload=b"x" * MAX_PACKET_PAYLOAD_SIZE)
    with pytest.raises(ValueError):
        make_packet(payload=b"x" * (MAX_PACKET_PAYLOAD_SIZE + 1))


def test_nonce_differs_for_ack_and_response_with_same_ids():
    manager = SecurityManager(MASTER_KEY)
    ack = make_packet(
        payload=b"OK", msg_type=MessageType.ACK_SERVER, req_id=7
    )
    response = make_packet(
        payload=b"data", msg_type=MessageType.RESPONSE_SERVER, req_id=7
    )

    assert manager._get_nonce(ack, 1) != manager._get_nonce(response, 1)


def encrypt_from_client(manager: SecurityManager, pkt: Packet) -> Packet:
    pkt.length_payload = len(pkt.payload) + manager.TAG_SIZE
    nonce = manager._get_nonce(pkt, 0)
    header = pkt.to_bytes()[:METADATA_PACKET_SIZE]
    pkt.payload = manager.chacha.encrypt(nonce, pkt.payload, header)
    pkt.crc8 = pkt.calculate_crc8()
    return pkt


def test_security_manager_encrypt_decrypt_roundtrip_and_length():
    manager = SecurityManager(MASTER_KEY)
    pkt = make_packet(payload=b"hello", req_id=5)

    encrypt_from_client(manager, pkt)
    assert pkt.length_payload == len(b"hello") + SecurityManager.TAG_SIZE

    assert manager.decrypt_payload_packet(pkt) == b"hello"

    server_pkt = make_packet(payload=b"response", req_id=5)
    manager.encrypt_packet(server_pkt)
    assert (
        server_pkt.length_payload
        == len(b"response") + SecurityManager.TAG_SIZE
    )


def test_security_manager_rejects_too_large_plaintext():
    manager = SecurityManager(MASTER_KEY)
    pkt = make_packet(
        payload=b"x" * (MAX_PACKET_PAYLOAD_SIZE - SecurityManager.TAG_SIZE + 1)
    )
    with pytest.raises(ValueError):
        manager.encrypt_packet(pkt)


@contextmanager
def db_factory(path):
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def test_request_id_guard(tmp_path):
    db_path = tmp_path / "test.db"
    with db_factory(db_path) as conn:
        repo = UserRepository(conn, SecretKeyCipher(MASTER_KEY))
        repo.init_table()
        user_id = repo.create_user("alice", b"a" * 32)
        repo.set_last_req_id(user_id, 0)

    guard = RequestIdGuard(lambda: db_factory(db_path))

    first = make_packet(user_id=user_id, req_id=5, payload=b"one")
    assert guard.check(first) is True
    assert guard.check(first) is False  # дубликат MSG_REQUEST

    older = make_packet(user_id=user_id, req_id=4, payload=b"old")
    assert guard.check(older) is False

    newer = make_packet(user_id=user_id, req_id=6, payload=b"two")
    assert guard.check(newer) is True

    report0 = make_packet(
        user_id=user_id,
        req_id=7,
        pkt_id=0,
        payload=b"report-part-0",
        msg_type=MessageType.RECEIVED_PACKETS_REPORT,
    )
    report1 = make_packet(
        user_id=user_id,
        req_id=7,
        pkt_id=1,
        payload=b"report-part-1",
        msg_type=MessageType.RECEIVED_PACKETS_REPORT,
    )
    assert guard.check(report0) is True
    assert guard.check(report1) is True
    assert guard.check(report0) is False  # повтор первого пакета отчёта
    assert guard.check(report1) is True  # точный дубликат отсеет UserSession

    # Новый экземпляр (имитация рестарта) читает состояние из БД
    restarted = RequestIdGuard(lambda: db_factory(db_path))
    assert restarted.check(older) is False
    assert restarted.check(make_packet(user_id=user_id, req_id=8)) is True


def test_decrypt_client_packet_and_key_cache_invalidation(tmp_path):
    db_path = tmp_path / "auth.db"
    with db_factory(db_path) as conn:
        repo = UserRepository(conn)
        repo.init_table()
        user_id = repo.create_user("alice", b"a" * 32)

    manager = UserSessionManager(None, lambda: db_factory(db_path))  # type: ignore
    old_client = SecurityManager(b"a" * 32)
    new_client = SecurityManager(b"b" * 32)

    valid = make_packet(user_id=user_id, req_id=1, payload=b"hello")
    encrypt_from_client(old_client, valid)
    assert manager.decrypt_client_packet(valid) == b"hello"

    wrong = make_packet(user_id=user_id, req_id=2, payload=b"hello")
    encrypt_from_client(new_client, wrong)
    assert manager.decrypt_client_packet(wrong) is None

    with db_factory(db_path) as conn:
        UserRepository(conn).set_secret_key(user_id, b"b" * 32)
    manager.clear_request_id_cache()

    old_packet = make_packet(user_id=user_id, req_id=3, payload=b"hello")
    encrypt_from_client(old_client, old_packet)
    assert manager.decrypt_client_packet(old_packet) is None

    new_packet = make_packet(user_id=user_id, req_id=4, payload=b"hello")
    encrypt_from_client(new_client, new_packet)
    assert manager.decrypt_client_packet(new_packet) == b"hello"


def test_request_id_guard_resets_on_key_regeneration(tmp_path):
    db_path = tmp_path / "test.db"
    with db_factory(db_path) as conn:
        repo = UserRepository(conn, SecretKeyCipher(MASTER_KEY))
        repo.init_table()
        user_id = repo.create_user("alice", b"a" * 32)
        repo.set_last_req_id(user_id, 65535)

    guard = RequestIdGuard(lambda: db_factory(db_path))
    assert guard.check(make_packet(user_id=user_id, req_id=65535)) is False
    assert guard.check(make_packet(user_id=user_id, req_id=0)) is False

    with db_factory(db_path) as conn:
        UserRepository(conn, SecretKeyCipher(MASTER_KEY)).set_secret_key(
            user_id, b"b" * 32
        )

    guard.clear_cache()
    assert guard.check(make_packet(user_id=user_id, req_id=0)) is True
