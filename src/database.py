from contextlib import contextmanager
from sqlite3 import Connection
import sqlite3
import base64

from core.packet import Packet
from env import DB_PATH, USER_KEY_ENCRYPTION_KEY
from secret_cipher import (
    InvalidSecretBlobError,
    SecretKeyCipher,
    build_user_secret_context,
)


@contextmanager
def get_db():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row

    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def init_db():
    with get_db() as db:
        UserRepository(db).init_table()


class UserRepository:
    def __init__(
        self,
        conn: Connection,
        cipher: SecretKeyCipher | None = None,
    ):
        self._conn = conn
        self._cipher = cipher or SecretKeyCipher(USER_KEY_ENCRYPTION_KEY)

    def init_table(self):
        self._conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                user_id INTEGER PRIMARY KEY
                    CHECK(user_id BETWEEN 1 AND 15),

                name TEXT NOT NULL,
                secret_key TEXT NOT NULL,
                last_req_id INTEGER,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        columns = {
            row["name"]
            for row in self._conn.execute("PRAGMA table_info(users)").fetchall()
        }
        if "last_req_id" not in columns:
            self._conn.execute(
                "ALTER TABLE users ADD COLUMN last_req_id INTEGER"
            )
    
    def _encode_secret_key(self, secret_key: bytes) -> str:
        return base64.b64encode(secret_key).decode('ascii')
    
    def _decode_secret_key(self, secret_key_b64: str) -> bytes:
        return base64.b64decode(secret_key_b64)

    def _generate_id(self) -> int:
        """
        Возвращает первый свободный UserId от 1 до Packet.max_user_id.
        """

        rows = self._conn.execute(
            "SELECT user_id FROM users"
        ).fetchall()

        used_ids = {
            row["user_id"]
            for row in rows
        }

        for user_id in range(1, Packet.max_user_id):
            if user_id not in used_ids:
                return user_id

        raise ValueError(f"Достигнут лимит пользователей ({Packet.max_user_id})")
    
    def get_users(self) -> list[sqlite3.Row]:
        return self._conn.execute("""
            SELECT user_id, name, created_at
            FROM users
            ORDER BY user_id
        """).fetchall()
    
    def _encrypt_secret_key(self, user_id: int, secret_key: bytes) -> str:
        context = build_user_secret_context(user_id)
        blob = self._cipher.encrypt(secret_key, context)
        return self._encode_secret_key(blob)

    def _decrypt_secret_key(self, user_id: int, secret_key_b64: str) -> bytes:
        blob = self._decode_secret_key(secret_key_b64)
        context = build_user_secret_context(user_id)
        try:
            return self._cipher.decrypt(blob, context)
        except InvalidSecretBlobError:
            raise RuntimeError(
                "Секретный ключ пользователя сохранён в старом формате. "
                "Пересоздайте пользователей."
            )
        
    def get_secret_key(self, user_id: int) -> bytes | None:
        row = self._conn.execute("""
            SELECT secret_key
            FROM users
            WHERE user_id = ?
        """, (user_id,)).fetchone()

        if row is None:
            return None

        return self._decrypt_secret_key(user_id, row["secret_key"])

    def create_user(self, name: str, secret_key: bytes) -> int:
        """
        Insert user in db
        Return UserId
        """
        user_id = self._generate_id()
        secret_key_text = self._encrypt_secret_key(user_id, secret_key)

        self._conn.execute("""
            INSERT INTO users (
                user_id,
                name,
                secret_key
            )
            VALUES (?, ?, ?)
        """, (
            user_id, name, secret_key_text
        ))

        return user_id
    
    def get_last_req_id(self, user_id: int) -> int | None:
        row = self._conn.execute("""
            SELECT last_req_id
            FROM users
            WHERE user_id = ?
        """, (user_id,)).fetchone()

        if row is None:
            return None

        return row["last_req_id"]

    def set_last_req_id(self, user_id: int, req_id: int) -> bool:
        cursor = self._conn.execute("""
            UPDATE users
            SET last_req_id = ?
            WHERE user_id = ?
        """, (req_id, user_id))

        return cursor.rowcount != 0

    def delete_user(self, user_id: int) -> bool:
        cursor = self._conn.execute("""
            DELETE FROM users
            WHERE user_id = ?
        """, (user_id,))

        return cursor.rowcount != 0

    def set_secret_key(self, user_id: int, secret_key: bytes) -> bool:
        secret_key_text = self._encrypt_secret_key(user_id, secret_key)
        cursor = self._conn.execute("""
            UPDATE users
            SET secret_key = ?, last_req_id = NULL
            WHERE user_id = ?
        """, (
            secret_key_text, user_id
        ))

        return cursor.rowcount != 0
            
