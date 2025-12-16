from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, List, Dict, Any, Tuple
import mysql.connector
from mysql.connector import Error


@dataclass
class DBConfig:
    host: str
    user: str
    password: str
    database: str = "password_manager"
    port: int = 3306


def connect(cfg: DBConfig):
    return mysql.connector.connect(
        host=cfg.host,
        user=cfg.user,
        password=cfg.password,
        database=cfg.database,
        port=cfg.port,
        autocommit=True,
    )


def ensure_meta_row(conn, salt: bytes, verifier_nonce: bytes, verifier_ct: bytes) -> None:
    """
    Insert meta row if it doesn't exist (id=1).
    """
    q_select = "SELECT id FROM vault_meta WHERE id = 1"
    q_insert = "INSERT INTO vault_meta (id, salt, verifier_nonce, verifier_ct) VALUES (1, %s, %s, %s)"

    cur = conn.cursor()
    cur.execute(q_select)
    row = cur.fetchone()
    if row is None:
        cur.execute(q_insert, (salt, verifier_nonce, verifier_ct))
    cur.close()


def fetch_meta(conn) -> Optional[Tuple[bytes, bytes, bytes]]:
    """
    Returns (salt, verifier_nonce, verifier_ct) or None if not initialized.
    """
    cur = conn.cursor()
    cur.execute("SELECT salt, verifier_nonce, verifier_ct FROM vault_meta WHERE id = 1")
    row = cur.fetchone()
    cur.close()
    if row is None:
        return None
    return row[0], row[1], row[2]


def add_item(conn, service: str, login: str, nonce: bytes, ciphertext: bytes, url: Optional[str], notes: Optional[str]) -> None:
    q = """
    INSERT INTO vault_items (service, login, nonce, ciphertext, url, notes)
    VALUES (%s, %s, %s, %s, %s, %s)
    """
    cur = conn.cursor()
    cur.execute(q, (service, login, nonce, ciphertext, url, notes))
    cur.close()


def list_services(conn) -> List[str]:
    cur = conn.cursor()
    cur.execute("SELECT DISTINCT service FROM vault_items ORDER BY service")
    rows = cur.fetchall()
    cur.close()
    return [r[0] for r in rows]


def search_items(conn, term: str) -> List[Dict[str, Any]]:
    cur = conn.cursor(dictionary=True)
    q = """
    SELECT id, service, login, url, created_at, updated_at
    FROM vault_items
    WHERE service LIKE %s OR login LIKE %s
    ORDER BY updated_at DESC
    """
    like = f"%{term}%"
    cur.execute(q, (like, like))
    rows = cur.fetchall()
    cur.close()
    return rows


def get_item(conn, item_id: int) -> Optional[Dict[str, Any]]:
    cur = conn.cursor(dictionary=True)
    cur.execute("SELECT * FROM vault_items WHERE id = %s", (item_id,))
    row = cur.fetchone()
    cur.close()
    return row


def update_item(conn, item_id: int, service: str, login: str, nonce: bytes, ciphertext: bytes, url: Optional[str], notes: Optional[str]) -> None:
    q = """
    UPDATE vault_items
    SET service=%s, login=%s, nonce=%s, ciphertext=%s, url=%s, notes=%s
    WHERE id=%s
    """
    cur = conn.cursor()
    cur.execute(q, (service, login, nonce, ciphertext, url, notes, item_id))
    cur.close()


def delete_item(conn, item_id: int) -> None:
    cur = conn.cursor()
    cur.execute("DELETE FROM vault_items WHERE id = %s", (item_id,))
    cur.close()
