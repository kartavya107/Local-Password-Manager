from __future__ import annotations

from dataclasses import dataclass
import secrets
from typing import Tuple

from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


PBKDF2_ITERS = 250_000  # reasonable for local use; increase if you want slower derivation
KEY_LEN = 32            # AES-256


def derive_key(master_password: str, salt: bytes) -> bytes:
    """
    Derive an AES-256 key from a master password and salt using PBKDF2-HMAC-SHA256.
    """
    if not isinstance(master_password, str) or len(master_password) == 0:
        raise ValueError("Master password must be a non-empty string.")
    if not isinstance(salt, (bytes, bytearray)) or len(salt) < 16:
        raise ValueError("Salt must be >= 16 bytes.")

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_LEN,
        salt=salt,
        iterations=PBKDF2_ITERS,
    )
    return kdf.derive(master_password.encode("utf-8"))


def encrypt_password(key: bytes, plaintext_password: str) -> Tuple[bytes, bytes]:
    """
    Encrypt a password string using AES-GCM.
    Returns (nonce, ciphertext).
    ciphertext includes the GCM tag (handled internally by AESGCM).
    """
    if not isinstance(plaintext_password, str):
        raise ValueError("plaintext_password must be a string.")

    aesgcm = AESGCM(key)
    nonce = secrets.token_bytes(12)  # 96-bit nonce recommended for GCM
    ct = aesgcm.encrypt(nonce, plaintext_password.encode("utf-8"), associated_data=None)
    return nonce, ct


def decrypt_password(key: bytes, nonce: bytes, ciphertext: bytes) -> str:
    """
    Decrypt using AES-GCM. Raises Exception if authentication fails.
    """
    aesgcm = AESGCM(key)
    pt = aesgcm.decrypt(nonce, ciphertext, associated_data=None)
    return pt.decode("utf-8")


VERIFIER_TEXT = b"vault_check_v1"


def make_verifier(key: bytes) -> Tuple[bytes, bytes]:
    """
    Create an encrypted verifier blob to validate the master password later.
    """
    aesgcm = AESGCM(key)
    nonce = secrets.token_bytes(12)
    ct = aesgcm.encrypt(nonce, VERIFIER_TEXT, associated_data=None)
    return nonce, ct


def verify_master_password(key: bytes, verifier_nonce: bytes, verifier_ct: bytes) -> bool:
    """
    Check whether the derived key can decrypt the verifier to the expected text.
    """
    try:
        aesgcm = AESGCM(key)
        pt = aesgcm.decrypt(verifier_nonce, verifier_ct, associated_data=None)
        return pt == VERIFIER_TEXT
    except Exception:
        return False
