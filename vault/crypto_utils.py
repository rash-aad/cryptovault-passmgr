"""Key derivation and authenticated encryption primitives.

Design choices (worth reading if you're reviewing this as a portfolio piece):
- scrypt for key derivation: memory-hard, so brute-forcing the master
  password is expensive on GPUs/ASICs, unlike a plain SHA-256 hash.
- AES-256-GCM for encryption: authenticated encryption, so any tampering
  with the ciphertext is detected on decrypt (raises InvalidTag) instead of
  silently returning corrupted plaintext.
- A fresh random nonce is generated for every encrypt call; nonces are never
  reused under the same key, which is the one hard rule of GCM.
"""

from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

SALT_LEN = 16
NONCE_LEN = 12
KEY_LEN = 32  # AES-256

# scrypt cost parameters: N=2**14 balances brute-force resistance against
# sub-second unlock latency on commodity hardware.
SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1


class DecryptionError(Exception):
    """Raised when the master password is wrong or the vault has been tampered with."""


def generate_salt() -> bytes:
    return os.urandom(SALT_LEN)


def derive_key(master_password: str, salt: bytes) -> bytes:
    kdf = Scrypt(salt=salt, length=KEY_LEN, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
    return kdf.derive(master_password.encode("utf-8"))


def encrypt(plaintext: bytes, key: bytes) -> tuple[bytes, bytes]:
    """Returns (nonce, ciphertext_with_tag)."""
    nonce = os.urandom(NONCE_LEN)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data=None)
    return nonce, ciphertext


def decrypt(nonce: bytes, ciphertext: bytes, key: bytes) -> bytes:
    aesgcm = AESGCM(key)
    try:
        return aesgcm.decrypt(nonce, ciphertext, associated_data=None)
    except InvalidTag as exc:
        raise DecryptionError("Wrong master password or corrupted/tampered vault file.") from exc
