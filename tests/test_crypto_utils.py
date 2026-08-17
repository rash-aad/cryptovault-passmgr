import pytest

from vault.crypto_utils import DecryptionError, decrypt, derive_key, encrypt, generate_salt


def test_derive_key_deterministic_for_same_salt():
    salt = generate_salt()
    k1 = derive_key("hunter2", salt)
    k2 = derive_key("hunter2", salt)
    assert k1 == k2
    assert len(k1) == 32


def test_derive_key_differs_for_different_password():
    salt = generate_salt()
    assert derive_key("hunter2", salt) != derive_key("hunter3", salt)


def test_encrypt_decrypt_round_trip():
    key = derive_key("correct horse battery staple", generate_salt())
    plaintext = b'{"github.com": {"username": "rash-aad", "password": "s3cr3t"}}'
    nonce, ciphertext = encrypt(plaintext, key)
    assert decrypt(nonce, ciphertext, key) == plaintext


def test_wrong_key_raises_decryption_error():
    salt = generate_salt()
    key = derive_key("correct-password", salt)
    wrong_key = derive_key("wrong-password", salt)
    nonce, ciphertext = encrypt(b"top secret", key)
    with pytest.raises(DecryptionError):
        decrypt(nonce, ciphertext, wrong_key)


def test_tampered_ciphertext_raises_decryption_error():
    key = derive_key("pw", generate_salt())
    nonce, ciphertext = encrypt(b"top secret", key)
    tampered = bytes([ciphertext[0] ^ 0xFF]) + ciphertext[1:]
    with pytest.raises(DecryptionError):
        decrypt(nonce, tampered, key)


def test_nonce_is_unique_per_call():
    key = derive_key("pw", generate_salt())
    nonce1, _ = encrypt(b"a", key)
    nonce2, _ = encrypt(b"a", key)
    assert nonce1 != nonce2
