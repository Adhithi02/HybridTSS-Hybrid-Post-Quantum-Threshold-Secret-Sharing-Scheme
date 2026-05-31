"""
crypto_wrap.py
--------------
Layer 2 AES-256-GCM encryption wrapper for HybridTSS.

This combined version preserves the ORIGINAL certificate flow and adds
NEW generic payload encryption functions for the Academic Integrity extension.

Original certificate flow:
    encrypt_certificate(cert_dict, key_bytes) -> None
        Encrypts certificate JSON and writes raw encrypted bytes to CERT_ENC_FILE.

    decrypt_certificate(key_bytes) -> dict
        Reads CERT_ENC_FILE and decrypts certificate JSON.

New academic-integrity/general flow:
    generate_aes_key() -> bytes
        Generates a random 32-byte AES-256 key.

    encrypt_payload(payload_bytes, key_bytes) -> bytes
        Encrypts arbitrary bytes and returns encrypted blob.

    decrypt_payload(encrypted_blob, key_bytes) -> bytes
        Decrypts arbitrary encrypted blob.

Wire format used for files/blobs:
    nonce[12 bytes] || tag[16 bytes] || ciphertext[remaining bytes]

This format is compatible with the original certificate implementation.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

from config import CERT_ENC_FILE


NONCE_SIZE = 12
TAG_SIZE = 16
AES_256_KEY_SIZE = 32


# ============================================================
# Internal helpers
# ============================================================


def _validate_aes_key(key_bytes: bytes) -> None:
    """
    Validate AES-256 key length.

    Parameters
    ----------
    key_bytes : bytes
        Key to validate.

    Raises
    ------
    TypeError
        If key is not bytes-like.
    ValueError
        If key length is not exactly 32 bytes.
    """
    if not isinstance(key_bytes, (bytes, bytearray)):
        raise TypeError("AES key must be bytes")

    if len(key_bytes) != AES_256_KEY_SIZE:
        raise ValueError("AES-256 key must be exactly 32 bytes")


# ============================================================
# Key generation
# ============================================================


def generate_aes_key() -> bytes:
    """
    Generate a cryptographically secure random AES-256 key.

    Returns
    -------
    bytes
        32 random bytes suitable for AES-256-GCM.
    """
    return get_random_bytes(AES_256_KEY_SIZE)


# ============================================================
# Generic payload encryption - NEW extension support
# ============================================================


def encrypt_payload(payload_bytes: bytes, key_bytes: bytes) -> bytes:
    """
    Encrypt arbitrary bytes using AES-256-GCM.

    This function is used by the Academic Integrity extension to encrypt
    similarity reports, papers, or any other binary/text payload.

    Parameters
    ----------
    payload_bytes : bytes
        Plaintext bytes to encrypt.
    key_bytes : bytes
        Exactly 32-byte AES key.

    Returns
    -------
    bytes
        Encrypted blob in format:
        nonce[12] || tag[16] || ciphertext
    """
    _validate_aes_key(key_bytes)

    if not isinstance(payload_bytes, (bytes, bytearray)):
        raise TypeError("payload_bytes must be bytes")

    nonce = get_random_bytes(NONCE_SIZE)
    cipher = AES.new(bytes(key_bytes), AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(bytes(payload_bytes))

    return nonce + tag + ciphertext


def decrypt_payload(encrypted_blob: bytes, key_bytes: bytes) -> bytes:
    """
    Decrypt bytes produced by encrypt_payload().

    Parameters
    ----------
    encrypted_blob : bytes
        Blob in format nonce[12] || tag[16] || ciphertext.
    key_bytes : bytes
        Exactly 32-byte AES key.

    Returns
    -------
    bytes
        Original plaintext bytes.

    Raises
    ------
    ValueError
        If the key is wrong, file is tampered, or blob is invalid.
    """
    _validate_aes_key(key_bytes)

    if not isinstance(encrypted_blob, (bytes, bytearray)):
        raise TypeError("encrypted_blob must be bytes")

    encrypted_blob = bytes(encrypted_blob)

    min_len = NONCE_SIZE + TAG_SIZE
    if len(encrypted_blob) < min_len:
        raise ValueError(
            f"Encrypted blob is too short: {len(encrypted_blob)} bytes. "
            f"Expected at least {min_len} bytes."
        )

    nonce = encrypted_blob[:NONCE_SIZE]
    tag = encrypted_blob[NONCE_SIZE:NONCE_SIZE + TAG_SIZE]
    ciphertext = encrypted_blob[NONCE_SIZE + TAG_SIZE:]

    cipher = AES.new(bytes(key_bytes), AES.MODE_GCM, nonce=nonce)

    try:
        return cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError as exc:
        raise ValueError("AES-GCM authentication failed — wrong key or tampered data") from exc


# ============================================================
# Certificate flow - ORIGINAL interface preserved
# ============================================================


def encrypt_certificate(cert_dict: Dict[str, Any], key_bytes: bytes) -> None:
    """
    ORIGINAL certificate encryption function.

    Encrypts a certificate dictionary using AES-256-GCM and writes it to
    CERT_ENC_FILE as raw bytes.

    Parameters
    ----------
    cert_dict : dict
        Certificate dictionary to protect.
    key_bytes : bytes
        Exactly 32-byte AES key.

    Side Effects
    ------------
    Writes encrypted file to config.CERT_ENC_FILE.
    """
    if not isinstance(cert_dict, dict):
        raise TypeError("cert_dict must be a dictionary")

    plaintext = json.dumps(cert_dict, ensure_ascii=False).encode("utf-8")
    encrypted_blob = encrypt_payload(plaintext, key_bytes)

    os.makedirs(os.path.dirname(CERT_ENC_FILE), exist_ok=True)
    with open(CERT_ENC_FILE, "wb") as file:
        file.write(encrypted_blob)


def decrypt_certificate(key_bytes: bytes) -> Dict[str, Any]:
    """
    ORIGINAL certificate decryption function.

    Reads config.CERT_ENC_FILE, decrypts it using AES-256-GCM, verifies
    authentication tag, and returns the original certificate dictionary.

    Parameters
    ----------
    key_bytes : bytes
        Exactly 32-byte AES key.

    Returns
    -------
    dict
        Decrypted certificate dictionary.
    """
    if not os.path.exists(CERT_ENC_FILE):
        raise FileNotFoundError(f"Encrypted certificate not found: {CERT_ENC_FILE}")

    with open(CERT_ENC_FILE, "rb") as file:
        encrypted_blob = file.read()

    plaintext = decrypt_payload(encrypted_blob, key_bytes)

    try:
        return json.loads(plaintext.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError("Decrypted certificate is not valid JSON") from exc


# ============================================================
# Optional convenience helpers for new modules
# ============================================================


def encrypt_json_to_blob(data: Dict[str, Any], key_bytes: bytes) -> bytes:
    """
    Encrypt any JSON-serialisable dictionary and return encrypted bytes.

    This does not write to disk. Useful for new modules or tests.
    """
    if not isinstance(data, dict):
        raise TypeError("data must be a dictionary")

    plaintext = json.dumps(data, ensure_ascii=False).encode("utf-8")
    return encrypt_payload(plaintext, key_bytes)


def decrypt_json_from_blob(encrypted_blob: bytes, key_bytes: bytes) -> Dict[str, Any]:
    """
    Decrypt encrypted JSON bytes and return dictionary.

    This does not read from disk. Useful for new modules or tests.
    """
    plaintext = decrypt_payload(encrypted_blob, key_bytes)
    return json.loads(plaintext.decode("utf-8"))


def save_encrypted_blob(encrypted_blob: bytes, path: str) -> None:
    """
    Save encrypted bytes to a file.
    """
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "wb") as file:
        file.write(encrypted_blob)


def load_encrypted_blob(path: str) -> bytes:
    """
    Load encrypted bytes from a file.
    """
    if not os.path.exists(path):
        raise FileNotFoundError(f"Encrypted file not found: {path}")

    with open(path, "rb") as file:
        return file.read()


# ============================================================
# Backward/alternate compatibility helpers
# ============================================================


def encrypt_certificate_to_blob(cert_dict: Dict[str, Any], key_bytes: bytes) -> bytes:
    """
    Alternate helper for modules that need encrypted certificate bytes
    instead of writing directly to CERT_ENC_FILE.
    """
    return encrypt_json_to_blob(cert_dict, key_bytes)


def decrypt_certificate_from_blob(encrypted_blob: bytes, key_bytes: bytes) -> Dict[str, Any]:
    """
    Alternate helper for modules that need to decrypt certificate bytes
    instead of reading directly from CERT_ENC_FILE.
    """
    return decrypt_json_from_blob(encrypted_blob, key_bytes)


if __name__ == "__main__":
    # Small self-test: does not affect certificate.enc
    test_key = generate_aes_key()
    test_payload = b"HybridTSS AES-GCM self-test payload"
    test_blob = encrypt_payload(test_payload, test_key)
    recovered = decrypt_payload(test_blob, test_key)

    assert recovered == test_payload
    print("crypto_wrap.py self-test PASSED")
