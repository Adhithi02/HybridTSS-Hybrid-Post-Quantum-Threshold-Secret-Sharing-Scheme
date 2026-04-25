"""
Layer 2 — AES-256-GCM wrapping for the degree certificate payload.

Encrypts and decrypts the certificate using a 256-bit key.
The key is split and distributed via Shamir (Layer 1) over
ML-KEM-768 channels (Layer 3).
"""

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
import json
import os
from config import CERT_ENC_FILE


def encrypt_certificate(cert_dict: dict, key_bytes: bytes) -> None:
    """
    Layer 2 — AES-256-GCM encrypt the degree certificate.

    Parameters:
        cert_dict:  The certificate dictionary to protect.
        key_bytes:  Exactly 32 bytes (256-bit AES key).

    Side effects:
        Creates parent directory if needed.
        Writes nonce[12] + tag[16] + ciphertext to CERT_ENC_FILE.

    Raises:
        ValueError: if key_bytes != 32 bytes.
    """
    if len(key_bytes) != 32:
        raise ValueError("AES-256 key must be 32 bytes")
    os.makedirs(os.path.dirname(CERT_ENC_FILE), exist_ok=True)
    nonce  = get_random_bytes(12)
    cipher = AES.new(key_bytes, AES.MODE_GCM, nonce=nonce)
    pt     = json.dumps(cert_dict).encode("utf-8")
    ct, tag = cipher.encrypt_and_digest(pt)
    with open(CERT_ENC_FILE, "wb") as f:
        f.write(nonce + tag + ct)


def decrypt_certificate(key_bytes: bytes) -> dict:
    """
    Layer 2 — AES-256-GCM decrypt and verify the certificate.

    Parameters:
        key_bytes: Exactly 32 bytes (256-bit AES key).

    Returns:
        dict: The original certificate dictionary.

    Raises:
        ValueError: on authentication failure (wrong key or tampered).
        FileNotFoundError: if CERT_ENC_FILE does not exist.
    """
    if not os.path.exists(CERT_ENC_FILE):
        raise FileNotFoundError(f"Encrypted certificate not found: {CERT_ENC_FILE}")
    with open(CERT_ENC_FILE, "rb") as f:
        blob = f.read()
    nonce, tag, ct = blob[:12], blob[12:28], blob[28:]
    cipher = AES.new(key_bytes, AES.MODE_GCM, nonce=nonce)
    try:
        pt = cipher.decrypt_and_verify(ct, tag)
    except ValueError:
        raise ValueError("Certificate authentication failed — wrong key or tampered file")
    return json.loads(pt.decode("utf-8"))
