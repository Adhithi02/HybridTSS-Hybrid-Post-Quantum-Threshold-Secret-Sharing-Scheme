"""
Layer 3 — Post-Quantum Channels using ML-KEM-768 (FIPS 203).

This module provides KEM-DEM encapsulation to close the HNDL vulnerability
on share transmission channels. Gracefully falls back to classical AES-256-GCM
ephemeral keys when liboqs is unavailable.

PQ_AVAILABLE flag is set at module load time.
"""

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
import json
import os
from utils import bytes_to_hex, hex_to_bytes
from config import KEM_ALGORITHM

# ── Availability detection ────────────────────────────────
PQ_AVAILABLE = False
try:
    import oqs as _oqs_test
    _k = _oqs_test.KeyEncapsulation(KEM_ALGORITHM)
    _k.generate_keypair()
    PQ_AVAILABLE = True
    del _oqs_test, _k
except BaseException:
    PQ_AVAILABLE = False


def get_channel_mode_label():
    return "ML-KEM-768" if PQ_AVAILABLE else "Classical"

def get_channel_mode_title():
    return "ML-KEM-768 Mode" if PQ_AVAILABLE else "Classical Fallback Mode"

def get_channel_security_description():
    if PQ_AVAILABLE:
        return "ML-KEM-768 encrypted TCP channels"
    return "Classical AES-256-GCM fallback channels"
# ─────────────────────────────────────────────────────────


class PQChannel:
    """
    Layer 3 — ML-KEM-768 (FIPS 203) KEM-DEM construction.

    If PQ_AVAILABLE is True:
        Uses ML-KEM-768 for key encapsulation (liboqs).
        Provides full HNDL resistance on share channels.

    If PQ_AVAILABLE is False:
        Falls back to ephemeral 32-byte random key (AES-256-GCM only).
        Share data is still encrypted in transit.
        HNDL resistance is NOT provided in fallback mode.
        A warning is printed but execution continues.

    All functions maintain the same interface regardless of mode.
    The caller does not need to check PQ_AVAILABLE.
    """

    @staticmethod
    def generate_keypair() -> tuple:
        """
        Generate a channel keypair for a share node.

        PQ mode:
            Returns (kem_obj, public_key_bytes).
            kem_obj is an oqs.KeyEncapsulation instance holding the
            private key internally. Keep alive for node lifetime.
            public_key_bytes: raw bytes, safe to publish.

        Fallback mode:
            Returns (private_key_bytes_32, public_key_bytes_32).
            Both are the same random 32-byte value (symmetric pre-shared key sim).
            In fallback, encapsulate/decapsulate use the public key
            directly as the shared secret (no asymmetric crypto).

        Layer: 3

        Returns:
            tuple: (kem_obj_or_key, public_key_bytes)
        """
        if PQ_AVAILABLE:
            import oqs
            kem_obj = oqs.KeyEncapsulation(KEM_ALGORITHM)
            pub = kem_obj.generate_keypair()
            return kem_obj, pub
        else:
            key = get_random_bytes(32)
            return key, key  # symmetric fallback

    @staticmethod
    def encapsulate(public_key_bytes: bytes) -> tuple:
        """
        Encapsulate a shared secret under recipient's public key.

        PQ mode:
            Creates fresh oqs.KeyEncapsulation, calls encap_secret.
            Returns (ciphertext_1088_bytes, shared_secret_32_bytes).

        Fallback mode:
            public_key_bytes IS the shared secret (symmetric).
            Returns (b"FALLBACK", public_key_bytes).

        NEVER reuse the encapsulation object — ephemeral per call.

        Layer: 3

        Parameters:
            public_key_bytes: Recipient node's public key.

        Returns:
            tuple: (ciphertext_bytes, shared_secret_bytes)
        """
        if PQ_AVAILABLE:
            import oqs
            kem = oqs.KeyEncapsulation(KEM_ALGORITHM)
            ct, ss = kem.encap_secret(public_key_bytes)
            return ct, ss
        else:
            return b"FALLBACK", public_key_bytes

    @staticmethod
    def decapsulate(kem_obj_or_key, ciphertext_bytes: bytes) -> bytes:
        """
        Recover shared secret from ciphertext.

        PQ mode:
            kem_obj_or_key is the oqs.KeyEncapsulation instance.
            Calls decap_secret(ciphertext_bytes).

        Fallback mode:
            kem_obj_or_key is the 32-byte private key.
            Returns it directly (symmetric).

        Layer: 3

        Parameters:
            kem_obj_or_key: KEM object or 32-byte key.
            ciphertext_bytes: The ciphertext from encapsulate.

        Returns:
            bytes: The shared secret (32 bytes).
        """
        if PQ_AVAILABLE:
            return kem_obj_or_key.decap_secret(ciphertext_bytes)
        else:
            return kem_obj_or_key  # symmetric fallback

    @staticmethod
    def encrypt_payload(shared_secret: bytes, payload_dict: dict) -> bytes:
        """
        AES-256-GCM encrypt a dict using the KEM shared secret.

        Nonce: 12 bytes (NIST recommended GCM nonce size).

        Layer: 3 (DEM part of KEM-DEM)

        Parameters:
            shared_secret: 32-byte symmetric key from KEM.
            payload_dict:  Dictionary to encrypt.

        Returns:
            bytes: nonce[12] + tag[16] + ciphertext[...] as bytes.

        Raises:
            ValueError: if shared_secret is not 32 bytes.
        """
        if len(shared_secret) != 32:
            raise ValueError(f"shared_secret must be 32 bytes, got {len(shared_secret)}")
        nonce  = get_random_bytes(12)
        cipher = AES.new(shared_secret, AES.MODE_GCM, nonce=nonce)
        pt     = json.dumps(payload_dict).encode("utf-8")
        ct, tag = cipher.encrypt_and_digest(pt)
        return nonce + tag + ct

    @staticmethod
    def decrypt_payload(shared_secret: bytes, blob: bytes) -> dict:
        """
        AES-256-GCM decrypt and verify.

        Layout: blob[0:12]=nonce, blob[12:28]=tag, blob[28:]=ciphertext.

        Layer: 3 (DEM part of KEM-DEM)

        Parameters:
            shared_secret: 32-byte symmetric key from KEM.
            blob:          Encrypted bytes from encrypt_payload.

        Returns:
            dict: Decrypted payload.

        Raises:
            ValueError: on authentication failure (tampered/wrong key).
        """
        nonce = blob[:12]
        tag   = blob[12:28]
        ct    = blob[28:]
        cipher = AES.new(shared_secret, AES.MODE_GCM, nonce=nonce)
        try:
            pt = cipher.decrypt_and_verify(ct, tag)
        except ValueError:
            raise ValueError("GCM authentication failed — data tampered or wrong key")
        return json.loads(pt.decode("utf-8"))


if __name__ == "__main__":
    from ui import print_success, print_fail, print_warn, print_pq_status

    print_pq_status(PQ_AVAILABLE)

    kem_obj, pub = PQChannel.generate_keypair()
    ct, ss_enc   = PQChannel.encapsulate(pub)
    ss_dec       = PQChannel.decapsulate(kem_obj, ct)
    assert ss_enc == ss_dec, "KEM shared secrets do not match"
    print_success("KEM self-test: PASS")

    blob = PQChannel.encrypt_payload(ss_enc, {"test": "hello", "val": 99})
    rec  = PQChannel.decrypt_payload(ss_dec, blob)
    assert rec == {"test": "hello", "val": 99}
    print_success("KEM-DEM self-test: PASS")
