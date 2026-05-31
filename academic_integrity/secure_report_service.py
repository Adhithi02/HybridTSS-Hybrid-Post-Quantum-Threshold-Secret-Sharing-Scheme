"""
secure_report_service.py
------------------------
Secures and reconstructs academic similarity reports using:

1. AES-256-GCM encryption
2. Shamir Secret Sharing over P = 2^127 - 1
3. Local report share files in data/shares/

Important fix:
AES-256 key is 32 bytes = 256 bits.
But Shamir prime P is 127 bits, so the full AES key cannot be split as one integer.
Therefore, we split the AES key into safe chunks:
15 bytes + 15 bytes + 2 bytes
Each chunk is smaller than P and can safely be shared using Shamir.
"""

import os
import json
from pathlib import Path

from config import (
    K,
    N,
    P,
    SHARES_DIR,
    SECURED_REPORT_ENC,
    SIMILARITY_REPORT_TXT,
    REPORT_SHARE_PREFIX,
    NODES,
    TIMEOUT
)

from crypto_wrap import generate_aes_key, encrypt_payload, decrypt_payload
from shamir import split_secret, reconstruct_secret
import socket
import time
from utils import send_msg, recv_msg, bytes_to_hex, hex_to_bytes
from pq_channel import PQChannel


CHUNK_SIZES = [15, 15, 2]  # total = 32 bytes


def _ensure_dirs():
    os.makedirs(SHARES_DIR, exist_ok=True)
    os.makedirs(os.path.dirname(SECURED_REPORT_ENC), exist_ok=True)





def _split_key_into_chunks(key_bytes: bytes):
    if len(key_bytes) != 32:
        raise ValueError("AES-256 key must be exactly 32 bytes")

    chunks = []
    start = 0

    for size in CHUNK_SIZES:
        chunk = key_bytes[start:start + size]
        chunks.append(chunk)
        start += size

    return chunks


def _chunks_to_key(chunks):
    key = b"".join(chunks)

    if len(key) != 32:
        raise ValueError(f"Reconstructed AES key length is {len(key)}, expected 32")

    return key


def _save_chunked_report_shares(chunked_shares):
    """
    Distribute report shares to nodes via ML-KEM.
    """
    distributed = 0
    
    for i, node in enumerate(NODES):
        nid = node["id"]
        node_share = {
            "share_type": "similarity_report",
            "node_index": nid,
            "chunk_sizes": CHUNK_SIZES,
            "chunks": []
        }

        for chunk_index, shares_for_chunk in enumerate(chunked_shares):
            x, y = shares_for_chunk[i]
            node_share["chunks"].append({
                "chunk_index": chunk_index,
                "x": int(x),
                "y": int(y),
            })
            
        payload_to_encrypt = {
            "purpose": "similarity_report",
            "payload": node_share
        }

        sock = None
        try:
            # 1. Get pubkey
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(TIMEOUT)
            sock.connect((node["host"], node["port"]))
            
            send_msg(sock, {"action": "get_pubkey"})
            pubkey_resp = recv_msg(sock)
            if pubkey_resp.get("status") != "ok":
                raise ValueError("get_pubkey failed")
            pubkey = hex_to_bytes(pubkey_resp["pubkey"])
            sock.close()
            
            # 2. Encapsulate
            kem_ct, shared_secret = PQChannel.encapsulate(pubkey)
            enc_blob = PQChannel.encrypt_payload(shared_secret, payload_to_encrypt)
            
            # 3. Store share
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(TIMEOUT)
            sock.connect((node["host"], node["port"]))
            
            send_msg(sock, {
                "action": "store_share",
                "kem_ciphertext": bytes_to_hex(kem_ct),
                "encrypted_share": bytes_to_hex(enc_blob)
            })
            
            resp = recv_msg(sock)
            if resp.get("status") == "stored":
                distributed += 1
            sock.close()
        except Exception as e:
            print(f"[SecureReportService] Failed to distribute to Node {nid}: {e}")
        finally:
            if sock:
                try: sock.close()
                except Exception: pass
                
    print(f"[SecureReportService] Distributed report shares to {distributed}/{N} nodes.")
    if distributed < K:
        raise ValueError("Failed to meet threshold during distribution")


def _load_report_shares():
    """
    Retrieve report shares from nodes via ML-KEM.
    """
    loaded = []
    
    for node in NODES:
        nid = node["id"]
        sock = None
        try:
            # 1. Get pubkey
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(TIMEOUT)
            sock.connect((node["host"], node["port"]))
            
            send_msg(sock, {"action": "get_pubkey"})
            pubkey_resp = recv_msg(sock)
            if pubkey_resp.get("status") != "ok":
                raise ValueError("get_pubkey failed")
            pubkey = hex_to_bytes(pubkey_resp["pubkey"])
            sock.close()
            
            # 2. Encapsulate
            kem_ct, shared_secret = PQChannel.encapsulate(pubkey)
            
            # 3. Get share
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(TIMEOUT)
            sock.connect((node["host"], node["port"]))
            
            send_msg(sock, {
                "action": "get_share",
                "purpose": "similarity_report",
                "kem_ciphertext": bytes_to_hex(kem_ct)
            })
            
            resp = recv_msg(sock)
            if resp.get("status") != "ok":
                raise ValueError(f"get_share failed: {resp.get('message')}")
                
            enc_blob = hex_to_bytes(resp["encrypted_share"])
            transit = PQChannel.decrypt_payload(shared_secret, enc_blob)
            share_data = transit.get("payload")
            if share_data and share_data.get("share_type") == "similarity_report":
                loaded.append(share_data)
                
            sock.close()
            
            if len(loaded) >= K:
                break
                
        except Exception as e:
            print(f"[SecureReportService] Failed to retrieve from Node {nid}: {e}")
        finally:
            if sock:
                try: sock.close()
                except Exception: pass
                
    return loaded


def secure_report(report_path: str = None, encrypted_path: str = None) -> bool:
    """
    Encrypt similarity report and split AES key safely using Shamir.

    Returns True on success.
    """
    _ensure_dirs()

    report_path = report_path or SIMILARITY_REPORT_TXT
    encrypted_path = encrypted_path or SECURED_REPORT_ENC

    print("\n[SecureReportService] Starting report encryption pipeline...")

    if not os.path.isfile(report_path):
        print(f"[SecureReportService] ERROR: Report not found: {report_path}")
        return False

    try:
        with open(report_path, "rb") as f:
            report_bytes = f.read()

        print(f"[SecureReportService] Read report ({len(report_bytes)} bytes): {report_path}")

        aes_key = generate_aes_key()

        encrypted_blob = encrypt_payload(report_bytes, aes_key)

        os.makedirs(os.path.dirname(encrypted_path), exist_ok=True)
        with open(encrypted_path, "wb") as f:
            f.write(encrypted_blob)

        print("[SecureReportService] AES-256-GCM encryption complete.")
        print(f"[SecureReportService] Encrypted report saved -> {encrypted_path}")

        key_chunks = _split_key_into_chunks(aes_key)

        chunked_shares = []

        for chunk_index, chunk in enumerate(key_chunks):
            chunk_int = int.from_bytes(chunk, byteorder="big")

            if chunk_int >= P:
                raise ValueError(
                    f"Chunk {chunk_index} is still larger than Shamir prime. "
                    "Reduce chunk size."
                )

            shares = split_secret(chunk_int, K, N, P)
            chunked_shares.append(shares)

        _save_chunked_report_shares(chunked_shares)

        print(f"[SecureReportService] AES key split into {len(CHUNK_SIZES)} chunks.")
        print(f"[SecureReportService] Each chunk split into {N} shares with K={K} threshold.")
        print("[SecureReportService] Report security pipeline complete.")
        return True

    except Exception as exc:
        print(f"[SecureReportService] ERROR during report security pipeline: {exc}")
        return False


def decrypt_secured_report(encrypted_path: str = None) -> str | None:
    """
    Reconstruct AES key chunks from K report shares and decrypt report.
    """
    _ensure_dirs()

    encrypted_path = encrypted_path or SECURED_REPORT_ENC

    print("\n[SecureReportService] Starting report decryption pipeline...")

    if not os.path.isfile(encrypted_path):
        print(f"[SecureReportService] ERROR: Encrypted report not found: {encrypted_path}")
        return None

    loaded_share_files = _load_report_shares()

    if len(loaded_share_files) < K:
        print(
            f"[SecureReportService] ERROR: Not enough shares found. "
            f"Found {len(loaded_share_files)}, need {K}."
        )
        return None

    try:
        print(f"[SecureReportService] Loaded {len(loaded_share_files)} report share files.")

        reconstructed_chunks = []

        for chunk_index, chunk_size in enumerate(CHUNK_SIZES):
            shares_for_chunk = []

            for share_file in loaded_share_files:
                chunk_data = share_file["chunks"][chunk_index]
                shares_for_chunk.append((int(chunk_data["x"]), int(chunk_data["y"])))

            chunk_int = reconstruct_secret(shares_for_chunk, P)
            chunk_bytes = int(chunk_int).to_bytes(chunk_size, byteorder="big")
            reconstructed_chunks.append(chunk_bytes)

        aes_key = _chunks_to_key(reconstructed_chunks)

        with open(encrypted_path, "rb") as f:
            encrypted_blob = f.read()

        plaintext_bytes = decrypt_payload(encrypted_blob, aes_key)
        plaintext = plaintext_bytes.decode("utf-8", errors="replace")

        print("[SecureReportService] Report decrypted successfully.")
        return plaintext

    except Exception as exc:
        print(f"[SecureReportService] ERROR during report decryption pipeline: {exc}")
        return None
