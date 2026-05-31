import os
import json
import socket
import time
from pathlib import Path

from config import (
    K, N, P, SHARES_DIR, ENCRYPTED_PAPERS_DIR,
    NODES, TIMEOUT
)

from crypto_wrap import generate_aes_key, encrypt_payload, decrypt_payload
from shamir import split_secret, reconstruct_secret
from utils import send_msg, recv_msg, bytes_to_hex, hex_to_bytes
from pq_channel import PQChannel

CHUNK_SIZES = [15, 15, 2]  # total = 32 bytes

def _split_key_into_chunks(key_bytes: bytes):
    if len(key_bytes) != 32:
        raise ValueError("AES-256 key must be exactly 32 bytes")
    chunks = []
    start = 0
    for size in CHUNK_SIZES:
        chunks.append(key_bytes[start:start + size])
        start += size
    return chunks

def _chunks_to_key(chunks):
    key = b"".join(chunks)
    if len(key) != 32:
        raise ValueError(f"Reconstructed AES key length is {len(key)}, expected 32")
    return key

def _distribute_shares(chunked_shares, label: str):
    distributed = 0
    for i, node in enumerate(NODES):
        nid = node["id"]
        node_share = {
            "share_type": label,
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
            "purpose": label,
            "payload": node_share
        }

        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(TIMEOUT)
            sock.connect((node["host"], node["port"]))
            
            send_msg(sock, {"action": "get_pubkey"})
            pubkey_resp = recv_msg(sock)
            if pubkey_resp.get("status") != "ok":
                raise ValueError("get_pubkey failed")
            pubkey = hex_to_bytes(pubkey_resp["pubkey"])
            sock.close()
            
            kem_ct, shared_secret = PQChannel.encapsulate(pubkey)
            enc_blob = PQChannel.encrypt_payload(shared_secret, payload_to_encrypt)
            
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
            # Fallback to local
            try:
                fallback_path = os.path.join(SHARES_DIR, f"node_{nid}_{label}.json")
                with open(fallback_path, "w", encoding="utf-8") as f:
                    json.dump(node_share, f, indent=2)
                distributed += 1
            except Exception as fe:
                print(f"[SecurePaperService] Local fallback also failed for Node {nid}: {fe}")
        finally:
            if sock:
                try: sock.close()
                except Exception: pass
                
    print(f"[SecurePaperService] Distributed {label} shares to {distributed}/{N} nodes.")
    if distributed < K:
        raise ValueError("Failed to meet threshold during distribution")

def _retrieve_shares(label: str):
    loaded = []
    
    for node in NODES:
        nid = node["id"]
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(TIMEOUT)
            sock.connect((node["host"], node["port"]))
            
            send_msg(sock, {"action": "get_pubkey"})
            pubkey_resp = recv_msg(sock)
            if pubkey_resp.get("status") != "ok":
                raise ValueError("get_pubkey failed")
            pubkey = hex_to_bytes(pubkey_resp["pubkey"])
            sock.close()
            
            kem_ct, shared_secret = PQChannel.encapsulate(pubkey)
            
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(TIMEOUT)
            sock.connect((node["host"], node["port"]))
            
            send_msg(sock, {
                "action": "get_share",
                "purpose": label,
                "kem_ciphertext": bytes_to_hex(kem_ct)
            })
            
            resp = recv_msg(sock)
            if resp.get("status") != "ok":
                raise ValueError(f"get_share failed: {resp.get('message')}")
                
            enc_blob = hex_to_bytes(resp["encrypted_share"])
            transit = PQChannel.decrypt_payload(shared_secret, enc_blob)
            share_data = transit.get("payload")
            if share_data and share_data.get("share_type") == label:
                loaded.append(share_data)
                
            sock.close()
            
        except Exception as e:
            # Fallback to local
            try:
                fallback_path = os.path.join(SHARES_DIR, f"node_{nid}_{label}.json")
                if os.path.exists(fallback_path):
                    with open(fallback_path, "r", encoding="utf-8") as f:
                        share_data = json.load(f)
                    if share_data.get("share_type") == label:
                        loaded.append(share_data)
            except Exception as fe:
                pass
        finally:
            if sock:
                try: sock.close()
                except Exception: pass
                
        if len(loaded) >= K:
            break
                
    return loaded

def secure_paper_file(paper_path: str, label: str, encrypted_output_path: str | None = None) -> bool:
    os.makedirs(ENCRYPTED_PAPERS_DIR, exist_ok=True)
    os.makedirs(SHARES_DIR, exist_ok=True)

    if not encrypted_output_path:
        encrypted_output_path = os.path.join(ENCRYPTED_PAPERS_DIR, f"{label}.enc")

    print(f"\n[SecurePaperService] Securing {label} -> {encrypted_output_path}")

    if not os.path.isfile(paper_path):
        print(f"[SecurePaperService] ERROR: Paper not found: {paper_path}")
        return False

    try:
        with open(paper_path, "rb") as f:
            paper_bytes = f.read()

        aes_key = generate_aes_key()
        encrypted_blob = encrypt_payload(paper_bytes, aes_key)

        with open(encrypted_output_path, "wb") as f:
            f.write(encrypted_blob)

        key_chunks = _split_key_into_chunks(aes_key)
        chunked_shares = []

        for chunk_index, chunk in enumerate(key_chunks):
            chunk_int = int.from_bytes(chunk, byteorder="big")
            if chunk_int >= P:
                raise ValueError("Chunk larger than Shamir prime.")
            shares = split_secret(chunk_int, K, N, P)
            chunked_shares.append(shares)

        _distribute_shares(chunked_shares, label)
        print(f"[SecurePaperService] Paper encryption complete. Mode: ML-KEM TCP Nodes (w/ local fallback)")
        return True

    except Exception as exc:
        print(f"[SecurePaperService] ERROR: {exc}")
        return False

def decrypt_secured_paper(label: str, encrypted_path: str | None = None, recovered_output_path: str | None = None) -> str | None:
    os.makedirs(ENCRYPTED_PAPERS_DIR, exist_ok=True)

    if not encrypted_path:
        # Try to find the file manually
        possible_files = [f for f in os.listdir(ENCRYPTED_PAPERS_DIR) if f.endswith(".enc") and label in f.lower()]
        if possible_files:
            encrypted_path = os.path.join(ENCRYPTED_PAPERS_DIR, possible_files[0])
        else:
            # Fallback exact name if user entered label "paper_a" manually
            encrypted_path = os.path.join(ENCRYPTED_PAPERS_DIR, f"{label}.enc")
            
    if not os.path.isfile(encrypted_path):
        print(f"[SecurePaperService] ERROR: Encrypted paper not found: {encrypted_path}")
        return None

    if not recovered_output_path:
        base = os.path.basename(encrypted_path).replace(".enc", "")
        if not base.endswith(".pdf") and not base.endswith(".txt"):
            base += ".pdf"  # default
        recovered_output_path = os.path.join(ENCRYPTED_PAPERS_DIR, f"recovered_{base}")

    print(f"\n[SecurePaperService] Recovering {label} -> {recovered_output_path}")

    loaded_share_files = _retrieve_shares(label)

    if len(loaded_share_files) < K:
        print(f"[SecurePaperService] ERROR: Not enough shares found. Found {len(loaded_share_files)}, need {K}.")
        return None

    try:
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

        with open(recovered_output_path, "wb") as f:
            f.write(plaintext_bytes)

        print(f"[SecurePaperService] Paper decrypted successfully.")
        print(f"[SecurePaperService] Recovered paper saved at: {recovered_output_path}")
        return recovered_output_path

    except Exception as exc:
        print(f"[SecurePaperService] ERROR during paper decryption: {exc}")
        return None
