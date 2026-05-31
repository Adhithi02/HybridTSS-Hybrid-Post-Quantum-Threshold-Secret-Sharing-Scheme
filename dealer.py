"""
Dealer module for HybridTSS.

Splits the AES-256 key into Shamir shares, encrypts the certificate,
and distributes shares to nodes via ML-KEM-768 channels.

Called by main.py as run_dealer(ui_callbacks).
NOT a standalone script.
"""

import secrets as _secrets
import socket
import json
import os

from config import NODES, K, N, P, TIMEOUT, CERT_PLAIN_FILE
from utils import send_msg, recv_msg, bytes_to_hex, hex_to_bytes, \
                  int_to_hex, hex_to_int
from shamir import split_secret
from crypto_wrap import encrypt_certificate
from pq_channel import PQChannel, PQ_AVAILABLE


def run_dealer(ui_callbacks: dict) -> bool:
    """
    Split the AES-256 key, encrypt the certificate, distribute shares.

    Parameters:
        ui_callbacks: dict of functions called for UI updates.
            ui_callbacks["step"](msg)    — progress step
            ui_callbacks["success"](msg) — success message
            ui_callbacks["fail"](msg)    — failure message

    Returns:
        True on success, False on any failure.

    Steps:
        1. Load certificate_plaintext.json
        2. Generate 256-bit key, split into two 128-bit halves mod P
        3. Call split_secret for both halves
        4. Call encrypt_certificate
        5. For each node: connect, get_pubkey, encapsulate, store_share

    IMPORTANT: key_low and key_high must be < P.
    Enforce: key_low = key_low % P, key_high = key_high % P
    Both must be non-zero: regenerate if either is 0.
    """
    step    = ui_callbacks.get("step",    lambda m: None)
    success = ui_callbacks.get("success", lambda m: None)
    fail    = ui_callbacks.get("fail",    lambda m: None)
    
    tcp_connect    = ui_callbacks.get("tcp_connect",    lambda nid, role, h, p: None)
    tcp_handshake  = ui_callbacks.get("tcp_handshake",  lambda nid, proto: None)
    tcp_transmit   = ui_callbacks.get("tcp_transmit",   lambda nid, d, desc, sz=0: None)
    tcp_disconnect = ui_callbacks.get("tcp_disconnect", lambda nid: None)

    # ── 1. Load certificate ──────────────────────────────
    step("Loading certificate plaintext...")
    try:
        with open(CERT_PLAIN_FILE, "r", encoding="utf-8") as f:
            cert_dict = json.load(f)
        step(f"Certificate loaded: {cert_dict['student']['name']}")
    except Exception as e:
        fail(f"Failed to load certificate: {e}")
        return False

    # ── 2. Generate 256-bit AES key ──────────────────────
    step("Generating AES-256 key (256-bit)...")

    # Keep regenerating until both halves are non-zero mod P
    while True:
        key_int = _secrets.randbelow(2**256)
        key_low  = key_int & ((1 << 128) - 1)
        key_high = (key_int >> 128) & ((1 << 128) - 1)
        key_low  = key_low % P
        key_high = key_high % P
        if key_low != 0 and key_high != 0:
            break

    step("AES-256 key generated — splitting via Shamir polynomial")

    # ── 3. Split both halves ─────────────────────────────
    shares_low  = split_secret(key_low,  K, N, P)
    shares_high = split_secret(key_high, K, N, P)
    step(f"Key split into {N} shares (K={K} threshold)")

    # ── 4. Encrypt certificate ───────────────────────────
    key_bytes = ((key_high << 128) | key_low).to_bytes(32, "big")
    try:
        encrypt_certificate(cert_dict, key_bytes)
        step("Certificate encrypted with AES-256-GCM")
    except Exception as e:
        fail(f"Encryption failed: {e}")
        return False

    # ── 5. Distribute shares to nodes ────────────────────
    from pq_channel import get_channel_mode_label
    mode_str = get_channel_mode_label()
    step(f"Distributing shares to {N} nodes via {mode_str} channels...")
    print()

    distributed = 0
    for i, node in enumerate(NODES):
        nid = node["id"]
        sock = None
        try:
            import time
            for attempt in range(3):
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(TIMEOUT)
                    sock.connect((node["host"], node["port"]))
                    tcp_connect(nid, node["role"], node["host"], node["port"])
                    break
                except (ConnectionRefusedError, TimeoutError, OSError):
                    if sock: sock.close()
                    sock = None
                    if attempt < 2:
                        time.sleep(1.0)
            if not sock:
                raise ConnectionRefusedError("Retries exhausted")

            # a. Get public key
            tcp_transmit(nid, "TX", "Requesting public key")
            send_msg(sock, {"action": "get_pubkey"})
            
            pubkey_resp = recv_msg(sock)
            if pubkey_resp.get("status") != "ok":
                fail(f"Node {nid} returned error on get_pubkey")
                sock.close()
                tcp_disconnect(nid)
                print()
                continue
            
            pubkey = hex_to_bytes(pubkey_resp["pubkey"])
            tcp_transmit(nid, "RX", "Received public key", len(pubkey))
            sock.close()
            tcp_disconnect(nid)

            # b. Build share dictionary (hex-encoded integers)
            share_dict = {
                "node_id": int_to_hex(nid),
                "x":       int_to_hex(shares_low[i][0]),
                "y_low":   int_to_hex(shares_low[i][1]),
                "y_high":  int_to_hex(shares_high[i][1])
            }

            # c. Ephemeral encapsulation
            tcp_handshake(nid, f"KEM Encapsulation ({mode_str})")
            ciphertext, shared_secret = PQChannel.encapsulate(pubkey)

            # d. Encrypt share payload
            enc_blob = PQChannel.encrypt_payload(shared_secret, share_dict)

            # e. Store share at node (new connection)
            for attempt in range(3):
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(TIMEOUT)
                    sock.connect((node["host"], node["port"]))
                    tcp_connect(nid, node["role"], node["host"], node["port"])
                    break
                except (ConnectionRefusedError, TimeoutError, OSError):
                    if sock: sock.close()
                    sock = None
                    if attempt < 2:
                        import time
                        time.sleep(1.0)
            if not sock:
                raise ConnectionRefusedError("Retries exhausted")

            payload = {
                "action": "store_share",
                "kem_ciphertext":  bytes_to_hex(ciphertext),
                "encrypted_share": bytes_to_hex(enc_blob)
            }
            tcp_transmit(nid, "TX", "Sending encrypted share + KEM ciphertext", len(enc_blob) + len(ciphertext))
            send_msg(sock, payload)

            # f. Verify acknowledgment
            status_resp = recv_msg(sock)
            tcp_transmit(nid, "RX", "Store acknowledgment")
            sock.close()
            tcp_disconnect(nid)

            if status_resp.get("status") == "stored":
                success(f"Share securely distributed to Node {nid}")
                distributed += 1
            else:
                fail(f"Node {nid} store failed: {status_resp.get('message', 'unknown')}")

        except (ConnectionRefusedError, TimeoutError, OSError) as e:
            fail(f"Node {nid} ({node['role']}) OFFLINE — cannot distribute ({e})")
        except Exception as e:
            fail(f"Exception distributing to Node {nid}: {e}")
        finally:
            if sock:
                try:
                    sock.close()
                except Exception:
                    pass
        print()

    # ── 6. Summary ───────────────────────────────────────
    if distributed == N:
        success(f"All {N} shares distributed successfully")
        return True
    elif distributed >= K:
        step(f"{distributed}/{N} shares distributed (threshold met)")
        return True
    else:
        fail(f"Only {distributed}/{N} shares distributed — below threshold")
        return False
