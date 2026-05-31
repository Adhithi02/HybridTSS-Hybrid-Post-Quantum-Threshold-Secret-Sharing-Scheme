"""
Client module for HybridTSS.

Collects shares from nodes via ML-KEM-768 (or classical) channels
and reconstructs the AES-256 key via Lagrange interpolation.

Called by main.py as run_client(...). NOT a standalone script.
Does NOT call sys.exit() — returns None on failure.
"""

import socket

from config import NODES, K, N, P, TIMEOUT
from utils import send_msg, recv_msg, bytes_to_hex, hex_to_bytes, \
                  int_to_hex, hex_to_int
from shamir import reconstruct_secret
from crypto_wrap import decrypt_certificate
from pq_channel import PQChannel, get_channel_mode_label


def run_client(mode: str = "pq",
               override_nodes: list = None,
               ui_callbacks: dict = None) -> dict | None:
    """
    Collect shares from nodes and reconstruct the certificate.

    Parameters:
        mode:           "pq" or "classic".
        override_nodes: if provided, only try these node configs
                        (used by benchmark and fault-tolerance demo).
        ui_callbacks:   dict with keys "step", "success", "fail",
                        "share_collected", "node_offline".
                        Each is a callable(message). Can be None
                        (benchmark mode — no UI output).

    Returns:
        dict: cert_dict on success.
        None: on failure.

    Does NOT call sys.exit() — returns None on failure so the caller
    can handle it gracefully.
    """
    # Set up callbacks (no-ops if None)
    if ui_callbacks is None:
        ui_callbacks = {}
    step    = ui_callbacks.get("step",            lambda m: None)
    success = ui_callbacks.get("success",         lambda m: None)
    fail    = ui_callbacks.get("fail",            lambda m: None)
    share_collected = ui_callbacks.get("share_collected", lambda nid, role: None)
    node_offline    = ui_callbacks.get("node_offline",    lambda nid, role: None)

    tcp_connect    = ui_callbacks.get("tcp_connect",    lambda nid, role, h, p: None)
    tcp_handshake  = ui_callbacks.get("tcp_handshake",  lambda nid, proto: None)
    tcp_transmit   = ui_callbacks.get("tcp_transmit",   lambda nid, d, desc, sz=0: None)
    tcp_disconnect = ui_callbacks.get("tcp_disconnect", lambda nid: None)

    nodes_to_try = override_nodes if override_nodes else NODES

    mode_str = get_channel_mode_label() if mode == "pq" else "Classic"
    step(f"Mode: {mode_str} | Threshold: K={K} of N={len(nodes_to_try)}")
    if ui_callbacks: print()

    shares_low  = []
    shares_high = []

    for node in nodes_to_try:
        nid  = node["id"]
        role = node["role"]

        # ── Connect ──────────────────────────────────────
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(TIMEOUT)
            sock.connect((node["host"], node["port"]))
            tcp_connect(nid, role, node["host"], node["port"])
        except (ConnectionRefusedError, TimeoutError, OSError):
            node_offline(nid, role)
            if ui_callbacks: print()
            continue

        # ── Retrieve share ───────────────────────────────
        try:
            if mode == "pq":
                # a. Request public key
                tcp_transmit(nid, "TX", "Requesting public key")
                send_msg(sock, {"action": "get_pubkey"})
                
                pubkey_resp = recv_msg(sock)
                if pubkey_resp.get("status") != "ok":
                    fail(f"Node {nid} failed pubkey request")
                    sock.close()
                    tcp_disconnect(nid)
                    if ui_callbacks: print()
                    continue
                pubkey = hex_to_bytes(pubkey_resp["pubkey"])
                tcp_transmit(nid, "RX", "Received public key", len(pubkey))
                sock.close()
                tcp_disconnect(nid)

                # b. Encapsulate shared secret
                tcp_handshake(nid, f"KEM Encapsulation ({get_channel_mode_label()})")
                ciphertext, shared_secret = PQChannel.encapsulate(pubkey)

                # c. Request encrypted share (new connection)
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(TIMEOUT)
                sock.connect((node["host"], node["port"]))
                tcp_connect(nid, role, node["host"], node["port"])

                tcp_transmit(nid, "TX", "Sending KEM ciphertext & requesting share", len(ciphertext))
                send_msg(sock, {
                    "action": "get_share",
                    "kem_ciphertext": bytes_to_hex(ciphertext)
                })

                resp = recv_msg(sock)
                if resp.get("status") != "ok":
                    fail(f"Node {nid} failed to serve share: "
                         f"{resp.get('message', 'unknown')}")
                    sock.close()
                    tcp_disconnect(nid)
                    if ui_callbacks: print()
                    continue

                # d. Decrypt with ephemeral shared secret
                enc_blob = hex_to_bytes(resp["encrypted_share"])
                tcp_transmit(nid, "RX", "Received encrypted share payload", len(enc_blob))
                sock.close()
                tcp_disconnect(nid)

                try:
                    share_dict = PQChannel.decrypt_payload(shared_secret, enc_blob)
                except ValueError:
                    fail(f"Node {nid} authentication failed — skipping")
                    if ui_callbacks: print()
                    continue

            else:
                # Classic mode (for benchmarking)
                send_msg(sock, {"action": "get_share_plain"})
                resp = recv_msg(sock)
                if resp.get("status") != "ok":
                    fail(f"Node {nid} failed to serve share")
                    sock.close()
                    continue
                share_dict = resp["share"]
                sock.close()

            # ── Decode share ─────────────────────────────
            x      = hex_to_int(share_dict["x"])
            y_low  = hex_to_int(share_dict["y_low"])
            y_high = hex_to_int(share_dict["y_high"])

            shares_low.append((x, y_low))
            shares_high.append((x, y_high))
            share_collected(nid, role)
            if ui_callbacks: print()

            # ── Check threshold ──────────────────────────
            if len(shares_low) >= K:
                break

        except Exception as e:
            fail(f"Exception at Node {nid}: {e}")
            if ui_callbacks: print()
        finally:
            try:
                sock.close()
            except Exception:
                pass

    # ── Threshold check ──────────────────────────────────
    if len(shares_low) < K:
        fail(f"Only {len(shares_low)} shares collected — need {K}. "
             f"Secret is information-theoretically irrecoverable.")
        return None

    # ── Reconstruct key ──────────────────────────────────
    try:
        key_low  = reconstruct_secret(shares_low[:K],  P)
        key_high = reconstruct_secret(shares_high[:K], P)

        key_int   = (key_high << 128) | key_low
        key_bytes = key_int.to_bytes(32, "big")
        success("AES-256 Key reconstructed successfully via Lagrange interpolation")
    except Exception as e:
        fail(f"Lagrange interpolation failed: {e}")
        return None

    # ── Decrypt certificate ──────────────────────────────
    try:
        cert_dict = decrypt_certificate(key_bytes)
        success("Certificate decrypted successfully using AES-GCM")
        return cert_dict
    except Exception as e:
        fail(f"AES-256-GCM decryption failed: {e}")
        return None
