"""
Share Node server for HybridTSS.

Listens for TCP connections to store and serve Shamir shares
over ML-KEM-768 (or classical fallback) channels.

Invocation (by main.py only): python share_node.py --node-id 1

This file runs as a subprocess. Its stdout is captured by main.py.
All print statements use plain text with [Node X] prefix.
Does NOT import ui.py — it runs in a subprocess context.
"""

import socket
import threading
import json
import os
import sys
import argparse

from config import NODES, SHARES_DIR, KEYS_DIR, KEM_ALGORITHM, TIMEOUT, BASE_DIR
from utils import send_msg, recv_msg, bytes_to_hex, hex_to_bytes, \
                  int_to_hex, hex_to_int
from pq_channel import PQChannel, PQ_AVAILABLE

sys.path.insert(0, BASE_DIR)

def safe_print(*args, **kwargs):
    try:
        print(*args, **kwargs)
    except OSError:
        pass

class ShareNode:
    """
    TCP server that holds one Shamir share and serves it
    via ML-KEM-768 encrypted channels.

    One instance per node process.
    """

    def __init__(self, node_id: int):
        """
        Initialise node: load config, create dirs, generate keypair.

        Sets:
            self.node_id, self.role, self.host, self.port
            self.kem_obj (or private key bytes in fallback)
            self.public_key (bytes)
            self.kem_lock  (threading.Lock)
            self.share_lock (threading.Lock)

        Parameters:
            node_id: Integer 1-5 identifying this node.
        """
        cfg = next(n for n in NODES if n["id"] == node_id)
        self.node_id = node_id
        self.role    = cfg["role"]
        self.host    = cfg["host"]
        self.port    = cfg["port"]

        os.makedirs(SHARES_DIR, exist_ok=True)
        os.makedirs(KEYS_DIR,   exist_ok=True)

        self.kem_lock   = threading.Lock()
        self.share_lock = threading.Lock()
        self.in_memory_share = None

        self.kem_obj, self.public_key = PQChannel.generate_keypair()

        # Save public key for inspection
        pubkey_path = os.path.join(KEYS_DIR, f"node_{node_id}_pubkey.bin")
        with open(pubkey_path, "wb") as f:
            f.write(self.public_key)

        mode_str = "ML-KEM-768" if PQ_AVAILABLE else "CLASSICAL-FALLBACK"
        safe_print(f"[Node {node_id}] READY | {self.role} | port {self.port} | {mode_str}",
              flush=True)

    def start(self):
        """
        Bind TCP socket and enter accept loop.

        SO_REUSEADDR=True. Backlog=10.
        One daemon thread per connection.
        """
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.host, self.port))
        srv.listen(10)
        safe_print(f"[Node {self.node_id}] Listening on {self.host}:{self.port}",
              flush=True)
        while True:
            try:
                conn, addr = srv.accept()
                t = threading.Thread(
                    target=self._handle_client,
                    args=(conn, addr),
                    daemon=True
                )
                t.start()
            except Exception as e:
                safe_print(f"[Node {self.node_id}] Accept error: {e}", flush=True)

    def _handle_client(self, conn, addr):
        """
        One-request-per-connection handler.

        Parameters:
            conn: Connected socket.
            addr: Client address tuple.
        """
        try:
            conn.settimeout(TIMEOUT)
            msg = recv_msg(conn)
            action = msg.get("action", "")
            if   action == "get_pubkey":       self._get_pubkey(conn)
            elif action == "store_share":      self._store_share(conn, msg)
            elif action == "get_share":        self._get_share(conn, msg)
            elif action == "get_share_plain":  self._get_share_plain(conn)
            else:
                send_msg(conn, {"status": "error", "message": "unknown action"})
        except Exception as e:
            import traceback
            tb = traceback.format_exc()
            try:
                send_msg(conn, {"status": "error", "message": f"{str(e)}\n{tb}"})
            except Exception:
                pass
        finally:
            conn.close()

    def _get_pubkey(self, conn):
        """
        Return ML-KEM-768 public key as hex string.

        Response: {"status": "ok", "pubkey": <hex>, "pq": <bool>}
        """
        send_msg(conn, {
            "status": "ok",
            "pubkey": bytes_to_hex(self.public_key),
            "pq": PQ_AVAILABLE
        })

    def _store_share(self, conn, msg):
        """
        Receive and persist a Shamir share, encrypted via PQ channel.

        msg keys: kem_ciphertext (hex), encrypted_share (hex)
        Decapsulates KEM, decrypts AES-GCM, saves share JSON to disk.
        """
        kem_ct   = hex_to_bytes(msg["kem_ciphertext"])
        enc_blob = hex_to_bytes(msg["encrypted_share"])

        with self.kem_lock:
            ss = PQChannel.decapsulate(self.kem_obj, kem_ct)

        transit = PQChannel.decrypt_payload(ss, enc_blob)
        purpose = transit.get("purpose", "certificate")

        with self.share_lock:
            if purpose == "certificate":
                share = {
                    "node_id": hex_to_int(transit["node_id"]),
                    "x":       hex_to_int(transit["x"]),
                    "y_low":   hex_to_int(transit["y_low"]),
                    "y_high":  hex_to_int(transit["y_high"])
                }
                self.in_memory_share = share
                path = os.path.join(SHARES_DIR, f"node_{self.node_id}.json")
            else:
                share = transit.get("payload", transit)
                path = os.path.join(SHARES_DIR, f"node_{self.node_id}_{purpose}.json")

            try:
                with open(path, "w", encoding="utf-8") as f:
                    json.dump(share, f)
            except OSError as e:
                safe_print(f"[Node {self.node_id}] Warning: Could not write share to disk ({e}).", flush=True)

        safe_print(f"[Node {self.node_id}] Share ({purpose}) stored ✓", flush=True)
        send_msg(conn, {"status": "stored"})

    def _get_share(self, conn, msg):
        """
        Serve share encrypted via PQ channel.

        msg keys: kem_ciphertext (hex), purpose (optional string)
        """
        purpose = msg.get("purpose", "certificate")
        with self.share_lock:
            if purpose == "certificate":
                share = self.in_memory_share
                path = os.path.join(SHARES_DIR, f"node_{self.node_id}.json")
            else:
                share = None
                path = os.path.join(SHARES_DIR, f"node_{self.node_id}_{purpose}.json")

            if share is None:
                if not os.path.exists(path):
                    send_msg(conn, {"status": "error", "message": "share not initialised"})
                    return
                try:
                    with open(path, "r", encoding="utf-8") as f:
                        share = json.load(f)
                except OSError as e:
                    send_msg(conn, {"status": "error", "message": f"could not read share from disk: {e}"})
                    return

        kem_ct = hex_to_bytes(msg["kem_ciphertext"])
        with self.kem_lock:
            ss = PQChannel.decapsulate(self.kem_obj, kem_ct)

        if purpose == "certificate":
            transit = {
                "node_id": int_to_hex(share["node_id"]),
                "x":       int_to_hex(share["x"]),
                "y_low":   int_to_hex(share["y_low"]),
                "y_high":  int_to_hex(share["y_high"])
            }
        else:
            transit = {"payload": share}

        enc_blob = PQChannel.encrypt_payload(ss, transit)

        safe_print(f"[Node {self.node_id}] Share ({purpose}) served ✓", flush=True)
        send_msg(conn, {"status": "ok", "encrypted_share": bytes_to_hex(enc_blob)})

    def _get_share_plain(self, conn):
        """
        Serve share as raw JSON — no PQ wrapping.
        Used by benchmark.py classic mode ONLY.
        """
        with self.share_lock:
            share = self.in_memory_share
            if share is None:
                path = os.path.join(SHARES_DIR, f"node_{self.node_id}.json")
                if not os.path.exists(path):
                    send_msg(conn, {"status": "error", "message": "share not initialised"})
                    return
                try:
                    with open(path, "r", encoding="utf-8") as f:
                        share = json.load(f)
                except OSError as e:
                    send_msg(conn, {"status": "error", "message": f"could not read share from disk: {e}"})
                    return
        transit = {
            "node_id": int_to_hex(share["node_id"]),
            "x":       int_to_hex(share["x"]),
            "y_low":   int_to_hex(share["y_low"]),
            "y_high":  int_to_hex(share["y_high"])
        }
        send_msg(conn, {"status": "ok", "share": transit})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="HybridTSS Share Node")
    parser.add_argument("--node-id", type=int, required=True,
                        help="Node ID (1-5)")
    args = parser.parse_args()
    node = ShareNode(args.node_id)
    node.start()
