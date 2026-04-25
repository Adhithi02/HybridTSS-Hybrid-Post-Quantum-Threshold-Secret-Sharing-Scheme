"""
Layer 1 Configuration and Constants for HybridTSS.

Centralises all constants, paths, and node configurations.
All file paths use os.path.join() for Windows compatibility.
"""

import os

# ── Threshold parameters ──────────────────────────────────
K = 3   # minimum shares to reconstruct
N = 5   # total shares

# ── Mersenne prime — all Shamir arithmetic is mod P ──────
# P = 2^127 - 1  (largest known Mersenne prime fitting 128 bits)
P = 2**127 - 1

# ── Node configurations ──────────────────────────────────
NODES = [
    {"id": 1, "role": "HOD",        "host": "127.0.0.1", "port": 9001},
    {"id": 2, "role": "ExamCell",   "host": "127.0.0.1", "port": 9002},
    {"id": 3, "role": "Registrar",  "host": "127.0.0.1", "port": 9003},
    {"id": 4, "role": "Student",    "host": "127.0.0.1", "port": 9004},
    {"id": 5, "role": "Advisor",    "host": "127.0.0.1", "port": 9005},
]

# ── Timing ────────────────────────────────────────────────
TIMEOUT         = 2.0    # seconds per TCP connection attempt
NODE_BOOT_WAIT  = 3.0    # seconds to wait after spawning nodes
BENCHMARK_RUNS  = 30     # iterations per (mode, K) combination

# ── Paths (all relative to project root via os.path.join) ─
BASE_DIR        = os.path.dirname(os.path.abspath(__file__))
SHARES_DIR      = os.path.join(BASE_DIR, "data", "shares")
KEYS_DIR        = os.path.join(BASE_DIR, "data", "keys")
RESULTS_DIR     = os.path.join(BASE_DIR, "data", "results")
CERT_PLAIN_FILE = os.path.join(BASE_DIR, "certificate_plaintext.json")
CERT_ENC_FILE   = os.path.join(BASE_DIR, "data", "certificate.enc")

# ── KEM algorithm string (FIPS 203) ──────────────────────
KEM_ALGORITHM   = "ML-KEM-768"
