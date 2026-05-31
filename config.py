"""
config.py
---------
Centralised configuration for HybridTSS.

This file preserves the original HybridTSS configuration:
- Shamir threshold parameters
- Mersenne prime field
- 5 TCP share nodes
- ML-KEM post-quantum channel
- certificate file paths
- benchmark settings

It also adds the new Academic Integrity Extension paths:
- paper database
- similarity reports
- encrypted similarity report
- report share prefix

Old variable names are preserved.
New alias names are added for compatibility with Claude-generated modules.
"""

import os


# ============================================================
# Base Directory
# ============================================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


# ============================================================
# Shamir Secret Sharing Parameters
# ============================================================

# Original names used by your old project
K = 3
N = 5

# Alias names used by Claude/new modules
K_THRESHOLD = K
N_SHARES = N

# Mersenne prime — all Shamir arithmetic is mod P
# P = 2^127 - 1
P = 2**127 - 1


# ============================================================
# TCP Share Node Configuration
# ============================================================

NODES = [
    {"id": 1, "role": "HOD",       "host": "127.0.0.1", "port": 9001},
    {"id": 2, "role": "ExamCell",  "host": "127.0.0.1", "port": 9002},
    {"id": 3, "role": "Registrar", "host": "127.0.0.1", "port": 9003},
    {"id": 4, "role": "Student",   "host": "127.0.0.1", "port": 9004},
    {"id": 5, "role": "Advisor",   "host": "127.0.0.1", "port": 9005},
]

# Alias values for new modules
NODE_HOST = "127.0.0.1"
NODE_PORTS = [node["port"] for node in NODES]


# ============================================================
# Timing Settings
# ============================================================

TIMEOUT = 2.0
NODE_BOOT_WAIT = 3.0


# ============================================================
# Data Directories
# ============================================================

DATA_DIR = os.path.join(BASE_DIR, "data")

SHARES_DIR = os.path.join(DATA_DIR, "shares")
KEYS_DIR = os.path.join(DATA_DIR, "keys")
RESULTS_DIR = os.path.join(DATA_DIR, "results")

# New academic integrity directories
PAPERS_DIR = os.path.join(DATA_DIR, "papers")
REPORTS_DIR = os.path.join(DATA_DIR, "reports")
ENCRYPTED_DIR = os.path.join(DATA_DIR, "encrypted")
ENCRYPTED_PAPERS_DIR = os.path.join(ENCRYPTED_DIR, "papers")


# ============================================================
# Certificate File Paths
# ============================================================

# Original names used by old project
CERT_PLAIN_FILE = os.path.join(BASE_DIR, "certificate_plaintext.json")
CERT_ENC_FILE = os.path.join(DATA_DIR, "certificate.enc")

# Alias names for new/Claude-generated modules
CERTIFICATE_JSON_PATH = CERT_PLAIN_FILE
CERTIFICATE_ENC_PATH = CERT_ENC_FILE


# ============================================================
# Academic Integrity File Paths
# ============================================================

SIMILARITY_REPORT_JSON = os.path.join(REPORTS_DIR, "similarity_report.json")
SIMILARITY_REPORT_TXT = os.path.join(REPORTS_DIR, "similarity_report.txt")
SECURED_REPORT_ENC = os.path.join(ENCRYPTED_DIR, "secured_similarity_report.enc")

# Report shares can be stored alongside certificate shares
REPORT_SHARE_PREFIX = "report_share"


# ============================================================
# Benchmark Settings
# ============================================================

# Original benchmark variable
BENCHMARK_RUNS = 30

# Alias variable for new modules
BENCHMARK_ITERATIONS = BENCHMARK_RUNS
BENCHMARK_RESULTS_DIR = RESULTS_DIR


# ============================================================
# ML-KEM / Post-Quantum Channel Settings
# ============================================================

# Original name used by your old pq_channel.py
KEM_ALGORITHM = "ML-KEM-768"

# Alias names for new modules
PQ_KEM_ALGORITHM = KEM_ALGORITHM
PQ_KEY_DIR = KEYS_DIR


# ============================================================
# Similarity Thresholds
# ============================================================

THRESHOLD_EXACT_DUPLICATE = 90.0

THRESHOLD_TITLE_CHANGED_OVERALL = 75.0
THRESHOLD_TITLE_CHANGED_SECTION = 80.0

THRESHOLD_CONF_REUSE_OVERALL = 70.0
THRESHOLD_CONF_REUSE_AUTHORS = 60.0

THRESHOLD_PARTIAL_PLAGIARISM_LOW = 60.0
THRESHOLD_MODERATE_LOW = 40.0


# ============================================================
# Directory Initialisation
# ============================================================

def ensure_directories():
    """
    Create all required runtime directories if they do not already exist.
    Safe to call multiple times.
    """
    required_dirs = [
        DATA_DIR,
        SHARES_DIR,
        KEYS_DIR,
        RESULTS_DIR,
        PAPERS_DIR,
        REPORTS_DIR,
        ENCRYPTED_DIR,
        ENCRYPTED_PAPERS_DIR,
    ]

    for directory in required_dirs:
        os.makedirs(directory, exist_ok=True)


# Automatically ensure directories exist when config is imported
ensure_directories()