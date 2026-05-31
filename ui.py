"""
Terminal UI Module for HybridTSS.

Provides all coloured print helpers, box-drawing panels, and animated
spinners using colorama for Windows compatibility.
"""

import sys
import os
import io

# Force UTF-8 for Windows console before colorama wraps stdout
os.environ["PYTHONIOENCODING"] = "utf-8"

import time

from config import NODES, K
from pq_channel import get_channel_mode_label

import colorama
from colorama import Fore, Back, Style
colorama.init(autoreset=True)

# Re-wrap after colorama to ensure UTF-8 encoding
if hasattr(sys.stdout, "buffer"):
    try:
        sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8",
                                      errors="replace")
    except Exception:
        pass
if hasattr(sys.stderr, "buffer"):
    try:
        sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8",
                                      errors="replace")
    except Exception:
        pass

import time

# ── Colour constants ──────────────────────────────────────
C_TITLE   = Fore.CYAN    + Style.BRIGHT
C_SUCCESS = Fore.GREEN   + Style.BRIGHT
C_FAIL    = Fore.RED     + Style.BRIGHT
C_WARN    = Fore.YELLOW  + Style.BRIGHT
C_INFO    = Fore.WHITE   + Style.NORMAL
C_DIM     = Fore.WHITE   + Style.DIM
C_NODE    = Fore.MAGENTA + Style.BRIGHT
C_CRYPTO  = Fore.BLUE    + Style.BRIGHT
C_TCP     = Fore.YELLOW  + Style.NORMAL
C_RESET   = Style.RESET_ALL

# ── Box drawing constants ─────────────────────────────────
BOX_WIDTH = 62
INDENT    = "    "   # standard 4-space indent for all output


def _box_top(title: str = "", colour: str = C_TITLE) -> str:
    """Return a top border with optional embedded title."""
    if title:
        inner = f"══ {title} "
        inner = inner.ljust(BOX_WIDTH - 2, "═")
    else:
        inner = "═" * (BOX_WIDTH - 2)
    return f"{INDENT}{colour}╔{inner}╗{C_RESET}"


def _box_bottom(colour: str = C_TITLE) -> str:
    """Return a bottom border."""
    return f"{INDENT}{colour}╚{'═' * (BOX_WIDTH - 2)}╝{C_RESET}"


def _box_line(text: str, colour: str = C_TITLE) -> str:
    """Return a box line with left/right borders and padded content."""
    # Strip ANSI for width calculation
    import re
    clean = re.sub(r'\033\[[0-9;]*m', '', text)
    padding = BOX_WIDTH - 4 - len(clean)
    if padding < 0:
        padding = 0
    return f"{INDENT}{colour}║{C_RESET}  {text}{' ' * padding}  {colour}║{C_RESET}"


def _box_empty(colour: str = C_TITLE) -> str:
    """Return an empty box line."""
    return f"{INDENT}{colour}║{' ' * (BOX_WIDTH - 2)}║{C_RESET}"


def _separator():
    """Print a thin horizontal separator."""
    print(f"{INDENT}{C_DIM}{'─' * BOX_WIDTH}{C_RESET}")


# ═══════════════════════════════════════════════════════════
#  BANNER & STATUS
# ═══════════════════════════════════════════════════════════

def print_banner():
    """Print the application title banner."""
    print()
    print(_box_top(colour=C_TITLE))
    print(_box_empty(C_TITLE))
    print(_box_line(f"{C_TITLE}HybridTSS — Hybrid Post-Quantum Threshold SSS{C_RESET}", C_TITLE))
    mode_lbl = get_channel_mode_label()
    print(_box_line(f"{C_DIM}Secure Academic Integrity System  |  {mode_lbl} + Shamir{C_RESET}", C_TITLE))
    print(_box_line(f"{C_DIM}Network Programming & Security — Sem 6{C_RESET}", C_TITLE))
    print(_box_empty(C_TITLE))
    print(_box_bottom(C_TITLE))
    print()


def print_section(title: str):
    """Print a section divider with title."""
    print()
    print(_box_top(title, C_TITLE))
    print()


def print_subsection(title: str):
    """Print a lighter sub-section header."""
    print()
    print(f"{INDENT}{C_CRYPTO}── {title} {'─' * max(1, BOX_WIDTH - 6 - len(title))}{C_RESET}")
    print()


# ═══════════════════════════════════════════════════════════
#  NODE STATUS
# ═══════════════════════════════════════════════════════════

def print_node_status(node_id: int, role: str, port: int, status: str):
    """
    Print a node status line with aligned columns.

    Parameters:
        node_id: Node identifier (1-5).
        role:    Role string (HOD, ExamCell, etc.).
        port:    TCP port number.
        status:  "ONLINE" | "OFFLINE" | "STARTING".
    """
    if status == "ONLINE":
        colour = C_SUCCESS
        icon   = "●"
    elif status == "OFFLINE":
        colour = C_FAIL
        icon   = "○"
    else:
        colour = C_WARN
        icon   = "◌"

    print(f"{INDENT}  {colour}{icon}{C_RESET}  "
          f"{C_NODE}Node {node_id}{C_RESET}  "
          f"{C_DIM}│{C_RESET}  {C_INFO}{role:<12}{C_RESET}  "
          f"{C_DIM}│{C_RESET}  {C_TCP}tcp://127.0.0.1:{port}{C_RESET}  "
          f"{C_DIM}│{C_RESET}  {colour}{status}{C_RESET}")


# ═══════════════════════════════════════════════════════════
#  TCP SOCKET EVENTS  (new!)
# ═══════════════════════════════════════════════════════════

def print_tcp_connect(node_id: int, role: str, host: str, port: int):
    """Print a TCP connection event."""
    print(f"{INDENT}  {C_TCP}↗ TCP CONNECT{C_RESET}   "
          f"{C_DIM}→{C_RESET}  Node {node_id} ({role})  "
          f"{C_TCP}{host}:{port}{C_RESET}")


def print_tcp_handshake(node_id: int, protocol: str):
    """Print a KEM handshake event."""
    print(f"{INDENT}  {C_CRYPTO}🔐 HANDSHAKE{C_RESET}    "
          f"{C_DIM}→{C_RESET}  Node {node_id}  "
          f"{C_CRYPTO}{protocol}{C_RESET}")


def print_tcp_transmit(node_id: int, direction: str, payload_desc: str, size_bytes: int = 0):
    """
    Print a data transmission event.

    Parameters:
        node_id:      Target node.
        direction:    "TX" (sending) or "RX" (receiving).
        payload_desc: Human-readable description of what was sent/received.
        size_bytes:   Optional payload size.
    """
    arrow = "▲" if direction == "TX" else "▼"
    colour = C_WARN if direction == "TX" else C_SUCCESS
    size_str = f"  {C_DIM}({size_bytes} bytes){C_RESET}" if size_bytes > 0 else ""
    print(f"{INDENT}  {colour}{arrow} {direction}{C_RESET}            "
          f"{C_DIM}→{C_RESET}  Node {node_id}  "
          f"{C_INFO}{payload_desc}{C_RESET}{size_str}")


def print_tcp_disconnect(node_id: int):
    """Print a TCP disconnection event."""
    print(f"{INDENT}  {C_DIM}↘ DISCONNECT{C_RESET}    "
          f"{C_DIM}→{C_RESET}  Node {node_id}  "
          f"{C_DIM}connection closed{C_RESET}")


# ═══════════════════════════════════════════════════════════
#  MESSAGE HELPERS
# ═══════════════════════════════════════════════════════════

def print_step(message: str):
    """Print a progress step with ► prefix."""
    print(f"{INDENT}{C_INFO}►  {message}{C_RESET}")


def print_success(message: str):
    """Print a success message with ✓ prefix."""
    print(f"{INDENT}{C_SUCCESS}✓  {message}{C_RESET}")


def print_fail(message: str):
    """Print a failure message with ✗ prefix."""
    print(f"{INDENT}{C_FAIL}✗  {message}{C_RESET}")


def print_warn(message: str):
    """Print a warning message with ⚠ prefix."""
    print(f"{INDENT}{C_WARN}⚠  {message}{C_RESET}")


def print_share_collected(node_id: int, role: str):
    """Print share collection confirmation."""
    print(f"{INDENT}{C_CRYPTO}◈  Share collected from Node {node_id} ({role}) "
          f"via {get_channel_mode_label()}{C_RESET}")


# ═══════════════════════════════════════════════════════════
#  CERTIFICATE DISPLAY
# ═══════════════════════════════════════════════════════════

def print_certificate(cert_dict: dict):
    """
    Pretty-print the decrypted certificate in a box.

    Parameters:
        cert_dict: The decoded certificate dictionary.
    """
    student  = cert_dict.get("student", {})
    academic = cert_dict.get("academic_record", {})
    subjects = academic.get("subjects", [])

    print()
    print(_box_top("CERTIFICATE DECRYPTED", C_SUCCESS))
    print(_box_empty(C_SUCCESS))
    print(_box_line(f"{C_INFO}Document  :  {cert_dict.get('document_type', 'N/A')}{C_RESET}", C_SUCCESS))
    print(_box_line(f"{C_INFO}Institute :  {cert_dict.get('institution', 'N/A')}{C_RESET}", C_SUCCESS))
    print(_box_empty(C_SUCCESS))
    print(_box_line(f"{C_INFO}Student   :  {student.get('name', 'N/A')}{C_RESET}", C_SUCCESS))
    print(_box_line(f"{C_INFO}Roll No   :  {student.get('roll_number', 'N/A')}{C_RESET}", C_SUCCESS))
    print(_box_line(f"{C_INFO}Programme :  {student.get('programme', 'N/A')}{C_RESET}", C_SUCCESS))
    print(_box_line(f"{C_INFO}CGPA      :  {academic.get('CGPA', 'N/A')}{C_RESET}", C_SUCCESS))
    print(_box_line(f"{C_INFO}Issued    :  {cert_dict.get('issued_date', 'N/A')}{C_RESET}", C_SUCCESS))

    if subjects:
        print(_box_empty(C_SUCCESS))
        print(_box_line(f"{C_INFO}Subjects:{C_RESET}", C_SUCCESS))
        for subj in subjects:
            print(_box_line(
                f"  {C_DIM}{subj.get('code', ''):<8} "
                f"{subj.get('name', ''):<34} "
                f"{subj.get('grade', '')}{C_RESET}", C_SUCCESS))

    coauthors = cert_dict.get("co_authors", [])
    if coauthors:
        print(_box_empty(C_SUCCESS))
        print(_box_line(f"{C_INFO}Co-Authors:  {', '.join(coauthors)}{C_RESET}", C_SUCCESS))

    print(_box_empty(C_SUCCESS))
    print(_box_bottom(C_SUCCESS))
    print()


# ═══════════════════════════════════════════════════════════
#  THRESHOLD RESULT
# ═══════════════════════════════════════════════════════════

def print_threshold_result(collected: int, required: int, success: bool):
    """
    Print the threshold outcome panel.

    Parameters:
        collected: Number of shares collected.
        required:  Threshold K.
        success:   Whether reconstruction succeeded.
    """
    print()
    if success:
        colour = C_SUCCESS
        title  = "RECONSTRUCTION SUCCESSFUL"
        icon   = "✓"
    else:
        colour = C_FAIL
        title  = "RECONSTRUCTION FAILED — BELOW THRESHOLD"
        icon   = "✗"

    print(_box_top(colour=colour))
    print(_box_line(f"{colour}{icon}  {title}{C_RESET}", colour))
    print(_box_line(f"{C_INFO}   Shares collected: {collected} / {required}{C_RESET}", colour))
    print(_box_bottom(colour))
    print()


# ═══════════════════════════════════════════════════════════
#  PQ STATUS & SECURITY LAYERS
# ═══════════════════════════════════════════════════════════

def print_pq_status(pq_available: bool):
    """
    Print PQ mode status banner.

    Parameters:
        pq_available: Whether liboqs ML-KEM-768 is active.
    """
    print()
    if pq_available:
        print(_box_top(colour=C_CRYPTO))
        print(_box_line(f"{C_CRYPTO}◈  ML-KEM-768 (FIPS 203) ACTIVE — Full PQ Protection{C_RESET}", C_CRYPTO))
        print(_box_line(f"{C_DIM}   HNDL-resistant share channels enabled{C_RESET}", C_CRYPTO))
        print(_box_bottom(C_CRYPTO))
    else:
        print(_box_top(colour=C_WARN))
        print(_box_line(f"{C_WARN}⚠  Classical fallback mode (liboqs unavailable){C_RESET}", C_WARN))
        print(_box_line(f"{C_DIM}   ML-KEM-768 channel protection is DISABLED{C_RESET}", C_WARN))
        print(_box_line(f"{C_DIM}   Install Visual Studio Build Tools + cmake to enable{C_RESET}", C_WARN))
        print(_box_bottom(C_WARN))
    print()


def print_security_layers():
    """Print the three security layers overview."""
    print()
    print(_box_top("Security Architecture", C_TITLE))
    print(_box_empty(C_TITLE))
    print(_box_line(f"{C_CRYPTO}Layer 1:{C_RESET}  Shamir (K,N) over Mersenne prime — QS by design", C_TITLE))
    print(_box_line(f"{C_CRYPTO}Layer 2:{C_RESET}  AES-256-GCM payload encryption", C_TITLE))
    print(_box_line(f"{C_CRYPTO}Layer 3:{C_RESET}  {get_channel_mode_label()} share channels", C_TITLE))
    print(_box_empty(C_TITLE))
    print(_box_bottom(C_TITLE))
    print()


def print_network_topology():
    """Print the TCP network topology overview."""
    print()
    print(_box_top("TCP Network Topology", C_TCP))
    print(_box_empty(C_TCP))
    print(_box_line(f"{C_INFO}Transport :  TCP/IPv4 (socket.AF_INET, SOCK_STREAM){C_RESET}", C_TCP))
    print(_box_line(f"{C_INFO}Interface :  127.0.0.1 (loopback){C_RESET}", C_TCP))
    print(_box_line(f"{C_INFO}Ports     :  9001 – 9005{C_RESET}", C_TCP))
    print(_box_line(f"{C_INFO}Protocol  :  JSON-over-TCP with 4-byte length prefix{C_RESET}", C_TCP))
    print(_box_line(f"{C_INFO}Timeout   :  2.0 seconds per connection{C_RESET}", C_TCP))
    print(_box_empty(C_TCP))
    print(_box_bottom(C_TCP))
    print()


# ═══════════════════════════════════════════════════════════
#  BENCHMARK TABLE
# ═══════════════════════════════════════════════════════════

def print_benchmark_row(mode: str, k: int, mean_ms: float, std_ms: float):
    """
    Print a formatted benchmark table row.

    Parameters:
        mode:    "classic" or "pq".
        k:       Threshold value.
        mean_ms: Mean latency in milliseconds.
        std_ms:  Standard deviation in milliseconds.
    """
    label = "Classic" if mode == "classic" else "PQ (ML-KEM)"
    print(f"{INDENT}  {C_INFO}{label:<14} │  K={k}  │  "
          f"{mean_ms:>8.2f} ms  │  ±{std_ms:>7.2f} ms{C_RESET}")


def print_benchmark_header():
    """Print the benchmark table header."""
    print()
    print(f"{INDENT}  {C_TITLE}{'Mode':<14} │  {'K':>2}   │  "
          f"{'Mean':>8}     │  {'Std Dev':>10}{C_RESET}")
    print(f"{INDENT}  {C_DIM}{'─' * 14}─┼──{'─' * 4}──┼──"
          f"{'─' * 11}──┼──{'─' * 11}{C_RESET}")


# ═══════════════════════════════════════════════════════════
#  ANIMATED WAIT & UTILITIES
# ═══════════════════════════════════════════════════════════

def clear_line():
    """Print \\r with spaces to clear current line (for progress)."""
    print("\r" + " " * 80 + "\r", end="", flush=True)


def animated_wait(message: str, seconds: float):
    """
    Print message with a simple spinner for `seconds` duration.
    Uses characters | / - \\ cycling every 0.1s.
    Windows-safe: uses print(..., end='\\r', flush=True).

    Parameters:
        message: Status message to display.
        seconds: Duration to wait.
    """
    chars = "|/-\\"
    end_time = time.time() + seconds
    idx = 0
    while time.time() < end_time:
        ch = chars[idx % len(chars)]
        print(f"\r{INDENT}{C_WARN}{ch}  {message}{C_RESET}  ", end="", flush=True)
        time.sleep(0.1)
        idx += 1
    clear_line()
    print(f"{INDENT}{C_SUCCESS}✓  {message} — done{C_RESET}")
