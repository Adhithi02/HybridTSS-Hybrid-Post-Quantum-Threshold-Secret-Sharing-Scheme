"""
HybridTSS — Main Entry Point.

THE ONLY FILE THE USER RUNS: python main.py

Spawns all 5 share node processes as background subprocesses,
runs the dealer, and presents an interactive menu for all demo cases.
"""

import sys
import io

# ── Force UTF-8 output on Windows ────────────────────────
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")
sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8")

import os
import time
import subprocess
import signal
import threading
import socket

from config import NODES, K, N, NODE_BOOT_WAIT, BASE_DIR
from ui import (print_banner, print_section, print_subsection,
                print_node_status, print_step, print_success, print_fail,
                print_warn, print_pq_status, print_certificate,
                print_threshold_result, print_benchmark_row,
                print_benchmark_header, print_security_layers,
                print_network_topology,
                print_share_collected, print_tcp_connect,
                print_tcp_handshake, print_tcp_transmit,
                print_tcp_disconnect,
                animated_wait,
                C_TITLE, C_INFO, C_DIM, C_RESET, C_SUCCESS,
                C_WARN, C_CRYPTO, C_TCP, INDENT)
from pq_channel import PQ_AVAILABLE
from dealer import run_dealer
from client import run_client
from benchmark import run_benchmark


# ── MENU ─────────────────────────────────────────────────

MENU = f"""
{INDENT}{C_TITLE}┌──────────────────────────────────────────────────┐{C_RESET}
{INDENT}{C_TITLE}│              HYBRIDTSS  MAIN  MENU               │{C_RESET}
{INDENT}{C_TITLE}├──────────────────────────────────────────────────┤{C_RESET}
{INDENT}{C_TITLE}│{C_RESET}  {C_SUCCESS}1{C_RESET}  │  Run Full Demo  {C_DIM}(all 3 cases){C_RESET}              {C_TITLE}│{C_RESET}
{INDENT}{C_TITLE}│{C_RESET}  {C_SUCCESS}2{C_RESET}  │  Setup Only     {C_DIM}(start nodes + dealer){C_RESET}     {C_TITLE}│{C_RESET}
{INDENT}{C_TITLE}│{C_RESET}  {C_SUCCESS}3{C_RESET}  │  Reconstruct    {C_DIM}(PQ mode){C_RESET}                  {C_TITLE}│{C_RESET}
{INDENT}{C_TITLE}│{C_RESET}  {C_SUCCESS}4{C_RESET}  │  Node Failures  {C_DIM}(fault tolerance){C_RESET}           {C_TITLE}│{C_RESET}
{INDENT}{C_TITLE}│{C_RESET}  {C_SUCCESS}5{C_RESET}  │  Benchmark      {C_DIM}(latency + size plots){C_RESET}     {C_TITLE}│{C_RESET}
{INDENT}{C_TITLE}│{C_RESET}  {C_SUCCESS}6{C_RESET}  │  Self-Tests     {C_DIM}(Shamir + KEM verify){C_RESET}      {C_TITLE}│{C_RESET}
{INDENT}{C_TITLE}│{C_RESET}  {C_WARN}0{C_RESET}  │  Exit           {C_DIM}(shuts down all nodes){C_RESET}     {C_TITLE}│{C_RESET}
{INDENT}{C_TITLE}└──────────────────────────────────────────────────┘{C_RESET}
"""


# ── NODE PROCESS MANAGER ─────────────────────────────────

class NodeManager:
    """
    Manages all 5 share node subprocesses.
    Spawns, monitors, and terminates them.
    """

    def __init__(self):
        """Initialise empty process registry."""
        self.processes = {}  # node_id -> Popen object

    def start_all(self):
        """
        Spawn all N share_node.py processes as background subprocesses.

        Uses sys.executable for Windows compatibility.
        Waits NODE_BOOT_WAIT seconds for nodes to bind their ports.
        """
        print_section("Starting Share Nodes")

        print_subsection("Spawning TCP Server Processes")
        for node in NODES:
            nid = node["id"]
            print_node_status(nid, node["role"], node["port"], "STARTING")

            creation_flags = 0
            if sys.platform == "win32":
                creation_flags = subprocess.CREATE_NEW_PROCESS_GROUP

            env = os.environ.copy()
            env["PYTHONIOENCODING"] = "utf-8"
            proc = subprocess.Popen(
                [sys.executable,
                 os.path.join(BASE_DIR, "share_node.py"),
                 "--node-id", str(nid)],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                creationflags=creation_flags,
                cwd=BASE_DIR,
                env=env
            )
            self.processes[nid] = proc

            # Start thread to drain stdout so buffer doesn't block
            t = threading.Thread(
                target=self._drain_output,
                args=(proc, nid),
                daemon=True
            )
            t.start()

        print()
        animated_wait("Waiting for TCP servers to bind ports", NODE_BOOT_WAIT)
        print()

        print_subsection("Node Status (TCP Health Check)")
        self._print_status_all()
        print()

    def _drain_output(self, proc, node_id):
        """
        Read and discard node stdout to prevent pipe blocking.

        Parameters:
            proc:    Popen object for the node.
            node_id: Node identifier for logging.
        """
        try:
            for line in proc.stdout:
                pass  # silently consume output
        except Exception:
            pass

    def stop_all(self):
        """Terminate all node processes cleanly."""
        for nid, proc in self.processes.items():
            try:
                if sys.platform == "win32":
                    proc.send_signal(signal.CTRL_BREAK_EVENT)
                else:
                    proc.terminate()
                proc.wait(timeout=2)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        self.processes.clear()

    def kill_node(self, node_id: int):
        """
        Kill a specific node (for fault-tolerance demo).

        Parameters:
            node_id: Node to terminate.
        """
        proc = self.processes.get(node_id)
        if proc:
            try:
                proc.kill()
                proc.wait(timeout=2)
            except Exception:
                pass
            del self.processes[node_id]
            node = next((n for n in NODES if n["id"] == node_id), None)
            role = node["role"] if node else "Unknown"
            print_warn(f"Node {node_id} ({role}) — TCP server terminated (fault simulation)")

    def restart_node(self, node_id: int):
        """
        Restart a previously killed node.

        Parameters:
            node_id: Node to restart.
        """
        node = next(n for n in NODES if n["id"] == node_id)

        creation_flags = 0
        if sys.platform == "win32":
            creation_flags = subprocess.CREATE_NEW_PROCESS_GROUP

        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "utf-8"
        proc = subprocess.Popen(
            [sys.executable,
             os.path.join(BASE_DIR, "share_node.py"),
             "--node-id", str(node_id)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            creationflags=creation_flags,
            cwd=BASE_DIR,
            env=env
        )
        self.processes[node_id] = proc
        t = threading.Thread(
            target=self._drain_output, args=(proc, node_id), daemon=True
        )
        t.start()
        time.sleep(1.5)
        print_success(f"Node {node_id} ({node['role']}) — TCP server restarted on port {node['port']}")

    def _print_status_all(self):
        """Check all nodes by attempting TCP connect."""
        for node in NODES:
            nid  = node["id"]
            live = nid in self.processes and \
                   self.processes[nid].poll() is None
            if live:
                try:
                    s = socket.create_connection(
                        (node["host"], node["port"]), timeout=1.0)
                    s.close()
                    print_node_status(nid, node["role"],
                                      node["port"], "ONLINE")
                except Exception:
                    print_node_status(nid, node["role"],
                                      node["port"], "STARTING")
            else:
                print_node_status(nid, node["role"],
                                  node["port"], "OFFLINE")

    def get_online_nodes(self) -> list:
        """
        Return list of node configs for nodes currently reachable.

        Returns:
            list: Node config dicts for reachable nodes.
        """
        online = []
        for node in NODES:
            try:
                s = socket.create_connection(
                    (node["host"], node["port"]), timeout=0.5)
                s.close()
                online.append(node)
            except Exception:
                pass
        return online


# ── UI CALLBACKS ─────────────────────────────────────────

def make_callbacks():
    """
    Create a dict of UI callback functions for dealer/client.

    Returns:
        dict: Callback functions keyed by name.
    """
    return {
        "step":            print_step,
        "success":         print_success,
        "fail":            print_fail,
        "share_collected": lambda nid, role: print_share_collected(nid, role),
        "node_offline":    lambda nid, role: print_warn(
                               f"Node {nid} ({role}) OFFLINE — skipping"),
        "tcp_connect":     lambda nid, role, host, port: print_tcp_connect(nid, role, host, port),
        "tcp_handshake":   lambda nid, proto: print_tcp_handshake(nid, proto),
        "tcp_transmit":    lambda nid, direction, desc, size=0: print_tcp_transmit(nid, direction, desc, size),
        "tcp_disconnect":  lambda nid: print_tcp_disconnect(nid),
    }


# ── DEMO SEQUENCES ────────────────────────────────────────

def demo_case_1(nm: NodeManager):
    """
    Case 1: Full quorum, PQ mode.

    All 5 nodes online — reconstruction should succeed.
    """
    print_section("CASE 1 — Full Quorum | PQ Mode")
    print_step(f"Attempting reconstruction with all {N} nodes available")
    print()
    result = run_client(mode="pq", ui_callbacks=make_callbacks())
    if result:
        print_certificate(result)
        print_threshold_result(K, K, True)
    else:
        print_threshold_result(0, K, False)


def demo_case_2(nm: NodeManager):
    """
    Case 2: Fault tolerance — kill 2 nodes, K=3 remain.

    Demonstrates graceful degradation.
    """
    print_section("CASE 2 — Fault Tolerance (2 nodes killed)")
    print_warn("Simulating failure of Node 4 (Student) and Node 5 (Advisor)")
    nm.kill_node(4)
    nm.kill_node(5)
    time.sleep(0.5)
    print()
    print_step("3 nodes remain online — attempting reconstruction")
    print()
    result = run_client(mode="pq", ui_callbacks=make_callbacks())
    if result:
        print_certificate(result)
        print_threshold_result(3, K, True)
        print_success("System degraded gracefully — threshold still met")
    else:
        print_threshold_result(0, K, False)


def demo_case_3(nm: NodeManager):
    """
    Case 3: Below threshold — kill 3rd node, only 2 remain.

    Reconstruction MUST fail — proves information-theoretic security.
    """
    print_section("CASE 3 — Below Threshold (3 nodes killed)")
    print_warn("Simulating failure of Node 3 (Registrar) as well")
    nm.kill_node(3)
    time.sleep(0.5)
    print()
    print_step("Only 2 nodes remain — this MUST fail")
    print()
    result = run_client(mode="pq", ui_callbacks=make_callbacks())
    if result is None:
        print_threshold_result(2, K, False)
        print_success("Correct: secret is information-theoretically irrecoverable")
    else:
        print_fail("ERROR: Should have failed but succeeded — check K config")


def demo_restart_nodes(nm: NodeManager):
    """Restart all killed nodes and redistribute shares."""
    print_section("Restarting Killed Nodes")
    for nid in [3, 4, 5]:
        if nid not in nm.processes or nm.processes[nid].poll() is not None:
            nm.restart_node(nid)
    # Re-run dealer to redistribute shares to restarted nodes
    print()
    print_step("Re-distributing shares to restarted nodes")
    run_dealer(make_callbacks())


# ── SELF-TESTS ────────────────────────────────────────────

def run_self_tests():
    """Run self-tests for shamir.py and pq_channel.py."""
    print_section("Self-Tests")
    for module in ["shamir.py", "pq_channel.py"]:
        print_subsection(f"Testing {module}")
        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "utf-8"
        r = subprocess.run(
            [sys.executable, os.path.join(BASE_DIR, module)],
            capture_output=True, text=True, cwd=BASE_DIR,
            encoding="utf-8", errors="replace", env=env
        )
        if r.stdout:
            for line in r.stdout.strip().split("\n"):
                print(f"{INDENT}  {C_INFO}{line}{C_RESET}")
        if r.returncode != 0:
            print_fail(f"{module} tests FAILED")
            if r.stderr:
                for line in r.stderr.strip().split("\n"):
                    print(f"{INDENT}  {C_WARN}{line}{C_RESET}")
        else:
            print_success(f"{module} tests PASSED")
        print()


# ── MAIN MENU LOOP ────────────────────────────────────────

def main():
    """Main entry point — prints banner, starts nodes, runs menu loop."""
    print_banner()
    print_pq_status(PQ_AVAILABLE)
    print_security_layers()
    print_network_topology()

    nm = NodeManager()

    try:
        # Always start nodes on launch
        nm.start_all()

        # Always run dealer on launch to initialise shares
        print_section("Initialising — Distributing Shares via TCP")
        dealer_success = run_dealer(make_callbacks())
        if not dealer_success:
            print_fail("Dealer failed. Check node status.")
            nm.stop_all()
            return
        print()
        print_success("System ready. All shares distributed over PQ-encrypted TCP channels.")

        while True:
            print(MENU)
            try:
                choice = input(f"{INDENT}{C_TITLE}Enter choice: {C_INFO}").strip()
            except EOFError:
                break

            if choice == "1":
                demo_case_1(nm)
                input(f"\n{INDENT}{C_DIM}Press ENTER to continue...{C_RESET}")
                demo_case_2(nm)
                input(f"\n{INDENT}{C_DIM}Press ENTER to continue...{C_RESET}")
                demo_case_3(nm)
                input(f"\n{INDENT}{C_DIM}Press ENTER to restart nodes and continue..."
                      f"{C_RESET}")
                demo_restart_nodes(nm)

            elif choice == "2":
                nm.stop_all()
                nm.start_all()
                run_dealer(make_callbacks())
                print_success("Setup complete.")

            elif choice == "3":
                print_section("Reconstruction — PQ Mode")
                result = run_client(mode="pq", ui_callbacks=make_callbacks())
                if result:
                    print_certificate(result)
                    print_threshold_result(K, K, True)

            elif choice == "4":
                print_section("Node Failure Simulation")
                print_warn("Which node to kill? (1-5, or 0 to restart all)")
                nid_str = input(f"{INDENT}{C_TITLE}Node ID: {C_INFO}").strip()
                if nid_str == "0":
                    demo_restart_nodes(nm)
                else:
                    try:
                        nid_val = int(nid_str)
                        if nid_val < 1 or nid_val > 5:
                            print_fail("Invalid node ID (1-5)")
                            continue
                        nm.kill_node(nid_val)
                        print()
                        print_step("Attempting reconstruction with remaining nodes")
                        print()
                        result = run_client(mode="pq",
                                            ui_callbacks=make_callbacks())
                        online = nm.get_online_nodes()
                        if result:
                            print_certificate(result)
                            print_threshold_result(len(online), K, True)
                        else:
                            print_threshold_result(len(online), K, False)
                    except ValueError:
                        print_fail("Invalid node ID")

            elif choice == "5":
                print_section("Benchmark")
                results = run_benchmark(make_callbacks())
                print_section("Benchmark Results")
                print_benchmark_header()
                for (mode, k_val), (mean_ms, std_ms) in sorted(results.items()):
                    print_benchmark_row(mode, k_val, mean_ms, std_ms)
                print()
                print_success("Plots saved to ./data/results/")

            elif choice == "6":
                run_self_tests()

            elif choice == "0":
                print()
                print_step("Shutting down all TCP servers...")
                nm.stop_all()
                print_success("All nodes stopped. Goodbye.")
                print()
                break

            else:
                print_warn("Invalid choice. Enter 0-6.")

    except KeyboardInterrupt:
        print()
        print_warn("Interrupted. Shutting down nodes...")
        nm.stop_all()
        print_success("Clean shutdown complete.")


if __name__ == "__main__":
    main()
