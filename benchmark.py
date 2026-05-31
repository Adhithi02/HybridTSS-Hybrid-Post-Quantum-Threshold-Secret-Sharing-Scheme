"""
Benchmarking module for HybridTSS.

Performs reconstruction latency and share transmission size experiments.
Outputs matplotlib graphs to data/results/ directory.

Called by main.py as run_benchmark(ui_callbacks). NOT a standalone script.
"""

import time
import statistics
import os
import json

import matplotlib
matplotlib.use("Agg")  # non-interactive backend — required on Windows
import matplotlib.pyplot as plt

from config import NODES, K, N, P, BENCHMARK_RUNS, RESULTS_DIR
from client import run_client
from pq_channel import PQ_AVAILABLE, get_channel_mode_label


def run_benchmark(ui_callbacks: dict) -> dict:
    """
    Run latency experiments and produce matplotlib plots.

    Experiment 1: Reconstruction latency vs K value
        For mode in ["classic", "pq"] (skip "pq" if not PQ_AVAILABLE):
            For k_val in [2, 3, 4, 5]:
                Run BENCHMARK_RUNS iterations of run_client with
                override_nodes = first k_val nodes only, ui_callbacks=None.
                Record time per run with time.perf_counter().
                Compute mean and stdev.

    Experiment 2: Share size comparison
        Measure bytes: classic JSON share vs PQ (KEM ct + enc payload).

    Parameters:
        ui_callbacks: dict with "step", "success", "fail" callables.

    Returns:
        dict: {(mode, k_val): (mean_ms, std_ms), ...}
    """
    step    = ui_callbacks.get("step",    lambda m: None)
    success = ui_callbacks.get("success", lambda m: None)
    fail    = ui_callbacks.get("fail",    lambda m: None)

    os.makedirs(RESULTS_DIR, exist_ok=True)

    results = {}
    k_values = list(range(K, N + 1))
    modes = ["classic"]
    if PQ_AVAILABLE:
        modes.append("pq")
    else:
        step("PQ mode unavailable — benchmarking classic only")

    # ── Experiment 1: Reconstruction Latency ─────────────
    step("EXPERIMENT 1 — Reconstruction Latency vs K value")

    for mode in modes:
        for k_val in k_values:
            step(f"Running {BENCHMARK_RUNS} iterations: mode={mode}, K={k_val}")
            timings = []

            # Use first k_val nodes
            test_nodes = NODES[:k_val]

            for run_idx in range(BENCHMARK_RUNS):
                t_start = time.perf_counter()
                result = run_client(
                    mode=mode,
                    override_nodes=test_nodes,
                    ui_callbacks=None  # silent mode for benchmark
                )
                t_end = time.perf_counter()

                if result is not None:
                    timings.append((t_end - t_start) * 1000.0)

            if not timings:
                mean_ms, std_ms = 0.0, 0.0
            else:
                mean_ms = statistics.mean(timings)
                std_ms  = statistics.stdev(timings) if len(timings) > 1 else 0.0

            results[(mode, k_val)] = (mean_ms, std_ms)
            step(f"  mode={mode} K={k_val}: mean={mean_ms:.2f}ms std={std_ms:.2f}ms")

    # ── Plot 1: Latency Comparison ───────────────────────
    step("Generating latency comparison plot...")

    # Colour palette
    colours = {
        "classic": "#4ECDC4",
        "pq":      "#FF6B6B"
    }

    fig, ax = plt.subplots(figsize=(10, 6))
    fig.patch.set_facecolor("#1a1a2e")
    ax.set_facecolor("#16213e")

    x_pos = range(len(k_values))
    width = 0.35

    for idx, mode in enumerate(modes):
        means = [results.get((mode, k), (0, 0))[0] for k in k_values]
        stds  = [results.get((mode, k), (0, 0))[1] for k in k_values]
        offset = (idx - (len(modes) - 1) / 2) * width
        label = "Classic (AES-GCM)" if mode == "classic" else f"PQ ({get_channel_mode_label()})"
        bars = ax.bar(
            [p + offset for p in x_pos],
            means, width,
            yerr=stds,
            label=label,
            color=colours.get(mode, "#888"),
            capsize=5,
            edgecolor="white",
            linewidth=0.5
        )
        ax.bar_label(bars, padding=3, fmt="%.1f",
                     color="white", fontsize=9)

    ax.set_ylabel("Mean Reconstruction Latency (ms)",
                  color="white", fontsize=12)
    ax.set_xlabel("Threshold K", color="white", fontsize=12)
    ax.set_title(f"Reconstruction Latency: Classic vs {get_channel_mode_label()} Hardened (N=5)",
                 color="white", fontsize=14, fontweight="bold")
    ax.set_xticks(list(x_pos))
    ax.set_xticklabels(k_values, color="white")
    ax.tick_params(axis="y", colors="white")
    ax.legend(loc="upper left", facecolor="#1a1a2e",
              edgecolor="white", labelcolor="white")
    ax.yaxis.grid(True, alpha=0.2, color="white")
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.spines["left"].set_color("white")
    ax.spines["bottom"].set_color("white")

    fig.tight_layout()
    plot1_path = os.path.join(RESULTS_DIR, "latency_comparison.png")
    plt.savefig(plot1_path, dpi=300, facecolor=fig.get_facecolor())
    plt.close()
    success(f"Saved: {plot1_path}")

    # ── Experiment 2: Share Size Comparison ──────────────
    step("EXPERIMENT 2 — Share Transmission Size")

    sample_share_dict = {
        "node_id": "1",
        "x": "1",
        "y_low": "2b" * 32,    # ~127-bit hex string
        "y_high": "3c" * 32
    }

    share_json_size = len(json.dumps(sample_share_dict).encode("utf-8"))

    # Classic: 4-byte header + JSON payload
    classic_total = share_json_size + 4

    # PQ: KEM ciphertext (1088 bytes) + AES-GCM overhead (12+16) + payload + header
    kem_ct_size   = 1088
    aes_overhead  = 12 + 16  # nonce + tag
    enc_share_size = share_json_size + aes_overhead
    pq_total = kem_ct_size + enc_share_size + 4

    categories = ["KEM/Auth overhead", "Share payload", "Total per exchange"]
    classic_sizes = [0, share_json_size, classic_total]
    pq_sizes = [kem_ct_size + aes_overhead, share_json_size, pq_total]

    fig, ax = plt.subplots(figsize=(10, 5))
    fig.patch.set_facecolor("#1a1a2e")
    ax.set_facecolor("#16213e")

    y_pos = range(len(categories))
    height = 0.35

    bars1 = ax.barh(
        [p + height / 2 for p in y_pos],
        classic_sizes, height,
        label="Classic (no PQ)",
        color="#4ECDC4",
        edgecolor="white", linewidth=0.5
    )
    bars2 = ax.barh(
        [p - height / 2 for p in y_pos],
        pq_sizes, height,
        label=f"PQ ({get_channel_mode_label()})",
        color="#FF6B6B",
        edgecolor="white", linewidth=0.5
    )

    ax.set_xlabel("Size in bytes", color="white", fontsize=12)
    ax.set_title(f"Share Exchange Size: Classic vs {get_channel_mode_label()} Hardened",
                 color="white", fontsize=14, fontweight="bold")
    ax.set_yticks(list(y_pos))
    ax.set_yticklabels(categories, color="white")
    ax.tick_params(axis="x", colors="white")
    ax.legend(facecolor="#1a1a2e", edgecolor="white", labelcolor="white")
    ax.xaxis.grid(True, alpha=0.2, color="white")
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.spines["left"].set_color("white")
    ax.spines["bottom"].set_color("white")

    ax.bar_label(bars1, padding=3, fmt="%d", color="white", fontsize=9)
    ax.bar_label(bars2, padding=3, fmt="%d", color="white", fontsize=9)

    fig.tight_layout()
    plot2_path = os.path.join(RESULTS_DIR, "size_comparison.png")
    plt.savefig(plot2_path, dpi=300, facecolor=fig.get_facecolor())
    plt.close()
    success(f"Saved: {plot2_path}")

    step("Benchmark complete")
    return results
