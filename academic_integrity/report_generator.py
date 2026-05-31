"""
academic_integrity/report_generator.py
-----------------------------------------
Generate structured similarity reports in JSON and human-readable TXT format.

The generated report is the artefact that flows into the secure pipeline:
  report_generator  →  secure_report_service  →  AES-256-GCM  →  Shamir  →  ML-KEM nodes
"""

import json
import os
from datetime import datetime, timezone
from typing import Dict, List


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def generate_report(
    paper_a_name: str,
    paper_b_name: str,
    section_scores: dict,
    metadata_scores: dict,
    classification: dict,
) -> dict:
    """
    Build a complete similarity report dictionary.

    Parameters
    ----------
    paper_a_name   : str   – display name / path of the first paper
    paper_b_name   : str   – display name / path of the second paper
    section_scores : dict  – per-section similarity scores (0–100)
    metadata_scores: dict  – metadata comparison results
    classification : dict  – output of duplicate_detector.classify_similarity()

    Returns
    -------
    dict – structured report ready for serialisation
    """
    overall = _compute_overall(section_scores)

    report = {
        "report_meta": {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "system": "Secure Academic Integrity Verification System",
            "version": "1.0.0",
        },
        "papers": {
            "paper_a": os.path.basename(paper_a_name),
            "paper_b": os.path.basename(paper_b_name),
        },
        "section_similarity": {
            k: round(v, 2)
            for k, v in section_scores.items()
            if k != "full_text"
        },
        "overall_similarity": round(overall, 2),
        "metadata_comparison": metadata_scores,
        "verdict": {
            "classification": classification.get("classification", "Unknown"),
            "risk_level":     classification.get("risk_level",     "Unknown"),
            "flags":          classification.get("flags",          []),
            "recommendation": classification.get("recommendation", ""),
        },
    }
    return report


def save_report_json(report: dict, output_path: str) -> None:
    """
    Serialise the report to a pretty-printed JSON file.

    Parameters
    ----------
    report      : dict – as returned by generate_report()
    output_path : str  – destination file path (e.g. data/reports/similarity_report.json)
    """
    _ensure_dir(output_path)
    with open(output_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False)
    print(f"[ReportGenerator] JSON report saved -> {output_path}")


def save_report_txt(report: dict, output_path: str) -> None:
    """
    Write a human-readable plain-text report.

    Parameters
    ----------
    report      : dict – as returned by generate_report()
    output_path : str  – destination file path (e.g. data/reports/similarity_report.txt)
    """
    _ensure_dir(output_path)
    lines = _format_txt(report)
    with open(output_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    print(f"[ReportGenerator] TXT report saved  -> {output_path}")


def report_to_string(report: dict) -> str:
    """Return the report as a formatted string (for console display)."""
    return "\n".join(_format_txt(report))


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _compute_overall(section_scores: dict) -> float:
    """Re-compute weighted overall from section scores (mirrors similarity_engine)."""
    weights = {
        "title":        0.10,
        "abstract":     0.20,
        "introduction": 0.15,
        "methodology":  0.20,
        "results":      0.15,
        "conclusion":   0.10,
        "references":   0.10,
    }
    total = sum(section_scores.get(s, 0.0) * w for s, w in weights.items())
    return round(total, 2)


def _format_txt(report: dict) -> List[str]:
    """Format the report dictionary into a list of text lines."""
    sep = "=" * 70
    thin = "-" * 70
    lines = []

    # Header
    lines += [
        sep,
        "  ACADEMIC INTEGRITY VERIFICATION REPORT",
        "  Secure Academic Integrity Verification System v1.0",
        sep,
        "",
    ]

    # Meta
    meta = report.get("report_meta", {})
    lines += [
        f"  Generated At : {meta.get('generated_at', 'N/A')}",
        f"  System       : {meta.get('system', 'N/A')}",
        "",
    ]

    # Papers
    papers = report.get("papers", {})
    lines += [
        thin,
        "  PAPERS COMPARED",
        thin,
        f"  Paper A : {papers.get('paper_a', 'N/A')}",
        f"  Paper B : {papers.get('paper_b', 'N/A')}",
        "",
    ]

    # Section-wise similarity
    lines += [
        thin,
        "  SECTION-WISE SIMILARITY SCORES",
        thin,
    ]
    section_scores = report.get("section_similarity", {})
    section_order = ["title", "abstract", "introduction", "methodology",
                     "results", "conclusion", "references"]
    for sec in section_order:
        score = section_scores.get(sec, 0.0)
        bar = _progress_bar(score)
        lines.append(f"  {sec.capitalize():<16} {score:>6.1f}%  {bar}")
    lines.append("")

    overall = report.get("overall_similarity", 0.0)
    lines += [
        f"  {'OVERALL SIMILARITY':<16} {overall:>6.1f}%  {_progress_bar(overall)}",
        "",
    ]

    # Metadata
    meta_comp = report.get("metadata_comparison", {})
    lines += [
        thin,
        "  METADATA COMPARISON",
        thin,
        f"  Title Similarity   : {meta_comp.get('title_similarity', 0.0):.1f}%",
        f"  Author Overlap     : {meta_comp.get('author_overlap', 0.0):.1f}%",
        f"  Keyword Overlap    : {meta_comp.get('keyword_overlap', 0.0):.1f}%",
        f"  Same Year          : {meta_comp.get('same_year', False)}",
        f"  Possible Same Auth : {meta_comp.get('possible_same_authors', False)}",
        "",
    ]

    # Verdict
    verdict = report.get("verdict", {})
    risk = verdict.get("risk_level", "Unknown")
    risk_display = f"[{risk.upper()}]"
    lines += [
        thin,
        "  VERDICT",
        thin,
        f"  Classification : {verdict.get('classification', 'Unknown')}",
        f"  Risk Level     : {risk_display}",
        "",
        "  Flags:",
    ]
    for flag in verdict.get("flags", []):
        lines.append(f"    • {flag}")
    lines += [
        "",
        "  Recommendation:",
        f"    {verdict.get('recommendation', '')}",
        "",
        sep,
        "",
    ]

    return lines


def _progress_bar(score: float, width: int = 20) -> str:
    """Return an ASCII progress bar for a score in [0, 100]."""
    filled = int(round(score / 100.0 * width))
    filled = max(0, min(width, filled))
    bar = "█" * filled + "░" * (width - filled)
    return f"[{bar}]"


def _ensure_dir(file_path: str) -> None:
    """Create parent directories if they do not exist."""
    parent = os.path.dirname(file_path)
    if parent:
        os.makedirs(parent, exist_ok=True)