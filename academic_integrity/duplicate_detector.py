"""
academic_integrity/duplicate_detector.py
------------------------------------------
Classify the relationship between two academic papers based on their
similarity scores and metadata comparison.

Classification hierarchy (checked in descending severity):
  1. Exact Duplicate
  2. Title-Changed Duplicate
  3. Possible Conference Reuse
  4. Partial Plagiarism / Reused Content
  5. Moderate Similarity
  6. Low Similarity

Each classification carries a risk level and a list of human-readable flags.
"""

from typing import Dict, List


# ---------------------------------------------------------------------------
# Risk levels (ordinal)
# ---------------------------------------------------------------------------

RISK_LEVELS = ["Low", "Medium", "High", "Critical"]


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def classify_similarity(
    overall_score: float,
    section_scores: dict,
    metadata_scores: dict,
) -> dict:
    """
    Classify the similarity result and return a structured verdict.

    Parameters
    ----------
    overall_score : float
        Weighted overall similarity in [0, 100].
    section_scores : dict
        Per-section scores as returned by similarity_engine.
        Keys: title, abstract, introduction, methodology, results,
              conclusion, references.
    metadata_scores : dict
        As returned by metadata_checker.compare_metadata().
        Keys: title_similarity, author_overlap, keyword_overlap,
              same_year, possible_same_authors.

    Returns
    -------
    dict
        {
          "classification": str,
          "risk_level":     str  (Low / Medium / High / Critical),
          "flags":          list[str],
          "recommendation": str,
        }
    """
    flags: List[str] = []
    classification: str
    risk_level: str
    recommendation: str

    # Convenience aliases
    title_sim   = section_scores.get("title",        0.0)
    abstract_sim = section_scores.get("abstract",    0.0)
    method_sim  = section_scores.get("methodology",  0.0)
    result_sim  = section_scores.get("results",      0.0)
    concl_sim   = section_scores.get("conclusion",   0.0)
    intro_sim   = section_scores.get("introduction", 0.0)
    ref_sim     = section_scores.get("references",   0.0)

    title_meta  = metadata_scores.get("title_similarity",  0.0)
    auth_ovlap  = metadata_scores.get("author_overlap",    0.0)
    kw_ovlap    = metadata_scores.get("keyword_overlap",   0.0)
    same_year   = metadata_scores.get("same_year",         False)
    same_authors = metadata_scores.get("possible_same_authors", False)

    # ── Rule 1: Exact Duplicate ────────────────────────────────────────────
    if overall_score >= 90.0:
        classification = "Exact Duplicate"
        risk_level = "Critical"
        recommendation = (
            "This paper is an exact or near-exact duplicate. "
            "Immediate rejection is strongly recommended. Manual verification required."
        )
        flags.append(f"Overall similarity is extremely high ({overall_score:.1f}%).")
        if title_sim >= 85.0:
            flags.append("Titles are nearly identical.")
        if abstract_sim >= 90.0:
            flags.append("Abstract is almost entirely reproduced.")
        if method_sim >= 90.0:
            flags.append("Methodology section is almost entirely reproduced.")
        if same_authors:
            flags.append("Authors appear to be the same.")
        if same_year:
            flags.append("Both papers share the same publication year.")

    # ── Rule 2: Title-Changed Duplicate ───────────────────────────────────
    elif (
        title_sim < 60.0
        and abstract_sim >= 80.0
        and method_sim >= 80.0
        and overall_score >= 75.0
    ):
        classification = "Title-Changed Duplicate"
        risk_level = "High"
        recommendation = (
            "The title appears to have been changed, but core content is highly similar. "
            "Manual review is required before accepting this submission."
        )
        flags.append(
            f"Title similarity is low ({title_sim:.1f}%) but abstract ({abstract_sim:.1f}%) "
            f"and methodology ({method_sim:.1f}%) are highly similar."
        )
        flags.append("Possible same paper reused with a modified title.")
        if same_authors:
            flags.append("Authors appear to overlap — possible self-plagiarism.")
        if kw_ovlap >= 60.0:
            flags.append(f"Keyword overlap is significant ({kw_ovlap:.1f}%).")

    # ── Rule 3: Possible Conference Reuse ─────────────────────────────────
    elif overall_score >= 70.0 and auth_ovlap >= 60.0:
        classification = "Possible Conference Reuse"
        risk_level = "High"
        recommendation = (
            "Same authors appear to have submitted substantially similar work to "
            "multiple venues. Cross-venue check strongly advised."
        )
        flags.append(
            f"Author overlap is high ({auth_ovlap:.1f}%) and overall similarity is {overall_score:.1f}%."
        )
        flags.append("Possible simultaneous or duplicate submission to multiple conferences.")
        if same_year:
            flags.append("Both papers are from the same year.")
        if kw_ovlap >= 50.0:
            flags.append(f"Keyword overlap is {kw_ovlap:.1f}% — topics are closely aligned.")

    # ── Rule 4: Partial Plagiarism / Reused Content ───────────────────────
    elif overall_score >= 60.0 or _any_major_section_high(section_scores):
        classification = "Partial Plagiarism / Reused Content"
        risk_level = "High" if overall_score >= 70.0 else "Medium"
        recommendation = (
            "Significant portions of content appear to be reused or paraphrased "
            "from another work. A detailed section-by-section review is recommended."
        )
        if overall_score >= 60.0:
            flags.append(f"Overall similarity ({overall_score:.1f}%) exceeds acceptable threshold.")
        for sec in ("abstract", "methodology", "results", "conclusion"):
            s = section_scores.get(sec, 0.0)
            if s >= 85.0:
                flags.append(f"{sec.capitalize()} section similarity is very high ({s:.1f}%).")
        if same_authors:
            flags.append("Same authors detected — possible self-plagiarism without citation.")

    # ── Rule 5: Moderate Similarity ────────────────────────────────────────
    elif 40.0 <= overall_score < 60.0:
        classification = "Moderate Similarity"
        risk_level = "Medium"
        recommendation = (
            "Moderate content overlap detected. Some sections share similar ideas or phrasing. "
            "Review flagged sections manually to determine if citation is needed."
        )
        flags.append(f"Overall similarity is {overall_score:.1f}% — moderate overlap.")
        _flag_elevated_sections(section_scores, flags, threshold=70.0)

    # ── Rule 6: Low Similarity ─────────────────────────────────────────────
    else:
        classification = "Low Similarity"
        risk_level = "Low"
        recommendation = (
            "Papers appear to be sufficiently distinct. No significant plagiarism detected. "
            "Standard proofreading is sufficient."
        )
        flags.append(f"Overall similarity is {overall_score:.1f}% — within acceptable range.")

    # ── Additional cross-cutting flags ─────────────────────────────────────
    if ref_sim >= 80.0 and classification not in ("Exact Duplicate",):
        flags.append(
            f"Reference list similarity is very high ({ref_sim:.1f}%) — "
            "papers likely share the same literature base."
        )

    return {
        "classification": classification,
        "risk_level": risk_level,
        "flags": flags,
        "recommendation": recommendation,
    }


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _any_major_section_high(section_scores: dict, threshold: float = 85.0) -> bool:
    """Return True if any important section exceeds the threshold."""
    major = ("abstract", "methodology", "results", "conclusion", "introduction")
    return any(section_scores.get(s, 0.0) >= threshold for s in major)


def _flag_elevated_sections(section_scores: dict, flags: list, threshold: float = 70.0):
    """Append flag messages for sections above the given threshold."""
    for sec, score in section_scores.items():
        if sec in ("full_text",):
            continue
        if score >= threshold:
            flags.append(f"{sec.capitalize()} section similarity is elevated ({score:.1f}%).")