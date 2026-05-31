"""
academic_integrity/metadata_checker.py
-----------------------------------------
Extract and compare lightweight metadata from academic paper text.

Extraction is heuristic (regex-based) and does not require any NLP library.
It works well on plain-text papers following common academic conventions.

Extracted fields
----------------
  title      : str   – first non-empty line
  authors    : list  – line(s) between title and abstract containing names
  keywords   : list  – words from a "keywords" line
  conference : str   – detected conference/journal name if present
  year       : str   – four-digit year (20xx or 19xx)
"""

import re
from difflib import SequenceMatcher
from typing import Dict, List


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def extract_metadata(text: str) -> dict:
    """
    Extract paper metadata from raw text.

    Parameters
    ----------
    text : str
        Raw paper text (not necessarily cleaned).

    Returns
    -------
    dict with keys: title, authors, keywords, conference, year
    """
    meta = {
        "title": "",
        "authors": [],
        "keywords": [],
        "conference": "",
        "year": "",
    }
    if not text or not text.strip():
        return meta

    lines = [l.strip() for l in text.split("\n")]
    non_empty = [l for l in lines if l]

    # ── Title ──────────────────────────────────────────────────────────────
    if non_empty:
        meta["title"] = non_empty[0]

    # ── Year ───────────────────────────────────────────────────────────────
    year_match = re.search(r"\b((?:19|20)\d{2})\b", text)
    if year_match:
        meta["year"] = year_match.group(1)

    # ── Keywords ───────────────────────────────────────────────────────────
    for line in non_empty:
        low = line.lower()
        if low.startswith("keyword") or low.startswith("index term"):
            # Strip the label "Keywords:" and split by comma or semicolon
            kw_str = re.sub(r"^keywords?\s*[:\-—]?\s*", "", line, flags=re.IGNORECASE)
            kw_str = re.sub(r"^index terms?\s*[:\-—]?\s*", "", kw_str, flags=re.IGNORECASE)
            keywords = [k.strip().lower() for k in re.split(r"[,;]", kw_str) if k.strip()]
            meta["keywords"] = keywords
            break

    # ── Authors ────────────────────────────────────────────────────────────
    # Look for author lines: appear after title and before abstract/introduction.
    # Heuristic: lines that look like names (2–4 words, mostly capitalised,
    # NOT all-uppercase headings).
    abstract_idx = _find_section_line(non_empty, ["abstract", "introduction"])
    candidate_range = non_empty[1:abstract_idx] if abstract_idx else non_empty[1:8]
    authors = _extract_author_lines(candidate_range)
    meta["authors"] = authors

    # ── Conference / Journal ────────────────────────────────────────────────
    conf_patterns = [
        r"(?:proceedings? of|in proc\.?|conference on|journal of|transactions on|"
        r"workshop on|symposium on|international conference|ieee|acm|springer|elsevier)"
        r"[^\n]{0,80}",
    ]
    full_lower = text.lower()
    for pat in conf_patterns:
        m = re.search(pat, full_lower)
        if m:
            # Get the original-case version from the same position
            start, end = m.start(), m.end()
            meta["conference"] = text[start:end].strip()
            break

    return meta


def compare_metadata(meta1: dict, meta2: dict) -> dict:
    """
    Compare two metadata dictionaries and return similarity/overlap scores.

    Parameters
    ----------
    meta1, meta2 : dict
        As returned by extract_metadata().

    Returns
    -------
    dict
        {
          "title_similarity":     0–100 (float),
          "author_overlap":       0–100 (float),
          "keyword_overlap":      0–100 (float),
          "same_year":            bool,
          "possible_same_authors": bool,
        }
    """
    result = {
        "title_similarity": 0.0,
        "author_overlap": 0.0,
        "keyword_overlap": 0.0,
        "same_year": False,
        "possible_same_authors": False,
    }

    # Title similarity (sequence ratio)
    t1 = meta1.get("title", "").lower().strip()
    t2 = meta2.get("title", "").lower().strip()
    if t1 and t2:
        ratio = SequenceMatcher(None, t1, t2).ratio()
        result["title_similarity"] = round(ratio * 100.0, 2)

    # Author overlap (Jaccard on normalised name tokens)
    authors1 = _normalise_authors(meta1.get("authors", []))
    authors2 = _normalise_authors(meta2.get("authors", []))
    result["author_overlap"] = _jaccard_overlap(authors1, authors2)

    # Keyword overlap
    kw1 = set(k.lower() for k in meta1.get("keywords", []))
    kw2 = set(k.lower() for k in meta2.get("keywords", []))
    result["keyword_overlap"] = _jaccard_overlap(kw1, kw2)

    # Same year
    y1 = meta1.get("year", "")
    y2 = meta2.get("year", "")
    result["same_year"] = bool(y1 and y2 and y1 == y2)

    # Possible same authors: if author overlap > 40% or any token matches
    result["possible_same_authors"] = result["author_overlap"] >= 40.0

    return result


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _find_section_line(lines: list, keywords: list) -> int:
    """Return the index of the first line that starts with any keyword."""
    for idx, line in enumerate(lines):
        low = line.lower()
        for kw in keywords:
            if low.startswith(kw):
                return idx
    return len(lines)


def _extract_author_lines(candidates: list) -> list:
    """
    Heuristically extract author names from candidate lines.

    A valid author line:
      - Is not too long (≤ 100 chars)
      - Looks like a name or comma-separated names (title-case words)
      - Does not look like an institution address (no digits, no "@")
    """
    authors = []
    for line in candidates:
        if len(line) > 120 or not line:
            continue
        if re.search(r"\d{4,}", line):   # skip lines with long digit sequences
            continue
        if "@" in line:                  # skip email lines
            continue
        if line.isupper() and len(line) > 30:  # skip ALL-CAPS headings
            continue
        # Look for title-case words (names)
        name_tokens = re.findall(r"[A-Z][a-z]+", line)
        if len(name_tokens) >= 2:
            # Split on comma/semicolon for multiple authors on one line
            parts = re.split(r"[,;]", line)
            for part in parts:
                part = part.strip()
                if part:
                    authors.append(part)
    return authors


def _normalise_authors(authors: list) -> set:
    """Normalise author names to a set of lowercase word tokens for comparison."""
    tokens = set()
    for name in authors:
        words = re.findall(r"[a-zA-Z]+", name.lower())
        # Use last-name heuristic: last word in a name is the surname
        tokens.update(words)
    return tokens


def _jaccard_overlap(set1: set, set2: set) -> float:
    """Jaccard similarity in [0.0, 100.0]. Returns 0 if both sets are empty."""
    if not set1 and not set2:
        return 0.0
    if not set1 or not set2:
        return 0.0
    intersection = set1 & set2
    union = set1 | set2
    return round(len(intersection) / len(union) * 100.0, 2)