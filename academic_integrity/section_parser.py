"""
academic_integrity/section_parser.py
---------------------------------------
Parse an academic paper's raw text into named sections.

Recognised sections (in order of typical appearance):
  title, abstract, introduction, methodology, results, conclusion, references

Strategy
--------
1.  Title  = first non-empty line of the document.
2.  Sections are detected by scanning every line for a heading pattern:
      - A short line (≤ 80 chars) that contains a known keyword near the
        start, possibly preceded by a section number (e.g. "2. Methodology",
        "III. RESULTS", "4 Results and Discussion").
3.  All text from a detected heading to the next heading is assigned to that
    section.
4.  Text before the first recognised heading (after the title) becomes part
    of 'abstract' if no explicit abstract heading is found.
5.  full_text always contains the entire document.
"""

import re
from typing import Dict


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

SECTION_KEYS = [
    "title",
    "abstract",
    "introduction",
    "methodology",
    "results",
    "conclusion",
    "references",
    "full_text",
]

# Keyword aliases for each section (lowercase, matched as substrings)
_SECTION_ALIASES: Dict[str, list] = {
    "abstract":     ["abstract", "summary", "overview"],
    "introduction": ["introduction", "background", "motivation", "problem statement"],
    "methodology":  [
        "methodology", "methods", "method", "approach", "proposed approach",
        "system design", "architecture", "implementation", "framework",
        "experimental setup", "materials and methods",
    ],
    "results":      [
        "results", "evaluation", "experiments", "experimental results",
        "performance", "findings", "analysis", "discussion",
        "results and discussion",
    ],
    "conclusion":   ["conclusion", "conclusions", "concluding remarks", "future work",
                     "conclusion and future"],
    "references":   ["references", "bibliography", "works cited"],
}

# Compiled heading pattern:
#   optional leading number/roman-numeral, then the keyword, then optional extra words
_ROMAN = r"(?:[ivxlcdmIVXLCDM]+\.?\s+)?"
_NUM   = r"(?:\d+\.?\s+)?"
_HEADING_RE = re.compile(
    r"^\s*(?:" + _ROMAN + r"|" + _NUM + r")"   # optional numbering
    r"([a-zA-Z][^\n]{0,70}?)"                  # heading text (not too long)
    r"\s*$",
    re.MULTILINE,
)


def parse_sections(text: str) -> dict:
    """
    Split raw paper text into a dictionary of named sections.

    Parameters
    ----------
    text : str
        Raw (or lightly cleaned) full text of the paper.

    Returns
    -------
    dict
        Keys: title, abstract, introduction, methodology, results,
              conclusion, references, full_text.
        Missing sections are returned as empty strings.
    """
    result = {k: "" for k in SECTION_KEYS}
    result["full_text"] = text

    if not text or not text.strip():
        return result

    lines = text.split("\n")

    # ── 1. Extract title (first non-empty line) ──────────────────────────
    title_line_idx = 0
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if stripped:
            result["title"] = stripped
            title_line_idx = idx
            break

    # ── 2. Scan remaining lines for section headings ──────────────────────
    # Build a list of (line_index, section_key) pairs
    detected: list = []   # [(line_idx, section_key), ...]

    for idx in range(title_line_idx + 1, len(lines)):
        line = lines[idx]
        stripped = line.strip()
        if not stripped:
            continue

        # Only consider short lines as potential headings
        if len(stripped) > 90:
            continue

        matched_key = _match_heading(stripped)
        if matched_key:
            # Avoid duplicate adjacent detections of same section
            if not detected or detected[-1][1] != matched_key:
                detected.append((idx, matched_key))

    # ── 3. Assign text between headings to each section ───────────────────
    if not detected:
        # No headings found: treat everything after title as abstract
        body = "\n".join(lines[title_line_idx + 1:]).strip()
        result["abstract"] = body
        return result

    # Text before the first heading (after title) → pre_body
    first_heading_idx = detected[0][0]
    pre_body_lines = lines[title_line_idx + 1 : first_heading_idx]
    pre_body = "\n".join(pre_body_lines).strip()

    # If there is no explicit abstract heading and we have pre-body text,
    # assign it to abstract.
    has_explicit_abstract = any(k == "abstract" for _, k in detected)
    if pre_body and not has_explicit_abstract:
        result["abstract"] = pre_body

    # Assign each detected section its content
    for i, (line_idx, sec_key) in enumerate(detected):
        # Content starts after the heading line
        start = line_idx + 1
        # Ends just before the next detected heading (or end of document)
        end = detected[i + 1][0] if i + 1 < len(detected) else len(lines)
        section_text = "\n".join(lines[start:end]).strip()
        # Keep the longest assignment (handles aliased duplicate headings)
        if len(section_text) > len(result[sec_key]):
            result[sec_key] = section_text

    return result


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _match_heading(line: str) -> str | None:
    """
    Return the section key if *line* looks like a heading for that section,
    otherwise return None.

    Matching is case-insensitive substring matching after stripping numbers.
    """
    # Strip leading numbering for matching (e.g. "2. Methodology" → "methodology")
    cleaned = re.sub(r"^[\divxlIVXL]+[.\s]+", "", line).strip().lower()

    for sec_key, aliases in _SECTION_ALIASES.items():
        for alias in aliases:
            # The cleaned line should START WITH the alias keyword
            if cleaned.startswith(alias) or cleaned == alias:
                return sec_key
            # Or the alias should be the entire line (exact match)
            if alias == cleaned:
                return sec_key

    return None