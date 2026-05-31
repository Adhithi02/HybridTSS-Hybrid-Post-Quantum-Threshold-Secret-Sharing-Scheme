"""
academic_integrity/similarity_engine.py
-----------------------------------------
Calculate text similarity using TF-IDF + cosine similarity.

All scores are returned as floats in the range [0.0, 100.0].

Dependencies
------------
  scikit-learn  (TfidfVectorizer, cosine_similarity)
  numpy

These are listed in requirements.txt and are standard data-science packages.
"""

import numpy as np

try:
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.metrics.pairwise import cosine_similarity as sk_cosine
    _SKLEARN_AVAILABLE = True
except ImportError:
    _SKLEARN_AVAILABLE = False
    print(
        "[SimilarityEngine] WARNING: scikit-learn not installed. "
        "Falling back to simple word-overlap similarity.\n"
        "Install with:  pip install scikit-learn"
    )


# ---------------------------------------------------------------------------
# Section weights (must sum to 1.0)
# ---------------------------------------------------------------------------

SECTION_WEIGHTS = {
    "title":        0.10,
    "abstract":     0.20,
    "introduction": 0.15,
    "methodology":  0.20,
    "results":      0.15,
    "conclusion":   0.10,
    "references":   0.10,
}

assert abs(sum(SECTION_WEIGHTS.values()) - 1.0) < 1e-9, "Section weights must sum to 1.0"


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def calculate_tfidf_similarity(text1: str, text2: str) -> float:
    """
    Compute TF-IDF cosine similarity between two text strings.

    Parameters
    ----------
    text1, text2 : str
        Input texts (cleaned or raw).

    Returns
    -------
    float
        Similarity score in [0.0, 100.0].
        Returns 0.0 if either text is empty.
    """
    if not text1 or not text2:
        return 0.0

    if _SKLEARN_AVAILABLE:
        return _tfidf_cosine(text1, text2)
    else:
        return _fallback_jaccard(text1, text2)


def calculate_section_similarity(sections1: dict, sections2: dict) -> dict:
    """
    Compare two sets of parsed sections and return per-section similarity scores.

    Parameters
    ----------
    sections1, sections2 : dict
        Output of section_parser.parse_sections().

    Returns
    -------
    dict
        Keys: title, abstract, introduction, methodology, results,
              conclusion, references.
        Values: float in [0.0, 100.0].

    Example
    -------
    {
        "title":        34.0,
        "abstract":     92.0,
        "introduction": 78.0,
        "methodology":  88.0,
        "results":      74.0,
        "conclusion":   82.0,
        "references":   68.0,
    }
    """
    scores = {}
    for section in SECTION_WEIGHTS:
        t1 = sections1.get(section, "")
        t2 = sections2.get(section, "")
        scores[section] = calculate_tfidf_similarity(t1, t2)
    return scores


def calculate_overall_similarity(section_scores: dict) -> float:
    """
    Compute a single weighted overall similarity score.

    Parameters
    ----------
    section_scores : dict
        Per-section scores as returned by calculate_section_similarity().

    Returns
    -------
    float
        Weighted average in [0.0, 100.0].
    """
    total = 0.0
    weight_used = 0.0

    for section, weight in SECTION_WEIGHTS.items():
        score = section_scores.get(section, 0.0)
        total += score * weight
        weight_used += weight

    if weight_used == 0:
        return 0.0

    # Normalise in case some sections were missing from the weight map
    return round(total / weight_used * (1.0 / 1.0), 2)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _tfidf_cosine(text1: str, text2: str) -> float:
    """Compute cosine similarity using sklearn TF-IDF vectoriser."""
    try:
        vectorizer = TfidfVectorizer(
            strip_accents="unicode",
            lowercase=True,
            stop_words="english",
            ngram_range=(1, 2),          # unigrams + bigrams for richer matching
            min_df=1,
            sublinear_tf=True,           # log(TF+1) smoothing
        )
        tfidf_matrix = vectorizer.fit_transform([text1, text2])
        score = sk_cosine(tfidf_matrix[0:1], tfidf_matrix[1:2])[0][0]
        return round(float(score) * 100.0, 2)
    except Exception as exc:
        print(f"[SimilarityEngine] TF-IDF error: {exc}. Falling back to Jaccard.")
        return _fallback_jaccard(text1, text2)


def _fallback_jaccard(text1: str, text2: str) -> float:
    """
    Simple Jaccard word-overlap similarity when scikit-learn is unavailable.
    Returns a value in [0.0, 100.0].
    """
    import re
    def tokenize(t):
        return set(re.findall(r"[a-z]+", t.lower()))

    set1 = tokenize(text1)
    set2 = tokenize(text2)
    if not set1 or not set2:
        return 0.0
    intersection = set1 & set2
    union = set1 | set2
    return round(len(intersection) / len(union) * 100.0, 2)