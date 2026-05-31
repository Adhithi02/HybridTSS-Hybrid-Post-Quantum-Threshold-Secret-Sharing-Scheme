"""
academic_integrity/preprocessor.py
------------------------------------
Clean and normalize raw academic paper text.

Goals:
  - Lowercase everything for uniform comparison
  - Collapse repeated whitespace / normalize line breaks
  - Strip non-content symbols while preserving meaningful punctuation
  - Provide a simple tokenizer for downstream NLP steps

No heavy NLP library is required; only the Python standard library is used
so this module always works regardless of optional dependencies.
"""

import re
import unicodedata


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def clean_text(text: str) -> str:
    """
    Clean and normalize raw paper text.

    Steps applied (in order):
      1. Unicode NFKC normalization (e.g. ligatures → plain chars)
      2. Lowercase
      3. Normalize line endings to \\n
      4. Remove non-printable / control characters (except \\n \\t)
      5. Remove URLs
      6. Remove email addresses
      7. Replace common LaTeX/math artefacts
      8. Strip repeated punctuation runs (e.g. "------")
      9. Collapse multiple spaces → single space on each line
     10. Collapse 3+ consecutive blank lines → two blank lines
     11. Strip leading/trailing whitespace

    Parameters
    ----------
    text : str
        Raw extracted text.

    Returns
    -------
    str
        Cleaned, normalized text suitable for NLP comparison.
    """
    if not text:
        return ""

    # 1. Unicode normalization
    text = unicodedata.normalize("NFKC", text)

    # 2. Lowercase
    text = text.lower()

    # 3. Normalize line endings
    text = text.replace("\r\n", "\n").replace("\r", "\n")

    # 4. Remove control characters (keep \n and \t)
    text = re.sub(r"[^\S\n\t ]+", " ", text)          # weird whitespace → space
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text)  # control chars

    # 5. Remove URLs
    text = re.sub(r"https?://\S+|www\.\S+", " ", text)

    # 6. Remove email addresses
    text = re.sub(r"\S+@\S+\.\S+", " ", text)

    # 7. LaTeX / math artefacts
    text = re.sub(r"\$[^$]*\$", " ", text)             # inline math $...$
    text = re.sub(r"\\[a-zA-Z]+\{[^}]*\}", " ", text)  # \command{arg}
    text = re.sub(r"\\[a-zA-Z]+", " ", text)            # bare \command

    # 8. Strip repeated punctuation runs (dashes, underscores, stars, equals)
    text = re.sub(r"[-_=*~]{3,}", " ", text)

    # 9. Collapse multiple spaces on each line
    lines = text.split("\n")
    lines = [re.sub(r"[ \t]+", " ", line).strip() for line in lines]
    text = "\n".join(lines)

    # 10. Collapse 3+ consecutive blank lines → 2
    text = re.sub(r"\n{3,}", "\n\n", text)

    # 11. Strip leading/trailing whitespace
    text = text.strip()

    return text


def tokenize_text(text: str) -> list:
    """
    Tokenize cleaned text into a list of meaningful word tokens.

    Steps:
      - Apply clean_text() if text appears uncleaned (contains uppercase)
      - Split on whitespace and punctuation boundaries
      - Remove tokens that are purely numeric or single characters
      - Remove common English stop-words

    Parameters
    ----------
    text : str
        Raw or already-cleaned text.

    Returns
    -------
    list[str]
        List of lowercase alphabetic tokens with stop-words removed.
    """
    if not text:
        return []

    # Ensure text is cleaned
    if any(c.isupper() for c in text):
        text = clean_text(text)

    # Split on non-alphabetic characters
    tokens = re.findall(r"[a-z]+", text)

    # Remove stop-words and short tokens
    tokens = [t for t in tokens if t not in _STOP_WORDS and len(t) > 2]

    return tokens


# ---------------------------------------------------------------------------
# Stop-word list (minimal academic-context aware set)
# ---------------------------------------------------------------------------

_STOP_WORDS = frozenset({
    # Articles / prepositions / conjunctions
    "the", "a", "an", "and", "or", "but", "in", "on", "at", "to", "for",
    "of", "with", "by", "from", "up", "about", "into", "through", "during",
    "before", "after", "above", "below", "between", "out", "off", "over",
    "under", "again", "further", "then", "once", "that", "this", "these",
    "those", "its", "our", "their", "your", "his", "her", "we", "they",
    "it", "he", "she", "you", "i", "me", "him", "us", "them", "who",
    "which", "what", "when", "where", "why", "how", "all", "each", "any",
    "both", "few", "more", "most", "other", "some", "such", "no", "nor",
    "not", "only", "own", "same", "so", "than", "too", "very",
    # Common academic filler
    "paper", "study", "research", "work", "also", "may", "can", "will",
    "shall", "would", "could", "should", "use", "used", "using", "shown",
    "show", "shows", "based", "proposed", "approach", "method", "result",
    "results", "data", "section", "table", "figure", "et", "al", "etc",
    "however", "therefore", "thus", "hence", "whereas", "while", "since",
    "although", "though", "because", "due", "per", "via", "within",
    "among", "across", "along", "despite", "without", "toward", "towards",
    "throughout", "whereas", "whether", "ie", "eg",
})