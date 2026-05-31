"""
text_extractor.py
-----------------
Extract text from .txt and .pdf academic papers.

Supports:
- .txt using normal file read
- .pdf using PyMuPDF / fitz
"""

from pathlib import Path


def extract_text(file_path: str) -> str:
    """
    Extract text from TXT or PDF file.

    Returns extracted text as string.
    Returns empty string if extraction fails.
    """
    path = Path(file_path)

    if not path.exists():
        print(f"[TextExtractor] ERROR: File not found: {file_path}")
        return ""

    suffix = path.suffix.lower()

    if suffix == ".txt":
        return _extract_txt(path)

    if suffix == ".pdf":
        return _extract_pdf(path)

    print(f"[TextExtractor] ERROR: Unsupported file type: {suffix}")
    return ""


def _extract_txt(path: Path) -> str:
    """Read text from .txt file."""
    encodings = ["utf-8", "latin-1", "cp1252"]

    for enc in encodings:
        try:
            text = path.read_text(encoding=enc)
            print(f"[TextExtractor] Read TXT ({enc}): {path}")
            return text
        except UnicodeDecodeError:
            continue
        except Exception as exc:
            print(f"[TextExtractor] ERROR reading TXT '{path}': {exc}")
            return ""

    print(f"[TextExtractor] ERROR: Could not decode TXT file: {path}")
    return ""


def _extract_pdf(path: Path) -> str:
    """
    Extract text from PDF using PyMuPDF.
    """
    try:
        import fitz  # PyMuPDF

        text_parts = []

        doc = fitz.open(str(path))
        try:
            for page_index in range(len(doc)):
                page = doc.load_page(page_index)
                page_text = page.get_text("text")
                if page_text:
                    text_parts.append(page_text)
        finally:
            doc.close()

        text = "\n".join(text_parts).strip()

        if text:
            print(f"[TextExtractor] Read PDF: {path} ({len(text)} chars)")
        else:
            print(f"[TextExtractor] WARNING: No extractable text found in PDF: {path}")

        return text

    except Exception as exc:
        print(f"[TextExtractor] ERROR reading PDF '{path}': {exc}")
        return ""
