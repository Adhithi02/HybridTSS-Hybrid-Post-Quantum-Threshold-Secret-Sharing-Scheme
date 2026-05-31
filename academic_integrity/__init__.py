# academic_integrity package
# NLP-based duplicate detection and academic paper integrity analysis
# Integrates with existing HybridTSS security pipeline

from academic_integrity.text_extractor import extract_text
from academic_integrity.preprocessor import clean_text, tokenize_text
from academic_integrity.section_parser import parse_sections
from academic_integrity.similarity_engine import (
    calculate_tfidf_similarity,
    calculate_section_similarity,
    calculate_overall_similarity,
)
from academic_integrity.metadata_checker import extract_metadata, compare_metadata
from academic_integrity.duplicate_detector import classify_similarity
from academic_integrity.report_generator import (
    generate_report,
    save_report_json,
    save_report_txt,
)
from academic_integrity.secure_report_service import secure_report, decrypt_secured_report

__all__ = [
    "extract_text",
    "clean_text",
    "tokenize_text",
    "parse_sections",
    "calculate_tfidf_similarity",
    "calculate_section_similarity",
    "calculate_overall_similarity",
    "extract_metadata",
    "compare_metadata",
    "classify_similarity",
    "generate_report",
    "save_report_json",
    "save_report_txt",
    "secure_report",
    "decrypt_secured_report",
]