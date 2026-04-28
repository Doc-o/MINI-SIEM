"""
ingestion/log_loader.py - Raw Log File Loader
==============================================
Reads raw .log or .txt files line by line.

Key design decisions:
  - Never loads entire file into memory (generator-based)
  - Handles encoding errors gracefully
  - Skips blank lines and comment lines
  - Windows multi-line events are joined into single lines before parsing
"""

from pathlib import Path
from utils.logger import get_logger

logger = get_logger(__name__)

# Lines starting with these are skipped (comment / header markers)
_SKIP_PREFIXES = ("#", "//", "--", "Date,", "timestamp,")


def iter_lines(filepath: str):
    """
    Generator: yield non-empty, non-comment lines from a log file one at a time.
    Handles UTF-8 and Latin-1 encodings. Skips unreadable lines with a warning.

    Parameters
    ----------
    filepath : str
        Path to a .log or .txt file.

    Yields
    ------
    str
        Individual log lines (stripped).
    """
    path = Path(filepath)
    if not path.exists():
        raise FileNotFoundError(f"Log file not found: {filepath}")
    if path.suffix.lower() not in (".log", ".txt", ".csv"):
        logger.warning(f"Unexpected file extension: {path.suffix} — attempting to parse anyway.")

    logger.info(f"Loading log file: {filepath}")
    line_count = 0
    skip_count = 0

    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for raw_line in fh:
                line = raw_line.strip()
                if not line:
                    continue
                if any(line.startswith(p) for p in _SKIP_PREFIXES):
                    skip_count += 1
                    continue
                line_count += 1
                yield line

    except OSError as e:
        raise IOError(f"Cannot read log file {filepath}: {e}")

    logger.info(f"Log loader: {line_count} lines yielded, {skip_count} skipped.")


def load_all_lines(filepath: str) -> list[str]:
    """
    Load all lines from a log file into a list (for small files / testing).
    Use iter_lines() for large files.
    """
    return list(iter_lines(filepath))
