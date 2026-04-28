"""
utils/logger.py - Centralized Logging Configuration
=====================================================
All modules import get_logger() from here so log format is consistent
across the entire platform.
"""

import logging
import sys


def get_logger(name: str) -> logging.Logger:
    """
    Return a named logger with a consistent format.
    Safe to call multiple times — Python's logging module deduplicates handlers.

    Parameters
    ----------
    name : str
        Usually __name__ from the calling module.
    """
    logger = logging.getLogger(name)

    if not logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        formatter = logging.Formatter(
            "%(asctime)s [%(levelname)-8s] %(name)s: %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)

    logger.setLevel(logging.INFO)
    return logger
