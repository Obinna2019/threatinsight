"""Logging setup for the command-line tool.

Library modules only call ``logging.getLogger(__name__)``; handlers are
attached here so that importing the package never changes global logging.
"""

from __future__ import annotations

import logging
from pathlib import Path

LOGGER_NAME = "port_scanner"
CONSOLE_FORMAT = "%(levelname)s: %(message)s"
FILE_FORMAT = "%(asctime)s %(levelname)-8s %(name)s: %(message)s"


def configure_logging(verbosity: int = 0, log_file: Path | None = None) -> logging.Logger:
    """Configure the package logger.

    Args:
        verbosity: -1 quiet (errors only), 0 warnings, 1 info, 2+ debug.
        log_file: optional path; the file always receives DEBUG-level records.
    """
    level = {-1: logging.ERROR, 0: logging.WARNING, 1: logging.INFO}.get(verbosity, logging.DEBUG)
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()

    console = logging.StreamHandler()  # stderr, so stdout stays clean for results
    console.setLevel(level)
    console.setFormatter(logging.Formatter(CONSOLE_FORMAT))
    logger.addHandler(console)

    if log_file is not None:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        file_handler.setLevel(logging.DEBUG)
        file_handler.setFormatter(logging.Formatter(FILE_FORMAT))
        logger.addHandler(file_handler)

    return logger
