"""
Logging System
Centralized logging for the application
"""

import logging
import os
import sys
from datetime import datetime
from pathlib import Path


def setup_logger(name: str = "OSINT_Profiler", log_file: str = None, level=logging.INFO):
    """
    Setup logger with file and console handlers

    Args:
        name: Logger name
        log_file: Path to log file (if None, uses default)
        level: Logging level

    Returns:
        Logger instance
    """
    # Create logger
    logger = logging.getLogger(name)
    logger.setLevel(level)

    # Prevent duplicate handlers
    if logger.handlers:
        return logger

    # Create formatters
    detailed_formatter = logging.Formatter(
        "%(asctime)s - %(name)s - %(levelname)s - %(funcName)s:%(lineno)d - %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    simple_formatter = logging.Formatter(
        "%(asctime)s - %(levelname)s - %(message)s", datefmt="%H:%M:%S"
    )

    # Console handler
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(logging.INFO)
    console_handler.setFormatter(simple_formatter)
    logger.addHandler(console_handler)

    # File handler — never pollute real logs/ when running under pytest
    if log_file is None:
        env_log = os.environ.get("OSINT_LOG_FILE")
        if env_log:
            log_file = env_log
        elif "pytest" in sys.modules or os.environ.get("PYTEST_CURRENT_TEST"):
            log_file = os.devnull
        else:
            log_dir = Path("logs")
            log_dir.mkdir(exist_ok=True)
            log_file = log_dir / f"osint_{datetime.now().strftime('%Y%m%d')}.log"

    file_handler = logging.FileHandler(log_file, encoding="utf-8")
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(detailed_formatter)
    logger.addHandler(file_handler)

    return logger


# Create default logger
logger = setup_logger()


def log_scan_start(identifier: str, input_type: str):
    """Log scan start"""
    logger.info(f"Starting scan: {identifier} (type: {input_type})")


def log_scan_complete(identifier: str, findings_count: int):
    """Log scan completion"""
    logger.info(f"Scan completed: {identifier} ({findings_count} findings)")


def log_error(error_type: str, message: str, exception: Exception = None):
    """Log error"""
    if exception:
        logger.error(f"{error_type}: {message}", exc_info=True)
    else:
        logger.error(f"{error_type}: {message}")


def log_warning(message: str):
    """Log warning"""
    logger.warning(message)


def log_info(message: str):
    """Log info"""
    logger.info(message)


def log_debug(message: str):
    """Log debug"""
    logger.debug(message)


if __name__ == "__main__":
    # Test logging
    log_info("Testing logger")
    log_warning("This is a warning")
    log_error("TestError", "This is an error")
    log_scan_start("test_user", "username")
    log_scan_complete("test_user", 42)
