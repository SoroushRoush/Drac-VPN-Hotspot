"""Rotating UTF-8 file logger for Drac diagnostics."""

from __future__ import annotations

import logging
import os
import sys
from logging.handlers import RotatingFileHandler
from pathlib import Path

_LOG_FORMAT = "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"
_DATE_FORMAT = "%Y-%m-%d %H:%M:%S"
_LOGGER_INITIALIZED = False


def get_app_base_dir() -> Path:
    """Return the writable base directory for bundled assets and open-source runtime files."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def get_user_data_dir() -> Path:
    """Return %APPDATA%\\Drac (same directory as config.json and state_snapshot.json)."""
    appdata = os.environ.get("APPDATA")
    base = Path(appdata) if appdata else (Path.home() / "AppData" / "Roaming")
    return base / "Drac"


def get_log_path() -> Path:
    """Return drac.log beside config.json for packaged EXE runs, or in the app folder for source runs."""
    if getattr(sys, "frozen", False):
        return get_user_data_dir() / "drac.log"
    return get_app_base_dir() / "drac.log"


def _has_real_stderr() -> bool:
    if sys.stderr is None:
        return False
    name = getattr(sys.stderr, "name", "")
    if name and os.path.abspath(name).lower() == os.path.abspath(os.devnull).lower():
        return False
    return True


def get_logger(name: str = "drac") -> logging.Logger:
    """Return a configured logger writing rotating UTF-8 logs to drac.log."""
    global _LOGGER_INITIALIZED

    root_logger = logging.getLogger("drac")
    if not _LOGGER_INITIALIZED:
        is_frozen = bool(getattr(sys, "frozen", False))
        debug_flag = "--debug" in sys.argv[1:]
        root_logger.setLevel(logging.DEBUG)
        root_logger.propagate = False

        formatter = logging.Formatter(_LOG_FORMAT, datefmt=_DATE_FORMAT)

        try:
            log_path = get_log_path()
            log_path.parent.mkdir(parents=True, exist_ok=True)
            file_handler = RotatingFileHandler(
                filename=str(log_path),
                maxBytes=(1 * 1024 * 1024) if (is_frozen and not debug_flag) else (2 * 1024 * 1024),
                backupCount=1 if (is_frozen and not debug_flag) else 3,
                encoding="utf-8",
            )
            file_handler.setLevel(logging.INFO if (is_frozen and not debug_flag) else logging.DEBUG)
            file_handler.setFormatter(formatter)
            root_logger.addHandler(file_handler)
        except OSError:
            pass

        if _has_real_stderr() and not is_frozen:
            stream_handler = logging.StreamHandler(sys.stderr)
            stream_handler.setLevel(logging.INFO)
            stream_handler.setFormatter(formatter)
            root_logger.addHandler(stream_handler)

        _LOGGER_INITIALIZED = True

    if name == "drac":
        return root_logger
    return logging.getLogger(f"drac.{name}")
