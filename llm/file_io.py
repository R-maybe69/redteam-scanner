"""Resilient file-writing helpers for Windows/antivirus transient lock safety."""

from __future__ import annotations

import json
import logging
import os
import time
from pathlib import Path
from typing import Any, Callable

logger = logging.getLogger(__name__)

DEFAULT_REPLACE_DELAYS: tuple[float, ...] = (0.1, 0.15, 0.25, 0.4, 0.6, 0.8, 1.0, 1.0)


def cleanup_stale_tmp_files(directory: Path | str) -> int:
    """Remove stale *.tmp files in directory without failing on locked files."""
    target_dir = Path(directory)
    if not target_dir.exists() or not target_dir.is_dir():
        return 0
    removed = 0
    for tmp_file in target_dir.glob("*.tmp"):
        try:
            tmp_file.unlink(missing_ok=True)
            removed += 1
        except OSError as exc:
            logger.warning("Could not remove stale temp file %s: %s", tmp_file.name, exc)
    return removed


def safe_write_text(
    path: Path | str,
    content: str,
    *,
    encoding: str = "utf-8",
    max_retries: int = 8,
    retry_delays: tuple[float, ...] = DEFAULT_REPLACE_DELAYS,
    sleep_fn: Callable[[float], None] = time.sleep,
    replace_fn: Callable[[Path, Path], None] | None = None,
) -> bool:
    """Write text atomically with PermissionError retries and non-crashing direct-write fallback."""
    target = Path(path)
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        logger.warning("Failed to create parent directory for %s: %s", target.name, exc)
        return False

    tmp_path = target.with_suffix(target.suffix + ".tmp")
    do_replace = replace_fn if replace_fn is not None else (lambda src, dst: os.replace(src, dst))

    try:
        tmp_path.write_text(content, encoding=encoding)
    except OSError as exc:
        logger.warning("Failed writing temp file for %s (%s); attempting direct write.", target.name, exc)
        return _direct_write_fallback(target, content, encoding=encoding, tmp_path=tmp_path)

    attempts = max(1, int(max_retries))
    last_exc: PermissionError | None = None
    for attempt in range(attempts):
        try:
            do_replace(tmp_path, target)
            return True
        except PermissionError as exc:
            last_exc = exc
            if attempt < attempts - 1:
                delay = retry_delays[min(attempt, len(retry_delays) - 1)] if retry_delays else 0.1
                sleep_fn(delay)
        except OSError as exc:
            logger.warning("os.replace failed for %s (%s); falling back to direct write.", target.name, exc)
            return _direct_write_fallback(target, content, encoding=encoding, tmp_path=tmp_path)

    logger.warning(
        "Atomic replace hit PermissionError on %s after %d attempts (%s); falling back to direct write.",
        target.name,
        attempts,
        last_exc,
    )
    return _direct_write_fallback(target, content, encoding=encoding, tmp_path=tmp_path)


def _direct_write_fallback(
    target: Path,
    content: str,
    *,
    encoding: str,
    tmp_path: Path,
) -> bool:
    """Write directly to target as non-atomic fallback and remove any leftover .tmp file."""
    ok = False
    try:
        target.write_text(content, encoding=encoding)
        ok = True
    except OSError as exc:
        logger.warning("Direct write fallback also failed for %s: %s", target.name, exc)
    finally:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
    return ok


def safe_write_json(
    path: Path | str,
    data: Any,
    *,
    indent: int = 2,
    **kwargs: Any,
) -> bool:
    """Serialize data to JSON and persist via safe_write_text."""
    serialized = json.dumps(data, indent=indent, ensure_ascii=False)
    return safe_write_text(path, serialized, **kwargs)
