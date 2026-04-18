# net_anomaly/utils.py

"""Shared utility functions."""

from __future__ import annotations

import json
import logging
import math
import os
from collections import Counter
from datetime import datetime
from typing import Any, Sequence

logger = logging.getLogger(__name__)


def setup_logging(verbose: bool = False) -> None:
    """Configure logging for the application."""
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)-7s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )


def ensure_output_dir(path: str) -> None:
    """Create output directory if it doesn't exist."""
    if not os.path.exists(path):
        os.makedirs(path)
        logger.info(f"Created output directory: {path}")


def save_results(data: dict[str, Any], output_dir: str) -> str:
    """Dump results to a timestamped JSON file.

    Returns:
        Path to the saved file.
    """
    ensure_output_dir(output_dir)
    timestamp = datetime.now().strftime("%Y-%m-%d_%H%M%S")
    filename = f"results_{timestamp}.json"
    filepath = os.path.join(output_dir, filename)

    cleaned = _make_serializable(data)

    with open(filepath, "w") as f:
        json.dump(cleaned, f, indent=2)

    logger.info(f"Results saved to {filepath}")
    return filepath


def load_results(filepath: str) -> dict[str, Any]:
    """Load previously saved results from JSON."""
    if not os.path.exists(filepath):
        raise FileNotFoundError(f"Results file not found: {filepath}")

    with open(filepath, "r") as f:
        data: dict[str, Any] = json.load(f)

    logger.info(f"Loaded results from {filepath}")
    return data


def _make_serializable(obj: Any) -> Any:
    """Recursively convert non-JSON-serializable types."""
    if isinstance(obj, dict):
        return {k: _make_serializable(v) for k, v in obj.items()}
    elif isinstance(obj, (list, tuple)):
        return [_make_serializable(item) for item in obj]
    elif isinstance(obj, datetime):
        return obj.isoformat()
    elif isinstance(obj, set):
        return sorted(obj)
    elif hasattr(obj, "to_dict"):
        return _make_serializable(obj.to_dict())
    elif hasattr(obj, "__float__"):
        val = float(obj)
        if math.isnan(val) or math.isinf(val):
            return None
        return val
    return obj


def format_bytes(nbytes: int | float) -> str:
    """Human-readable byte sizes."""
    for unit in ("B", "KB", "MB", "GB"):
        if abs(nbytes) < 1024.0:
            return f"{nbytes:.1f} {unit}"
        nbytes /= 1024.0
    return f"{nbytes:.1f} TB"


def calculate_entropy(values: Sequence[Any]) -> float:
    """Shannon entropy of a discrete distribution.

    Used for port distribution analysis. High entropy in destination
    ports from a single source often indicates scanning activity.

    Args:
        values: Sequence of hashable items.

    Returns:
        Entropy in bits. 0.0 for empty/uniform input.
    """
    if not values:
        return 0.0

    counts = Counter(values)
    total = len(values)
    entropy = 0.0

    for count in counts.values():
        if count <= 0:
            continue
        p = count / total
        entropy -= p * math.log2(p)

    return entropy


def calculate_std(values: Sequence[float]) -> float:
    """Sample standard deviation. Returns 0 for sequences with < 2 elements."""
    if len(values) < 2:
        return 0.0
    n = len(values)
    mean = sum(values) / n
    variance = sum((x - mean) ** 2 for x in values) / (n - 1)
    return math.sqrt(variance)
