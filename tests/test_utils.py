# tests/test_utils.py

import json
import math
import os
import tempfile
from datetime import datetime

import pytest

from net_anomaly.utils import (
    calculate_entropy,
    calculate_std,
    format_bytes,
    load_results,
    save_results,
)


class TestCalculateEntropy:
    def test_empty_list(self):
        assert calculate_entropy([]) == 0.0

    def test_single_value(self):
        assert calculate_entropy([80]) == 0.0

    def test_uniform_values(self):
        # all same value = zero entropy
        assert calculate_entropy([80, 80, 80, 80]) == 0.0

    def test_binary_distribution(self):
        # two equally likely outcomes = 1 bit
        result = calculate_entropy([80, 443, 80, 443])
        assert abs(result - 1.0) < 0.001

    def test_high_entropy(self):
        # many distinct values = high entropy
        values = list(range(100))
        result = calculate_entropy(values)
        assert result > 5.0

    def test_skewed_distribution(self):
        # mostly one value with a few outliers
        values = [80] * 97 + [443, 22, 8080]
        result = calculate_entropy(values)
        assert 0 < result < 1.0


class TestCalculateStd:
    def test_empty_list(self):
        assert calculate_std([]) == 0.0

    def test_single_value(self):
        assert calculate_std([5.0]) == 0.0

    def test_known_values(self):
        # std of [2, 4, 4, 4, 5, 5, 7, 9] = 2.0
        result = calculate_std([2, 4, 4, 4, 5, 5, 7, 9])
        assert abs(result - 2.138) < 0.01

    def test_identical_values(self):
        assert calculate_std([3.0, 3.0, 3.0]) == 0.0


class TestFormatBytes:
    def test_bytes(self):
        assert format_bytes(512) == "512.0 B"

    def test_kilobytes(self):
        assert format_bytes(1536) == "1.5 KB"

    def test_megabytes(self):
        assert format_bytes(5 * 1024 * 1024) == "5.0 MB"

    def test_gigabytes(self):
        assert format_bytes(2.5 * 1024**3) == "2.5 GB"

    def test_zero(self):
        assert format_bytes(0) == "0.0 B"


class TestSaveLoadResults:
    def test_roundtrip(self, tmp_path):
        data = {
            "total": 100,
            "items": [1, 2, 3],
            "nested": {"key": "value"},
        }
        path = save_results(data, str(tmp_path))
        loaded = load_results(path)

        assert loaded["total"] == 100
        assert loaded["items"] == [1, 2, 3]
        assert loaded["nested"]["key"] == "value"

    def test_datetime_serialization(self, tmp_path):
        data = {"time": datetime(2026, 4, 10, 12, 0, 0)}
        path = save_results(data, str(tmp_path))
        loaded = load_results(path)
        assert "2026-04-10" in loaded["time"]

    def test_nan_handling(self, tmp_path):
        data = {"value": float("nan")}
        path = save_results(data, str(tmp_path))
        loaded = load_results(path)
        assert loaded["value"] is None

    def test_load_nonexistent_raises(self):
        with pytest.raises(FileNotFoundError):
            load_results("/nonexistent/path.json")
