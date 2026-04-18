# tests/test_detector.py

import pytest
from datetime import datetime

from net_anomaly.config import DetectionConfig
from net_anomaly.detector import AnomalyDetector
from net_anomaly.exceptions import InsufficientDataError
from net_anomaly.models import WindowFeatures


class TestAnomalyDetector:
    def test_insufficient_data_warning(self):
        """Should return unannotated results when below min_datapoints."""
        config = DetectionConfig(min_datapoints=5)
        detector = AnomalyDetector(config=config)

        features = [
            WindowFeatures(window_idx=i, start_time=None, end_time=None, duration=10)
            for i in range(3)
        ]
        results = detector.detect(features)
        assert len(results) == 3
        assert all(not r.is_anomalous for r in results)

    def test_insufficient_data_raises(self):
        config = DetectionConfig(min_datapoints=5)
        detector = AnomalyDetector(config=config)

        features = [
            WindowFeatures(window_idx=i, start_time=None, end_time=None, duration=10)
            for i in range(3)
        ]
        with pytest.raises(InsufficientDataError):
            detector.detect(features, raise_on_insufficient=True)

    def test_normal_traffic_not_flagged(self, normal_window_features):
        detector = AnomalyDetector(DetectionConfig(zscore_threshold=3.0))
        results = detector.detect(normal_window_features)

        # normal traffic should have few or no anomalies
        anomalous = [r for r in results if r.is_anomalous]
        assert len(anomalous) <= 1  # at most 1 borderline case

    def test_spike_detected(self, normal_window_features):
        """An extreme packet rate spike should be flagged."""
        config = DetectionConfig(zscore_threshold=2.5, min_datapoints=5)
        detector = AnomalyDetector(config=config)

        # inject a spike window
        spike = WindowFeatures(
            window_idx=10,
            start_time=datetime(2026, 4, 10, 10, 1, 40),
            end_time=datetime(2026, 4, 10, 10, 1, 50),
            duration=10.0,
            packet_count=5000,
            packet_rate=500.0,  # 50x normal
            byte_volume=2500000,
            byte_rate=250000.0,
            avg_packet_size=500.0,
            min_packet_size=54,
            max_packet_size=1500,
            unique_src_ips=50,  # also unusually high
            unique_dst_ips=3,
            dst_port_entropy=1.2,
            syn_count=100,
            rst_count=1,
            fin_count=4,
            syn_ratio=0.02,
            rst_ratio=0.0002,
        )
        all_features = normal_window_features + [spike]
        results = detector.detect(all_features)

        # the last window (the spike) should be flagged
        spike_result = results[-1]
        assert spike_result.is_anomalous
        assert spike_result.anomaly_score > 0

        flagged_features = {a.feature for a in spike_result.anomalies}
        assert "packet_rate" in flagged_features

    def test_port_scan_detected(self, normal_window_features):
        """High per-source port entropy should trigger scan detection."""
        config = DetectionConfig(port_entropy_threshold=3.0, min_datapoints=5)
        detector = AnomalyDetector(config=config)

        scan_window = WindowFeatures(
            window_idx=10,
            start_time=datetime(2026, 4, 10, 10, 1, 40),
            end_time=datetime(2026, 4, 10, 10, 1, 50),
            duration=10.0,
            packet_count=100,
            packet_rate=10.0,
            byte_volume=50000,
            byte_rate=5000.0,
            avg_packet_size=500.0,
            min_packet_size=54,
            max_packet_size=1500,
            unique_src_ips=5,
            unique_dst_ips=3,
            dst_port_entropy=5.0,
            src_port_entropy_per_ip={"10.99.99.99": 6.2},  # scanning
            syn_count=5,
            rst_count=1,
            fin_count=4,
            syn_ratio=0.05,
            rst_ratio=0.01,
        )
        all_features = normal_window_features + [scan_window]
        results = detector.detect(all_features)

        scan_result = results[-1]
        assert scan_result.is_anomalous
        scan_flags = [a for a in scan_result.anomalies if a.feature == "port_scan_detected"]
        assert len(scan_flags) > 0

    def test_baseline_computed(self, normal_window_features):
        detector = AnomalyDetector()
        detector.detect(normal_window_features)

        baseline = detector.get_baseline_summary()
        assert "packet_rate" in baseline
        assert "mean" in baseline["packet_rate"]

    def test_severity_scoring(self):
        detector = AnomalyDetector()

        # z-score > 5 should give highest severity
        score_high = detector._compute_severity(6.0, True)
        score_low = detector._compute_severity(2.9, False)
        assert score_high > score_low

    def test_detect_single_uses_existing_baseline(self, normal_window_features):
        detector = AnomalyDetector()
        detector.detect(normal_window_features)

        single = WindowFeatures(
            window_idx=99, start_time=None, end_time=None, duration=10.0,
            packet_count=10000, packet_rate=1000.0,
            byte_volume=5000000, byte_rate=500000.0,
            avg_packet_size=500.0, min_packet_size=54, max_packet_size=1500,
            unique_src_ips=100, unique_dst_ips=50,
            dst_port_entropy=6.0, syn_count=500, rst_count=300,
            fin_count=0, syn_ratio=0.05, rst_ratio=0.03,
        )
        result = detector.detect_single(single)
        assert result.is_anomalous
