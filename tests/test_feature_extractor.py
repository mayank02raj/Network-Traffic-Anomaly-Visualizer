# tests/test_feature_extractor.py

import pytest
from datetime import datetime, timedelta

from net_anomaly.config import DetectionConfig
from net_anomaly.exceptions import FeatureExtractionError
from net_anomaly.feature_extractor import FeatureExtractor
from net_anomaly.models import PacketInfo


class TestFeatureExtractor:
    def test_basic_extraction(self, sample_packets):
        extractor = FeatureExtractor(DetectionConfig(time_window=10))
        features = extractor.extract(sample_packets)

        assert len(features) > 0
        for f in features:
            assert f.packet_count > 0
            assert f.packet_rate >= 0
            assert f.byte_volume > 0

    def test_empty_packets_raises(self):
        extractor = FeatureExtractor()
        with pytest.raises(FeatureExtractionError):
            extractor.extract([])

    def test_single_packet(self):
        pkt = PacketInfo(
            timestamp=datetime(2026, 4, 10, 10, 0, 0),
            src_ip="192.168.1.1", dst_ip="10.0.0.1",
            src_port=12345, dst_port=80,
            protocol="HTTP", length=500, flags="PA",
        )
        extractor = FeatureExtractor(DetectionConfig(time_window=10))
        features = extractor.extract([pkt])
        assert len(features) == 1
        assert features[0].packet_count == 1

    def test_window_splitting(self):
        """Packets 30s apart should land in different windows."""
        base = datetime(2026, 4, 10, 10, 0, 0)
        packets = [
            PacketInfo(
                timestamp=base + timedelta(seconds=i * 15),
                src_ip="1.1.1.1", dst_ip="2.2.2.2",
                src_port=1000, dst_port=80,
                protocol="TCP", length=100,
            )
            for i in range(4)
        ]
        extractor = FeatureExtractor(DetectionConfig(time_window=10))
        features = extractor.extract(packets)
        assert len(features) >= 3  # at least 3 windows for 45s of data

    def test_protocol_counting(self, sample_packets):
        extractor = FeatureExtractor(DetectionConfig(time_window=100))
        features = extractor.extract(sample_packets)

        # with a large window, all packets should be in one window
        assert len(features) >= 1
        total_protos = {}
        for f in features:
            for proto, count in f.protocol_counts.items():
                total_protos[proto] = total_protos.get(proto, 0) + count

        assert "HTTP" in total_protos
        assert "DNS" in total_protos
        assert "SSH" in total_protos

    def test_port_entropy_scan_detection(self, scan_packets):
        """Port scan packets should produce high port entropy."""
        extractor = FeatureExtractor(DetectionConfig(time_window=60))
        features = extractor.extract(scan_packets)

        assert len(features) >= 1
        assert features[0].dst_port_entropy > 3.0

    def test_syn_ratio_computation(self, scan_packets):
        """All-SYN packets should produce high SYN ratio."""
        extractor = FeatureExtractor(DetectionConfig(time_window=60))
        features = extractor.extract(scan_packets)

        assert features[0].syn_ratio > 0.9

    def test_incremental_extraction(self, sample_packets):
        extractor = FeatureExtractor()
        result = extractor.extract_incremental(sample_packets[:10], window_idx=0)
        assert result.window_idx == 0
        assert result.packet_count == 10
