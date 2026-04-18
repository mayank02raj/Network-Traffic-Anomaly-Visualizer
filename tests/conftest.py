# tests/conftest.py

"""Shared test fixtures."""

from __future__ import annotations

import pytest
from datetime import datetime, timedelta
from net_anomaly.models import PacketInfo, WindowFeatures


@pytest.fixture
def sample_packets() -> list[PacketInfo]:
    """Generate a realistic set of test packets."""
    base_time = datetime(2026, 4, 10, 10, 0, 0)
    packets = []

    # normal HTTP traffic
    for i in range(50):
        packets.append(PacketInfo(
            timestamp=base_time + timedelta(seconds=i * 0.5),
            src_ip="192.168.1.100",
            dst_ip="10.0.0.1",
            src_port=50000 + i,
            dst_port=80,
            protocol="HTTP",
            length=500 + (i % 200),
            flags="PA",
        ))

    # DNS queries
    for i in range(20):
        packets.append(PacketInfo(
            timestamp=base_time + timedelta(seconds=i * 1.2),
            src_ip="192.168.1.100",
            dst_ip="8.8.8.8",
            src_port=50000 + i,
            dst_port=53,
            protocol="DNS",
            length=72,
        ))

    # SSH session
    for i in range(15):
        packets.append(PacketInfo(
            timestamp=base_time + timedelta(seconds=10 + i * 0.3),
            src_ip="192.168.1.50",
            dst_ip="10.0.0.5",
            src_port=54321,
            dst_port=22,
            protocol="SSH",
            length=200 + (i * 10),
            flags="PA",
        ))

    return packets


@pytest.fixture
def scan_packets() -> list[PacketInfo]:
    """Packets that simulate a port scan from a single source."""
    base_time = datetime(2026, 4, 10, 10, 0, 0)
    packets = []

    # a single source hitting 100 different ports quickly
    for i in range(100):
        packets.append(PacketInfo(
            timestamp=base_time + timedelta(seconds=i * 0.05),
            src_ip="10.99.99.99",
            dst_ip="192.168.1.1",
            src_port=40000,
            dst_port=i + 1,  # sequential ports
            protocol="TCP",
            length=54,
            flags="S",  # SYN only
        ))

    return packets


@pytest.fixture
def normal_window_features() -> list[WindowFeatures]:
    """A sequence of 'normal' window features for baseline computation."""
    features = []
    for i in range(10):
        features.append(WindowFeatures(
            window_idx=i,
            start_time=datetime(2026, 4, 10, 10, 0, i * 10),
            end_time=datetime(2026, 4, 10, 10, 0, (i + 1) * 10),
            duration=10.0,
            packet_count=100 + (i % 20),
            packet_rate=10.0 + (i % 3),
            byte_volume=50000 + (i * 500),
            byte_rate=5000.0 + (i * 50),
            avg_packet_size=500.0,
            min_packet_size=54,
            max_packet_size=1500,
            unique_src_ips=5,
            unique_dst_ips=3,
            dst_port_entropy=1.2,
            syn_count=5,
            rst_count=1,
            fin_count=4,
            syn_ratio=0.05,
            rst_ratio=0.01,
        ))
    return features
