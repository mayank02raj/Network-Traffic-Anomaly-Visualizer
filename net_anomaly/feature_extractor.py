# net_anomaly/feature_extractor.py

"""Flow-level feature extraction from parsed packets.

Takes a sequence of PacketInfo objects and computes per-window features
suitable for statistical anomaly detection.
"""

from __future__ import annotations

import logging
import math
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Sequence

from net_anomaly.config import DetectionConfig
from net_anomaly.exceptions import FeatureExtractionError
from net_anomaly.models import PacketInfo, WindowFeatures
from net_anomaly.utils import calculate_entropy, calculate_std

logger = logging.getLogger(__name__)


class FeatureExtractor:
    """Extracts flow-level features per time window.

    Each window is a fixed-duration slice of the capture. Within each
    window we compute volume metrics, protocol distribution, IP diversity,
    port entropy, and TCP flag analysis.
    """

    def __init__(self, config: DetectionConfig | None = None) -> None:
        self._config = config or DetectionConfig()
        self._window_size = self._config.time_window

    def extract(self, packets: Sequence[PacketInfo]) -> list[WindowFeatures]:
        """Main entry point.

        Args:
            packets: Parsed packet sequence (must be non-empty).

        Returns:
            List of WindowFeatures, one per time window.

        Raises:
            FeatureExtractionError: If extraction fails.
        """
        if not packets:
            raise FeatureExtractionError("Cannot extract features from empty packet list")

        try:
            windows = self._split_into_windows(packets)
            logger.info(f"Split {len(packets)} packets into {len(windows)} windows")

            features = [
                self._compute_window_features(window_pkts, idx)
                for idx, window_pkts in enumerate(windows)
            ]
            return features

        except FeatureExtractionError:
            raise
        except Exception as e:
            raise FeatureExtractionError(f"Feature extraction failed: {e}") from e

    def extract_incremental(self, packets: Sequence[PacketInfo], window_idx: int) -> WindowFeatures:
        """Extract features for a single batch of packets.

        Used in streaming mode where we process one window at a time.
        """
        return self._compute_window_features(list(packets), window_idx)

    def _split_into_windows(
        self, packets: Sequence[PacketInfo]
    ) -> list[list[PacketInfo]]:
        """Bin packets into fixed-size time windows."""
        sorted_pkts = sorted(packets, key=lambda p: p.timestamp)
        window_delta = timedelta(seconds=self._window_size)

        windows: list[list[PacketInfo]] = []
        current_window: list[PacketInfo] = []
        window_start = sorted_pkts[0].timestamp

        for pkt in sorted_pkts:
            while pkt.timestamp >= window_start + window_delta:
                windows.append(current_window)
                current_window = []
                window_start += window_delta
            current_window.append(pkt)

        # flush the last partial window
        if current_window:
            windows.append(current_window)

        return windows

    def _compute_window_features(
        self, packets: list[PacketInfo], window_idx: int
    ) -> WindowFeatures:
        """Compute all features for a single time window."""
        if not packets:
            return WindowFeatures(
                window_idx=window_idx,
                start_time=None,
                end_time=None,
                duration=0.0,
            )

        timestamps = [p.timestamp for p in packets]
        start = min(timestamps)
        end = max(timestamps)
        duration = max((end - start).total_seconds(), 0.001)

        pkt_count = len(packets)
        total_bytes = sum(p.length for p in packets)

        # protocol counts
        proto_counts: dict[str, int] = defaultdict(int)
        for p in packets:
            proto_counts[p.protocol] += 1

        # IP diversity
        src_ips = {p.src_ip for p in packets}
        dst_ips = {p.dst_ip for p in packets}

        # port entropy
        dst_ports = [p.dst_port for p in packets if p.dst_port > 0]
        port_entropy = calculate_entropy(dst_ports)

        # per-source port entropy for scan detection
        src_ip_packets: dict[str, list[PacketInfo]] = defaultdict(list)
        for p in packets:
            src_ip_packets[p.src_ip].append(p)

        src_port_entropy: dict[str, float] = {}
        for src_ip, pkts in src_ip_packets.items():
            ports = [p.dst_port for p in pkts if p.dst_port > 0]
            if len(ports) > 2:
                src_port_entropy[src_ip] = calculate_entropy(ports)

        # TCP flag counts
        syn_count = sum(1 for p in packets if "S" in p.flags and "A" not in p.flags)
        rst_count = sum(1 for p in packets if "R" in p.flags)
        fin_count = sum(1 for p in packets if "F" in p.flags)

        # packet size statistics
        sizes = [float(p.length) for p in packets]
        avg_size = sum(sizes) / len(sizes)
        std_size = calculate_std(sizes)

        return WindowFeatures(
            window_idx=window_idx,
            start_time=start,
            end_time=end,
            duration=round(duration, 3),
            packet_count=pkt_count,
            packet_rate=round(pkt_count / duration, 2),
            byte_volume=total_bytes,
            byte_rate=round(total_bytes / duration, 2),
            avg_packet_size=round(avg_size, 1),
            min_packet_size=min(p.length for p in packets),
            max_packet_size=max(p.length for p in packets),
            std_packet_size=round(std_size, 2),
            protocol_counts=dict(proto_counts),
            unique_src_ips=len(src_ips),
            unique_dst_ips=len(dst_ips),
            dst_port_entropy=round(port_entropy, 4),
            src_port_entropy_per_ip={
                k: round(v, 4) for k, v in src_port_entropy.items()
            },
            syn_count=syn_count,
            rst_count=rst_count,
            fin_count=fin_count,
            syn_ratio=round(syn_count / max(pkt_count, 1), 4),
            rst_ratio=round(rst_count / max(pkt_count, 1), 4),
        )
