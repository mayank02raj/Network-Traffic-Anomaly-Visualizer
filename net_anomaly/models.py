# net_anomaly/models.py

"""Data models for the anomaly detection pipeline.

Uses dataclasses instead of plain dicts so we get type safety,
IDE autocompletion, and cleaner interfaces between pipeline stages.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any


@dataclass(frozen=True, slots=True)
class PacketInfo:
    """Parsed network packet. Immutable after creation."""

    timestamp: datetime
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    length: int
    flags: str = ""

    def __post_init__(self) -> None:
        if self.length < 0:
            raise ValueError(f"Packet length cannot be negative: {self.length}")


@dataclass
class WindowFeatures:
    """Computed features for a single time window."""

    window_idx: int
    start_time: datetime | None
    end_time: datetime | None
    duration: float

    # volume metrics
    packet_count: int = 0
    packet_rate: float = 0.0
    byte_volume: int = 0
    byte_rate: float = 0.0

    # packet size stats
    avg_packet_size: float = 0.0
    min_packet_size: int = 0
    max_packet_size: int = 0
    std_packet_size: float = 0.0

    # protocol distribution
    protocol_counts: dict[str, int] = field(default_factory=dict)

    # IP diversity
    unique_src_ips: int = 0
    unique_dst_ips: int = 0

    # port analysis
    dst_port_entropy: float = 0.0
    src_port_entropy_per_ip: dict[str, float] = field(default_factory=dict)

    # TCP flags
    syn_count: int = 0
    rst_count: int = 0
    fin_count: int = 0
    syn_ratio: float = 0.0
    rst_ratio: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "window_idx": self.window_idx,
            "start_time": self.start_time.isoformat() if self.start_time else None,
            "end_time": self.end_time.isoformat() if self.end_time else None,
            "duration": round(self.duration, 3),
            "packet_count": self.packet_count,
            "packet_rate": round(self.packet_rate, 2),
            "byte_volume": self.byte_volume,
            "byte_rate": round(self.byte_rate, 2),
            "avg_packet_size": round(self.avg_packet_size, 1),
            "min_packet_size": self.min_packet_size,
            "max_packet_size": self.max_packet_size,
            "std_packet_size": round(self.std_packet_size, 2),
            "protocol_counts": self.protocol_counts,
            "unique_src_ips": self.unique_src_ips,
            "unique_dst_ips": self.unique_dst_ips,
            "dst_port_entropy": round(self.dst_port_entropy, 4),
            "src_port_entropy_per_ip": {
                k: round(v, 4) for k, v in self.src_port_entropy_per_ip.items()
            },
            "syn_count": self.syn_count,
            "rst_count": self.rst_count,
            "fin_count": self.fin_count,
            "syn_ratio": round(self.syn_ratio, 4),
            "rst_ratio": round(self.rst_ratio, 4),
        }


class AnomalySeverity(Enum):
    """Severity levels for detected anomalies."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @classmethod
    def from_score(cls, score: float) -> AnomalySeverity:
        if score >= 5.0:
            return cls.CRITICAL
        elif score >= 3.0:
            return cls.HIGH
        elif score >= 1.5:
            return cls.MEDIUM
        return cls.LOW


@dataclass
class AnomalyFlag:
    """A single anomaly detected in a window."""

    feature: str
    value: float
    baseline_mean: float
    zscore: float
    direction: str  # "high" or "low"
    severity: float
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "feature": self.feature,
            "value": round(self.value, 4),
            "baseline_mean": round(self.baseline_mean, 4),
            "zscore": round(self.zscore, 4),
            "direction": self.direction,
            "severity": round(self.severity, 2),
            "reason": self.reason,
        }


@dataclass
class WindowResult:
    """A window's features with anomaly detection results attached."""

    features: WindowFeatures
    anomalies: list[AnomalyFlag] = field(default_factory=list)
    anomaly_score: float = 0.0

    @property
    def is_anomalous(self) -> bool:
        return len(self.anomalies) > 0

    @property
    def severity(self) -> AnomalySeverity:
        return AnomalySeverity.from_score(self.anomaly_score)

    def to_dict(self) -> dict[str, Any]:
        result = self.features.to_dict()
        result["anomalies"] = [a.to_dict() for a in self.anomalies]
        result["is_anomalous"] = self.is_anomalous
        result["anomaly_score"] = round(self.anomaly_score, 4)
        result["severity"] = self.severity.value
        return result


@dataclass
class BaselineStats:
    """Statistical baseline for a single feature."""

    mean: float
    std: float
    q1: float
    q3: float
    iqr: float
    min_val: float
    max_val: float
    sample_count: int

    def to_dict(self) -> dict[str, float | int]:
        return {
            "mean": round(self.mean, 4),
            "std": round(self.std, 4),
            "q1": round(self.q1, 4),
            "q3": round(self.q3, 4),
            "iqr": round(self.iqr, 4),
            "min": round(self.min_val, 4),
            "max": round(self.max_val, 4),
            "sample_count": self.sample_count,
        }


@dataclass
class CaptureSummary:
    """Summary statistics for a packet capture."""

    total_packets: int
    total_bytes: int
    duration_seconds: float
    avg_pps: float
    protocols: dict[str, int]
    unique_src_ips: int
    unique_dst_ips: int
    start_time: datetime | None
    end_time: datetime | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "duration_seconds": round(self.duration_seconds, 2),
            "avg_pps": round(self.avg_pps, 2),
            "protocols": self.protocols,
            "unique_src_ips": self.unique_src_ips,
            "unique_dst_ips": self.unique_dst_ips,
            "start_time": self.start_time.isoformat() if self.start_time else None,
            "end_time": self.end_time.isoformat() if self.end_time else None,
        }
