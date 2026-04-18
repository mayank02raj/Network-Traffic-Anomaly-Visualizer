# net_anomaly/config.py

"""Central configuration with defaults and validation."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class CaptureConfig:
    interface: str = "eth0"
    duration: int = 60
    snap_length: int = 65535
    bpf_filter: str = ""


@dataclass
class DetectionConfig:
    time_window: int = 10
    zscore_threshold: float = 2.8
    iqr_multiplier: float = 1.5
    min_datapoints: int = 5
    rolling_window_size: int = 6
    port_entropy_threshold: float = 3.5

    def __post_init__(self) -> None:
        if self.zscore_threshold <= 0:
            raise ValueError(f"zscore_threshold must be positive, got {self.zscore_threshold}")
        if self.iqr_multiplier <= 0:
            raise ValueError(f"iqr_multiplier must be positive, got {self.iqr_multiplier}")
        if self.time_window < 1:
            raise ValueError(f"time_window must be >= 1, got {self.time_window}")
        if self.min_datapoints < 2:
            raise ValueError(f"min_datapoints must be >= 2, got {self.min_datapoints}")


@dataclass
class OutputConfig:
    output_dir: str = "output"
    dashboard_filename: str = "dashboard.html"
    plotly_template: str = "plotly_dark"
    max_timeline_points: int = 500
    anomaly_color: str = "#ff4444"
    normal_color: str = "#4a90d9"
    background_color: str = "#1a1a2e"


@dataclass
class StreamConfig:
    """Settings for streaming / long-running capture mode."""
    enabled: bool = False
    flush_interval: int = 30  # seconds between dashboard refreshes
    max_windows_in_memory: int = 1000


@dataclass
class AppConfig:
    """Top-level configuration container."""
    capture: CaptureConfig
    detection: DetectionConfig
    output: OutputConfig
    stream: StreamConfig

    @classmethod
    def defaults(cls) -> AppConfig:
        return cls(
            capture=CaptureConfig(),
            detection=DetectionConfig(),
            output=OutputConfig(),
            stream=StreamConfig(),
        )

    PROTOCOLS_TO_TRACK: tuple[str, ...] = (
        "TCP", "UDP", "ICMP", "DNS", "HTTP", "HTTPS", "SSH", "FTP",
    )
