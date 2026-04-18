# net_anomaly/exceptions.py

"""Custom exceptions for the network anomaly visualizer.

Hierarchy:
    NetAnomalyError
    ├── CaptureError
    │   ├── InterfaceNotFoundError
    │   ├── PermissionDeniedError
    │   └── PcapReadError
    ├── FeatureExtractionError
    ├── DetectionError
    │   └── InsufficientDataError
    └── VisualizationError
"""


class NetAnomalyError(Exception):
    """Base exception for all net_anomaly errors."""


class CaptureError(NetAnomalyError):
    """Raised when packet capture fails."""


class InterfaceNotFoundError(CaptureError):
    """Raised when the specified network interface doesn't exist."""

    def __init__(self, interface: str) -> None:
        self.interface = interface
        super().__init__(
            f"Network interface '{interface}' not found. "
            f"Check available interfaces with 'ip link show' or 'ifconfig'."
        )


class PermissionDeniedError(CaptureError):
    """Raised when capture lacks required privileges."""

    def __init__(self, interface: str) -> None:
        self.interface = interface
        super().__init__(
            f"Permission denied for capture on '{interface}'. "
            f"Run with sudo or add CAP_NET_RAW capability."
        )


class PcapReadError(CaptureError):
    """Raised when a pcap file cannot be read."""

    def __init__(self, filepath: str, reason: str = "") -> None:
        self.filepath = filepath
        msg = f"Failed to read pcap file: {filepath}"
        if reason:
            msg += f" ({reason})"
        super().__init__(msg)


class FeatureExtractionError(NetAnomalyError):
    """Raised when feature extraction fails."""


class DetectionError(NetAnomalyError):
    """Raised when anomaly detection fails."""


class InsufficientDataError(DetectionError):
    """Raised when there aren't enough data points for detection."""

    def __init__(self, have: int, need: int) -> None:
        self.have = have
        self.need = need
        super().__init__(
            f"Insufficient data for anomaly detection: "
            f"have {have} windows, need at least {need}."
        )


class VisualizationError(NetAnomalyError):
    """Raised when dashboard generation fails."""
