# net_anomaly/detector.py

"""Statistical anomaly detection on window features.

Two detection methods run in parallel:
  1. Z-score: Parametric. Flags values that deviate significantly from
     the mean. Works well when the underlying distribution is roughly normal.
  2. IQR: Non-parametric. Uses quartiles, so it's robust to outliers and
     doesn't assume normality.

A window is flagged if EITHER method triggers on ANY tracked feature.
"""

from __future__ import annotations

import logging
from copy import deepcopy
from typing import Sequence

from net_anomaly.config import DetectionConfig
from net_anomaly.exceptions import InsufficientDataError
from net_anomaly.models import (
    AnomalyFlag,
    BaselineStats,
    WindowFeatures,
    WindowResult,
)

logger = logging.getLogger(__name__)

# features we actually run detection on
DETECTION_FEATURES: tuple[str, ...] = (
    "packet_rate",
    "byte_rate",
    "unique_src_ips",
    "unique_dst_ips",
    "dst_port_entropy",
    "syn_ratio",
    "rst_ratio",
    "avg_packet_size",
)

_EXPLANATIONS: dict[str, dict[str, str]] = {
    "packet_rate": {
        "high": "Packet rate ({value:.0f}/s) is unusually high (baseline: {mean:.0f}/s). Could indicate a flood or scan.",
        "low": "Packet rate dropped to {value:.0f}/s (baseline: {mean:.0f}/s). Possible outage or filtering.",
    },
    "byte_rate": {
        "high": "Traffic volume spiked to {value:.0f} B/s (baseline: {mean:.0f} B/s). Large transfer or exfiltration?",
        "low": "Traffic volume unusually low at {value:.0f} B/s.",
    },
    "dst_port_entropy": {
        "high": "High destination port diversity (entropy: {value:.2f}). Often indicates port scanning.",
        "low": "Very low port entropy ({value:.2f}). All traffic targeting same port.",
    },
    "syn_ratio": {
        "high": "SYN ratio at {value:.1%} (baseline: {mean:.1%}). Possible SYN scan or SYN flood.",
        "low": "",
    },
    "rst_ratio": {
        "high": "High RST ratio ({value:.1%}). Many connections rejected -- possible scan of closed ports.",
        "low": "",
    },
    "unique_src_ips": {
        "high": "Spike in unique source IPs ({value:.0f} vs baseline {mean:.0f}). DDoS or new hosts?",
        "low": "Fewer source IPs than usual ({value:.0f}).",
    },
    "unique_dst_ips": {
        "high": "Many unique destinations ({value:.0f}). Could be reconnaissance.",
        "low": "Traffic concentrated to fewer destinations than usual.",
    },
    "avg_packet_size": {
        "high": "Unusually large packets (avg {value:.0f}B). Data exfil or tunneling?",
        "low": "Very small packets (avg {value:.0f}B). Keepalives or empty scan probes.",
    },
}


class AnomalyDetector:
    """Statistical anomaly detector for network traffic windows."""

    def __init__(self, config: DetectionConfig | None = None) -> None:
        self._config = config or DetectionConfig()
        self._baseline: dict[str, BaselineStats] = {}

    @property
    def baseline(self) -> dict[str, BaselineStats]:
        return self._baseline

    def detect(
        self,
        features_list: Sequence[WindowFeatures],
        *,
        raise_on_insufficient: bool = False,
    ) -> list[WindowResult]:
        """Run anomaly detection on a list of window features.

        Args:
            features_list: Sequence of computed window features.
            raise_on_insufficient: If True, raise instead of returning
                unannotated results when data is insufficient.

        Returns:
            List of WindowResult objects with anomaly annotations.

        Raises:
            InsufficientDataError: If raise_on_insufficient and not enough data.
        """
        n = len(features_list)
        min_needed = self._config.min_datapoints

        if n < min_needed:
            msg = f"Only {n} windows, need at least {min_needed}"
            if raise_on_insufficient:
                raise InsufficientDataError(have=n, need=min_needed)

            logger.warning(f"{msg}. Returning results without anomaly flags.")
            return [
                WindowResult(features=f, anomalies=[], anomaly_score=0.0)
                for f in features_list
            ]

        self._compute_baseline(features_list)

        results = [self._check_window(f) for f in features_list]
        results = self._check_port_scanning(results)

        anomaly_count = sum(1 for r in results if r.is_anomalous)
        logger.info(f"Detection complete: {anomaly_count}/{len(results)} windows flagged")

        return results

    def detect_single(self, features: WindowFeatures) -> WindowResult:
        """Detect anomalies in a single window against existing baseline.

        Used in streaming mode. Baseline must have been computed already.

        Raises:
            DetectionError: If no baseline has been computed.
        """
        if not self._baseline:
            return WindowResult(features=features, anomalies=[], anomaly_score=0.0)

        result = self._check_window(features)
        return self._check_port_scanning([result])[0]

    def update_baseline(self, features_list: Sequence[WindowFeatures]) -> None:
        """Recompute baseline from a new set of features.

        Call this periodically in streaming mode to adapt to
        changing traffic patterns.
        """
        self._compute_baseline(features_list)

    def _compute_baseline(self, features_list: Sequence[WindowFeatures]) -> None:
        """Compute mean, std, and quartiles for each tracked feature."""
        self._baseline = {}

        for feat_name in DETECTION_FEATURES:
            values = [
                getattr(f, feat_name) for f in features_list
                if getattr(f, feat_name, None) is not None
            ]
            if len(values) < 2:
                continue

            n = len(values)
            mean = sum(values) / n
            variance = sum((x - mean) ** 2 for x in values) / max(n - 1, 1)
            std = variance ** 0.5

            sorted_vals = sorted(values)
            q1_idx = max(int(n * 0.25), 0)
            q3_idx = min(int(n * 0.75), n - 1)
            q1 = sorted_vals[q1_idx]
            q3 = sorted_vals[q3_idx]

            self._baseline[feat_name] = BaselineStats(
                mean=mean,
                std=std,
                q1=q1,
                q3=q3,
                iqr=q3 - q1,
                min_val=min(values),
                max_val=max(values),
                sample_count=n,
            )

    def _check_window(self, features: WindowFeatures) -> WindowResult:
        """Check a single window's features against baseline."""
        anomalies: list[AnomalyFlag] = []
        total_score = 0.0

        for feat_name in DETECTION_FEATURES:
            if feat_name not in self._baseline:
                continue

            value = getattr(features, feat_name, 0.0)
            stats = self._baseline[feat_name]

            # z-score check
            zscore = 0.0
            if stats.std > 0:
                zscore = abs(value - stats.mean) / stats.std

            # IQR check
            iqr_lower = stats.q1 - (self._config.iqr_multiplier * stats.iqr)
            iqr_upper = stats.q3 + (self._config.iqr_multiplier * stats.iqr)
            iqr_outlier = value < iqr_lower or value > iqr_upper

            if zscore > self._config.zscore_threshold or iqr_outlier:
                direction = "high" if value > stats.mean else "low"
                severity = self._compute_severity(zscore, iqr_outlier)
                total_score += severity

                reason = self._explain(feat_name, direction, value, stats.mean)

                anomalies.append(AnomalyFlag(
                    feature=feat_name,
                    value=value,
                    baseline_mean=stats.mean,
                    zscore=zscore,
                    direction=direction,
                    severity=severity,
                    reason=reason,
                ))

        return WindowResult(
            features=features,
            anomalies=anomalies,
            anomaly_score=round(total_score, 4),
        )

    def _compute_severity(self, zscore: float, iqr_outlier: bool) -> float:
        """Score severity. Higher = worse."""
        score = 0.0
        if zscore > 5:
            score += 3.0
        elif zscore > 4:
            score += 2.0
        elif zscore > 3:
            score += 1.5
        elif zscore > self._config.zscore_threshold:
            score += 1.0

        if iqr_outlier:
            score += 0.5

        return score

    def _explain(
        self, feature: str, direction: str, value: float, mean: float
    ) -> str:
        """Generate human-readable explanation for an anomaly."""
        templates = _EXPLANATIONS.get(feature, {})
        template = templates.get(direction, "")
        if not template:
            return f"{feature} is abnormally {direction}"

        return template.format(value=value, mean=mean)

    def _check_port_scanning(self, results: list[WindowResult]) -> list[WindowResult]:
        """Flag windows where a single source hits many distinct ports."""
        threshold = self._config.port_entropy_threshold

        for result in results:
            port_ent = result.features.src_port_entropy_per_ip
            for src_ip, entropy in port_ent.items():
                if entropy > threshold:
                    flag = AnomalyFlag(
                        feature="port_scan_detected",
                        value=entropy,
                        baseline_mean=0.0,
                        zscore=0.0,
                        direction="high",
                        severity=2.5,
                        reason=(
                            f"Source {src_ip} targeting many distinct ports "
                            f"(entropy: {entropy:.2f}). Likely port scan."
                        ),
                    )
                    result.anomalies.append(flag)
                    result.anomaly_score += 2.5

        return results

    def get_baseline_summary(self) -> dict[str, dict[str, float | int]]:
        """Return baseline stats for reporting."""
        return {k: v.to_dict() for k, v in self._baseline.items()}
