# net_anomaly/visualizer.py

"""Dashboard generation using Plotly.

Produces a self-contained HTML file with interactive charts. No server needed.
"""

from __future__ import annotations

import logging
import os
from typing import Sequence

from net_anomaly.config import OutputConfig
from net_anomaly.exceptions import VisualizationError
from net_anomaly.models import CaptureSummary, WindowResult
from net_anomaly.utils import format_bytes

logger = logging.getLogger(__name__)

try:
    import plotly.graph_objects as go
    import plotly.io as pio
    from plotly.subplots import make_subplots
except ImportError as e:
    raise ImportError(
        "plotly is required for visualization. "
        "Install with: pip install plotly"
    ) from e


class DashboardGenerator:
    """Generates an interactive HTML dashboard from detection results."""

    def __init__(self, config: OutputConfig | None = None) -> None:
        self._config = config or OutputConfig()

    def generate(
        self,
        results: Sequence[WindowResult],
        summary: CaptureSummary | dict,
        output_dir: str | None = None,
    ) -> str:
        """Build the full dashboard and save to HTML.

        Args:
            results: Anomaly detection results per window.
            summary: Capture summary for the title bar.
            output_dir: Override output directory.

        Returns:
            Path to the generated HTML file.

        Raises:
            VisualizationError: If dashboard generation fails.
        """
        out_dir = output_dir or self._config.output_dir
        os.makedirs(out_dir, exist_ok=True)

        try:
            fig = self._build_figure(results, summary)
            filepath = os.path.join(out_dir, self._config.dashboard_filename)
            pio.write_html(fig, filepath, include_plotlyjs=True)
            logger.info(f"Dashboard saved to {filepath}")
            return filepath
        except Exception as e:
            raise VisualizationError(f"Dashboard generation failed: {e}") from e

    def _build_figure(
        self,
        results: Sequence[WindowResult],
        summary: CaptureSummary | dict,
    ) -> go.Figure:
        """Construct the Plotly figure with all subplots."""
        fig = make_subplots(
            rows=4, cols=2,
            subplot_titles=(
                "Packet Rate Over Time",
                "Byte Volume Over Time",
                "Protocol Distribution",
                "Anomaly Score Timeline",
                "TCP Flag Analysis",
                "Port Entropy",
                "Unique IPs",
                "Packet Size Distribution",
            ),
            vertical_spacing=0.08,
            horizontal_spacing=0.1,
            specs=[
                [{}, {}],
                [{"type": "pie"}, {}],
                [{}, {}],
                [{}, {}],
            ],
        )

        title = self._make_title(summary)
        cfg = self._config

        fig.update_layout(
            template=cfg.plotly_template,
            title_text=title,
            title_x=0.5,
            height=1600,
            showlegend=True,
            paper_bgcolor=cfg.background_color,
            plot_bgcolor="#16213e",
            font=dict(color="#e0e0e0"),
        )

        times = self._get_time_labels(results)
        colors = self._get_anomaly_colors(results)

        self._add_packet_rate(fig, results, times, colors)
        self._add_byte_rate(fig, results, times, colors)
        self._add_protocol_pie(fig, results)
        self._add_anomaly_scores(fig, results, times)
        self._add_tcp_flags(fig, results, times)
        self._add_port_entropy(fig, results, times, colors)
        self._add_unique_ips(fig, results, times)
        self._add_packet_sizes(fig, results, times)

        return fig

    def _make_title(self, summary: CaptureSummary | dict) -> str:
        if isinstance(summary, dict):
            pkts = summary.get("total_packets", "N/A")
            total_bytes = summary.get("total_bytes", 0)
            dur = summary.get("duration_seconds", 0)
        else:
            pkts = summary.total_packets
            total_bytes = summary.total_bytes
            dur = summary.duration_seconds

        return (
            f"Network Traffic Analysis | "
            f"{pkts:,} packets | {format_bytes(total_bytes)} | "
            f"{dur:.0f}s capture"
        )

    def _get_time_labels(self, results: Sequence[WindowResult]) -> list[str]:
        labels: list[str] = []
        for r in results:
            st = r.features.start_time
            if st:
                labels.append(st.strftime("%H:%M:%S"))
            else:
                labels.append(f"w{r.features.window_idx}")
        return labels

    def _get_anomaly_colors(self, results: Sequence[WindowResult]) -> list[str]:
        return [
            self._config.anomaly_color if r.is_anomalous else self._config.normal_color
            for r in results
        ]

    def _add_packet_rate(
        self, fig: go.Figure, results: Sequence[WindowResult],
        times: list[str], colors: list[str],
    ) -> None:
        fig.add_trace(
            go.Bar(
                x=times,
                y=[r.features.packet_rate for r in results],
                marker_color=colors,
                name="Packet Rate",
                hovertemplate="Time: %{x}<br>Rate: %{y:.0f} pkt/s<extra></extra>",
            ),
            row=1, col=1,
        )

    def _add_byte_rate(
        self, fig: go.Figure, results: Sequence[WindowResult],
        times: list[str], colors: list[str],
    ) -> None:
        fig.add_trace(
            go.Scatter(
                x=times,
                y=[r.features.byte_rate for r in results],
                mode="lines+markers",
                line=dict(color=self._config.normal_color, width=2),
                marker=dict(color=colors, size=6),
                name="Byte Rate",
                hovertemplate="Time: %{x}<br>Rate: %{y:.0f} B/s<extra></extra>",
            ),
            row=1, col=2,
        )

    def _add_protocol_pie(
        self, fig: go.Figure, results: Sequence[WindowResult],
    ) -> None:
        proto_totals: dict[str, int] = {}
        for r in results:
            for proto, count in r.features.protocol_counts.items():
                proto_totals[proto] = proto_totals.get(proto, 0) + count

        if not proto_totals:
            return

        color_map = {
            "TCP": "#4a90d9", "UDP": "#50c878", "ICMP": "#f5a623",
            "DNS": "#7b68ee", "HTTP": "#e74c3c", "HTTPS": "#2ecc71",
            "SSH": "#e67e22", "FTP": "#9b59b6",
        }
        protos = list(proto_totals.keys())
        counts = list(proto_totals.values())

        fig.add_trace(
            go.Pie(
                labels=protos,
                values=counts,
                marker=dict(colors=[color_map.get(p, "#95a5a6") for p in protos]),
                textinfo="percent+label",
                hole=0.3,
            ),
            row=2, col=1,
        )

    def _add_anomaly_scores(
        self, fig: go.Figure, results: Sequence[WindowResult],
        times: list[str],
    ) -> None:
        scores = [r.anomaly_score for r in results]

        hover_texts: list[str] = []
        for r in results:
            if r.anomalies:
                reasons = [a.reason for a in r.anomalies[:3]]
                text = "<br>".join(reasons)
                if len(r.anomalies) > 3:
                    text += f"<br>...and {len(r.anomalies) - 3} more"
            else:
                text = "No anomalies"
            hover_texts.append(text)

        fig.add_trace(
            go.Bar(
                x=times, y=scores,
                marker_color=[
                    self._config.anomaly_color if s > 0 else "#333333"
                    for s in scores
                ],
                name="Anomaly Score",
                hovertext=hover_texts,
                hovertemplate="Time: %{x}<br>Score: %{y:.1f}<br>%{hovertext}<extra></extra>",
            ),
            row=2, col=2,
        )

    def _add_tcp_flags(
        self, fig: go.Figure, results: Sequence[WindowResult],
        times: list[str],
    ) -> None:
        for attr, color, name in [
            ("syn_count", "#e74c3c", "SYN"),
            ("rst_count", "#f39c12", "RST"),
            ("fin_count", "#3498db", "FIN"),
        ]:
            fig.add_trace(
                go.Scatter(
                    x=times,
                    y=[getattr(r.features, attr) for r in results],
                    mode="lines",
                    name=name,
                    line=dict(color=color, width=1.5),
                ),
                row=3, col=1,
            )

    def _add_port_entropy(
        self, fig: go.Figure, results: Sequence[WindowResult],
        times: list[str], colors: list[str],
    ) -> None:
        fig.add_trace(
            go.Scatter(
                x=times,
                y=[r.features.dst_port_entropy for r in results],
                mode="lines+markers",
                name="Port Entropy",
                line=dict(color="#9b59b6", width=2),
                marker=dict(color=colors, size=5),
            ),
            row=3, col=2,
        )
        fig.add_hline(
            y=3.5, line_dash="dash", line_color="#ff6b6b",
            annotation_text="Scan threshold", row=3, col=2,
        )

    def _add_unique_ips(
        self, fig: go.Figure, results: Sequence[WindowResult],
        times: list[str],
    ) -> None:
        fig.add_trace(
            go.Scatter(
                x=times,
                y=[r.features.unique_src_ips for r in results],
                mode="lines", name="Src IPs",
                line=dict(color="#2ecc71", width=2),
            ),
            row=4, col=1,
        )
        fig.add_trace(
            go.Scatter(
                x=times,
                y=[r.features.unique_dst_ips for r in results],
                mode="lines", name="Dst IPs",
                line=dict(color="#e74c3c", width=2),
            ),
            row=4, col=1,
        )

    def _add_packet_sizes(
        self, fig: go.Figure, results: Sequence[WindowResult],
        times: list[str],
    ) -> None:
        fig.add_trace(
            go.Scatter(
                x=times,
                y=[r.features.avg_packet_size for r in results],
                mode="lines", name="Avg Size",
                line=dict(color="#4a90d9", width=2),
                fill="tozeroy",
                fillcolor="rgba(74, 144, 217, 0.1)",
            ),
            row=4, col=2,
        )
