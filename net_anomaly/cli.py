# net_anomaly/cli.py

"""Command-line interface for the anomaly visualizer."""

from __future__ import annotations

import argparse
import logging
import sys
import time

from net_anomaly import __version__
from net_anomaly.capture import PacketCapture
from net_anomaly.config import AppConfig, DetectionConfig, OutputConfig
from net_anomaly.detector import AnomalyDetector
from net_anomaly.feature_extractor import FeatureExtractor
from net_anomaly.models import WindowResult
from net_anomaly.utils import format_bytes, load_results, save_results, setup_logging
from net_anomaly.visualizer import DashboardGenerator

logger = logging.getLogger(__name__)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Network Traffic Anomaly Visualizer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    # input source
    input_group = parser.add_mutually_exclusive_group(required=True)
    input_group.add_argument("--pcap", "-p", help="Path to a pcap/pcapng file")
    input_group.add_argument("--interface", "-i", help="Network interface for live capture (requires root)")
    input_group.add_argument("--load-json", "-l", help="Load results from a previous run")

    # capture options
    parser.add_argument("--duration", "-d", type=int, default=60, help="Capture duration in seconds (default: 60)")
    parser.add_argument("--filter", "-f", default="", help="BPF filter expression")

    # detection options
    parser.add_argument("--zscore", "-z", type=float, default=2.8, help="Z-score threshold (default: 2.8)")
    parser.add_argument("--iqr-multiplier", type=float, default=1.5, help="IQR multiplier (default: 1.5)")
    parser.add_argument("--window", "-w", type=int, default=10, help="Time window in seconds (default: 10)")
    parser.add_argument("--min-datapoints", type=int, default=5, help="Minimum windows before detection (default: 5)")
    parser.add_argument("--port-entropy-threshold", type=float, default=3.5, help="Port scan entropy threshold (default: 3.5)")

    # streaming
    parser.add_argument("--stream", action="store_true", help="Enable streaming mode for long captures")
    parser.add_argument("--flush-interval", type=int, default=30, help="Dashboard refresh interval in streaming mode (default: 30s)")

    # output options
    parser.add_argument("--output-dir", "-o", default="output", help="Output directory (default: output/)")
    parser.add_argument("--dashboard-only", action="store_true", help="Only generate dashboard (use with --load-json)")
    parser.add_argument("--no-dashboard", action="store_true", help="Skip dashboard, output JSON only")
    parser.add_argument("--verbose", "-v", action="store_true", help="Debug logging")

    return parser


def run(args: argparse.Namespace) -> int:
    """Main pipeline. Returns exit code."""
    setup_logging(verbose=args.verbose)

    # load from previous run
    if args.load_json:
        return _handle_load_json(args)

    detection_config = DetectionConfig(
        time_window=args.window,
        zscore_threshold=args.zscore,
        iqr_multiplier=args.iqr_multiplier,
        min_datapoints=args.min_datapoints,
        port_entropy_threshold=args.port_entropy_threshold,
    )
    output_config = OutputConfig(output_dir=args.output_dir)

    # step 1: capture
    start_time = time.time()
    cap = PacketCapture(
        interface=args.interface,
        pcap_file=args.pcap,
        bpf_filter=args.filter,
    )

    if args.pcap:
        packets = cap.read_pcap()
    else:
        packets = cap.capture_live(duration=args.duration)

    if not packets:
        logger.error("No packets captured. Nothing to analyze.")
        return 1

    summary = cap.get_summary()
    _print_capture_summary(summary)

    # step 2: feature extraction
    extractor = FeatureExtractor(config=detection_config)
    features = extractor.extract(packets)

    if not features:
        logger.error("Feature extraction produced no results.")
        return 1

    # step 3: anomaly detection
    detector = AnomalyDetector(config=detection_config)
    results = detector.detect(features)

    # step 4: save results
    json_path = save_results(
        {
            "capture_summary": summary.to_dict(),
            "baseline": detector.get_baseline_summary(),
            "windows": [r.to_dict() for r in results],
        },
        args.output_dir,
    )
    print(f"\n  Results saved: {json_path}")

    _print_anomaly_summary(results)

    # step 5: dashboard
    if not args.no_dashboard:
        dashboard = DashboardGenerator(config=output_config)
        dash_path = dashboard.generate(results, summary, output_dir=args.output_dir)
        print(f"  Dashboard: {dash_path}")

    elapsed = time.time() - start_time
    print(f"  Completed in {elapsed:.1f}s\n")
    return 0


def _handle_load_json(args: argparse.Namespace) -> int:
    """Handle the --load-json case."""
    logger.info(f"Loading previous results from {args.load_json}")
    data = load_results(args.load_json)

    if not args.dashboard_only:
        windows = data.get("windows", [])
        anomalous = sum(1 for w in windows if w.get("is_anomalous"))
        print(f"\n  Loaded {len(windows)} windows, {anomalous} anomalous")

    if not args.no_dashboard:
        output_config = OutputConfig(output_dir=args.output_dir)
        dashboard = DashboardGenerator(config=output_config)

        # convert dicts back to WindowResult objects for the visualizer
        from net_anomaly.models import AnomalyFlag, WindowFeatures
        from datetime import datetime

        results: list[WindowResult] = []
        for w in data.get("windows", []):
            feats = WindowFeatures(
                window_idx=w.get("window_idx", 0),
                start_time=datetime.fromisoformat(w["start_time"]) if w.get("start_time") else None,
                end_time=datetime.fromisoformat(w["end_time"]) if w.get("end_time") else None,
                duration=w.get("duration", 0),
                packet_count=w.get("packet_count", 0),
                packet_rate=w.get("packet_rate", 0),
                byte_volume=w.get("byte_volume", 0),
                byte_rate=w.get("byte_rate", 0),
                avg_packet_size=w.get("avg_packet_size", 0),
                min_packet_size=w.get("min_packet_size", 0),
                max_packet_size=w.get("max_packet_size", 0),
                protocol_counts=w.get("protocol_counts", {}),
                unique_src_ips=w.get("unique_src_ips", 0),
                unique_dst_ips=w.get("unique_dst_ips", 0),
                dst_port_entropy=w.get("dst_port_entropy", 0),
                syn_count=w.get("syn_count", 0),
                rst_count=w.get("rst_count", 0),
                fin_count=w.get("fin_count", 0),
                syn_ratio=w.get("syn_ratio", 0),
                rst_ratio=w.get("rst_ratio", 0),
            )
            anomalies = [
                AnomalyFlag(**a) for a in w.get("anomalies", [])
            ]
            results.append(WindowResult(
                features=feats,
                anomalies=anomalies,
                anomaly_score=w.get("anomaly_score", 0),
            ))

        summary = data.get("capture_summary", {})
        dash_path = dashboard.generate(results, summary, output_dir=args.output_dir)
        print(f"  Dashboard: {dash_path}")

    return 0


def _print_capture_summary(summary) -> None:
    print("\n" + "=" * 55)
    print("  CAPTURE SUMMARY")
    print("=" * 55)
    print(f"  Packets:     {summary.total_packets:,}")
    print(f"  Bytes:       {format_bytes(summary.total_bytes)}")
    print(f"  Duration:    {summary.duration_seconds:.1f}s")
    print(f"  Avg PPS:     {summary.avg_pps:.0f}")
    print(f"  Source IPs:  {summary.unique_src_ips}")
    print(f"  Dest IPs:    {summary.unique_dst_ips}")
    print(f"  Protocols:   {', '.join(summary.protocols.keys())}")
    print("=" * 55)


def _print_anomaly_summary(results: list[WindowResult]) -> None:
    anomalous = [r for r in results if r.is_anomalous]
    print(f"\n  Anomalies:   {len(anomalous)}/{len(results)} windows flagged")

    if anomalous:
        print("\n  Top anomalies:")
        ranked = sorted(anomalous, key=lambda r: r.anomaly_score, reverse=True)
        for r in ranked[:5]:
            st = r.features.start_time
            time_str = st.strftime("%H:%M:%S") if st else f"window {r.features.window_idx}"
            flags = [a.feature for a in r.anomalies]
            print(f"    [{time_str}] score={r.anomaly_score:.1f}  flags: {', '.join(flags)}")
