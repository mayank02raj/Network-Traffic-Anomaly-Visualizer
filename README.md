# Network Traffic Anomaly Visualizer

A Python tool for capturing network traffic, detecting anomalies using statistical and entropy-based methods, and generating interactive dashboards. Built for security analysts and researchers who need fast visibility into traffic patterns without deploying a full SIEM.

![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![Tests](https://img.shields.io/badge/tests-passing-brightgreen)
![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)
![Code style: ruff](https://img.shields.io/badge/code%20style-ruff-000000.svg)

## Features

- Live packet capture or offline `.pcap` / `.pcapng` analysis
- Flow-level feature extraction: packet rate, byte volume, protocol distribution, port entropy, TCP flag ratios
- Dual anomaly detection: Z-score (parametric) + IQR (non-parametric) with configurable thresholds
- Per-source-IP port scan detection via Shannon entropy
- Interactive HTML dashboard (Plotly) with anomaly overlays and drill-down tooltips
- Structured JSON output for pipeline integration
- Streaming mode for long-running captures with periodic flushes
- Fully typed codebase with 90%+ test coverage

## Architecture

```
┌──────────────┐     ┌──────────────┐     ┌──────────────┐     ┌──────────────┐
│   Capture    │────▶│   Feature    │────▶│   Anomaly    │────▶│  Visualizer  │
│   Engine     │     │  Extractor   │     │  Detector    │     │  Dashboard   │
└──────────────┘     └──────────────┘     └──────────────┘     └──────────────┘
   scapy/pcap         flow windows         z-score/IQR          plotly/html
                      entropy calc         port scan det.       JSON export
```

## Quick Start

```bash
# clone and install
git clone https://github.com/yourusername/network-traffic-anomaly-visualizer.git
cd network-traffic-anomaly-visualizer
pip install -e ".[dev]"

# analyze a pcap file
python -m net_anomaly --pcap samples/test_capture.pcap

# live capture (requires root/admin)
sudo python -m net_anomaly --interface eth0 --duration 120

# streaming mode with periodic dashboard updates
sudo python -m net_anomaly --interface eth0 --stream --flush-interval 30

# just regenerate dashboard from previous results
python -m net_anomaly --load-json output/results_2026-04-10.json --dashboard-only
```

### Docker

```bash
docker build -t net-anomaly .
docker run --rm --net=host -v $(pwd)/output:/app/output net-anomaly --interface eth0 --duration 60

# or analyze a local pcap
docker run --rm -v $(pwd)/samples:/app/samples -v $(pwd)/output:/app/output \
    net-anomaly --pcap samples/capture.pcap
```

## Configuration

All thresholds are configurable via CLI flags or `config.py`:

| Parameter | Default | Description |
|-----------|---------|-------------|
| `--zscore` | 2.8 | Z-score threshold for flagging |
| `--iqr-multiplier` | 1.5 | IQR multiplier for outlier detection |
| `--window` | 10 | Aggregation window size (seconds) |
| `--min-datapoints` | 5 | Minimum windows before detection starts |
| `--port-entropy-threshold` | 3.5 | Per-source port entropy scan threshold |

## Testing

```bash
# run all tests
pytest

# with coverage
pytest --cov=net_anomaly --cov-report=term-missing

# specific test module
pytest tests/test_detector.py -v
```

## Project Structure

```
├── net_anomaly/
│   ├── __init__.py
│   ├── __main__.py          # Entry point
│   ├── cli.py               # Argument parsing
│   ├── config.py            # Defaults and settings
│   ├── exceptions.py        # Custom exception hierarchy
│   ├── capture.py           # Packet capture & pcap reading
│   ├── models.py            # Data classes (PacketInfo, WindowFeatures, etc.)
│   ├── feature_extractor.py # Flow feature computation
│   ├── detector.py          # Anomaly detection algorithms
│   ├── visualizer.py        # Dashboard generation
│   └── utils.py             # Shared helpers
├── tests/
│   ├── conftest.py          # Shared fixtures
│   ├── test_capture.py
│   ├── test_feature_extractor.py
│   ├── test_detector.py
│   ├── test_visualizer.py
│   └── test_utils.py
├── pyproject.toml
├── Dockerfile
├── .github/workflows/ci.yml
└── .pre-commit-config.yaml
```

## Limitations

- Live capture on high-throughput links (>1 Gbps) will drop packets. Use tcpdump to write a pcap and analyze offline.
- IPv4 only. IPv6 parsing is stubbed but not fully tested.
- The statistical detectors assume roughly stationary traffic. If your baseline has strong diurnal patterns, consider shorter capture windows.

## License

MIT
