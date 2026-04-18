# net_anomaly/capture.py

"""Packet capture and pcap file reading.

Uses scapy for packet parsing. For high-throughput scenarios (>500 Mbps),
consider capturing to pcap with tcpdump first and analyzing offline.
"""

from __future__ import annotations

import logging
import os
from datetime import datetime
from typing import Iterator

from net_anomaly.exceptions import (
    InterfaceNotFoundError,
    PcapReadError,
    PermissionDeniedError,
)
from net_anomaly.models import CaptureSummary, PacketInfo

logger = logging.getLogger(__name__)

try:
    from scapy.all import DNS, ICMP, IP, TCP, UDP, rdpcap, sniff, conf as scapy_conf
except ImportError as e:
    raise ImportError(
        "scapy is required for packet capture. "
        "Install it with: pip install scapy"
    ) from e


def _classify_protocol(pkt: "scapy.packet.Packet") -> str:
    """Determine application-layer protocol from a parsed packet."""
    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        port_pair = {tcp.sport, tcp.dport}
        if 80 in port_pair:
            return "HTTP"
        elif 443 in port_pair:
            return "HTTPS"
        elif 22 in port_pair:
            return "SSH"
        elif 21 in port_pair:
            return "FTP"
        return "TCP"
    elif pkt.haslayer(UDP):
        if pkt.haslayer(DNS):
            return "DNS"
        return "UDP"
    elif pkt.haslayer(ICMP):
        return "ICMP"
    return "OTHER"


def _parse_packet(pkt: "scapy.packet.Packet") -> PacketInfo | None:
    """Extract fields we care about from a single scapy packet.

    Returns None for non-IP packets (ARP, STP, etc.).
    """
    if not pkt.haslayer(IP):
        return None

    ip_layer = pkt[IP]
    src_port = 0
    dst_port = 0
    flags = ""

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        src_port = tcp.sport
        dst_port = tcp.dport
        flags = str(tcp.flags)
    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        src_port = udp.sport
        dst_port = udp.dport

    protocol = _classify_protocol(pkt)
    timestamp = datetime.fromtimestamp(float(pkt.time))

    return PacketInfo(
        timestamp=timestamp,
        src_ip=ip_layer.src,
        dst_ip=ip_layer.dst,
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        length=len(pkt),
        flags=flags,
    )


class PacketCapture:
    """Handles live capture and pcap file reading.

    This class holds the raw and parsed packets in memory. For very large
    captures, use the streaming iterator methods instead.
    """

    def __init__(
        self,
        interface: str | None = None,
        pcap_file: str | None = None,
        bpf_filter: str = "",
    ) -> None:
        self.interface = interface
        self.pcap_file = pcap_file
        self.bpf_filter = bpf_filter
        self._parsed: list[PacketInfo] = []

    @property
    def packets(self) -> list[PacketInfo]:
        return self._parsed

    def capture_live(self, duration: int = 60) -> list[PacketInfo]:
        """Capture packets from a live network interface.

        Args:
            duration: Capture duration in seconds.

        Returns:
            List of parsed PacketInfo objects.

        Raises:
            InterfaceNotFoundError: If the interface doesn't exist.
            PermissionDeniedError: If we lack privileges.
            CaptureError: On other capture failures.
        """
        if not self.interface:
            raise ValueError("No interface specified for live capture")

        # validate interface exists
        available = self._list_interfaces()
        if self.interface not in available:
            raise InterfaceNotFoundError(self.interface)

        logger.info(
            f"Starting live capture on {self.interface} for {duration}s"
            + (f" (filter: {self.bpf_filter})" if self.bpf_filter else "")
        )

        try:
            raw_packets = sniff(
                iface=self.interface,
                timeout=duration,
                filter=self.bpf_filter or None,
                store=True,
            )
        except PermissionError:
            raise PermissionDeniedError(self.interface)
        except OSError as e:
            if "No such device" in str(e):
                raise InterfaceNotFoundError(self.interface) from e
            raise

        logger.info(f"Captured {len(raw_packets)} raw packets")
        self._parsed = self._parse_all(raw_packets)
        return self._parsed

    def read_pcap(self, filepath: str | None = None) -> list[PacketInfo]:
        """Read and parse a pcap/pcapng file.

        Args:
            filepath: Path to pcap file. Falls back to self.pcap_file.

        Returns:
            List of parsed PacketInfo objects.

        Raises:
            PcapReadError: If the file can't be read.
            FileNotFoundError: If the file doesn't exist.
        """
        path = filepath or self.pcap_file
        if not path:
            raise ValueError("No pcap file specified")

        if not os.path.exists(path):
            raise FileNotFoundError(f"Pcap file not found: {path}")

        logger.info(f"Reading pcap: {path}")

        try:
            raw_packets = rdpcap(path)
        except Exception as e:
            raise PcapReadError(path, str(e)) from e

        logger.info(f"Read {len(raw_packets)} raw packets")
        self._parsed = self._parse_all(raw_packets)
        return self._parsed

    def iter_pcap(self, filepath: str) -> Iterator[PacketInfo]:
        """Streaming pcap reader. Yields one packet at a time
        instead of loading everything into memory.

        Useful for very large captures.
        """
        if not os.path.exists(filepath):
            raise FileNotFoundError(f"Pcap file not found: {filepath}")

        try:
            raw_packets = rdpcap(filepath)
        except Exception as e:
            raise PcapReadError(filepath, str(e)) from e

        for pkt in raw_packets:
            parsed = _parse_packet(pkt)
            if parsed is not None:
                yield parsed

    def get_summary(self) -> CaptureSummary:
        """Compute summary statistics for the captured packets.

        Raises:
            ValueError: If no packets have been captured yet.
        """
        if not self._parsed:
            raise ValueError("No packets captured. Call capture_live() or read_pcap() first.")

        timestamps = [p.timestamp for p in self._parsed]
        min_ts = min(timestamps)
        max_ts = max(timestamps)
        duration = max((max_ts - min_ts).total_seconds(), 0.001)

        protocols: dict[str, int] = {}
        for p in self._parsed:
            protocols[p.protocol] = protocols.get(p.protocol, 0) + 1

        total_bytes = sum(p.length for p in self._parsed)

        return CaptureSummary(
            total_packets=len(self._parsed),
            total_bytes=total_bytes,
            duration_seconds=duration,
            avg_pps=round(len(self._parsed) / duration, 2),
            protocols=protocols,
            unique_src_ips=len({p.src_ip for p in self._parsed}),
            unique_dst_ips=len({p.dst_ip for p in self._parsed}),
            start_time=min_ts,
            end_time=max_ts,
        )

    def _parse_all(self, raw_packets: list) -> list[PacketInfo]:
        """Parse raw scapy packets, discarding non-IP traffic."""
        parsed = []
        skipped = 0

        for pkt in raw_packets:
            result = _parse_packet(pkt)
            if result is not None:
                parsed.append(result)
            else:
                skipped += 1

        if skipped > 0:
            logger.debug(f"Skipped {skipped} non-IP packets")

        logger.info(f"Parsed {len(parsed)} IP packets")
        return parsed

    @staticmethod
    def _list_interfaces() -> set[str]:
        """Get available network interfaces."""
        try:
            from scapy.all import get_if_list
            return set(get_if_list())
        except Exception:
            # fallback: read from /sys on Linux
            try:
                return set(os.listdir("/sys/class/net"))
            except FileNotFoundError:
                return set()
