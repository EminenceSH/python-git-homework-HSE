"""Capture HTTP traffic for a local, authorized Google Gruyere lab."""

import argparse
import ipaddress
from pathlib import Path

from scapy.all import sniff
from scapy.utils import PcapWriter


def main():
    parser = argparse.ArgumentParser(
        description="Save HTTP packets from a local Gruyere instance to .pcap"
    )
    parser.add_argument("--interface", required=True, help="Capture interface (e.g. lo)")
    parser.add_argument("--host", default="127.0.0.1", help="Lab server IP")
    parser.add_argument("--port", type=int, default=8008, help="Lab HTTP port")
    parser.add_argument("--output", type=Path, required=True, help="Output .pcap file")
    parser.add_argument(
        "--seconds", type=int, default=120, help="Capture duration in seconds"
    )
    args = parser.parse_args()

    try:
        ipaddress.ip_address(args.host)
    except ValueError:
        parser.error("--host must be a numeric IPv4 or IPv6 address")
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    if args.seconds < 1:
        parser.error("--seconds must be positive")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    packet_filter = f"tcp and host {args.host} and port {args.port}"
    count = 0

    writer = PcapWriter(str(args.output), append=False, sync=True)
    try:
        def save(packet):
            nonlocal count
            writer.write(packet)
            count += 1

        print(f"Interface: {args.interface}")
        print(f"BPF filter: {packet_filter}")
        print(f"Output: {args.output}")
        print("Browse ONLY your local training instance during capture.")
        print("Capture is running; press Ctrl+C to finish early.")
        sniff(
            iface=args.interface,
            filter=packet_filter,
            prn=save,
            store=False,
            timeout=args.seconds,
        )
    except PermissionError:
        print("Permission denied. Run with capture privileges (e.g. sudo).")
    except KeyboardInterrupt:
        pass
    finally:
        writer.close()

    print(f"Saved {count} packets to {args.output}")
    if count == 0:
        print("No packets captured. Check interface, server port and HTTP URL.")


if __name__ == "__main__":
    main()
