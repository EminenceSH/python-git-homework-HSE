"""Analyze HTTP GET/POST traffic, JSON/HTML bodies and XSS traces in PCAP.

Scapy's TCPSession reassembles TCP streams and handles HTTP chunked transfers.
The fallback gzip/deflate decoder covers compressed bodies that remain encoded.
Only use this tool with traffic captured from an authorized training lab.
"""

import argparse
import gzip
import html
from pathlib import Path
import zlib
from urllib.parse import unquote_plus

from scapy.all import Raw, TCP, sniff
from scapy.layers.http import HTTP, HTTPRequest, HTTPResponse
from scapy.packet import bind_bottom_up
from scapy.sessions import TCPSession


REDACTED_HEADERS = {"Authorization", "Cookie", "Proxy_Authorization", "Set_Cookie"}
META_FIELDS = {"Method", "Path", "Http_Version", "Status_Code", "Reason_Phrase"}


def as_text(value):
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def decode_body(packet, message):
    """Get HTTP body; Scapy may have already decompressed it."""
    if not packet.haslayer(Raw):
        return ""
    body = bytes(packet[Raw].load)
    encoding = as_text(message.getfieldval("Content_Encoding") or "").lower()

    try:
        if body.startswith(b"\x1f\x8b"):
            body = gzip.decompress(body)
        elif encoding == "deflate":
            body = zlib.decompress(body)
    except (OSError, EOFError, zlib.error):
        # Retain original bytes when the body is incomplete.
        pass

    return body.decode("utf-8", errors="replace")


def fields_to_text(message):
    lines = []
    for key, value in message.fields.items():
        if key in META_FIELDS or value is None:
            continue
        if key in REDACTED_HEADERS:
            value = "[REDACTED]"
        elif key == "Unknown_Headers" and isinstance(value, dict):
            for name, item in value.items():
                name_text = as_text(name)
                if name_text.lower() in {"cookie", "authorization", "set-cookie"}:
                    item = "[REDACTED]"
                lines.append(f"  {name_text}: {as_text(item)}")
            continue
        lines.append(f"  {key.replace('_', '-')}: {as_text(value)}")
    return "\n".join(lines) if lines else "  (none decoded)"


def extract_messages(path, port):
    """Parse PCAP and return a list of reconstructed HTTP messages."""
    # Default Scapy HTTP bindings usually target port 80; Gruyere uses 8008.
    bind_bottom_up(TCP, HTTP, sport=port)
    bind_bottom_up(TCP, HTTP, dport=port)
    messages = []

    def handle(packet):
        if packet.haslayer(HTTPRequest):
            msg = packet[HTTPRequest]
            method = as_text(msg.Method)
            target = as_text(msg.Path)
            host = as_text(msg.Host or "")
            messages.append({
                "kind": "request",
                "line": f"{method} http://{host}{target}",
                "method": method,
                "headers": fields_to_text(msg),
                "body": decode_body(packet, msg),
            })
        elif packet.haslayer(HTTPResponse):
            msg = packet[HTTPResponse]
            code = as_text(msg.Status_Code)
            reason = as_text(msg.Reason_Phrase or "")
            messages.append({
                "kind": "response",
                "line": f"HTTP {code} {reason}",
                "method": "",
                "headers": fields_to_text(msg),
                "body": decode_body(packet, msg),
            })

    sniff(offline=str(path), session=TCPSession, prn=handle, store=False)
    return messages


def is_marker_present(message, marker):
    searchable = "\n".join(
        (message["line"], message["headers"], message["body"])
    )
    decoded = html.unescape(unquote_plus(searchable))
    return marker.casefold() in decoded.casefold()


def summarize(messages, marker):
    requests = [m for m in messages if m["kind"] == "request"]
    responses = [m for m in messages if m["kind"] == "response"]
    return {
        "HTTP requests": len(requests),
        "GET": sum(m["method"] == "GET" for m in requests),
        "POST": sum(m["method"] == "POST" for m in requests),
        "HTTP responses": len(responses),
        "Requests containing marker": sum(is_marker_present(m, marker) for m in requests),
        "Responses containing marker": sum(is_marker_present(m, marker) for m in responses),
    }


def print_messages(messages, marker, max_chars):
    for index, item in enumerate(messages, 1):
        has_marker = is_marker_present(item, marker)
        print(f"\n--- HTTP message {index} ({item['kind']}) ---")
        print(item["line"])
        print("Headers:")
        print(item["headers"])
        print("Body:")
        body = item["body"]
        print(body[:max_chars] if body else "(empty)")
        if len(body) > max_chars:
            print(f"... [truncated; {len(body)} total characters]")
        print(f"Marker {marker!r}: {'FOUND' if has_marker else 'not found'}")


def main():
    parser = argparse.ArgumentParser(
        description="Parse HTTP/1.x PCAP and compare ordinary traffic to an XSS test"
    )
    parser.add_argument("pcap", type=Path, help="PCAP recorded during the XSS test")
    parser.add_argument("--baseline", type=Path, help="PCAP with ordinary interactions")
    parser.add_argument("--port", type=int, default=8008)
    parser.add_argument("--marker", default="XSS_DEMO_8")
    parser.add_argument("--max-chars", type=int, default=1500)
    args = parser.parse_args()

    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    if args.max_chars <= 0:
        parser.error("--max-chars must be positive")
    for path in [args.pcap, args.baseline]:
        if path is not None and not path.is_file():
            parser.error(f"PCAP not found: {path}")

    try:
        attack = extract_messages(args.pcap, args.port)
        baseline = extract_messages(args.baseline, args.port) if args.baseline else []
    except (OSError, ValueError) as error:
        parser.error(f"Unable to read PCAP: {error}")

    print(f"Analyzed: {args.pcap}")
    print_messages(attack, args.marker, args.max_chars)
    attack_summary = summarize(attack, args.marker)
    print("\nSummary:")
    for key, value in attack_summary.items():
        print(f"  {key}: {value}")

    if args.baseline:
        baseline_summary = summarize(baseline, args.marker)
        print(f"\nComparison with: {args.baseline}")
        print(f"{'Metric':34} {'Normal':>9} {'XSS test':>9}")
        for key in attack_summary:
            print(f"{key:34} {baseline_summary[key]:>9} {attack_summary[key]:>9}")

    if not attack:
        print(
            "\nNo decoded HTTP messages. Check that the local app uses "
            "unencrypted HTTP/1.x and that --port matches the server."
        )
    print(
        "\nMarker presence in an HTTP response alone does NOT prove "
        "JavaScript execution. Verify execution in the authorized lab browser."
    )


if __name__ == "__main__":
    main()
