"""Generate a reproducible synthetic dataset of information security events."""

import argparse
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

SIGNATURE_COUNTS = {
    "Suspicious Login Attempt": 28,
    "Port Scan Detected": 20,
    "Malware Signature Match": 14,
    "Access Denied": 10,
    "Phishing URL Detected": 8,
}

SEVERITY = {
    "Suspicious Login Attempt": "medium",
    "Port Scan Detected": "medium",
    "Malware Signature Match": "high",
    "Access Denied": "low",
    "Phishing URL Detected": "high",
}


def generate_events() -> list[dict]:
    """Generate 80 labeled events using documentation-only IP address ranges."""
    signatures = [name for name, count in SIGNATURE_COUNTS.items() for _ in range(count)]
    # Multiplication by 37 permutes all 80 positions; counts remain unchanged.
    start = datetime(2026, 11, 1, 9, 0, tzinfo=timezone.utc)
    events = []
    for index in range(len(signatures)):
        signature = signatures[(index * 37) % len(signatures)]
        timestamp = start + timedelta(minutes=index * 18)
        events.append({
            "event_id": f"EVT-{index + 1:04d}",
            "timestamp": timestamp.isoformat(timespec="seconds").replace("+00:00", "Z"),
            "signature": signature,
            "severity": SEVERITY[signature],
            "src_ip": f"192.0.2.{(index * 37) % 254 + 1}",
            "dest_ip": f"198.51.100.{(index * 67) % 254 + 1}",
        })
    return events


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output", type=Path, default=Path(__file__).with_name("events.json"),
        help="Location of the generated JSON file",
    )
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    events = generate_events()
    args.output.write_text(
        json.dumps(events, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(f"Generated {len(events)} synthetic events: {args.output}")


if __name__ == "__main__":
    main()
