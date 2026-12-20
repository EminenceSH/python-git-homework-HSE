"""Investigate a PCAPNG network capture (PyShark/TShark preferred).

Extract packet metadata, DHCP exchange and DNS queries; save CSV, JSON and SVG.
"""

import argparse
import asyncio
import importlib.util
import json
from pathlib import Path
import shutil

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import pandas as pd

from packet_reader import DHCP_TYPES, read_pcapng

ROOT = Path(__file__).resolve().parent


def has_pyshark() -> bool:
    return importlib.util.find_spec('pyshark') is not None and shutil.which('tshark') is not None


def decode_with_pyshark(path: Path) -> list[dict]:
    """Use PyShark for packet parsing; validate DHCP options via the offline reader.

    PyShark's field names depend on the TShark version (bootp vs dhcp). The
    small offline decoder supplies normalized DHCP options in a stable schema.
    """
    import pyshark

    reference = read_pcapng(path)
    # PyShark 0.6's default loop setup uses child-watcher APIs removed in Python 3.14.
    loop = asyncio.new_event_loop()
    capture = None
    rows = []
    try:
        capture = pyshark.FileCapture(str(path), keep_packets=False, eventloop=loop)
        for packet in capture:
            index = len(rows)
            if index >= len(reference):
                raise ValueError('Packet counts disagree between parsers')
            row = dict(reference[index])
            row['timestamp'] = float(packet.sniff_timestamp)
            row['frame_length'] = int(packet.length)
            if 'IP' in packet:
                row['src_ip'] = packet.ip.src
                row['dst_ip'] = packet.ip.dst
            if 'UDP' in packet:
                row['src_port'] = int(packet.udp.srcport)
                row['dst_port'] = int(packet.udp.dstport)
            elif 'TCP' in packet:
                row['src_port'] = int(packet.tcp.srcport)
                row['dst_port'] = int(packet.tcp.dstport)
            if 'DNS' in packet and hasattr(packet.dns, 'qry_name'):
                # Extract only DNS questions, not query names embedded in answers.
                response = getattr(packet.dns, 'flags_response', '0')
                if str(response) == '0':
                    row['protocol'] = 'DNS'
                    row['dns_query'] = packet.dns.qry_name
            rows.append(row)
    finally:
        try:
            if capture is not None:
                capture.close()
        finally:
            loop.close()
    if len(rows) != len(reference):
        raise ValueError('Packet counts disagree between parsers')
    return rows


def load_packets(path: Path, backend: str):
    if backend == 'pyshark' or (backend == 'auto' and has_pyshark()):
        if not has_pyshark():
            raise RuntimeError('Install Python package pyshark and executable tshark')
        return decode_with_pyshark(path), 'pyshark + TShark (DHCP option cross-check: stdlib)'
    return read_pcapng(path), 'stdlib PCAPNG reader (limited Ethernet/IPv4 support)'


def make_outputs(rows: list[dict], output_dir: Path, source: Path, backend: str) -> dict:
    if not rows:
        raise ValueError('Capture contains no packet records')
    output_dir.mkdir(parents=True, exist_ok=True)
    df = pd.DataFrame(rows).sort_values('frame_number').reset_index(drop=True)
    df['time_utc'] = pd.to_datetime(df['timestamp'], unit='s', utc=True).dt.round('us')
    df['elapsed_ms'] = ((df['timestamp'] - df['timestamp'].iloc[0]) * 1000).round(3)
    df.drop(columns=['timestamp']).to_csv(output_dir / 'packets.csv', index=False)

    # DNS: only query messages, not responses. An empty table is a valid result.
    dns = df.loc[df['dns_query'].fillna('').ne(''),
                 ['frame_number', 'time_utc', 'src_ip', 'dst_ip', 'dns_query']].copy()
    dns.to_csv(output_dir / 'dns_queries.csv', index=False)

    dhcp = df.loc[df['protocol'].eq('DHCP')].copy()
    dhcp[['frame_number', 'time_utc', 'elapsed_ms', 'src_ip', 'dst_ip',
          'src_port', 'dst_port', 'dhcp_type', 'xid', 'client_mac',
          'offered_ip', 'requested_ip', 'dhcp_server_id',
          'subnet_mask', 'lease_seconds']].to_csv(output_dir / 'dhcp_messages.csv', index=False)

    flows = df.groupby(['protocol', 'src_ip', 'src_port', 'dst_ip', 'dst_port'],
                       dropna=False, as_index=False).agg(
        packets=('frame_number', 'size'), bytes=('frame_length', 'sum'))
    flows.to_csv(output_dir / 'network_flows.csv', index=False)

    dhcp_count = dhcp['dhcp_type'].value_counts().to_dict()
    xids = {str(k): group['dhcp_type'].tolist() for k, group in dhcp.groupby('xid')}
    summary = {
        'source_file': source.name,
        'backend': backend,
        'total_packets': int(len(df)),
        'protocol_counts': {str(k): int(v) for k, v in df['protocol'].value_counts().items()},
        'dns_query_count': int(len(dns)),
        'dhcp_type_counts': {str(k): int(v) for k, v in dhcp_count.items()},
        'xid_groups': xids,
        'observed_source_ips': sorted(set(x for x in df['src_ip'].dropna() if x)),
        'observed_destination_ips': sorted(set(x for x in df['dst_ip'].dropna() if x)),
        'tcp_sessions_observed': False if not (df['protocol'] == 'TCP').any() else 'Not reconstructed',
        'notes': [
            'No DNS queries appear in the supplied capture.' if dns.empty else 'DNS queries recorded.',
            'UDP datagrams are network exchanges, not established TCP sessions.',
            'Different XIDs represent separate DHCP transaction IDs; do not merge them into one transaction.'
        ],
    }
    (output_dir / 'summary.json').write_text(json.dumps(summary, ensure_ascii=False,
                                                    indent=2) + '\n', encoding='utf-8')

    fig, ax = plt.subplots(figsize=(10.5, 4.7))
    if not dhcp.empty:
        x = dhcp['elapsed_ms'].to_numpy()
        y = list(range(len(dhcp), 0, -1))
        ax.scatter(x, y, s=90, zorder=3)
        for xi, yi, (_, row) in zip(x, y, dhcp.iterrows()):
            ax.annotate(f"{row['dhcp_type']}  (xid={row['xid']})",
                        (xi, yi), xytext=(10, 0), textcoords='offset points',
                        va='center', fontsize=10)
        ax.set_ylim(0.35, len(dhcp) + .65)
        ax.set_yticks(y, [f'Frame {int(v)}' for v in dhcp['frame_number']])
        ax.set_xlim(-4, max(100, float(max(x)) + 15))
    ax.set_xlabel('Milliseconds since first recorded packet')
    ax.set_ylabel('Packet sequence')
    ax.set_title('DHCP messages in HW12_dhcp.pcapng (UTC capture)')
    ax.grid(axis='x', alpha=.3)
    fig.tight_layout()
    fig.savefig(output_dir / 'dhcp_timeline.svg')
    plt.close(fig)
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', type=Path, default=ROOT / 'HW12_dhcp.pcapng')
    parser.add_argument('--output-dir', type=Path, default=ROOT / 'results')
    parser.add_argument('--backend', choices=['auto', 'pyshark', 'stdlib'], default='auto')
    args = parser.parse_args()
    if not args.input.is_file():
        parser.error(f'File not found: {args.input}')
    try:
        rows, backend = load_packets(args.input, args.backend)
        summary = make_outputs(rows, args.output_dir, args.input, backend)
    except (OSError, ValueError, RuntimeError) as err:
        parser.exit(status=1, message=f'Analysis failed: {err}\n')
    print('Backend:', backend)
    print('Total packets:', summary['total_packets'])
    print('Protocols:', summary['protocol_counts'])
    print('DNS queries:', summary['dns_query_count'])
    print('DHCP types:', summary['dhcp_type_counts'])
    print('DHCP XID groups:', summary['xid_groups'])
    print('Results:', args.output_dir.resolve())


if __name__ == '__main__':
    main()
