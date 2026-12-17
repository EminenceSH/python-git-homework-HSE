"""Small, dependency-free PCAPNG reader for independent validation of HW12.

Scope: little/big-endian PCAPNG, Ethernet, IPv4, UDP/TCP, DHCP and DNS questions.
For arbitrary captures prefer TShark/PyShark. Unknown frame types are counted.
"""

from __future__ import annotations

import ipaddress
import struct
from pathlib import Path


DHCP_TYPES = {1: 'Discover', 2: 'Offer', 3: 'Request', 4: 'Decline',
              5: 'ACK', 6: 'NAK', 7: 'Release', 8: 'Inform'}


def _ipv4(data: bytes) -> str:
    return str(ipaddress.IPv4Address(data))


def _options(data: bytes, endian: str):
    """Iterate padded PCAPNG TLV options (code, raw value)."""
    offset = 0
    while offset + 4 <= len(data):
        code, length = struct.unpack_from(endian + 'HH', data, offset)
        offset += 4
        if code == 0:
            break
        value = data[offset:offset + length]
        if len(value) != length:
            break
        yield code, value
        offset += (length + 3) & ~3


def _dns_name(blob: bytes, offset: int) -> str:
    labels = []
    visited = set()
    for _ in range(128):
        if offset in visited or offset >= len(blob):
            return ''
        visited.add(offset)
        n = blob[offset]
        if n == 0:
            return '.'.join(labels)
        if (n & 0xC0) == 0xC0:
            if offset + 1 >= len(blob):
                return ''
            offset = ((n & 0x3F) << 8) | blob[offset + 1]
            continue
        if n & 0xC0 or offset + 1 + n > len(blob):
            return ''
        labels.append(blob[offset + 1:offset + 1 + n].decode('ascii', 'replace'))
        offset += 1 + n
    return ''


def _dhcp(payload: bytes) -> dict:
    if len(payload) < 240 or payload[236:240] != b'\x63\x82\x53\x63':
        return {}
    result = {
        'xid': f'0x{struct.unpack_from("!I", payload, 4)[0]:08x}',
        'client_mac': payload[28:28 + min(payload[2], 16)].hex(':'),
        'offered_ip': _ipv4(payload[16:20]),
        'server_ip': _ipv4(payload[20:24]),
        'requested_ip': '',
        'subnet_mask': '',
        'lease_seconds': '',
        'dhcp_type': 'Unknown',
    }
    offset = 240
    while offset < len(payload):
        code = payload[offset]
        offset += 1
        if code == 255:
            break
        if code == 0:
            continue
        if offset >= len(payload):
            break
        size = payload[offset]
        offset += 1
        value = payload[offset:offset + size]
        offset += size
        if len(value) != size:
            break
        if code == 53 and len(value) == 1:
            result['dhcp_type'] = DHCP_TYPES.get(value[0], f'Unknown({value[0]})')
        elif code == 50 and len(value) == 4:
            result['requested_ip'] = _ipv4(value)
        elif code == 54 and len(value) == 4:
            result['dhcp_server_id'] = _ipv4(value)
        elif code == 1 and len(value) == 4:
            result['subnet_mask'] = _ipv4(value)
        elif code == 51 and len(value) == 4:
            result['lease_seconds'] = struct.unpack('!I', value)[0]
    return result


def _frame(frame: bytes) -> dict:
    row = {'src_ip': '', 'dst_ip': '', 'protocol': 'Other',
           'src_port': '', 'dst_port': '', 'dhcp_type': '', 'xid': '',
           'client_mac': '', 'offered_ip': '', 'requested_ip': '',
           'server_ip': '', 'subnet_mask': '', 'lease_seconds': '',
           'dns_query': ''}
    if len(frame) < 14:
        return row
    kind = struct.unpack_from('!H', frame, 12)[0]
    if kind != 0x0800:
        return row
    ip = frame[14:]
    if len(ip) < 20 or (ip[0] >> 4) != 4:
        return row
    ihl = (ip[0] & 15) * 4
    if ihl < 20 or len(ip) < ihl:
        return row
    row['src_ip'] = _ipv4(ip[12:16])
    row['dst_ip'] = _ipv4(ip[16:20])
    proto = ip[9]
    if proto not in (6, 17) or len(ip) < ihl + 8:
        row['protocol'] = f'IPv4/{proto}'
        return row
    trans = ip[ihl:]
    src_port, dst_port = struct.unpack_from('!HH', trans)
    row.update(src_port=src_port, dst_port=dst_port)
    if proto == 6:
        row['protocol'] = 'TCP'
        return row
    row['protocol'] = 'UDP'
    data = trans[8:]
    if {src_port, dst_port} == {67, 68}:
        dhcp = _dhcp(data)
        if dhcp:
            row['protocol'] = 'DHCP'
            row.update(dhcp)
    elif src_port == 53 or dst_port == 53:
        row['protocol'] = 'DNS'
        if len(data) >= 12:
            flags, questions = struct.unpack_from('!HH', data, 2)
            if not (flags & 0x8000) and questions:
                row['dns_query'] = _dns_name(data, 12)
    return row


def read_pcapng(path: str | Path) -> list[dict]:
    raw = Path(path).read_bytes()
    if len(raw) < 28 or raw[:4] != b'\x0a\x0d\x0d\x0a':
        raise ValueError('Expected a PCAPNG file (section header not found)')
    offset = 0
    endianness = '<'
    interfaces: list[dict] = []
    result: list[dict] = []
    while offset + 12 <= len(raw):
        if raw[offset:offset + 4] == b'\x0a\x0d\x0d\x0a':
            bom = raw[offset + 8:offset + 12]
            if bom == b'\x4d\x3c\x2b\x1a':
                endianness = '<'
            elif bom == b'\x1a\x2b\x3c\x4d':
                endianness = '>'
            else:
                raise ValueError('Unsupported PCAPNG byte order')
            interfaces = []
        kind, length = struct.unpack_from(endianness + 'II', raw, offset)
        if length < 12 or offset + length > len(raw):
            raise ValueError(f'Corrupted PCAPNG block at offset {offset}')
        if struct.unpack_from(endianness + 'I', raw, offset + length - 4)[0] != length:
            raise ValueError(f'Inconsistent PCAPNG block length at {offset}')
        content = raw[offset + 8:offset + length - 4]
        if kind == 1:  # Interface Description Block
            if len(content) < 8:
                raise ValueError('Truncated interface block')
            linktype = struct.unpack_from(endianness + 'H', content)[0]
            ticks = 1_000_000  # default: microseconds
            for code, value in _options(content[8:], endianness):
                if code == 9 and value:
                    tsresol = value[0]
                    ticks = (2 ** (tsresol & 127) if tsresol & 128
                             else 10 ** tsresol)
            interfaces.append({'linktype': linktype, 'ticks': ticks})
        elif kind == 6:  # Enhanced Packet Block
            if len(content) < 20:
                raise ValueError('Truncated enhanced packet block')
            ifid, hi, lo, size, original = struct.unpack_from(endianness + 'IIIII', content)
            if ifid >= len(interfaces):
                raise ValueError('Packet references an undefined interface')
            if interfaces[ifid]['linktype'] != 1:
                raise ValueError('Fallback supports Ethernet linktype 1 only')
            frame = content[20:20 + size]
            if len(frame) != size:
                raise ValueError('Truncated packet data')
            when = ((hi << 32) | lo) / interfaces[ifid]['ticks']
            row = _frame(frame)
            row.update(frame_number=len(result) + 1, timestamp=when,
                       frame_length=original)
            result.append(row)
        offset += length
    if offset != len(raw):
        raise ValueError('Trailing bytes after last PCAPNG block')
    return result
