"""A packet exercise: install rules, send bytes on ports, expect bytes on ports."""
from dataclasses import dataclass
import struct
from pathlib import Path


@dataclass
class Case:
    name: str
    rules: str | None
    inputs: dict[int, list[bytes]]
    outputs: dict[int, list[bytes]]
    ports: int = 2


def write_capture(path, packets, port=0):
    # Distinct timestamps give the file reader a stable order across input ports.
    with path.open('wb') as f:
        f.write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for index, data in enumerate(packets):
            f.write(struct.pack('<IIII', 1 + port, index, len(data), len(data)))
            f.write(data)


def read_capture(path):
    data = path.read_bytes()
    if not data:  # BMv2 may not flush the global header on a silent output.
        return []
    formats = {b'\xd4\xc3\xb2\xa1': '<', b'\xa1\xb2\xc3\xd4': '>',
               b'\x4d\x3c\xb2\xa1': '<', b'\xa1\xb2\x3c\x4d': '>'}
    order = formats.get(data[:4])
    if not order or len(data) < 24:
        raise ValueError(f'{path}: invalid pcap header')
    major, minor, _, _, _, link = struct.unpack_from(order+'HHIIII', data, 4)
    if (major, minor) != (2, 4) or link not in (0, 1):
        raise ValueError(f'{path}: not a supported BMv2/Ethernet capture')
    pos, packets = 24, []
    while pos < len(data):
        if pos + 16 > len(data): raise ValueError(f'{path}: partial packet header')
        _, _, captured, wire = struct.unpack_from(order+'IIII', data, pos)
        pos += 16
        if captured != wire or pos + captured > len(data): raise ValueError(f'{path}: partial frame')
        packets.append(data[pos:pos+captured]); pos += captured
    return packets


def export_capture(path, raw):
    packets = read_capture(raw)
    data = bytearray(raw.read_bytes())
    if data:
        # File-mode BMv2 marks real Ethernet frames as loopback. Keep its records/times.
        order = '<' if data[:1] in (b'\xd4', b'\x4d') else '>'
        struct.pack_into(order+'II', data, 16, max(65535, max(map(len, packets), default=0)), 1)
        path.write_bytes(data)
    else:
        write_capture(path, [])
    return packets
