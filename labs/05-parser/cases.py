"""Synthetic packets for the three parser examples; all integers use network byte order."""
import struct

from labcase import Case


MACS = bytes.fromhex("020000000001020000000002")
ADDRS = bytes.fromhex("c0000201c6336402")  # 192.0.2.1, 198.51.100.2
DATA = b"only the source route should change"


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(int.from_bytes(data[i:i + 2], "big") for i in range(0, len(data), 2))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return (~total) & 0xffff


def ipv4(protocol, segment, opts=b"", ihl=None):
    assert len(opts) % 4 == 0
    size = 20 + len(opts)
    prefix = struct.pack("!BBHHHBB", 0x40 | (size // 4 if ihl is None else ihl),
                         0, size + len(segment), 0x622, 0x4000, 64, protocol)
    csum = checksum(prefix + b"\0\0" + ADDRS + opts)
    return prefix + struct.pack("!H", csum) + ADDRS + opts + segment


def tcp(opts=b"", offset=None):
    assert len(opts) % 4 == 0
    words = 5 + len(opts) // 4 if offset is None else offset
    prefix = struct.pack("!HHIIBBH", 12000, 13000, 7, 21, words << 4, 0x10, 4096)
    segment = prefix + b"\0\0\0\0" + opts + DATA
    pseudo = ADDRS + struct.pack("!BBH", 0, 6, len(segment))
    return prefix + struct.pack("!HH", checksum(pseudo + segment), 0) + opts + DATA


def ethernet(ip, route=()):
    kind = 0x1234 if route else 0x0800
    return MACS + struct.pack("!H", kind) + b"".join(struct.pack("!H", h) for h in route) + ip


udp = struct.pack("!HHHH", 12000, 13000, 8 + len(DATA), 0) + DATA
datagram = ipv4(17, udp)
two_hops = ethernet(datagram, (0x0000, 0x8001))
one_hop = ethernet(datagram, (0x8001,))
plain = ethernet(datagram)

# IHL 6 and 15 locate different transport offsets (4 and 40 option bytes).
ip4 = ethernet(ipv4(6, tcp(), bytes.fromhex("01010000")))
ip40 = ethernet(ipv4(17, udp, bytes(40)))

# NOP, MSS(1460), window scale(7), SACK(100..200), EOL, padding.
mixed_opts = bytes.fromhex("01 020405b4 030307 050a00000064000000c8 00 fe")
mixed = ethernet(ipv4(6, tcp(mixed_opts)))
boundary = ethernet(ipv4(6, tcp(b"\x01" * 40)))

CASES = [
    Case("source-route", None, {1: [two_hops], 0: [one_hop]}, {0: [one_hop], 1: [plain]}),
    Case("ipv4-options", None, {0: [ip4, ip40]}, {1: [ip4, ip40]}),
    Case("tcp-options", None, {0: [mixed, boundary]}, {1: [mixed, boundary]}),
    Case("invalid-headers", None, {0: [
        ethernet(datagram, (0, 0, 0, 0, 0x8001)),                 # stack exceeds four entries
        ethernet(ipv4(17, udp, ihl=4)),                          # IHL below minimum
        ip40[:14 + 20 + 3],                                     # captured IP options incomplete
        ethernet(ipv4(6, tcp(offset=4))),                        # TCP offset below minimum
        ethernet(ipv4(6, tcp(bytes.fromhex("050a0000")))),       # SACK exceeds declared options
        ethernet(ipv4(6, tcp(bytes.fromhex("05040000")))),       # illegal SACK length
        ethernet(ipv4(6, tcp(bytes.fromhex("01010102")))),       # kind at end; no length byte
        mixed[:14 + 20 + 20 + 5],                               # capture ends inside options
        ethernet(ipv4(17, struct.pack("!HHHH", 1, 2, 7, 0))),   # UDP length below eight
    ]}, {}),
]
