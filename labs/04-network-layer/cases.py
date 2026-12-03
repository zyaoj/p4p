"""The peer's expected Ethernet and IPv4 bytes, independent of BMv2."""

import ipaddress
import struct

from labcase import Case


def checksum(data):
    """IPv4 and ICMP use the one's complement of the 16-bit word sum."""
    padded = data + (b"\0" if len(data) % 2 else b"")
    total = sum(n for (n,) in struct.iter_unpack("!H", padded))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return (~total) & 0xffff


def frame(src_ip, dst_ip, src_mac, dst_mac, ttl, reply=False):
    data = b"p4p network layer: echo payload"
    message = struct.pack("!BBHHH", 0 if reply else 8, 0, 0, 42, 1) + data
    message = message[:2] + struct.pack("!H", checksum(message)) + message[4:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(message), 7, 0x4000,
                     ttl, 1, 0, ipaddress.IPv4Address(src_ip).packed,
                     ipaddress.IPv4Address(dst_ip).packed)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return dst_mac + src_mac + b"\x08\x00" + ip + message


def host(i):
    return bytes([8, 0, 0, 0, i, 17 * i])


def gateway(i):
    return bytes([8, 0, 0, 0, i, 0])


def switch(i):
    return bytes([9, 0, 0, 0, i, 0])


def path(src, dst, spine, edge, reply=False):
    """Expected frame at the sender and after each switch."""
    addresses = [host(src), gateway(src), switch(spine), switch(edge), host(dst)]
    return [frame(f"10.0.{src}.{src}", f"10.0.{dst}.{dst}", addresses[i],
                  addresses[i + 1], 64 - i, reply) for i in range(4)]


H13 = path(1, 3, 3, 2)
H31 = path(3, 1, 3, 1, reply=True)
H24 = path(2, 4, 4, 2)
H42 = path(4, 2, 4, 1, reply=True)


def packet_to(ip, ttl=64):
    return frame("10.0.1.1", ip, host(1), gateway(1), ttl)


fallback = frame("10.0.1.1", "10.0.3.9", gateway(1), switch(4), 63)

CASES = [
    Case("overlap-and-drops", "overlap.txt",
         {1: [H13[0], packet_to("10.0.3.9"), packet_to("10.0.99.1"),
              packet_to("10.0.3.3", ttl=1)]},
         {3: [H13[1]], 4: [fallback]}, ports=5),
]
