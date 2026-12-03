from ipaddress import IPv4Address
from struct import pack, unpack
from labcase import Case


def frame(dst, ttl=64, ethernet='020000000001020000000002', corrupt=False):
    payload = b'next hop lookup'
    header = pack('!BBHHHBBH4s4s', 0x45, 0, 20+len(payload), 81, 0, ttl, 253, 0,
                  IPv4Address('198.51.100.11').packed, IPv4Address(dst).packed)
    total = sum(unpack('!10H', header))
    while total >> 16: total = (total & 0xffff) + (total >> 16)
    checksum = (0xffff - total) ^ int(corrupt)
    return (bytes.fromhex(ethernet+'0800') + header[:10] + pack('!H', checksum) + header[12:] + payload).ljust(60, b'\0')


low, high = '192.0.2.11', '192.0.2.201'
inputs = {0: [frame(low), frame(high), frame('203.0.113.1'), frame(low, ttl=1), frame(low, corrupt=True)]}
via7 = frame(low, 63, '0200000000b10200000000a1')
via9 = frame(high, 63, '0200000000b20200000000a2')
CASES = [Case('missing-neighbor', 'resolved.txt', inputs, {1: [via7]}, ports=3),
         Case('both-neighbors', 'both.txt', inputs, {1: [via7], 2: [via9]}, ports=3)]
