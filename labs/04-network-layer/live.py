"""Connect each switch's actual output to the next switch's file port."""

from pathlib import Path
import struct
import sys

from cases import Case, H13, H24, H31, H42, checksum, gateway
from replay import run_case


def echo_reply(request, gw):
    """The host returns the received ICMP identifier, sequence and payload."""
    ip = bytearray(request[14:34])
    icmp = bytearray(request[34:])
    assert ip[9] == 1 and icmp[:2] == b"\x08\x00"
    assert checksum(ip) == 0 and checksum(icmp) == 0
    ip[12:16], ip[16:20] = ip[16:20], ip[12:16]
    ip[8] = 64
    ip[10:12] = b"\0\0"
    struct.pack_into("!H", ip, 10, checksum(ip))
    icmp[0] = 0
    icmp[2:4] = b"\0\0"
    struct.pack_into("!H", icmp, 2, checksum(icmp))
    return gw + request[:6] + b"\x08\x00" + ip + icmp


def main(program, out):
    lab = Path(__file__).resolve().parent
    out.mkdir(parents=True, exist_ok=True)

    def hop(switch, leg, inputs, expected):
        name = f"{leg}-{switch}"
        case = Case(name, f"{switch}.txt", inputs, expected, ports=5)
        return run_case(program, lab, case, out / name)

    s1 = hop("s1", "request", {1: [H13[0]], 2: [H24[0]]},
             {3: [H13[1]], 4: [H24[1]]})
    s3 = hop("s3", "request", {1: s1[3]}, {2: [H13[2]]})
    s4 = hop("s4", "request", {2: s1[4]}, {1: [H24[2]]})
    s2 = hop("s2", "request", {4: s3[2], 3: s4[1]},
             {1: [H13[3]], 2: [H24[3]]})

    replies = {1: [echo_reply(s2[1][0], gateway(3))],
               2: [echo_reply(s2[2][0], gateway(4))]}
    s2 = hop("s2", "reply", replies, {4: [H31[1]], 3: [H42[1]]})
    s3 = hop("s3", "reply", {2: s2[4]}, {1: [H31[2]]})
    s4 = hop("s4", "reply", {1: s2[3]}, {2: [H42[2]]})
    hop("s1", "reply", {3: s3[1], 4: s4[2]}, {1: [H31[3]], 2: [H42[3]]})
    print("PASS: h1 ↔ h3 via s3 and h2 ↔ h4 via s4; reply TTL 61 at both senders.")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
