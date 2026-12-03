from labcase import Case


def frame(source, destination, label):
    mac = lambda host: bytes.fromhex("0200000000") + bytes([host])
    return (mac(destination) + mac(source) + bytes.fromhex("88b5") + label).ljust(60, b"\0")


known = frame(1, 3, b"known destination")
unknown = frame(1, 4, b"unknown destination")
back_to_sender = frame(3, 3, b"same port")
from_two = frame(3, 4, b"flood from port two")
missing_ethertype = from_two[:12]
CASES = [
    Case("static-forward", "static.txt", {0: [known, unknown], 2: [back_to_sender]},
         {2: [known]}, ports=4),
    Case("unknown-flood", "flood.txt", {2: [from_two, missing_ethertype]},
         {0: [from_two], 1: [from_two], 3: [from_two]}, ports=4),
]
