from labcase import Case


def frame(dst, src, payload):
    return (dst + src + bytes.fromhex("88b5") + payload).ljust(60, b"\x00")


left = bytes.fromhex("02000000000a")
right = bytes.fromhex("02000000000b")
a = frame(right, left, b"from port zero")
b = frame(left, right, b"from port one")
incoming = {0: [a], 1: [b]}
reflected = {
    0: [frame(left, right, b"from port zero")],
    1: [frame(right, left, b"from port one")],
}
crossed = {0: [b], 1: [a]}

CASES = [
    Case("reflector", "reflect.txt", incoming, reflected),
    Case("repeater-fixed", "fixed-pair.txt", incoming, crossed),
    Case("repeater-table", "repeat.txt", incoming, crossed),
]
