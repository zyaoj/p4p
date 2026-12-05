"""A tap's view of TLS handshakes with an MQTT broker; all integers use network byte order."""
import hashlib
import struct

from labcase import Case


CLIENT, SERVER = bytes.fromhex("c000020a"), bytes.fromhex("c6336414")  # 192.0.2.10, 198.51.100.20
CLIENT_MAC, SERVER_MAC = bytes.fromhex("02000000000a"), bytes.fromhex("020000000014")
MQTT_TLS = 8883
TIMESTAMPS = bytes.fromhex("0101080a000003e8000007d0")  # NOP, NOP, timestamp option

# The ClientHello order of Python 3.12.3's default context with OpenSSL 3.0.13 (Ubuntu 24.04),
# ending with the renegotiation SCSV. 009d, 009c, 003d, 003c, 0035 and 002f are static RSA.
OFFERED = bytes.fromhex(
    "1302 1303 1301 c02c c030 009f cca9 cca8 ccaa c02b c02f 009e c024 c028 006b c023"
    "c027 0067 c00a c014 0039 c009 c013 0033 009d 009c 003d 003c 0035 002f 00ff")


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(int.from_bytes(data[i:i + 2], "big") for i in range(0, len(data), 2))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return (~total) & 0xffff


def frame(payload, client_port, from_server=True, flags=0x18):
    src, dst = (SERVER, CLIENT) if from_server else (CLIENT, SERVER)
    ports = (MQTT_TLS, client_port) if from_server else (client_port, MQTT_TLS)
    head = struct.pack("!HHIIBBH", *ports, 1, 1, 8 << 4, flags, 502)
    pseudo = src + dst + struct.pack("!BBH", 0, 6, 32 + len(payload))
    csum = checksum(pseudo + head + b"\0\0\0\0" + TIMESTAMPS + payload)
    segment = head + struct.pack("!HH", csum, 0) + TIMESTAMPS + payload
    prefix = struct.pack("!BBHHHBB", 0x45, 0, 20 + len(segment), client_port - 50000, 0x4000, 64, 6)
    ip = prefix + struct.pack("!H", checksum(prefix + b"\0\0" + src + dst)) + src + dst
    macs = CLIENT_MAC + SERVER_MAC if from_server else SERVER_MAC + CLIENT_MAC
    return macs + b"\x08\x00" + ip + segment


def nonce(label, size=32):
    return hashlib.sha256(label.encode()).digest()[:size]


def handshake(kind, body, version=0x0303):
    message = bytes([kind]) + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", 22, version, len(message)) + message


def extensions(*pairs):
    data = b"".join(struct.pack("!HH", kind, len(value)) + value for kind, value in pairs)
    return struct.pack("!H", len(data)) + data


def server_hello(suite, session_id=b"", *pairs):
    body = struct.pack("!H", 0x0303) + nonce(f"server random {suite:04x}") + bytes([len(session_id)])
    return handshake(2, body + session_id + struct.pack("!HB", suite, 0) + extensions(*pairs))


RENEGOTIATION, TICKET, EMS = (0xff01, b"\0"), (0x0023, b""), (0x0017, b"")
POINT_FORMATS = (0x000b, bytes.fromhex("03000102"))
X25519 = struct.pack("!HH", 0x001d, 32) + nonce("server key share")

client_hello = frame(handshake(1, struct.pack("!H", 0x0303) + nonce("client random") + b"\x20"
                               + nonce("legacy session") + struct.pack("!H", len(OFFERED)) + OFFERED
                               + b"\x01\x00" + extensions(
                                   (0x002b, bytes.fromhex("0403040303")),        # TLS 1.3, 1.2
                                   (0x000a, bytes.fromhex("0002001d")),          # x25519
                                   (0x000d, bytes.fromhex("0006080404010403")),  # PSS, PKCS#1, ECDSA
                                   (0x0033, struct.pack("!HHH", 36, 0x001d, 32) + nonce("client key share"))),
                               version=0x0301), 50001, from_server=False)
ecdhe_rsa = frame(server_hello(0xc030, b"", RENEGOTIATION, POINT_FORMATS, TICKET, EMS), 50002)
rsa_gcm = frame(server_hello(0x009d, b"", RENEGOTIATION, TICKET, EMS), 50003)
rsa_cbc = frame(server_hello(0x002f, nonce("resumable session"), RENEGOTIATION, EMS), 50004)
tls13 = frame(server_hello(0x1302, nonce("legacy session"), (0x002b, b"\x03\x04"), (0x0033, X25519)), 50005)
ack = frame(b"", 50006, from_server=False, flags=0x10)
application_data = frame(struct.pack("!BHH", 23, 0x0303, 48) + nonce("ciphertext") + nonce("tag", 16), 50007)

long_session = frame(server_hello(0x009d, nonce("long session") + b"!"), 50008)
cut_session = frame(server_hello(0x002f, nonce("resumable session"), RENEGOTIATION, EMS)[:70], 50009)

inputs = {0: [client_hello, ecdhe_rsa, rsa_gcm, rsa_cbc, tls13, ack, application_data,
              long_session, cut_session]}
CASES = [
    Case("one-suite", "one-suite.txt", inputs,
         {1: [client_hello, ecdhe_rsa, rsa_cbc, tls13, ack, application_data], 2: [rsa_gcm]}, ports=3),
    Case("openssl-default", "openssl-default.txt", inputs,
         {1: [client_hello, ecdhe_rsa, tls13, ack, application_data], 2: [rsa_gcm, rsa_cbc]}, ports=3),
]
