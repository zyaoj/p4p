# Which handshake would a leaked RSA key decrypt?

A server's RSA certificate plays one of two roles in TLS 1.2. With a `TLS_RSA_WITH_*` suite, the client encrypts the premaster secret with the server's RSA public key: anyone who records the handshake and later obtains the private key can derive the session keys. With `TLS_ECDHE_RSA_WITH_*`, RSA only signs an ephemeral key exchange. TLS 1.3 removed RSA key transport altogether. The ServerHello travels in cleartext and names the selected suite, so a switch can tell the cases apart without decrypting anything. From the repository root, run:

```sh
./p4lab test 07-tls-rsa
```

Port 0 is a tap that carries both directions of a connection to an MQTT broker on TCP port 8883. [The program](main.p4) sends a ServerHello whose suite has an entry in `Classify.key_exchange` to the port in that entry, and all other IPv4 traffic to port 1. Predict where each of the nine frames in [cases.py](cases.py) goes under each rule file.

| Input | Selected suite | `one-suite` | `openssl-default` |
| --- | --- | :---: | :---: |
| ClientHello offering 30 suites, six of them static RSA | | 1 | 1 |
| TLS 1.2 ServerHello | `c030`, ECDHE-RSA with AES-256-GCM | 1 | 1 |
| TLS 1.2 ServerHello | `009d`, static RSA with AES-256-GCM | 2 | 2 |
| TLS 1.2 ServerHello with a 32-byte session ID | `002f`, static RSA with AES-128-CBC | 1 | 2 |
| TLS 1.3 ServerHello | `1302`, TLS_AES_256_GCM_SHA384 | 1 | 1 |
| TCP ACK without payload | | 1 | 1 |
| TLS application data | | 1 | 1 |
| ServerHello whose session ID length byte is 33 | | dropped | dropped |
| ServerHello cut off inside its session ID | | dropped | dropped |

[one-suite.txt](one-suite.txt) lists only `0x009d`. [openssl-default.txt](openssl-default.txt) lists the six static RSA suites in OpenSSL 3.0's default list: `009d`, `009c`, `003d`, `003c`, `0035` and `002f`. The ClientHello offers the suites that Python 3.12.3's `ssl.create_default_context()` sends on Ubuntu 24.04, where Python uses that OpenSSL default. Against a server limited to TLS 1.2 that prefers `AES256-GCM-SHA384`, this client negotiates static RSA, even with certificates on both sides. Both cases run the same compiled program; only the table entries differ.

## Find the suite

The parser reads Ethernet, a 20-byte IPv4 header and TCP. It skips TCP options with a variable-length extraction, as [lab 05](../05-parser/README.md) does for IPv4 options, and takes the TCP payload length from the IPv4 total length rather than the frame size. A payload under 16 bytes, or one that does not begin with `16 03` (a handshake record, TLS major version 3), ends parsing there. The TCP port plays no part. Up to the cipher suite, a ServerHello has one variable field:

| Bytes | Field |
| ---: | --- |
| 5 | Record header: type 22, version, length |
| 4 | Handshake header: type 2, length |
| 2 + 32 | Legacy version and server random |
| 1 + 0–32 | Session ID length and session ID |
| 2 | Cipher suite |

The session ID's length byte, times eight, becomes the extraction length in bits. A length above 32 sets the parser error `LongSessionId`; a segment that ends before the suite sets `BadLength`. The switch drops both, so it forwards only the ServerHellos it has classified.

## Check a result

In the printed results directory, `07-tls-rsa/openssl-default/port2_out.pcap` holds the two ServerHellos that commit the session to RSA key transport. Open it in Wireshark or list it with [`tools/pcap`](../../docs/pcap.md). In `switch.log`, find the `Classify.key_exchange` lookup for each ServerHello and the `Exception while parsing` line for each dropped frame. To see the check fail, delete the `0x002f` line from `openssl-default.txt` and rerun `./p4lab test 07-tls-rsa openssl-default` without changing the expected outputs.

## What the switch does not see

- The lab classifies one segment at a time. It does not reassemble TCP, and assumes that a ServerHello starts a segment, as it does at the start of a server's first flight.
- In TLS 1.3 the server's RSA key appears only in the encrypted Certificate and CertificateVerify messages, so the signature scheme (`rsa_pss_rsae_*`) and the key size are hidden. TLS 1.2 sends both in cleartext, spread over several segments.
- QUIC carries the same ServerHello in Initial packets, protected with AES-GCM keys derived from the client's connection ID. A parser would have to decrypt before it could read the suite.
- The switch does not verify signatures or certificates. P4 has no modular exponentiation and v1model has no RSA extern; send such packets to a controller or host instead.

The formats follow [RFC 5246 §7.4.1.3](https://www.rfc-editor.org/rfc/rfc5246#section-7.4.1.3), [RFC 8446 §4.1.3](https://www.rfc-editor.org/rfc/rfc8446#section-4.1.3) and the [IANA cipher suite registry](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-4). [RFC 9325 §4.1](https://www.rfc-editor.org/rfc/rfc9325#section-4.1) recommends against negotiating static RSA. The `009d` and `c030` ServerHellos match the ones `openssl s_server` sent to that Python client, byte for byte apart from the server random. Addresses, randoms and key shares are synthetic. This lab goes beyond the original column.
