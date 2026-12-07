# Which handshake would a leaked RSA key decrypt?

A server's RSA certificate plays one of two roles in TLS 1.2. With a `TLS_RSA_WITH_*` suite, the client encrypts the premaster secret with the server's RSA public key. Anyone who records the handshake and later obtains that private key can derive the session keys. With `TLS_ECDHE_RSA_WITH_*`, RSA signs an ephemeral key exchange instead. TLS 1.3 removes RSA key transport altogether. The ServerHello travels in cleartext and names the selected suite, so a switch can tell these cases apart without decrypting anything. The [Chinese walkthrough](../../posts/07-tls-rsa-replay.zh.md) follows the frames through the parser and captures, and [the RSA protocol note](../../docs/rsa-protocols.md) surveys which network protocols expose RSA fields on the wire. From the repository root, run:

```sh
./p4lab test 07-tls-rsa
```

Port 0 is a tap carrying connections to an MQTT broker on TCP port 8883. Each of the nine synthetic frames in [cases.py](cases.py) uses its own client port, from 50001 to 50009, so every packet opens a clean TCP stream in Wireshark and TShark. [The program](main.p4) sends a ServerHello whose suite matches `Classify.key_exchange` to the port in that entry. All other IPv4 traffic goes to port 1. Predict where each frame goes under each rule file.

| Input | Client port | Selected suite | `one-suite` | `openssl-default` |
| --- | ---: | --- | :---: | :---: |
| ClientHello offering 30 suites, six of them static RSA | 50001 | | 1 | 1 |
| TLS 1.2 ServerHello | 50002 | `c030`, ECDHE-RSA with AES-256-GCM | 1 | 1 |
| TLS 1.2 ServerHello | 50003 | `009d`, static RSA with AES-256-GCM | 2 | 2 |
| TLS 1.2 ServerHello with a 32-byte session ID | 50004 | `002f`, static RSA with AES-128-CBC | 1 | 2 |
| TLS 1.3 ServerHello | 50005 | `1302`, TLS_AES_256_GCM_SHA384 | 1 | 1 |
| TCP ACK without payload | 50006 | | 1 | 1 |
| TLS application data | 50007 | | 1 | 1 |
| ServerHello whose session ID length byte is 33 | 50008 | | dropped | dropped |
| ServerHello cut off inside its session ID | 50009 | | dropped | dropped |

[one-suite.txt](one-suite.txt) lists only `0x009d`. [openssl-default.txt](openssl-default.txt) lists the six static RSA suites in OpenSSL 3.0's default list: `009d`, `009c`, `003d`, `003c`, `0035` and `002f`. The ClientHello offers the suites that Python 3.12.3's `ssl.create_default_context()` sends on Ubuntu 24.04, where Python builds against that OpenSSL default. Against a server limited to TLS 1.2 that prefers `AES256-GCM-SHA384`, this client negotiates static RSA even with client certificates enabled. Both cases run the same compiled program, and only the table entries differ.

## Find the suite

The parser reads Ethernet, a 20-byte IPv4 header and TCP. It skips TCP options with a variable-length extraction, just as [lab 05](../05-parser/README.md) skips IPv4 options. It computes the TCP payload length from the IPv4 total length rather than the frame size, so Ethernet padding never enters the TLS parser. A payload under 16 bytes, or one that does not start with `16 03` for a TLS major version 3 handshake record, ends parsing there. The TCP port plays no part. Up to the cipher suite, a ServerHello has one variable field:

| Bytes | Field |
| ---: | --- |
| 5 | Record header: type 22, version, length |
| 4 | Handshake header: type 2, length |
| 2 + 32 | Legacy version and server random |
| 1 + 0 to 32 | Session ID length and session ID |
| 2 | Cipher suite |

The parser multiplies the session ID length byte by eight to get the extraction length in bits. A length above 32 raises `LongSessionId`. A TCP payload, TLS record length or handshake length that ends before the cipher suite raises `BadLength`. An IPv4 header with options or a version other than 4 raises `UnsupportedIPv4`. The switch drops any packet with a parser error, so it forwards only ServerHellos whose suite it has parsed inside all three length bounds.

## Check a result

In the printed results directory, `07-tls-rsa/openssl-default/port2_out.pcap` holds the two ServerHellos that select RSA key transport. Open it in Wireshark or inspect it with [`tools/pcap`](../../docs/pcap.md). In `switch.log`, find the `Classify.key_exchange` lookup for each ServerHello and the `Exception while parsing` line for each dropped frame. To see the check fail, delete the `0x002f` line from `openssl-default.txt` and rerun `./p4lab test 07-tls-rsa openssl-default` without changing the expected outputs.

## What the switch does not see

- The lab classifies one segment at a time. It does not reassemble TCP, and assumes a ServerHello starts a segment as in a server's first flight.
- In TLS 1.3, the server's RSA key appears only in the encrypted Certificate and CertificateVerify messages. Neither the signature scheme, such as `rsa_pss_rsae_sha256`, nor the key size is visible. TLS 1.2 sends both in cleartext, spread across several segments.
- QUIC carries the same ServerHello in Initial packets protected with AES-GCM keys derived from the client's connection ID. A parser would have to decrypt before reading the suite.
- The switch does not verify signatures or certificates. P4 has no modular exponentiation and v1model has no RSA extern, so send those checks to a controller or host.

The formats follow [RFC 5246 §7.4.1.3](https://www.rfc-editor.org/rfc/rfc5246#section-7.4.1.3), [RFC 8446 §4.1.3](https://www.rfc-editor.org/rfc/rfc8446#section-4.1.3) and the [IANA cipher suite registry](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-4). [RFC 9325 §4.1](https://www.rfc-editor.org/rfc/rfc9325#section-4.1) recommends against negotiating static RSA. The `009d` and `c030` ServerHellos match the records `openssl s_server` sent to that Python client, byte for byte apart from the server random. Addresses, randoms and key shares are synthetic. This lab goes beyond the original column.
