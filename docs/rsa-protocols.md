# RSA in network protocols on a P4 switch

This note maps where RSA appears on the wire across network protocols, and separates what a BMv2 P4 switch can inspect from what belongs on a controller or host. Here, RSA refers to the public-key cryptosystem, not routing and spectrum assignment in optical networks. [Lab 07](../labs/07-tls-rsa/README.md) turns the TLS case into a repeatable packet test, and [the Chinese walkthrough](../posts/07-tls-rsa-replay.zh.md) traces those captures step by step.

## What BMv2 can and cannot check

The BMv2 v1model pipeline has no modular exponentiation, SHA or AES extern. A P4 program on BMv2 cannot verify an RSA signature, parse an ASN.1 X.509 certificate chain across TCP segments, or decrypt an encrypted handshake message. It can parse fixed and bounded variable-length fields inside a single packet and match them in a table.

That boundary splits inspection into two roles. The switch parses cleartext protocol selectors inside one packet and diverts, drops or mirrors matching traffic. A controller or host handles TCP reassembly, decryption, certificate parsing and signature checks.

## Protocol survey

### Directly parseable inside one packet

| Protocol | Where RSA appears | Visible to a switch | P4 and BMv2 check |
| --- | --- | --- | --- |
| TLS 1.2, RFC 5246 | Key transport in `TLS_RSA_WITH_*` suites with no forward secrecy, signatures in `ECDHE_RSA` suites, and certificates | The ServerHello cipher suite travels in cleartext after the variable-length session ID. Certificates and `ServerKeyExchange` travel in cleartext across multiple segments. | [Lab 07](../labs/07-tls-rsa/README.md) extracts the cipher suite and routes static RSA suites to an audit port. RFC 9325 recommends against negotiating static RSA. |
| MQTT over TLS, TCP port 8883 | Mutual or server-authenticated TLS handshakes with RSA certificates | Same cleartext ServerHello as TLS | Lab 07 replays synthetic port 8883 frames and ignores TCP port numbers. |
| DTLS 1.2, RFC 6347 | Same roles as TLS 1.2 | An unfragmented ServerHello travels in cleartext UDP with a 13-byte record header and a 12-byte handshake header. | Lab 07's parser handles this with DTLS header lengths in place of TLS lengths. |
| SEND and CGA, RFC 3971 and RFC 3972 | IPv6 Neighbor Discovery carries a CGA option of type 11 with an RSA public key and an RSA Signature option of type 12 | Both options travel in cleartext ICMPv6. | Neighbor Discovery options are type-length-value fields in 8-byte units, like [lab 05](../labs/05-parser/README.md)'s TCP option loop. A switch can drop Router Advertisements that lack both options and send signed ones to a controller. |
| EAP-TLS over 802.1X, RFC 5216 and RFC 9190 | TLS handshakes inside EAP | EAPOL frames with EtherType `0x888e` carry TLS records. An unfragmented TLS 1.2 ServerHello travels in cleartext. | Lab 07's parser works behind an EAPOL and EAP header when the ServerHello fits in one frame. |

### Visible on the wire, awkward for a P4 parser

| Protocol | Where RSA appears | Visible to a switch | P4 and BMv2 check |
| --- | --- | --- | --- |
| DNSSEC, RFC 4034, RFC 5702 and RFC 8624 | DNSKEY and RRSIG algorithms 8 for RSASHA256 and 10 for RSASHA512. Algorithms 5 and 7 use SHA-1 and are not recommended for signing. | Plain DNS over port 53 only, not DoT, DoH or DoQ | Possible with bounded loops in BMv2, but variable-length compressed owner names and resource records make the parser complex. |
| SSH, RFC 4253, RFC 8332 and RFC 4432 | Host key signatures `ssh-rsa` with SHA-1 and `rsa-sha2-256` or `rsa-sha2-512`, plus rare RSA key exchange | `SSH_MSG_KEXINIT` carries cleartext name lists. Neither peer sends the chosen algorithm on the wire because each side computes the first common entry. | Comma-separated variable-length strings fit TShark better than a P4 parser. OpenSSH 8.8 disabled SHA-1 `ssh-rsa` signatures by default. |
| IKEv1, RFC 2409 and RFC 9395 | Main Mode authentication method 3 for RSA signatures, and 4 or 5 for RSA encryption | Early Main Mode packets travel in cleartext. | Possible with bounded walks across ISAKMP payloads and transform attributes. RFC 9395 deprecates IKEv1. |
| HIP, RFC 7401 | `HOST_ID` parameter with algorithm 5 for RSA and `HIP_SIGNATURE` | Base exchange parameters travel as cleartext type-length-value fields. | Possible with bounded loops past large parameters, though deployment is rare. |

### Encrypted or off the forwarding path

| Protocol | Where RSA appears | Why a P4 switch cannot check it |
| --- | --- | --- |
| TLS 1.3, RFC 8446 | Signatures only, such as `rsa_pss_rsae_sha256` in `CertificateVerify`, plus RSA certificates | `Certificate` and `CertificateVerify` are encrypted. The ServerHello suite confirms TLS 1.3 and rules out RSA key transport, but hides whether the server signed with an RSA key. |
| QUIC, RFC 9000 and RFC 9001 | TLS 1.3 inside CRYPTO frames | Initial packets are encrypted with AES-GCM keys derived from the client's Destination Connection ID. A parser must run HKDF and AES-GCM before reading the ServerHello. |
| IKEv2 and IPsec, RFC 7296 and RFC 7427 | `AUTH` method 1 for RSA Digital Signature and 14 for Digital Signature | `IKE_AUTH` travels inside the encrypted `SK` payload. `IKE_SA_INIT` carries no RSA fields. |
| RPKI and BGPsec, RFC 6480, RFC 7935 and RFC 8608 | RPKI signs objects with RSA-2048 and SHA-256. BGPsec uses ECDSA P-256. | Relying parties fetch RPKI objects out of band over rsync or RRDP. Routers receive validated route origin data over RPKI-to-Router, RFC 8210, which carries no signatures. |

## Why lab 07 tests six static RSA suites

Python 3.12.3 on Ubuntu 24.04 is built with `--with-ssl-default-suites=openssl` and links OpenSSL 3.0.13. A client using `ssl.create_default_context()` with a TLS 1.2 minimum sends 30 cipher suites plus the renegotiation SCSV `0x00ff`. Six of those 30 suites use static RSA key transport:

- `0x009d`, `TLS_RSA_WITH_AES_256_GCM_SHA384`
- `0x009c`, `TLS_RSA_WITH_AES_128_GCM_SHA256`
- `0x003d`, `TLS_RSA_WITH_AES_256_CBC_SHA256`
- `0x003c`, `TLS_RSA_WITH_AES_128_CBC_SHA256`
- `0x0035`, `TLS_RSA_WITH_AES_256_CBC_SHA`
- `0x002f`, `TLS_RSA_WITH_AES_128_CBC_SHA`

When both peers support TLS 1.3, they negotiate TLS 1.3 and skip those suites. When a peer is restricted to TLS 1.2 and prefers `AES256-GCM-SHA384`, that default Python client negotiates `0x009d`, even with mutual client certificates. [Lab 07](../labs/07-tls-rsa/README.md) puts those six suites in [`openssl-default.txt`](../labs/07-tls-rsa/openssl-default.txt) and contrasts that table against [`one-suite.txt`](../labs/07-tls-rsa/one-suite.txt), which catches `0x009d` and misses `0x002f`.

## Inspect the saved captures

Run `./p4lab test 07-tls-rsa` to compile and replay the lab in BMv2. To inspect the saved sample frames without Docker, use [`tools/pcap`](pcap.md) on [`posts/figures/tls-rsa/captures/`](../posts/figures/tls-rsa/captures/).
