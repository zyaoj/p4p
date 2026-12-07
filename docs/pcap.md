# Read a saved packet capture

[`tools/pcap`](../tools/pcap) reads pcap and pcapng files using Python 3.7+ and its standard library. If you already run the P4 labs with Docker, leave the engine running and try the commands below. You do not need to install Wireshark or grant permission to capture live traffic.

If a local TShark is available, the tool uses it first. Otherwise Docker downloads the third-party `nicolaka/netshoot:v0.17` image (about 163–166 MB on first use, depending on architecture). The launcher pins the image by digest; its TShark is version 4.6.9. Once cached, it works offline. The decoder reads the capture on standard input and runs as a non-root user with a read-only filesystem, no host mounts, no network and no Linux capabilities.

To run without Docker, install the native `tshark` package on Debian/Ubuntu or run `brew install --formula wireshark` on macOS. The tool checks `PATH`, then the macOS Wireshark app. To override both, set `TSHARK` to an executable path, for example `export TSHARK=/Applications/Wireshark.app/Contents/MacOS/tshark`. An invalid override is an error. The article’s screenshots use Wireshark 4.2.2 in a separate lab environment; the layout can differ on your computer.

From the repository root, try the [Ethernet article's captures](../posts/figures/ethernet-replay/captures/):

```sh
caps=posts/figures/ethernet-replay/captures
tools/pcap list "$caps/one-rule/port0_in.pcap"
```

```text
FRAME  CAPTURED  WIRE  DESTINATION
    1        60    60  02:00:00:00:00:02
    2        10    10  -
    3        60    60  02:00:00:00:00:01
```

`CAPTURED` is the number of saved bytes; `WIRE` is the original length recorded in the capture. `-` means TShark did not decode an Ethernet destination. Frame B still contains the six destination bytes. Use `bytes FILE FRAME` to see them in hex and ASCII. Frame numbers start at 1:

```sh
tools/pcap bytes "$caps/one-rule/port0_in.pcap" 2
```

```text
Frame 2: 10 captured bytes
0000  02 00 00 00 00 01 02 00 00 00                    ..........
```

To compare the two egress captures:

```sh
tools/pcap compare "$caps/one-rule/port1_out.pcap" "$caps/two-rules/port1_out.pcap"
echo "$?"   # 1 is expected here
```

The first file contains C. The second contains A, then C. The tool reports one frame versus two and the first difference at frame 1, byte offset 5 (`0x01` versus `0x02`). `compare LEFT RIGHT` checks the captured bytes in frame order, ignoring timestamps and other capture metadata. Exit status **0** means equal, **1** means different, and **greater than 1** means the comparison failed.

The same commands work on the [TLS key-exchange captures](../posts/figures/tls-rsa/captures/):

```sh
tls=posts/figures/tls-rsa/captures
tools/pcap list "$tls/one-suite/port0_in.pcap"
tools/pcap bytes "$tls/one-suite/port0_in.pcap" 4
tools/pcap compare "$tls/one-suite/port2_out.pcap" "$tls/openssl-default/port2_out.pcap"
```

The input capture has nine frames. Frame 4 is the static RSA CBC ServerHello whose 32-byte session ID places `00 2f` at byte offset `0x008e`. The comparison exits 1 because `openssl-default/port2_out.pcap` adds that second frame after `00 9d`.
