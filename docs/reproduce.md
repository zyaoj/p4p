# Run and inspect a lab

Start a Docker engine that can run Linux/amd64 containers. On Apple Silicon, Docker Desktop uses emulation. Run these commands at the repository root:

```sh
./p4lab list
./p4lab doctor
./p4lab test 01-ethernet one-rule
```

`doctor` checks p4c, BMv2, the Thrift CLI and Python inside the image. The [launcher](../p4lab) pins `p4lang/p4c:1.2.5.20` by SHA-256 digest. The first download is about 760 MB. Once cached, the labs run offline. The container has no host network, no host mounts, and no added Linux capabilities.

`./p4lab compile LAB` produces BMv2 JSON and P4Info. `./p4lab test LAB` compiles once and runs all cases in that lesson. `./p4lab test` runs the full collection. The runner creates a new `build/` subdirectory every time and prints its path. For a file replay, open `LAB/CASE/` inside that directory:

| File | What to check |
| --- | --- |
| `frames.txt` | Input/output counts, sizes and destination addresses by port |
| `portN_in.pcap`, `portN_out.pcap` | Actual Ethernet frames; open in Wireshark or run `tcpdump -ennr port1_out.pcap` |
| `switch.log` | Packet IDs, parser errors, table hits and drops |
| `cli.log` | The control plane's response to each table command |
| `raw-bmv2/` | Unmodified BMv2 output; the exported files fix only the pcap link type and capture length fields, or supply a header for a silent port |

BMv2 timestamps output packets at transmission. The checks compare frame order and bytes per port, not wall-clock timestamps. Ports missing from an expected-output map must be empty. The two `live.py` exercises add their own evidence: MAC learning keeps the switch running while the controller updates its tables; the routing exercise uses observed egress as the next hop's input.

If the compiler or a check fails, use the printed lab and case names to rerun it. Inspect the first differing port and frame. Keep the failed run's directory; a later run never overwrites it.
