# How does a switch learn which port to use?

Run the exercise from the repository root:

```sh
./p4lab test 03-link-layer
```

A frame arrives from host A on port 0, addressed to host B. The switch has not seen either host. Which ports receive that frame? Now B replies from port 2. Which port receives the reply?

Read [main.p4](main.p4). The `destinations` table chooses an output by **destination** MAC. The `sources` table tells the control plane about a new **source** MAC. These are two different lookups on the same frame.

| Stage | What the switch knows | What the test checks |
| --- | --- | --- |
| Static forwarding | [One installed destination](static.txt) maps to port 2. | An exact match from port 0 goes only to port 2, unchanged. A miss drops. A frame addressed back to its ingress port drops. |
| Flooding | [Four multicast groups](flood.txt), one per ingress port. | The full frame from port 2 goes to ports 0, 1, and 3. A second frame arrives on port 2 with the same MAC addresses but no EtherType. Its 12 bytes do not form an Ethernet header, so the switch drops it before lookup. |
| Learning | Starts with empty source and destination tables. | The first A-to-B frame floods. The controller learns A on 0, so B’s reply goes only to 0. It learns B on 2, so A’s next frame goes only to 2. |

The first two stages use [fixed packet captures](cases.py). For the third stage, [live.py](live.py) keeps the same BMv2 process running while the controller changes its tables. It repeats the exchange on a fresh switch for each of two notification methods:

- **Clone:** BMv2 sends a copy to port 4. A two-byte prefix identifies the original ingress port. The controller reads the source MAC from the copied frame. The frame delivered to the destination has no prefix.
- **Digest:** BMv2 sends a message containing the source MAC and ingress port. The controller reads the two fields, acknowledges the digest buffer and installs the same table entries. No CPU packet is needed.

Both runs check the bytes on every expected output port, reject extra output, and read back the two learned entries in each table. The run directory contains `clone-traffic.txt` and `digest-traffic.txt` under the live results, together with the switch logs. The four data ports, CPU port, and controller all run inside the test container.

This is a new implementation of the software exercises in [P4 学习笔记（五）：实战链路层](https://zhuanlan.zhihu.com/p/350287119). The article used the [ETH Zürich P4 learning exercises](https://github.com/nsg-ethz/p4-learning/tree/0ddba187f207e24a8a614f5d1abf8bc11998c9d3/exercises). The replay replaces Mininet hosts with captured or in-process frames, numbered 0 through 3. The original NetFPGA section describes a separate hardware target; this BMv2 test makes no claim about that target.
