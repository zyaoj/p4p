# A route hit still needs a neighbor

[Note III](https://zhuanlan.zhihu.com/p/347282455) split forwarding into a prefix lookup and a next-hop lookup. This lab makes each miss visible. `routes` chooses an ID; `neighbors` maps that ID to a port and two Ethernet addresses. See [the two tables](main.p4) and [the input packets](cases.py).

```sh
./p4lab test 06-two-tables
```

Both cases send the same five IPv4 frames on port 0. The /24 resolves to ID 7 and port 1. The more specific /25 resolves to ID 9. In `missing-neighbor`, ID 9 has no entry: the packet drops instead of falling back to the /24. In `both-neighbors`, the extra row sends it to port 2. The other three inputs have no route, TTL 1, and a wrong header checksum. None should leave the switch.

The expected packets include the rewritten MACs, TTL 63, a freshly calculated IP checksum, and the original payload. This reproduction uses 20-byte IPv4 headers and explicitly drops on a miss. The old post used pseudocode to explain the control flow.
