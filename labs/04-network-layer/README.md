# Route an IPv4 echo through a four-switch pod

Host h1 sends an ICMP echo request to h3 with TTL 64. Which switch sees TTL 62? Which Ethernet address changes at each hop? Follow the same packet across the pod, then compare its reply with the one that reaches h1.

From the repository root:

```sh
./p4lab test 04-network-layer
```

The last check reports:

```text
PASS: h1 ↔ h3 via s3 and h2 ↔ h4 via s4; reply TTL 61 at both senders.
```

## Read the topology

The lab reconstructs the manually numbered links and per-switch host routes in [P4 学习笔记（六）: 实战网络层，自定义拓扑结构](https://zhuanlan.zhihu.com/p/353451052). Each cell names the peer connected to that numbered port. Port 0 is unused.

| Switch | Port 1 | Port 2 | Port 3 | Port 4 |
| --- | --- | --- | --- | --- |
| s1 | h1 | h2 | s3:1 | s4:2 |
| s2 | h3 | h4 | s4:1 | s3:2 |
| s3 | s1:3 | s2:4 | | |
| s4 | s2:3 | s1:4 | | |

The article's written capture list and its route configuration disagree about the middle switch for h1 to h3. Here the [s1 table](s1.txt) sends destination `10.0.3.3/32` to port 3. That link goes to s3. The route to h4 uses port 4 and s4.

## Trace one request

Each switch runs [the same P4 program](main.p4). Its `Route.prefixes` table selects the output port and next destination MAC. The action uses the incoming destination MAC as the outgoing source MAC, as in the original exercise. It subtracts one from TTL, then the checksum control recomputes the IPv4 header checksum. The source and destination IPs remain `10.0.1.1` and `10.0.3.3`.

| Capture | TTL | Source MAC | Destination MAC |
| --- | ---: | --- | --- |
| h1 sends to its gateway | 64 | `08:00:00:00:01:11` | `08:00:00:00:01:00` |
| s1, port 3 out | 63 | `08:00:00:00:01:00` | `09:00:00:00:03:00` |
| s3, port 2 out | 62 | `09:00:00:00:03:00` | `09:00:00:00:02:00` |
| s2, port 1 out | 61 | `09:00:00:00:02:00` | `08:00:00:00:03:33` |

The `09:` addresses come from the historical table. They have the Ethernet group bit set. BMv2 file ports can carry them; use unicast interface addresses for a real routed network.

[live.py](live.py) feeds each observed egress frame to the next BMv2 run. Its small host function builds an echo reply from the request the destination actually received. The test repeats the trip in reverse and checks every egress frame against independently built bytes in [cases.py](cases.py), including the IP and ICMP checksums. This exercises the two paths without creating a live Mininet network. It does not run ARP, an operating system's ping command, or a routing protocol.

## Change a prefix

The original tables contain only /32 host routes. A separate case, [overlap.txt](overlap.txt), puts `10.0.3.0/24` on port 4 and the more specific `10.0.3.3/32` on port 3. Predict where `10.0.3.9` goes. Then remove the /32 rule and rerun: the check should report that `10.0.3.3` no longer leaves port 3. Restore the rule after the experiment.

The same case checks two drops. A destination with no route takes the table's default action. A packet with TTL 1 drops before lookup. The TTL guard is new in this reconstruction; it does not send an ICMP Time Exceeded response. The parser supports 20-byte IPv4 headers and does not check the incoming IPv4 checksum.

For the Mininet version of a related L3 exercise, see the P4 team's [Basic Forwarding](https://github.com/p4lang/tutorials/tree/5cd5a9315b65c01f6d839d955033ed5633164637/exercises/basic) lab.
