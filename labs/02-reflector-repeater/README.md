# Reflector and repeater

Send two different Ethernet frames, one on each port. Does a frame return to the sender or leave on the other port? Compare both the port and the bytes: a reflector also swaps the Ethernet addresses.

```sh
./p4lab test 02-reflector-repeater
```

Run the command from the root of the repository. Frame A arrives at port 0 with source MAC ending in `0a`, destination ending in `0b`, and payload `from port zero`. Frame B arrives at port 1 with the opposite addresses and payload `from port one`. Both frames are 60 bytes without the Ethernet FCS.

| Case | Output on port 0 | Output on port 1 |
| --- | --- | --- |
| `reflector` | A, with source and destination exchanged | B, with source and destination exchanged |
| `repeater-fixed` | B, unchanged | A, unchanged |
| `repeater-table` | B, unchanged | A, unchanged |

Read [main.p4](main.p4) next to [cases.py](cases.py). The exact-match table selects an action for each ingress port. In the fixed case, the data plane computes the other port. In the configurable case, the output port comes from [repeat.txt](repeat.txt). To see the difference, change only the first mapping from `0 => 1` to `0 => 0`, then rerun. Only the table case should fail: A now comes out on port 0 with its original addresses. Restore the line afterward.

[学习笔记（四）：Reflector & Repeater](https://zhuanlan.zhihu.com/p/348919109) ([archived text](https://github.com/shankusu2017/shankusu2017.github.io/blob/52f5db6ca94c9042ae8fe336416a02ea4d4e507d/blog/2023/09/15/p4-学习笔记四-实战-reflector-repeater/index.html)) describes the [reflector](https://github.com/nsg-ethz/p4-learning/tree/0ddba187f207e24a8a614f5d1abf8bc11998c9d3/exercises/01-Reflector) and [two-port repeater](https://github.com/nsg-ethz/p4-learning/tree/0ddba187f207e24a8a614f5d1abf8bc11998c9d3/exercises/02-Repeater/thrift) exercises from ETH Zürich. This implementation uses one program with three rule sets and BMv2 file ports 0 and 1. It reproduces the packet behavior for complete Ethernet frames. It does not recreate the note's Mininet hosts, ARP tables, or VirtualBox setup.
