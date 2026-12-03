# Parse a route stack and variable-length headers

[学习笔记（二）：基础语法和 Parser](https://zhuanlan.zhihu.com/p/346936899) ([archived article](https://github.com/shankusu2017/shankusu2017.github.io/blob/52f5db6ca94c9042ae8fe336416a02ea4d4e507d/blog/2023/09/15/p4-学习笔记二-基础语法和-parser/index.html)) uses three examples: a stack of source-route headers, IPv4 options of variable length, and a loop over TCP options. This lab turns those examples into one BMv2 program. From the repository root, run:

```sh
./p4lab test 05-parser
```

Start with `source-route`. A hop is two bytes: the top bit marks the bottom of the stack, and the other 15 bits encode the output port. This lab uses EtherType `0x1234`, as in the official [source-routing exercise](https://github.com/p4lang/tutorials/tree/c80d83e986291889b3238c52d919c307a0c0a813/exercises/source_routing). Compare the two packets below. Each row is an independent input to the same switch, not two switches connected together.

| Input EtherType and stack | Egress port | Output EtherType and stack |
| --- | --- | --- |
| `1234 0000 8001` | 0 | `1234 8001` |
| `1234 8001` | 1 | `0800`, no stack |

The parser reads through the bottom marker to reach IPv4. Ingress removes only the first hop. The byte check covers the remaining stack, IPv4 header, UDP header and payload. The other cases send plain IPv4; the switch emits accepted packets on port 1 without changing their bytes.

| Case | Input | What to check |
| --- | --- | --- |
| `ipv4-options` | IHL 6 before TCP; IHL 15 before UDP | The parser extracts 4 and 40 bytes of options. Both complete frames survive unchanged. |
| `tcp-options` | NOP, MSS, window scale, SACK, EOL and a padding byte; a second frame with 40 NOPs | Parse options through the TCP data offset, retain all bytes after EOL as padding, and leave the payload intact. |
| `invalid-headers` | A fifth route entry, short or invalid IP/TCP headers, bad TCP option lengths, and a short UDP length | The switch emits zero frames. Inspect `switch.log` to distinguish header-stack exhaustion from a length check. |

IPv4 IHL counts four-byte words, while P4's variable-header extraction takes **bits**. In [main.p4](main.p4) the second argument to `pkt.extract` is `(ihl - 5) * 32`. TCP's data offset uses the same four-byte unit; its option loop instead tracks the remaining **bytes**. Each iteration consumes at least one byte. MSS has length 4 and window scale length 3 including the kind and length bytes; this implementation accepts SACK lengths 10, 18, 26 and 34 ([RFC 2018](https://www.rfc-editor.org/rfc/rfc2018#section-3)).

The lab bounds the route stack at four entries and uses only ports 0 and 1. It checks lengths and accepts unfragmented IPv4; it does not validate checksums or implement options outside the listed TCP kinds. [cases.py](cases.py) constructs the packets without network access.
