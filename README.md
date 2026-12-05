# p4p: P4 by packet trace

Why does a switch drop a frame even when its destination MAC matches a rule? Give the switch three frames and look at what comes out. This repository turns the [P4 学习笔记 column](https://www.zhihu.com/column/c_1336207793033015296) into packet experiments you can repeat.

**中文入口：** [从三个以太网帧开始](posts/01-ethernet-replay.zh.md) · [用交换机识别静态 RSA 握手](posts/07-tls-rsa-replay.zh.md) · [按原专栏顺序阅读](docs/column.zh.md)

## Run the first experiment

You need Git and Docker with Linux/amd64 support. Docker Desktop on Apple Silicon works under emulation. The first run downloads about 760 MB; subsequent runs work offline.

```sh
git clone --branch v0.1.0 https://github.com/zyaoj/p4p.git
cd p4p
./p4lab test 01-ethernet
```

```text
PASS 01-ethernet/one-rule: 3 in; p0=0, p1=1 out; bytes match
PASS 01-ethernet/two-rules: 3 in; p0=0, p1=2 out; bytes match
```

Both cases send the same bytes. Adding one table entry recovers the frame whose destination was unknown. The truncated frame still drops before the table lookup. To follow one decision, read [the P4 program](labs/01-ethernet/main.p4), [the rule](labs/01-ethernet/one-rule.txt), then [the expected packets](labs/01-ethernet/cases.py).

## Pick a lab

| Lab | Question you can answer at the switch |
| --- | --- |
| [01 · Ethernet replay](labs/01-ethernet/README.md) | Did a frame drop in the parser or on a destination lookup? |
| [02 · Reflector and repeater](labs/02-reflector-repeater/README.md) | Which bytes change when a frame returns through the port it arrived on? |
| [03 · Link layer](labs/03-link-layer/README.md) | When does an unknown destination flood, and when does the same switch start sending to just one port? |
| [04 · Network layer](labs/04-network-layer/README.md) | Which of four switches forwards an echo request, and what TTL and MAC addresses reach the host? |
| [05 · Parser](labs/05-parser/README.md) | How does a parser find the payload after a source-route stack, IPv4 options or TCP options? |
| [06 · Two-table forwarding](labs/06-two-tables/README.md) | What happens when a prefix matches but its next hop has no forwarding entry? |
| [07 · TLS key exchange](labs/07-tls-rsa/README.md) | Which ServerHello lets a leaked RSA key decrypt the session, and which uses RSA only to sign? |

The first lab accompanies the Ethernet article. Labs 02–04 reconstruct the practical exercises in historical notes IV–VI. Labs 05 and 06 turn examples from notes II and III into programs with packet checks. Lab 07 goes beyond the column and applies lab 05's variable-length parsing to a TLS handshake, alongside [its walkthrough](posts/07-tls-rsa-replay.zh.md) and [protocol survey](docs/rsa-protocols.md). Note I and its companion video introduce the architecture; the [column index](docs/column.zh.md) maps them to the first trace.

## Check a result

`./p4lab test` runs the collection. Each test compares actual output bytes and ports. The printed `build/` directory contains the captures and switch trace. For example, open `01-ethernet/one-rule/port1_out.pcap` in Wireshark or read `switch.log` to distinguish a table miss from `PacketTooShort`. See [run and inspect a lab](docs/reproduce.md) for individual cases, compiler output and offline use. To list frames, inspect hex, or compare saved captures, see [Read a saved packet capture](docs/pcap.md).

The [P4 team's tutorials](https://github.com/p4lang/tutorials/tree/5cd5a9315b65c01f6d839d955033ed5633164637) are the companion for running a Mininet topology. Here, [as in llm.c's small reference test](https://github.com/karpathy/llm.c/blob/f1e2ace651495b74ae22d45d1723443fd00ecd3a/test_gpt2.c), the first thing to run is a small implementation with a known answer. See [sources and scope](docs/column.zh.md#参考和边界) for attribution. To publish another exercise, follow [Add a packet experiment](CONTRIBUTING.md). The original code in this repository uses the [MIT license](LICENSE).
