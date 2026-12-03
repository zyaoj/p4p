# 目的 MAC 匹配，P4 交换机为什么还会丢帧？

在[链路层那篇笔记](https://zhuanlan.zhihu.com/p/350287119)里，我们顺着端口看一帧会被转发到哪里。这次把地址表缩到只剩一条：目的 MAC 是 `02:00:00:00:00:01`，就从端口 1 发出去。

现在拿一个本来能转发的帧，只保留前 10 字节。目的 MAC 占前 6 字节，一个字节也没少。你觉得它还能从端口 1 出去吗？

## 实验拓扑：一台交换机，两个端口

![输入抓包在左，BMv2 交换机在中，出口抓包在右。帧从端口 0 进入、可从端口 1 发出；上方的 CLI 通过虚线所示的控制连接写表。](figures/ethernet-replay/topology.png)

图 1。和第五篇的四主机拓扑比，这次只用一台交换机。沿实线从左往右读：`port0_in.pcap` 代替发送主机，把 A、B、C 依次送入端口 0；从端口 1 发出的帧记在右侧的 `port1_out.pcap`。图里省去了反方向：端口 1 没有输入，端口 0 的输出也单独留了一份抓包，以免把送回入口的帧误算成丢帧。

图里的交换机是 Docker 容器里运行的 BMv2 软件交换机。虚线是控制面：回放前，`simple_switch_CLI` 通过 Thrift 把规则写进 `dst_mac` 表。这三个帧都从端口 0 进入交换机，不经过 CLI，也不经过电脑的物理网卡。

## 跟着 B 走：它能走到地址表吗？

先认一下输入。A 和 C 都是 60 字节的完整帧（不含 FCS）。A 的目的地址以 `02` 结尾，表里没有它；C 的目的地址以 `01` 结尾，正好命中。夹在中间的 B 是 **C 的前 10 字节**。把 B、C 的开头上下对齐，就能看到 B 究竟少了什么。

![以太网头的字节对照：C 有 6 字节目的 MAC、6 字节源 MAC 和 2 字节 EtherType；B 保留前 10 字节，缺少源 MAC 的最后 2 字节和整个 EtherType。](figures/ethernet-replay/header.png)

图 2。沿着 B 读，前 6 字节确实是 `02:00:00:00:00:01`。再往右，只能读到源 MAC 的前 4 字节。B 到这里就结束了。C 再往后还有 2 字节源 MAC 和 2 字节 EtherType，刚好补齐 14 字节。

在 Wireshark 里打开[实际的入口抓包](figures/ethernet-replay/captures/one-rule/port0_in.pcap)，点第二行，就能看到和图 2 相同的截断位置：

![Wireshark 选中了入口的第 2 帧。Bytes 列为 10，Info 为 Malformed Packet，右下方的 Packet Bytes 显示全部 10 个字节。](figures/ethernet-replay/ingress-b.png)

这张截图里，`Destination` 一栏已经显示了 `02:00:00:00:00:01`，但左下方仍然是 `[Malformed Packet: Ethernet]`。看右下角：十个字节到 `02 00 00 00` 就停了。Wireshark 能显示目的地址，并不表示交换机拿到了完整报头。

回到[解析器](https://github.com/zyaoj/p4p/blob/v0.1.0/labs/01-ethernet/main.p4)。它执行 `packet.extract(hdr.ethernet)`，一次取整个 14 字节的头。解析 B 时，BMv2 报 `PacketTooShort`。接下来决定丢帧的是我们写的入口代码：

```p4
if (sm.parser_error == error.NoError && hdr.ethernet.isValid()) {
    dst_mac.apply();
} else {
    drop();
}
```

B 走 `else`，根本没有查 `dst_mac`。A 和 C 的头都完整，走的是 `if`：A 查不到地址，执行表的默认动作 `drop()`；C 查到了，`forward` 把出口设成 1，没有改动帧里的字节。端口 1 的抓包只告诉我们 A、B 都没出来。要区分这两次丢帧，得看交换机里的 `switch.log`。

## 只加一条表项，谁的结果会变？

把 A 的目的地址 `02:00:00:00:00:02` 也指向端口 1。先别动 P4 程序，也别改那三个帧。再按 A、B、C 的顺序发一遍：端口 1 会看到哪几个？

下面是两次回放的实际结果。每次都用同一个编译产物启动一个新的交换机进程，区别只是装进去的表项。

| 装入的规则 | 端口 1 发出的帧，按抓包顺序 | 端口 0 发出的帧 |
| --- | --- | --- |
| [只有 `…:01`](https://github.com/zyaoj/p4p/blob/v0.1.0/labs/01-ethernet/one-rule.txt) | C | 无 |
| [同时有 `…:01` 和 `…:02`](https://github.com/zyaoj/p4p/blob/v0.1.0/labs/01-ethernet/two-rules.txt) | A、C | 无 |

用 TShark 读[第一份出口抓包](figures/ethernet-replay/captures/one-rule/port1_out.pcap)和[第二份出口抓包](figures/ethernet-replay/captures/two-rules/port1_out.pcap)，只看帧号、目的 MAC 和长度：

![TShark 读取两份端口 1 抓包：一条规则时只有末字节为 01 的 60 字节帧；两条规则时，先是末字节 02，再是 01，都是 60 字节。](figures/ethernet-replay/egress-compare.png)

这里的 `frame.number` 在每份出口抓包里都从 1 开始。认帧要看 `eth.dst`：第一份的第 1 帧是 C，第二份的第 1 帧是 A。截图使用 Wireshark / TShark 4.2.2，读取的都是这次 BMv2 回放生成的文件。

新表项改变了 A 的去向。它对 B 没有影响，因为 B 在查表之前就已经被丢弃了。用 Wireshark 看第二次的出口时，你会在第一个帧的载荷里读到 `P4 miss`。那是我们生成 A 时写下的标记，两次都没改；在这一次，A 实际上**命中**了表项。

## 在自己的机器上看一次

启动 Docker，运行下面的命令。实验固定使用 `v0.1.0` 的程序和测试数据。首次需要下载约 760 MB 的 Linux/amd64 镜像，Apple Silicon Mac 上也可以运行。

```sh
git clone --branch v0.1.0 https://github.com/zyaoj/p4p.git
cd p4p
./p4lab test 01-ethernet
```

```text
PASS 01-ethernet/one-rule: 3 in; p0=0, p1=1 out; bytes match
PASS 01-ethernet/two-rules: 3 in; p0=0, p1=2 out; bytes match
```

在命令打印的运行目录里打开 `01-ethernet/one-rule/`。用 Wireshark 打开 `port0_in.pcap`，点第二帧，看底部的 *Packet Bytes*：这里只有 10 字节。再打开 `switch.log`，按帧的顺序找这三处：

| 帧 | 日志里能找到什么 |
| --- | --- |
| A | `Table 'IngressPipe.dst_mac': miss` |
| B | `Exception while parsing: PacketTooShort` |
| C | `Transmitting packet of size 60 out of port 1` |

最后回到运行目录下的 `01-ethernet/`，对比 `one-rule/port1_out.pcap` 和 `two-rules/port1_out.pcap`。两份出口抓包里都有 C，只有第二份多出了 A；`bytes match` 还核对了这些帧的顺序和每个字节。下一次遇到“明明加了表项，包还是不通”，先看这帧的交换机日志：它查过表但没有匹配项，还是在查表之前就被丢了？

只想看包，可以直接读随文样本，不用编译交换机。[TShark 小工具](https://github.com/zyaoj/p4p/blob/main/docs/pcap.md)和样本在仓库的 `main` 分支；如果刚复跑过 `v0.1.0`，先切回 `main`。最后一条命令比较两份出口的完整帧，预期返回 1，表示内容不同。

```sh
git switch main
pcaps=posts/figures/ethernet-replay/captures
tools/pcap list "$pcaps/one-rule/port0_in.pcap"
tools/pcap bytes "$pcaps/one-rule/port0_in.pcap" 2
tools/pcap compare "$pcaps/one-rule/port1_out.pcap" "$pcaps/two-rules/port1_out.pcap"
```

可编辑图稿：[拓扑图（Excalidraw）](figures/ethernet-replay/topology.excalidraw)、[报头对照图（SVG）](figures/ethernet-replay/header.svg)。
