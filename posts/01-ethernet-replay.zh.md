# 目的 MAC 匹配，P4 交换机为什么还会丢帧？

一台交换机有一条规则：目的 MAC 是 `02:00:00:00:00:01`，就从端口 1 发出去。如果只把这个帧的前 10 字节交给交换机，它还会转发吗？目的 MAC 占前 6 字节，一个字节也没少。

写[解析器](https://zhuanlan.zhihu.com/p/346936899)和[链路层转发](https://zhuanlan.zhihu.com/p/350287119)那两篇笔记时，我分开讲了这两步。这次用同一份抓包看它们怎样接在一起。实验跑在 BMv2 软件交换机上，端口读写 pcap 文件，可以直接送入一个真实网卡未必会上交的短帧。

## 先猜哪几个帧能出去

从端口 0 依次送入三个帧。两个完整帧都是 60 字节，不含以太网 FCS；短帧取自第三帧。

| 帧 | 长度 | 目的 MAC | 载荷标记 |
| --- | ---: | --- | --- |
| A | 60 | `02:00:00:00:00:02` | `P4 miss` |
| B | 10 | `02:00:00:00:00:01` | 没有载荷，源 MAC 也不完整 |
| C | 60 | `02:00:00:00:00:01` | `P4 hit` |

启动 Docker，在终端运行下面四行。第一次会下载约 760 MB 的工具镜像。Apple Silicon Mac 和 Linux 都使用同一个 Linux/amd64 镜像。

```sh
git clone --branch v0.1.0 https://github.com/zyaoj/p4p.git
cd p4p
./p4lab doctor
./p4lab test 01-ethernet
```

先看第一组结果：

```text
PASS 01-ethernet/one-rule: 3 in; p0=0, p1=1 out; bytes match
```

只有 C 出去了。`bytes match` 表示端口 1 的输出与 C 逐字节相同，端口 0 没有输出。只数帧数不够：如果出去的是 A，计数也是 1。

## 同样没出去，丢在了哪一步？

[解析器](https://github.com/zyaoj/p4p/blob/v0.1.0/labs/01-ethernet/main.p4)调用 `packet.extract(hdr.ethernet)`，一次取出整个以太网头：6 字节目的 MAC、6 字节源 MAC、2 字节 EtherType，共 14 字节。对于 B，提取失败。入口代码在查表之前检查了解析结果：

```p4
if (sm.parser_error == error.NoError && hdr.ethernet.isValid()) {
    dst_mac.apply();
} else {
    drop();
}
```

A 能走到 `dst_mac.apply()`。表按目的 MAC 精确匹配，默认动作是丢弃。控制面只写入了[这一条规则](https://github.com/zyaoj/p4p/blob/v0.1.0/labs/01-ethernet/one-rule.txt)：

```text
table_add IngressPipe.dst_mac IngressPipe.forward 0x020000000001 => 1
```

因此 A 在表里查不到；B 没有查这张表；C 查到后设置出口，帧里的字节没有改动。要看这三条路径，打开命令打印的运行目录，进入 `01-ethernet/one-rule/`。`port1_out.pcap` 可以用 Wireshark 打开；`switch.log` 中能按顺序找到下面四行（省略时间和线程号）：

```text
Table 'IngressPipe.dst_mac': miss
Exception while parsing: PacketTooShort
Table 'IngressPipe.dst_mac': hit with handle 0
Transmitting packet of size 60 out of port 1
```

## 只改表项，再发同样三个帧

第二组使用同一份已编译的 P4 程序和相同的三帧，在新启动的交换机上为 A 多装一条表项：

```text
table_add IngressPipe.dst_mac IngressPipe.forward 0x020000000002 => 1
```

```text
PASS 01-ethernet/two-rules: 3 in; p0=0, p1=2 out; bytes match
```

打开 `01-ethernet/two-rules/port1_out.pcap`，先看到 A，再看到 C。多一条表项能转发目的地址原先查不到的 A，却改变不了 B 的长度。想再试一次，可以从 `two-rules.txt` 删除新增的规则，保留测试预期，运行 `./p4lab test 01-ethernet two-rules`。你会看到它指出端口 1 实际只有一帧，而预期是两帧。
