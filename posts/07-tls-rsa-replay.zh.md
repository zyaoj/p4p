# 同样是 RSA 证书，交换机怎么分清哪次 TLS 握手没有前向保密？

在[第一篇实验](../labs/01-ethernet/README.md)里，交换机按固定偏移读出目的 MAC，再查表决定发往哪个端口。在[第五课的解析器实验](../labs/05-parser/README.md)里，解析器用可变长提取跳过 IPv4 选项。把这两件事合起来，就可以让交换机在不解密流量的前提下，检查一次 TLS 握手有没有退回到静态 RSA 密钥传输。

在 TLS 1.2 里，服务端持有同一张 RSA 证书，握手却有两种完全不同的安全后果。如果选中的是 `TLS_RSA_WITH_*` 静态 RSA 套件，客户端会直接用服务端 RSA 公钥加密预主密钥。谁先录下握手流量，日后拿到私钥就能算出整段会话的密钥。如果选中的是 `TLS_ECDHE_RSA_WITH_*`，RSA 只用来给临时密钥交换签名，私钥泄露后也解不开历史流量。TLS 1.3 更是直接移除了静态 RSA 密钥传输。

好在 `ServerHello` 全程明文，里面写着服务端选定的两字节密码套件。现在往一台 P4 交换机的端口 0 送入 9 个帧，里面混有 `009d` 和 `002f` 两个静态 RSA 握手，还有一帧在 `Session ID` 中间截断了。如果表里只写一条 `0x009d`，端口 2 的审计抓包里会看到几帧？

## 实验拓扑：一个镜像口，两个出口

![输入抓包 port0_in.pcap 在左，BMv2 交换机在中，右侧分出两个出口：端口 1 输出正常放行流量到 port1_out.pcap，端口 2 输出命中静态 RSA 套件的 ServerHello 到 port2_out.pcap；上方 CLI 通过虚线控制连接写表 Classify.key_exchange。](figures/tls-rsa/topology.png)

图 1。这次交换机有三个端口。左侧 `port0_in.pcap` 模拟部署在 MQTT 加密代理（TCP 8883 端口）前的流量镜像，按顺序送入 9 个帧。9 个帧各自使用独立的客户端端口（50001 到 50009），这样用 Wireshark 或 TShark 打开时，每一帧都是一条干净的 TCP 流，不会误判成重传。

上方虚线依然是控制面。回放前，`simple_switch_CLI` 通过 Thrift 把规则写进 `Classify.key_exchange`。凡是解析出 `ServerHello` 且套件命中表项的帧，交换机把它改送端口 2，记入 `port2_out.pcap`。其余合法 IPv4 流量照常从端口 1 出去，记入 `port1_out.pcap`。解析报错的畸形帧直接丢弃，两个出口都不会出现它们。

## 跟着三个 ServerHello 走：为什么不能按固定偏移读套件？

去掉前 66 字节的以太网头（14 字节）、IPv4 头（20 字节）和带时间戳选项的 TCP 头（32 字节），剩下的就是 TLS 载荷。`ServerHello` 的开头是 44 字节固定字段：5 字节记录头、4 字节握手头、2 字节版本、32 字节服务端随机数和 1 字节 `Session ID` 长度。紧跟其后的 `Session ID` 可以长 0 到 32 字节，两字节密码套件排在它后面。

把输入里的第 3 帧、第 4 帧和第 9 帧对齐，就能看出套件位置怎样随 `Session ID` 移动，以及截断帧停在哪里。

![三个 TLS ServerHello 载荷的字节对齐图：帧 3 的 Session ID 为 0 字节，密码套件 00 9d 位于载荷偏移 44；帧 4 的 Session ID 为 32 字节，密码套件 00 2f 顺延到偏移 76；帧 9 在载荷第 70 字节截断，缺少后 6 字节 Session ID 与 2 字节套件，触发 BadLength。底部说明帧 8 将长度字节写为 21，即 33 字节，超过上限 32，触发 LongSessionId。](figures/tls-rsa/server-hello.png)

图 2。沿着三行载荷从左往右读：

- 第 3 帧（`009d`，静态 RSA-GCM）在偏移 43 写着 `00`，没有 `Session ID`，密码套件 `00 9d` 紧贴在偏移 44（整帧偏移 `0x006e`）。
- 第 4 帧（`002f`，静态 RSA-CBC）在偏移 43 写着 `20`（十进制 32），把密码套件 `00 2f` 向后推了 32 字节，落在偏移 76（整帧偏移 `0x008e`）。如果按固定偏移 44 去读，读到的只是 `Session ID` 的前两字节 `25 12`。
- 第 9 帧和第 4 帧一样声明了 32 字节 `Session ID`，但整个 TCP 载荷在 70 字节处就结束了（整帧偏移 `0x0088`），还差 6 字节 `Session ID` 和 2 字节套件。
- 另有第 8 帧，把偏移 43 的长度字节写成 `21`（33 字节），超过了 RFC 5246 规定的 32 字节上限。

回到[解析器](../labs/07-tls-rsa/main.p4)。它先用 `varbit<320>` 跳过 TCP 选项，再用 IPv4 总长度算出 TCP 载荷长度 `payload`，避免把以太网尾部填充算进载荷。载荷不少于 16 字节且前两字节为 `16 03`（握手记录，TLS 主版本 3）时，才继续提取记录头和握手头。确认消息类型为 `ServerHello`（值 2）后，进入下面的状态：

```p4
state server_hello {
    // 5 record + 4 handshake + 2 version + 32 random + 1 length + 2 suite bytes.
    verify(payload >= 46 && h.record.length >= 41 && h.handshake.length >= 37, error.BadLength);
    pkt.extract(h.hello);
    verify(h.hello.session_id_length <= 32, error.LongSessionId);
    verify(payload >= 46 + (bit<16>)h.hello.session_id_length, error.BadLength);
    verify(h.record.length >= 41 + (bit<16>)h.hello.session_id_length, error.BadLength);
    verify(h.handshake.length >= 37 + (bit<24>)h.hello.session_id_length, error.BadLength);
    transition select(h.hello.session_id_length) { 0: read_suite; default: read_session_id; }
}
```

这里有四道边界检查。`session_id_length <= 32` 拦下第 8 帧，报 `LongSessionId`。后面三条 `verify` 同时校对 TCP 载荷长度、TLS 记录长度和握手消息长度，保证套件一定落在本条记录之内。第 9 帧的 `payload` 是 70，小于 `46 + 32 = 78`，当场报 `BadLength`。只有通过全部检查的帧，才会按 `session_id_length * 8` 比特提取可变长 `Session ID`，然后准确读出两字节 `h.suite.id`。入口流水线看到 `sm.parser_error != error.NoError` 就直接 `mark_to_drop(sm)`，所以第 8、第 9 帧不会漏到端口 1，也不会进入审计表。

## 从 1 条套件规则到 6 条，谁的结果会变？

表里应该放哪些套件？在 Ubuntu 24.04 上，系统自带的 Python 3.12.3 使用 `--with-ssl-default-suites=openssl` 编译并链接 OpenSSL 3.0.13。调用默认的 `ssl.create_default_context()` 并把最低版本设为 TLS 1.2 时，客户端在 `ClientHello` 里会报出 30 个密码套件（另加 1 个重协商 SCSV `00ff`）。其中有 6 个属于静态 RSA 密钥传输：`009d`、`009c`、`003d`、`003c`、`0035` 和 `002f`。

两端都支持 TLS 1.3 时，握手会直接选中 TLS 1.3，这 6 个套件用不上。一旦对端被限制在 TLS 1.2 且优先选择 `AES256-GCM-SHA384`，这个默认 Python 客户端就会协商出 `0x009d`，即使启用了双向客户端证书也一样。实验的第 1 帧就按这 30 个套件的真实顺序构造，第 2 帧（`c030`）和第 3 帧（`009d`）除服务端随机数外，与 OpenSSL 实测发出的 `ServerHello` 逐字节一致。

现在保持程序和 9 个输入帧完全不变，只切换两份规则文件。[one-suite.txt](../labs/07-tls-rsa/one-suite.txt) 只写 `0x009d`，[openssl-default.txt](../labs/07-tls-rsa/openssl-default.txt) 写全这 6 个静态 RSA 套件。两次回放的端口分布如下：

| 帧号 | 客户端端口 | 输入内容 | 密码套件 | `one-suite` 出口 | `openssl-default` 出口 |
| ---: | ---: | --- | --- | :---: | :---: |
| 1 | 50001 | ClientHello，报出 30 个套件 | 无 | 端口 1 | 端口 1 |
| 2 | 50002 | TLS 1.2 ServerHello | `c030`，ECDHE-RSA | 端口 1 | 端口 1 |
| 3 | 50003 | TLS 1.2 ServerHello | `009d`，静态 RSA-GCM | 端口 2 | 端口 2 |
| 4 | 50004 | TLS 1.2 ServerHello，32 字节 Session ID | `002f`，静态 RSA-CBC | 端口 1 | 端口 2 |
| 5 | 50005 | TLS 1.3 ServerHello | `1302`，TLS_AES_256_GCM_SHA384 | 端口 1 | 端口 1 |
| 6 | 50006 | 空载荷 TCP ACK | 无 | 端口 1 | 端口 1 |
| 7 | 50007 | TLS 应用数据（记录类型 23） | 无 | 端口 1 | 端口 1 |
| 8 | 50008 | Session ID 长度 33 的 ServerHello | 无 | 丢弃 | 丢弃 |
| 9 | 50009 | 在 Session ID 处截断的 ServerHello | 无 | 丢弃 | 丢弃 |

用 TShark 读取[第一份端口 2 抓包](figures/tls-rsa/captures/one-suite/port2_out.pcap)和[第二份端口 2 抓包](figures/tls-rsa/captures/openssl-default/port2_out.pcap)，打印帧号、客户端端口、密码套件和帧长：

![TShark 对比两份端口 2 审计抓包的终端输出：one-suite 只有端口 50003 的 0x009d（128 字节）；openssl-default 多出端口 50004 的 0x002f（156 字节）。](figures/tls-rsa/egress-compare.png)

只写 `0x009d` 时，第 4 帧（`0x002f`）虽然一样没有前向保密，但查表未命中，直接从端口 1 溜了过去。补齐 6 条静态 RSA 规则后，端口 2 截获了全部两帧静态 RSA 握手，而 `c030`（ECDHE-RSA）、`1302`（TLS 1.3）、`ClientHello`、空 ACK 和应用数据仍然留在端口 1。第 8、第 9 帧因为解析失败，换哪份规则都不会出现在任何出口。

随文附带的五份样本抓包（[入口](figures/tls-rsa/captures/one-suite/port0_in.pcap)、[one-suite 端口 1](figures/tls-rsa/captures/one-suite/port1_out.pcap)、[one-suite 端口 2](figures/tls-rsa/captures/one-suite/port2_out.pcap)、[openssl-default 端口 1](figures/tls-rsa/captures/openssl-default/port1_out.pcap)、[openssl-default 端口 2](figures/tls-rsa/captures/openssl-default/port2_out.pcap)）与 BMv2 校验通过的帧字节逐字节一致，时间戳为顺序合成值；上述 TShark 解码结果已在 Ubuntu 24.04 CI 的 TShark 4.2.2 下通过自动化测试核对。

## 在自己的机器上看一次

启动 Docker，在仓库根目录运行第 7 课：

```sh
./p4lab test 07-tls-rsa
```

```text
PASS 07-tls-rsa/one-suite: 9 in; p0=0, p1=6, p2=1 out; bytes match
PASS 07-tls-rsa/openssl-default: 9 in; p0=0, p1=5, p2=2 out; bytes match
```

在命令打印的 `build/` 目录下打开 `07-tls-rsa/openssl-default/switch.log`，可以按帧号看到解析结果与查表命中记录：

| 帧号 | 交换机日志里能找到什么 |
| ---: | --- |
| 2 | `Table 'Classify.key_exchange': miss`（套件 `c030` 放行到端口 1） |
| 3 | `Table 'Classify.key_exchange': hit with handle 0`（套件 `009d` 送往端口 2） |
| 4 | `Table 'Classify.key_exchange': hit with handle 5`（套件 `002f` 送往端口 2） |
| 8 | `Exception while parsing: LongSessionId` |
| 9 | `Exception while parsing: BadLength` |

如果不想启动 Docker，也可以直接用[仓库自带的 `tools/pcap`](../docs/pcap.md) 检查随文抓包。下面三条命令分别列出 9 个输入帧、查看第 4 帧的十六进制字节（在偏移 `0x006d` 看到长度 `20`，在偏移 `0x008e` 看到套件 `00 2f`），以及对比两份端口 2 抓包（返回码 1 表示内容不同）：

```sh
pcaps=posts/figures/tls-rsa/captures
tools/pcap list "$pcaps/one-suite/port0_in.pcap"
tools/pcap bytes "$pcaps/one-suite/port0_in.pcap" 4
tools/pcap compare "$pcaps/one-suite/port2_out.pcap" "$pcaps/openssl-default/port2_out.pcap"
```

想看交换机做不到的部分（例如 TLS 1.3 加密了证书和签名、QUIC 加密了 Initial 包、BMv2 没有 RSA 或 AES 外部原语，以及 SEND、DNSSEC、SSH、IKEv2 等其他含 RSA 的网络协议），请读配套笔记 [RSA in network protocols on a P4 switch](../docs/rsa-protocols.md)。

可编辑图稿：[拓扑图（Excalidraw）](figures/tls-rsa/topology.excalidraw)、[拓扑图（SVG）](figures/tls-rsa/topology.svg)、[ServerHello 字节图（SVG）](figures/tls-rsa/server-hello.svg)、[出口对比图（SVG）](figures/tls-rsa/egress-compare.svg)。
