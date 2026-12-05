# 《P4 学习笔记》原文与实验对照

[原专栏](https://www.zhihu.com/column/c_1336207793033015296)的[公开目录快照](https://github.com/BillXiang/BillXiang-BookMarks/blob/da61cfbdcf72e9414a9d0472d365de2edad5e321/P4%20学习笔记%20-%20知乎%20(2024_8_20%2022_46_42).html)列出了六篇编号文章和一期导论视频。下列对应关系还核对了[六篇正文的存档](https://github.com/shankusu2017/shankusu2017.github.io/tree/52f5db6ca94c9042ae8fe336416a02ea4d4e507d/blog/2023/09/15)。仓库按文章描述重新实现练习，没有当年的源码或抓包可供逐字节对照。

| 原文 | 今天可以运行什么 | 怎么判断结果 |
| --- | --- | --- |
| [一：导论](https://zhuanlan.zhihu.com/p/346371311) · [配套视频](https://www.zhihu.com/zvideo/1336220847355678721) | 原文介绍体系结构，没有单独的上机作业。用[三个以太网帧](../labs/01-ethernet/README.md)看一次解析、查表和发包。 | 在同一份日志里找到解析失败、表项未命中和成功发包。 |
| [二：基础语法和 Parser](https://zhuanlan.zhihu.com/p/346936899) | [源路由头栈、IPv4 可变长头、TCP 选项循环](../labs/05-parser/README.md) | 比较弹栈前后的字节；核对带选项的完整帧和被丢弃的截断帧。 |
| [三：控制逻辑与完整的工作流](https://zhuanlan.zhihu.com/p/347282455) | [前缀表、下一跳表与校验和](../labs/06-two-tables/README.md) | 同一前缀命中后，只改变下一跳表的一行，检查出口、MAC、TTL 和 IPv4 校验和。 |
| [四：实战 Reflector & Repeater](https://zhuanlan.zhihu.com/p/348919109) | [反射器、固定端口中继器、查表中继器](../labs/02-reflector-repeater/README.md) | 双向发包。反射器交换两个 MAC 并返回入口；中继器不改字节。 |
| [五：实战链路层](https://zhuanlan.zhihu.com/p/350287119) | [静态转发、四端口泛洪、clone 和 digest 两种 MAC 学习](../labs/03-link-layer/README.md) | 在同一个运行中的交换机上，观察从泛洪到单播的变化，并读回两条已学习的表项。 |
| [六：实战网络层，自定义拓扑结构](https://zhuanlan.zhihu.com/p/353451052) | [四台交换机、四个主机端点的 IPv4 往返路径](../labs/04-network-layer/README.md) | 把每一跳实际发出的帧送进下一跳。核对两条往返路径的出口、MAC 和 TTL。 |

[目的 MAC 匹配，P4 交换机为什么还会丢帧？](../posts/01-ethernet-replay.zh.md)和[同样是 RSA 证书，交换机怎么分清哪次 TLS 握手没有前向保密？](../posts/07-tls-rsa-replay.zh.md)是仓库新增的教程，不占旧专栏的编号。

## 参考和边界

- 旧文引用了 ETH Zürich 的 [P4-Learning exercises](https://github.com/nsg-ethz/p4-learning/tree/0ddba187f207e24a8a614f5d1abf8bc11998c9d3/exercises)。这里重新编写了程序、控制器和预期报文，没有收录上游的参考答案或文章镜像。
- [p4lang/tutorials 的 Basic Forwarding](https://github.com/p4lang/tutorials/blob/5cd5a9315b65c01f6d839d955033ed5633164637/exercises/basic/README.md)是 IPv4 三层转发，可与实验 04 对照；它不是实验 01 的来源。每课单独给出程序、运行方法和可核对的预期，方便读者自己改一处再试。
- [llm.c](https://github.com/karpathy/llm.c/tree/f1e2ace651495b74ae22d45d1723443fd00ecd3a)的参考测试用独立的预期值判断实现。这里比较端口、输出顺序和完整帧，而不把编译成功当作转发正确的证据。
- 这些测试在 BMv2 软件交换机上运行。实验 04 重建端口连接和逐跳转发，没有启动四台真实主机或 Mininet。第 V 篇还讨论了 NetFPGA 硬件，仓库没有把板卡、时序或吞吐量列为已验证项目。
