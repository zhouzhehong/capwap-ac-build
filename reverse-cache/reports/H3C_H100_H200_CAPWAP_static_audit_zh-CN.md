# H3C H100 / H200 原厂 AC 固件静态逆向审计

审计日期：2026-12-06  
范围：用户上传的 H100 V100R016、H200 V100R006 固件，以及当前用于 OpenCAPWAP 对照的 `openCAPWAP-master-source(1).zip`。  
性质：固件文件系统提取、ELF 元数据检查、字符串/反汇编静态分析、与 OpenCAPWAP C 源码对照。**本报告不声称已在 QEMU 或真实 H100/H200 硬件上运行原厂 AC。**

## 1. 输入文件完整性

| 文件 | 大小 | SHA-256 | 结果 |
|---|---:|---|---|
| H100 ZIP | 6,792,125 B | `9fbfb00bd5997de7c1d095da51cf7516c83c5c224c98301c66df7559f89cbdae` | ZIP 完整，单个 BIN |
| H100 BIN | 6,897,664 B | `f10e9ed68388d267d74046d167b05fbd79ade332376e1f85577d2129183bd37b` | 通过提取/文件系统检查 |
| H200 ZIP | 6,963,364 B | `9d46b3fc384506d2aac8c742c8cf061c377556151ada33e75cb8512dcc388afe` | ZIP 完整，单个 BIN |
| H200 BIN | 7,049,216 B | `5702de54ce7b380e2bd24e2e8d3e26decd8a795a27545f8b28e74cdf42eabe44` | 通过提取/文件系统检查 |
| OpenCAPWAP source ZIP | 1,234,986 B | `e2bb1f33dc57b9b8c0b9ccbcf4d5904df97fa0887681adea926b208f57fedf3f` | 244 项，ZIP testzip 通过 |

两个 H3C BIN 的文件系统头都在偏移 `0x160000`，识别为 SquashFS 4.0 little-endian，XZ 压缩，block size 131,072 B。两个根文件系统均成功提取：H100 共 491 个普通文件、828 个目录/文件项；H200 共 495 个普通文件、862 个目录/文件项。

## 2. 原厂 AC 程序定位

两份根文件系统都包含：

- `/bin/AC`：CAPWAP AC 控制器主程序；
- `/bin/mainproc`、`/bin/maincontrol`：平台进程/控制配套程序；
- `/lib/libmwopenrpc.so`：H3C 平台专有 RPC 库；
- `/etc/capwap/config.ac`、`/etc/capwap/settings.ac.txt`；
- CAPWAP 证书文件和 OpenSSL 相关组件。

`/etc/capwap/config.ac` 在两款固件中完全相同，含有：

```text
</AC_MAX_WTPS> 8
</AC_SECURITY> X509_CERTIFICATE
</AC_LEV3_PROTOCOL> IPv4
</AC_FORCE_MTU> 1420
</AC_NAME> My AC
</AC_MCAST_GROUPS>
#239.255.1.2
#239.255.1.3
</AC_MCAST_GROUPS>
```

这说明原厂 AC 配置为 IPv4 控制、最多 8 个 WTP、证书安全模式，并配置了两个 CAPWAP 组播地址。此配置只证明固件配置，不证明某个具体 AP 会在每个阶段使用组播发现。

### `/bin/AC` ELF

| 项目 | H100 | H200 |
|---|---|---|
| 文件大小 | 464,613 B | 468,709 B |
| SHA-256 | `ff302b6fb9b321db1d4038f50f355be39793aed540d870c0880334fe3c010d65` | `dcbbb58f68761dd9659301bdfbbe8d0c2879894cb560cdebfb69741c8384a6ca` |
| 架构 | ELF32 MIPS big-endian, MIPS32r2, O32 | 相同 |
| 入口 | `0x406280` | `0x406280` |
| 动态加载器 | `/lib/ld-uClibc.so.0` | 相同 |

H100 AC 的主要动态依赖包括 `libssl.so.1.0.0`、`libcrypto.so.1.0.0`、`libpthread.so.0`、`libdl.so.0`、`libmwopenrpc.so`、`libgcc_s.so.1`、`libc.so.0`。AC 导入网络 socket、收发包和线程相关 API，同时有 TLS/DTLS 与证书相关符号。由此可确认它具备 DTLS/TLS 能力，但不能仅凭这些符号推断 A200G 的某次会话一定使用 DTLS。

## 3. 最关键证据：原厂 H100/H200 Configure State 接受外层消息类型 5

这里的“消息类型”是 CAPWAP Control Header 中的外层 `messageTypeValue`，不是后面的 Message Element / TLV type。两者不能混淆。

### H100

1. WTP 状态分派函数区域约在 `0x40d2c0`。状态跳转表中 Configure State 对应分支最终到 `0x40e040`。
2. 该分支调用 `0x419698`，其日志字符串引用为 `CWParseConfigureRequestMessage`。
3. `0x419698` 解析控制头；取得外层 `messageTypeValue` 后：
   - `0x4197a0` 比较常量 `5`，相等时跳到 `0x4197c0`；
   - `0x4197ac` 比较常量 `15`，相等时跳到 `0x4197f8`；
   - 其他值进入错误日志路径。
4. type 5 分支调用 `0x418cc0`；type 15 分支调用 `0x41809c`。

### H200

H200 的地址略有变化，但逻辑相同：

1. Configure State 分支从约 `0x40e040` 调用 `0x419688`；
2. `0x41978c` 对外层 `messageTypeValue` 比较常量 `5`，相等时走 `0x418cb0`；
3. 随后比较常量 `15`，相等时走 `0x41808c`；
4. 其他值拒绝。

**结论：两份原厂 AC 的 Configure Request 解析入口都明确接受外层 type=5；type=15 进入另一个解析分支。** 这与 A200G 本轮真实报文中 Configure Request 的 type=5 相吻合，也与当前 OpenCAPWAP 的 upstream/default 编号相吻合。

## 4. Configure Response 路径的静态证据

两份 AC 的字符串表均包含：

- `Configure Request Received, WTPIndex=%p`
- `Parsing Configure Request...`
- `Configure Request Parsed`
- `Saving Configure Request...`
- `Configure Request Saved`
- `Assembling Configure Response...`
- `Configure Response Assembled`
- `Configure Response Sent`
- `CWAssembleConfigureResponseForPL`
- `CWAssembleConfigureResponseForMiniAp`
- `CWAssembleConfigureResponse`

在 H100 Configure 处理成功路径中，调用了 `0x41e888` 的响应构造/处理路径；返回后调用 `0x42ddb0` 做会话/队列相关处理，随后记录 `Configure Response Sent`，并更新 WTP 状态字段（结构偏移 `0x11c`）。H200 对应地址为相近的调用路径，随后也写入状态字段并记录对应成功日志。

这证实原厂 AC 不只是“认识 type 5”：它有完整的 Configure Request 解析、保存、响应组装和成功后状态推进路径。当前静态证据足以指导 OpenCAPWAP 复现其协议阶段顺序；但由于反汇编符号已剥离，`0x41e888` 等内部子函数的每一个参数含义仍需继续动态验证，不能把所有内部结构字段都当作已完全还原。

## 5. 与当前 OpenCAPWAP 源码直接对照

检查的源码包：`openCAPWAP-master-source(1).zip`，SHA-256 如第 1 节。

### 5.1 外层枚举

`openCAPWAP-master/CWProtocol.h:177-180`：

```c
#ifndef CAPWAP_RFC_ENUM
#define CAPWAP_RFC_ENUM 0
#endif
```

使用 `#if CAPWAP_RFC_ENUM` 数值判断，不是 `#ifdef`。因此 `CAPWAP_RFC_ENUM=0` 和未定义都会选 `#else` 分支。

当前 `#else` 分支（`CWProtocol.h:211-226`）关键值为：

```c
CW_MSG_TYPE_VALUE_CONFIGURE_REQUEST  5
CW_MSG_TYPE_VALUE_CONFIGURE_RESPONSE 6
CW_MSG_TYPE_VALUE_IMAGE_DATA_REQUEST 15
CW_MSG_TYPE_VALUE_IMAGE_DATA_RESPONSE 16
```

`#if CAPWAP_RFC_ENUM` 分支则把 Configure Request/Response 设为 7/8，把 Image Data Request/Response 设为 5/6。

### 5.2 接收和解析

`ACConfigureState.c:135-170` 的 `CWParseConfigureRequestMessage()`：

1. 调用 `CWParseControlHeader()` 读取控制头；
2. 将 `controlVal.messageTypeValue` 与 `CW_MSG_TYPE_VALUE_CONFIGURE_REQUEST` 比较；
3. 不匹配就返回错误：`Message is not Configure Request (maybe it is Image Data Request)`；
4. 匹配后提取 sequence number，再解析 Message Elements。

这和 H100/H200 原厂 AC 的关键行为相同：Configure State 里的外层 type 5 必须到达 Configure Request parser。

### 5.3 返回和组包

`ACConfigureState.c:323-384` 的 `CWAssembleConfigureResponse()`：

- 组装 AC IPv4/IPv6 List、CW Timer、Decrypt Error Report Period、Idle Timeout、WTP Fallback 等元素；
- 结合 binding 层响应元素；
- 使用 `CW_MSG_TYPE_VALUE_CONFIGURE_RESPONSE` 组装响应；
- `CW_NO_DTLS` 时使用 `CW_PACKET_PLAIN`，否则使用 `CW_PACKET_CRYPT`。

所以在当前源码默认枚举下，Configure Request 是 type 5，Configure Response 是 type 6。这是应与 A200G upstream 风格兼容的编译选择。

### 5.4 额外发现：WTP Static IP 元素可能是枚举修复后的下一个拦截点

`CWProtocol.h:292` 定义了 `CW_MSG_ELEMENT_WTP_STATIC_IP_CW_TYPE` 为 **49 (`0x31`)**。但 `ACConfigureState.c:192-276` 的 Configure Request 第一遍 TLV switch 没有对应的 `case`；遇到未列出的元素会进入 `default` 并返回 `Unrecognized Message Element`。第二遍 switch 虽然会跳过未知元素，但只有第一遍成功后才会运行，因此不能靠第二遍的跳过逻辑绕过第一遍拒绝。

这意味着：**只有在 A200G 本轮 146 B Configure Request 中，所谓 Static IP 元素的实际 TLV type 确实为 49 时，当前 OpenCAPWAP 才会在修正外层消息 type 后继续卡在该元素。** 目前拿到的固件包中没有这份 146 B 报文的原始十六进制/pcap，无法确认该 TLV 的实际 type，因此这是一项待核实风险，不是已发生的第二个故障。

H100/H200 的 Configure 解析反汇编（H100 `0x4198d4` 附近；H200 对应解析器附近）第一层元素分支可见比较 `0x1f`、`0x04`、`0x05`、`0x30`、`0x1f5`、`0x24`，在这一处没有发现 `0x31` 分支。由于固件已剥离符号、内部 TLV 结构尚未完全命名，不能仅凭此处就断言原厂不支持 type 49；需要用实际 AP 报文元素号及 H3C 分支处理代码继续对照。

**后续必须先让 DeepSeek 从已经保存的 146 B Configure Request pcap 中输出完整 TLV 表（十进制 type、十六进制 type、length、value），尤其标出 Static IP 元素。** 在这一步完成前，不建议直接改 `ACConfigureState.c` 增加 type 49 的盲目解析。

## 6. 对 CI 现象的判断

本次上传并检查的源码包本身，`CAPWAP_RFC_ENUM` 默认是 0；当前 GitHub Workflow（先前读取的版本）也采用独立 `build-rfc0` 与 `build-rfc1` 步骤，只有 `build-rfc1` 的 work1 副本运行 Python 枚举替换脚本。

因此，如果旧 RFC0 二进制确实把 type 5 当成 Image Data Request，可能原因是当时实际参与编译的源码包/Workflow 版本与现在检查的版本不同，或构建目录里的 `CWProtocol.h` 被其他步骤改写。仅凭最新源码 ZIP 与当前 workflow，不能证明历史 Actions run 用的正是同一份文件。

建议下一步 CI 明确给 RFC0 加 `-DCAPWAP_RFC_ENUM=0`，并在 `make` 前增加编译期断言/预处理检查：

- `CW_MSG_TYPE_VALUE_CONFIGURE_REQUEST == 5`
- `CW_MSG_TYPE_VALUE_CONFIGURE_RESPONSE == 6`
- `CW_MSG_TYPE_VALUE_IMAGE_DATA_REQUEST == 15`

同时把 source ZIP SHA-256、`CWProtocol.h` SHA-256、checkout commit SHA 打入 Actions 日志。这样能避免再次出现“文件名叫 RFC0，但二进制实际采用另一套映射”的情况。

## 7. 能否在当前环境直接运行原厂固件？

本轮没有成功运行原厂 AC，也没有进行仿真收发。原因是：

- `/bin/AC` 是 MIPS32 big-endian / O32 可执行文件，而当前容器为 x86-64；
- 它依赖旧版 uClibc 加载器、OpenSSL 1.0.0 ABI 和 H3C 专有 `libmwopenrpc.so`；
- 当前环境未安装 `qemu-mips` / `qemu-mips-static` / `qemu-system-mips` 或 multiarch GDB，也没有可用的动态仿真运行时。

因此，本轮成果是**真实固件文件系统提取 + ELF 检查 + 原厂 MIPS 反汇编静态证据 + OpenCAPWAP 源码逐行对照**，不是运行时实验。要做真正的运行时收发，需要补齐 MIPS user-mode 仿真器、与该固件匹配的 uClibc/共享库，并处理 H3C 平台 RPC 与网络设备依赖；整机启动可能还涉及 Realtek 平台硬件。

## 8. 对 A200G 项目的直接结论

1. A200G 的真实 Configure Request type=5 与 H100/H200 原厂 AC Configure parser 接受的 type=5 一致。
2. 当前 OpenCAPWAP 源码的默认枚举分支也定义 Configure Request=5、Response=6、Image Data Request=15。
3. 外层枚举修正后，再核查实际 146 B Configure Request 中的 Static IP TLV type；若确认为 type 49，当前 `ACConfigureState.c` 第一遍 TLV parser 会拒绝它，需要基于报文和原厂处理逻辑决定兼容方式。
4. CI 应加入编译期断言，证明 RFC0 的 Request/Response/Image Data 映射分别为 5/6/15，并记录 ZIP、头文件及 checkout commit 的哈希。
5. 使用保存的 A200G Configure Request 报文离线回放，确认 AC 生成 Configure Response（序列号回显 AP 请求序列号），然后再授权下一轮真机测试。
6. 不触碰 AP 固件、AP 配置、生产主路径或 init.d；本报告仅基于上传文件静态分析。

---

### 关键证据索引

- H100 Configure State dispatch：`AC_H100.disasm.txt` 区域 `0x40e040`；Configure parser：`0x419698`；type 5/15 判断：`0x4197a0` / `0x4197ac`；type 5 parser call：`0x418cc0`。
- H200 Configure parser：`0x419688`；type 5 分支：`0x41978c`；type 15 分支随后比较；type 5 parser call：`0x418cb0`。
- OpenCAPWAP parser：`ACConfigureState.c:135-170`。
- OpenCAPWAP response assembly：`ACConfigureState.c:323-384`。
- OpenCAPWAP enum：`CWProtocol.h:177-226`。