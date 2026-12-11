# H3C A200G V100R005 固件与 OpenCAPWAP 对接审计

审计日期：2026-12-05  
依据文件：用户上传的 `A200GV100R005.zip`、用户上传的 `openCAPWAP-master-source.zip`（Q1 诊断源码）

## 1. 文件身份

| 项目 | 值 |
|---|---|
| 原厂固件 ZIP | `A200GV100R005.zip` |
| 固件 ZIP 大小 | 3,061,152 bytes |
| 固件 ZIP SHA256 | `29271064dcaaefea8856efe114b4497e8978a133de24779500b861a57cf839ae` |
| 解出的 WTP | `/bin/WTP` |
| WTP 大小 | 329,527 bytes |
| WTP SHA256 | `8a436e760d4e58f75ded310bb9470ee6d1e4c72e14f96563203edc045adbc58b` |
| WTP ELF | ELF32 MIPS little-endian，动态依赖为 libiconv、libpthread、libdl、libjson、libmwopenrpc、libc |
| OpenCAPWAP Q1diag ZIP SHA256 | `d2aa2288b542c590ee7ad63687722804c538a9c82c1268703c0b95bacb4940ae` |

固件 SquashFS 位于外层镜像偏移 `0x150000`。已解出原厂 `/bin/WTP` 和 `/etc/capwap/config.wtp`。

## 2. 关键结论：不要再把线程名当成 DTLS 证据

原厂固件的 WTP 二进制没有 `libssl` / `libcrypto` 动态依赖，也没有可见的 SSL/DTLS/EVP 动态导入。仅凭这一点不能单独证明没有任何自研安全代码，但结合 WTP 状态机源码的编译分支和实测明文 Join 报文，当前最吻合的是 `CW_NO_DTLS` 控制通道路径。

尤其是 `CWWTPReceiveDtlsPacket` 这个函数名具有误导性。对应源代码 `WTPRunState.c:136-185` 的实际行为是：

1. 检查控制/数据通道退出标志；
2. 调用 `CWNetworkReceiveUnsafe()` 从 UDP socket 收原始数据；
3. 复制收到的 payload；
4. 放入 `gPacketReceiveList` SafeList。

它本身不检查 DTLS record，也不完成握手。它是历史命名的控制通道 UDP 收包/排队线程。

`WTPJoinState.c` 的分支进一步解释了行为：

- `WTPJoinState.c:146-179`：安全上下文初始化只在 `!CW_NO_DTLS || CW_DTLS_DATA_CHANNEL` 时编译；
- `WTPJoinState.c:181-195`：收包线程始终创建，故线程名字仍然含 `Dtls`；
- `WTPJoinState.c:206-223`：`CWSecurityInitSessionClient()` 只在 `#ifndef CW_NO_DTLS` 下执行；
- `WTPJoinState.c:327-340`：Join Request 在 `CW_NO_DTLS` 下使用 `CW_PACKET_PLAIN`，否则使用 `CW_PACKET_CRYPT`。

所以目前对 A200G 的实现模型应是：接收线程虽叫 DTLS，但当前控制消息路径可以是明文；不能因线程名、证书文件或字符串中出现 DTLS，就认定本次 Join 必须走 TLS。

固件内还存在 `client.pem`、`root.pem`、`privkey.pem` 等文件，以及 `WTP_FORCE_SECURITY` 配置模板。模板注释明确：正常 Discovery 时，认证方式由 AC Discovery Response 得知；`WTP_FORCE_SECURITY` 只在强制指定 AC 地址、跳过 Discovery 时才使用。模板不是现场运行配置，不能把其中 `BabylonAP`、`Next to Fridge` 或证书选择当成真实 AP 当前配置。

## 3. AP → AC：Discovery Request

Q1diag 的 `ACDiscoveryState.c:122-280` 是 AC 对 AP Discovery Request 的实际解析逻辑。它接受：

| TLV Type | 元素 | 处理 |
|---:|---|---|
| 20 | Discovery Type | 解析 |
| 38 | WTP Board Data | 解析 |
| 39 | WTP Descriptor | 解析 |
| 41 | WTP Frame Tunnel Mode | 解析 |
| 44 | WTP MAC Type | 解析 |
| 1048 | WTP Radio Information | 解析，可重复 |
| 60 | H3C CAPWAP Version | 特殊兼容；长度必须为 1，值必须为 `0x01` |

该函数的 `default` 分支会拒绝其他未知 Discovery TLV。因此，Discovery Request 中不能随意塞入更多扩展字段；目前 H3C Type 60 是明确允许的例外。

Q1diag 的 `WTPDiscoveryState.c:480-555` 显示 AP 对 Discovery Response 只解析 AC Descriptor（1）、AC Radio Information（1048）、AC Name（4）、Control IPv4 Address（10）及 IPv6 对应项；未知顶层 TLV 会被拒绝。AC Discovery Response 必须保持精简、字段类型准确。

## 4. AC → AP：Discovery Response 应答模型

Q1diag 的 `ACDiscoveryState.c:35-120` 组包函数构建：

1. AC Descriptor，Type 1；
2. AC Name，Type 4；
3. CAPWAP Control IPv4 Address，Type 10；
4. 对每个 AP radio 回应一个 AC WTP Radio Information，Type 1048。

响应以 `CW_PACKET_PLAIN` 发送。结合此前真机已接受的 H3C 11-byte control header，Discovery Response 应使用：

- H3C 控制头 11 bytes；
- Message Type = 2（Discovery Response）；
- Sequence Number = 对应 Discovery Request 的 32-bit sequence；
- 元素长度按项目已修复的 H3C `length + 3` 规则；
- 明文 UDP/5246。

AC Descriptor 的基础 payload 为 12 bytes：

`stations:u16 | limit:u16 | activeWTPs:u16 | maxWTPs:u16 | security:u8 | R-MAC:u8 | reserved:u8 | DTLS-Policy:u8`

Q1diag `ACProtocol.c:186-225` 随后附加 AC vendor sub-elements。`ACProtocol_User.c:127-147` 当前会附加厂商 ID 65432 的硬件版本和软件版本子元素。

## 5. AP → AC：Join Request（Type 3）

Q1diag `WTPJoinState.c:270-341` 中，标准 Join Request 组包顺序为：

1. Location Data（28）
2. WTP Board Data（38）
3. WTP Descriptor（39）
4. Local IPv4 Address（30）
5. WTP Name（45）
6. Session ID（35）
7. WTP Frame Tunnel Mode（41）
8. WTP MAC Type（44）
9. ECN Support（53）
10. 每个 radio 的 WTP Radio Information（1048）

**需要纠正一个 TLV 名称：Type 30 是 Local IPv4 Address，不是 Control IPv4 Address。** `CWProtocol.h:252` 定义 Type 10 才是 Control IPv4 Address；Type 30 在 `CWProtocol.h:275` 定义为 Local IPv4 Address。`ACJoinState.c:362-365` 会把 Join Request 中 Type 30 解析为 WTP 本机地址。因此，用户此前解析出的 Type 30 值 `192.168.122.1`，语义上是 AP/WTP 的本地 IPv4 地址，和 AP 的 `br0` 地址吻合。

AC 的 Join parser `ACJoinState.c:320-419`：

- 正确要求 Message Type = 3；
- 解析 Location、Board Data、Session ID、Descriptor、Local IPv4、Name、Tunnel Mode、MAC Type、Radio Info、ECN；
- 对未知 Join TLV 使用 `offset += elemLen` 跳过，而不是拒绝。

因此，真机 305-byte Join Request 中额外的合法 H3C TLV（例如序列号、软件版本扩展）只要 TLV 长度链正确，就不会仅因 AC 不认识其类型而阻断 Join。`CWSaveJoinRequestMessage()` 至少要求 Location Data 和 WTP Name 存在；实际 AP 包中应核对这两项。

## 6. AC → AP：Join Response（Type 4）应答模型

Q1diag `ACJoinState.c:150-278` 的 Join Response 组成：

1. AC Descriptor（1）
2. AC Name（4）
3. ECN Support（53）
4. AC Local IPv4 Address（30）
5. AC Control IPv4 Address（10）
6. 每个 radio 的 AC WTP Radio Information（1048）
7. Result Code（33），由 Join 成功/失败状态提供

在 `CW_NO_DTLS` 下，`ACJoinState.c:260-273` 明确用 `CW_PACKET_PLAIN` 发送 Join Response。

消息头必须是 H3C 11-byte control header，Message Type = 4，Sequence Number 回显该 Join Request 的 sequence。不能只因为普通 UDP 收到了包，就声称 Join 成功；必须看到 Join Response 实际发送，并确认 AP 后续发出 Configure Request（Type 5）。

## 7. 一个真实但暂不应被误判为 Join 根因的 AC 字段问题

Q1diag `AC.c:72` 当前写死：

`gDTLSPolicy = DTLS_ENABLED_DATA`，其值为 4。

但 `CWProtocol.h:101-104` 定义：

- `CLEAR_DATA = 2`
- `DTLS_ENABLED_DATA = 4`

RFC 5415 的 DTLS Policy 字段描述的是 **Data Channel** 策略，不是 Control Channel 的 Join 加密开关。当前 AC Makefile `:54` 又定义了 `CW_NO_DTLS`。因此 AC 的描述符“宣告 DTLS data channel”与它的 no-DTLS 编译模式至少存在语义不一致；`CLEAR_DATA` 更符合实际明文数据通道配置。

但 AP 的 `CWParseACDescriptor()` 虽然读取并保存 DTLSPolicy，当前 WTP 源码中没有后续消费该成员的路径。因此这应列为后续 Configure/Data Channel 阶段的配置一致性修正，不是当前明文 Join 不被消费的直接证据。不要把改这个字段当成 Q1 修复。

同理，`config.ac` 默认 `X509_CERTIFICATE` 影响 AC Descriptor 的 Security 字节，但 WTP 的安全上下文初始化被 `CW_NO_DTLS` 编译分支裁掉时，该字段不会触发控制通道握手。不要仅凭 Security=2 推断 AP 应发 DTLS。

## 8. 对应到当前故障：真正应怎样模拟

按固件/源码现有路径，离线回环应严格模拟：

`AP Discovery Request (plain, type 1)`
→ `AC Discovery Response (plain, type 2, echo seq)`
→ `AP Join Request (plain, type 3)`
→ `AC Join Response (plain, type 4, echo seq, Result Code=Success)`
→ `AP Configure Request (plain, type 5)`
→ `AC Configure Response (plain, type 6)`

每一步都要验证：H3C transport/control header、32-bit sequence、`length+3`、TLV 完整性、UDP source/destination port，以及报文到底有没有从 AC socket 发出。对本轮 Join 问题，先让 Q1diag 真正以 no-DTLS 模式编译，不能用含 `SSL_do_handshake` 的二进制作为 AP 明文路径的诊断依据。

## 9. 当前证据的边界

Library 中找到了原厂固件 ZIP 和 Q1diag 源码 ZIP，但没有找到真机 `.pcap` / `.pcapng`，也没有保存 155-byte Discovery Request、305-byte Join Request 和对应响应的完整原始十六进制字节串。

所以本报告能从固件和 AC/WTP 源码还原消息类型、TLV 类型、编译分支和响应结构；**不能诚实地声称已经逐字节重建了真机 155B/305B 报文，也不能凭空填充其每个厂商字段的实际值**。

要完成逐字节的 AP 仿真器和 AC 回包对照，需要提供一份包含 Discovery、Join 和 AC 响应的原始 pcapng，或至少完整的 UDP payload hex（每个报文从 UDP payload 第 0 byte 开始，保留原始长度）。无需再花 DeepSeek 积分做一轮猜测。