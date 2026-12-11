# H100 原厂 AC → A200G Type 65009 槽位接口名逆向记录（2026-12-11）

## 1. 固件与构建基线

- H100 固件：H3C H100V100R016 .zip
- H100 固件 SHA-256：9fbfb00bd5997de7c1d095da51cf7516c83c5c224c98301c66df7559f89cbdae
- H100 /bin/AC：464,613 bytes；SHA-256：ff302b6fb9b321db1d4038f50f355be39793aed540d870c0880334fe3c010d65
- H100 AC ABI：ELF32 big-endian MIPS32r2/O32；不能把该二进制机器码直接复制到当前 mipsel_24kc AC。
- 当前 AC 基线：GitHub zhouzhehong/capwap-ac-build 的 Run54 构建产物；源码树 Artifact ZIP SHA-256：44994c8300816ccc14099708d68ccbccd6ba33066bad83cd944482357abb54a0。
- Run54 CI：Actions run 48464569596，commit fad4bb13bf6fb164e698c037450da11f96dbb06d，结果 success。
- Run54 产物：RFC0 28a048126d7a59d21edb6c63e05b667731d1a48b23f5cf1c832f59d8591da6bc；RFC1 b048213c370ea7e162105a114b679604c83a300fde83271bac015d80e31b2408。

## 2. H100 原厂 AC 的 Type 65009 槽位构造证据

H100 AC 的只读反汇编中可定位到原厂批量 WLAN 模板构造路径：

- 字符串 SSID-%d 位于 AC 虚拟地址 0x46A3B0；5G-SSID-%d 位于 0x46A3D8。
- 2.4 GHz 构造分支在 0x41D814–0x41D89C：格式化 SSID-(slot+1)，随后把生成的名称复制到当前 WLAN slot 的 +0x08 字段。
- 5 GHz 构造分支在 0x41D95C–0x41D9E4：格式化 5G-SSID-(slot+1)，并写入同一 slot 的 +0x08 字段。
- 两个分支均先以 radio 内 slot 数组基址加 0x20，再按 slot 索引和 0x144 步长定位 slot，最后写入 slot+0x08。
- SSID 字符串字段位于 slot+0x29。因此 slot+0x08 到 slot+0x28 是 33 字节的接口名区域，紧接着才是 SSID。

这不是根据字符串存在与否作出的猜测：反汇编同时显示了格式字符串地址、slot+0x20、+0x08 目的地址，以及复制调用的参数传递关系。

## 3. 与 A200G WTP 的交叉核对

A200G V100R005 原厂 /bin/WTP：SHA-256 8a436e760d4e58f75ded310bb9470ee6d1e4c72e14f96563203edc045adbc58b。

- Run-State dispatcher 在 0x42226C 比较 vendor element 0xFDF1（65009），命中后进入 0x422C20。
- 该分支通过 CWParseMsgElemDataByDataLen 按声明长度复制 Type 65009 数据，再进入内部转换 helper 0x420A58。
- 后续应用路径进入 cwRtkWtpCfgWlans（0x440620），其中可见 WLAN enable/name/password 与 CFG_Commit 相关配置接口调用。
- 该固件路径未被本轮动态执行；上述为原厂 WTP 静态反汇编证据。

## 4. Run54 源码发现的差异与本次修正

Run54 ACRtkVendor.c::rtk_fill_radio() 已正确建立：

- 2 个 radio block，每个 0xA44 bytes；
- 每个 radio 8 个 slot，每个 0x144 bytes；
- slot 起点 radioBase + 0x20 + slot*0x144；
- enable 位于 slot+0x04；SSID 位于 slot+0x29；安全、密码和广播/隔离字段按 A200G WTP 偏移写入。

但 Run54 原代码把 slot +0x08 的 33 字节接口名区域留成全零。它只写 SSID，没有像 H100 原厂 AC 那样生成 SSID-1..SSID-8 / 5G-SSID-1..5G-SSID-8。

本次补丁：
1. 增加 RTK_SLOT_IFNAME=0x008 与 RTK_SLOT_IFNAME_LEN=33。
2. 对每个启用的 2.4 GHz slot 写 SSID-(slot+1)。
3. 对每个启用的 5 GHz slot 写 5G-SSID-(slot+1)。
4. 保持 SSID 从 slot+0x29 开始，未移动现有安全、密码、隔离和广播字段。
5. 更新 tools/check_a200g_rtk_batch_layout.py，保护接口名字段偏移、33 字节边界和两种命名规则。

禁用 slot 仍保持 enable=0 且其余字节为零；不会替用户推测 Guest VAP 内容。

## 5. 当前验证边界

- 本地对 Run54 解压源码执行 tools/check_a200g_rtk_batch_layout.py：PASS。
- 本地重跑 Run54 既有集成检查：90 项 PASS；Run-entry WLAN 15/15 PASS；AutoDiscovery 14/14 PASS；Bootstrap 43 项 PASS；启动 19/19 PASS；进程锁、启动迁移、Peer Gate、Radio ID、Join ownership、RFC0 enum、H3C 控制头回归均 PASS。
- 这些检查证明源码结构和既有回归未被本补丁破坏；本补丁的目标 MIPS 编译仍须由 GitHub Actions 对该提交执行。
- 原厂 A200G WTP 尚未在本轮实际执行，物理 AP 尚未收到该补丁生成的报文。Type 8 Result Code 0 只能证明协议层确认，不能单独证明 WLAN 参数已应用。
- 当前 rtk.conf 默认 rtk_enable=0、rtk_slot_layout_complete=0。没有完整核实两频段全部 16 个 slot（包括 Guest VAP 的 SSID、安全、密码、广播、隔离、字符集）前，不允许打开配置推送。

## 6. 后续逆向路线

1. 继续还原 H100 AC 的 Type 65009 组包字段、模板取值和发送/ACK 状态机，逐项对照 A200G WTP 的读取偏移。
2. 分离 H100 的无线中继与有线中继流程。AC 导入表中存在 CAPWAP_GetRepeaterEnable、Drv_Get_WtpRepeaterStatus、Drv_Get_WtpRepeaterResult、Drv_Set_WtpRepeaterIpUpdate、CAPWAP_GetWtpIsRepeatedOnline 等接口，说明有 Repeater 相关实现；目前不能据此称其为 802.11s 标准 Mesh。
3. 在完整 16 槽位快照可安全构造后，先通过 GitHub CI 编译 RFC0，再在隔离 staging AP 上观察真实 Type 8、SSID beacon、客户端关联、DHCP 和本地桥接。未完成这些真机步骤前不标记为 AP 配置成功。

## 7. 重要限制

H100 原厂 C 源码未随固件提供。这里的“还原”是基于反汇编、字符串、调用关系和 AP 端实现重建可审计的等价 C 逻辑，不声称恢复了原厂未公开的完整源文件，也不复制 H100 的 big-endian MIPS 指令到 A200G AC。