# FastP2P C 客户端

本项目设计灵感参考了 [OpenP2P](https://github.com/openp2p-cn/openp2p)、[EasyTier](https://github.com/EasyTier/EasyTier) 等开源项目；C 客户端及核心 NAT/CGNAT 穿透打洞算法均为独立设计并从零用 C 语言实现。

项目结合公开的 CGNAT 相关论文与技术资料，面向真实复杂网络环境持续优化 NAT4 与多出口打洞能力，欢迎交流讨论与提交反馈 `(^ v ^)`。

> **QQ 交流群**：`1130016201`

## 核心特性

* **多传输与转发模式**：提供 WSS 信令协调、QUIC（UDP 打洞）、TCP 打洞、中继自动回退、TCP/UDP 端口转发及 SOCKS5 代理。

* **端到端加密保护**：隧道帧使用 AES-256-GCM 加密；发起端生成 256 位会话密钥并经网关 TLS 通道送达对端，双向独立派生密钥，接收端维护重放窗口。

* **现网 NAT / CGNAT 穿透**：支持 IPv4/IPv6 双栈、UDP/TCP 独立 NAT 映射与过滤探测、多出口 CGNAT 分片采样与梳状扫射、对称 NAT（NAT4）生日悖论与步进交叉打洞及背景端口漂移补偿。

* **全平台覆盖**：官方 Release 提供 Windows（`x86_64` / `arm64`）、Linux（含 OpenWrt / ImmortalWrt 静态版本）、macOS、Android、iOS 与 HarmonyOS（鸿蒙，未签名 HAP）客户端，同时提供 C SDK（见 `include/fastp2p.h` 与 `examples/embed.c`）。

## 安装与运行

1. 在网关控制台选择对应的操作系统并复制一键安装命令。

2. 安装脚本会自动识别 CPU 架构，通过 HTTPS 从网关下载客户端，并校验文件长度、SHA-256 与版本号。

3. 脚本按系统自动注册守护服务：`systemd`、`procd`（OpenWrt / ImmortalWrt 保活）或 `OpenRC`。

4. 具有 `root` 权限的 Android 设备支持直接通过网关推送更新安装包。

5. **HarmonyOS（鸿蒙）**提供未签名安装包 `fastp2p-ohos-unsigned.hap`（包名 `top.fastp2p.cclient.ohos`，目标 SDK `6.1.1(24)`）。签名安装后在应用内输入网关控制台分配的 16 位数字 Token 即可连接，支持长时任务 + 实况窗保活，以及可选的低功耗后台定位与退后台画中画小窗保活。

**Linux 运行依赖**：`curl`、`wget`、`sudo`、`iproute2`、`tun`

**配置文件参考**：可查阅仓库中的 `config.example.json`（端口转发）与 `config.socks5.example.json`（SOCKS5 代理）。

## 查看日志

| 平台 | 实时日志命令 | 
| ----- | ----- | 
| **Linux** | `tail -f /tmp/fastp2p/fastp2p.log` | 
| **Windows (PowerShell)** | `Get-Content "$env:SystemRoot\Temp\fastp2p\fastp2p.log" -Wait` | 
| **Android** | `tail -f /data/user/0/top.fastp2p.cclient/cache/fastp2p/fastp2p.log` | 
| **macOS** | `tail -f ~/Library/Logs/fastp2p.log` | 
| **HarmonyOS** | 应用内点击「运行日志」查看或一键导出 `fastp2p.log` | 

## SD-WAN

SD-WAN 通过虚拟网卡（Linux 下为 TUN 接口 `fastp2p0`）在 FastP2P 的 QUIC 隧道中传输 IPv4 流量，只要两端具备到网关及对端的 IPv6 路径即可组建 IPv4 虚拟局域网。默认虚拟网段为 `10.3.2.0/24`，每个节点手动分配唯一虚拟地址；两端使用同一 FastP2P 账号下的节点名，并在各自配置中列出对端。

### 平台依赖与权限

| 平台 | 依赖与说明 | 
| ----- | ----- | 
| **Linux** | 需要 `root` 权限及内核 `tun` 模块，支持共享子网。安装脚本会自动检测依赖与 TUN 创建权限，缺失时提示并退出。 | 
| **Windows (x86_64 / arm64)** | 单文件 EXE 已内置对应架构官方签名的 Wintun 驱动；安装为 Windows 服务后，可在网关控制台将设备加入 SD-WAN 并分配虚拟 IPv4。 | 
| **Android** | 已获取 `root`（`su`）权限时直接使用内核 `tun` 模块；无 `root` 权限时自动调用系统 VPN 接口。 |
| **macOS** | 使用系统内置 `utun`（自动分配空闲 `utunN`），需要 `root` 权限以创建虚拟网卡并配置 IP / 路由，无需额外驱动。 | 
| **HarmonyOS** | 通过 `VpnExtensionAbility` 调用系统 VPN 接口（受沙箱限制不支持发布子网 `LocalRoutes`），支持网关下发组网拓扑、本机局域网冲突过滤、动态 DNS 切换及 TUN 失效自动重建。 | 

### 子网路由

* `LocalRoutes` 用于声明本机负责转发的子网，所声明网段必须从本机可达。

* TUN 接口支持单播 IPv4，仅安装配置中指定的对端地址及子网路由。

* 使用 IPv6 直连时，需放行对端访问本节点的 UDP 业务端口。

* 若流量经中继转发，中继节点也必须运行支持 SD-WAN 的客户端。

* **转发与 SNAT**：配置了 `LocalRoutes` 时，Linux 会自动开启 `net.ipv4.ip_forward=1` 并优先通过 `iptables`（兼容 `iptables-legacy` 与 `iptables-nft`）或 `nftables` 自动配置转发放行与 SNAT（客户端停止时自动清理规则，不回滚 `ip_forward`）；macOS 会自动设置 `net.inet.ip.forwarding=1`（不回滚）并通过内置 `com.apple/fastp2p` PF 子 anchor + `pfctl -E/-X` 自动配置 SNAT（客户端停止时自动清空规则并释放 PF 引用计数；若切换 Wi-Fi/有线导致出接口变化，重启或重新下发 SD-WAN 即可刷新）。

* **自检与降级**：可执行 `fastp2p --check-sdwan` 检查本机 TUN 与权限依赖。若启动时 SD-WAN 初始化失败，客户端会记录详细错误并降级继续运行端口转发 / SOCKS5；对瞬时故障会自动按 30 s → 600 s 退避重试。

## 业务端口与公网映射

* **端口选择**：客户端在 `1024–9999` 范围内按设备身份选择可用端口，TCP 与 UDP 共用同一端口号，IPv4 与 IPv6 同样共用该端口。

* **冲突回退**：若指定端口已被占用或被系统保留，客户端会在 `1024–9999` 中重新挑选一个 TCP/UDP 均可用的端口并上报网关；下次启动仍优先尝试原配置端口。若指定端口仅能绑定 TCP，设备详情会显示 TCP，QUIC 则改走打洞建链。

* **公网 IPv4 映射**：当路由器 WAN 地址与客户端探测到的公网 IPv4 一致时，设备详情的「公网 IPv4 映射」会展示当前租约对应的外部 TCP/UDP 端口并随租约更新（实际入站可达性仍取决于防火墙策略）。

## NAT 等级的来源与显示

控制台展示的 UDP 与 TCP NAT 等级是两套独立结论，**请勿混读**：

| 列 | 字段 | 判定依据 | 
| ----- | ----- | ----- | 
| `UDP` | `natLevel` (0–7) | 映射探测 + 公共 / 自建 STUN 过滤探测 | 
| `TCP` | `tcpNatLevel` (1–4) | 映射探测 + **回调 SYN** 过滤探测 | 

### UDP：`natLevel` 取值说明

| 值 | 含义 | 
| ----- | ----- | 
| `1` / `2` / `3` | 全锥 / 地址受限 / 端口受限（仅在过滤探测有明确证据时给出） | 
| `4` | 对称 NAT（映射随目标变化，过滤探测已无意义） | 
| `5` | 锥形 NAT，但过滤策略无法判定（不猜测） | 
| `6` | **无 NAT**：STUN 返回的映射地址与本机地址一致 | 
| `7` | 无 NAT 但入站过滤全丢（对称 UDP 防火墙） | 
| `0` | 未测得 | 

### TCP：`tcpNatLevel` 取值与回调原理

| 值 | 含义 | 
| ----- | ----- | 
| `1` | 两次回调均通（无外部过滤） | 
| `2` | 仅同 IP 新端口回调通（地址受限） | 
| `3` | 两次回调均不通（端口受限） | 
| `4` | 映射对称（随目标变化） | 

由于 STUN 的 `CHANGE-REQUEST` 不适用于 TCP，FastP2P 采用真实回调 SYN 探测：客户端使用**同一本地端口**先拨出建立映射并保持监听，再由探测服务器分别从**同 IP 的另一端口**与**另一个公网 IP**回连，根据握手结果判定过滤等级（配置项 `network.TCPNatProbe`，例如 `"stun.fastp2p.top:3479"`）。

* 探测尚未完成时该列留空，控制台回退显示映射语义（`映射稳定` / `映射随目标`），不会谎报等级。

* 当 UDP 或 TCP 过滤探测刷新后仍无结论时，客户端会立即清除该协议的旧过滤等级，并在 30 秒后重试。

## 开源许可

本项目采用 **GNU AGPLv3 + 商业双许可**（含 Windows 官方签名 `wintun.dll` 的 AGPLv3 第 7 条附加例外），详见仓库根目录的 [LICENSE](LICENSE) 与 [LICENSE-AGPL-3.0](LICENSE-AGPL-3.0)。如需闭源集成、OEM 或商业授权，请联系 `a16673997618@gmail.com`。
