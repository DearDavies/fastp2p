<div align="center">

<img src="ohos/entry/src/main/resources/base/media/fastp2p_logo.png" width="88" height="88" alt="FastP2P Logo" />

# FastP2P

**面向真实复杂 NAT / CGNAT 网络环境、从零用 C 语言实现的跨平台 P2P 内网穿透与异地组网客户端**

[![Release](https://img.shields.io/github/v/release/windows0041/fastp2p?include_prereleases&style=flat-square&color=0faf9a&label=Release)](https://github.com/windows0041/fastp2p/releases)
[![Core](https://img.shields.io/badge/Core-C11-0faf9a?style=flat-square&logo=c&logoColor=white)](#核心特性)
[![Platforms](https://img.shields.io/badge/Platforms-Windows%20%7C%20Linux%20%7C%20macOS%20%7C%20Android%20%7C%20iOS%20%7C%20HarmonyOS-2b6cb0?style=flat-square)](#支持平台)
[![License](https://img.shields.io/badge/License-AGPLv3%20%2F%20Commercial-f59e0b?style=flat-square)](LICENSE)
[![QQ Group](https://img.shields.io/badge/QQ%20群-1130016201-12b7f5?style=flat-square&logo=tencentqq&logoColor=white)](#社区与交流)

[核心特性](#核心特性) · [支持平台](#支持平台) · [安装与卸载](#安装与卸载) · [查看日志](#查看日志) · [SD-WAN](#sd-wan) · [端口与 NAT 参考](#业务端口与公网映射) · [开源许可](#开源许可)

</div>

---

本项目设计灵感参考了 [OpenP2P](https://github.com/openp2p-cn/openp2p)、[EasyTier](https://github.com/EasyTier/EasyTier) 等开源项目；C 客户端及核心 NAT / CGNAT 穿透打洞算法均为独立设计并从零用 C 语言实现。

项目结合公开的 CGNAT 相关论文与技术资料，面向真实复杂网络环境持续优化 NAT4 与多出口打洞能力，欢迎交流讨论与提交反馈 `(^ v ^)`。

> [!TIP]
> **QQ 交流群**：`1130016201` ｜ **最新版本下载**：[GitHub Releases](https://github.com/windows0041/fastp2p/releases)

## 核心特性

| 模块 | 核心能力 |
| :--- | :--- |
| **多传输与转发模式** | 提供 WSS 信令协调、QUIC（UDP 打洞）、TCP 打洞、中继自动回退、TCP / UDP 端口转发及 SOCKS5 代理。 |
| **端到端加密保护** | 隧道帧使用 **AES-256-GCM** 加密；发起端生成 256 位会话密钥并经网关 TLS 通道送达对端，双向独立派生密钥，接收端维护重放窗口。 |
| **现网 NAT / CGNAT 穿透** | 支持 IPv4 / IPv6 双栈、UDP / TCP 独立 NAT 映射与过滤探测、多出口 CGNAT 分片采样与梳状扫射、对称 NAT（NAT4）生日悖论与步进交叉打洞，以及背景端口漂移补偿。 |
| **异地组网（SD-WAN）** | 支持虚拟网卡组网、多虚拟局域网隔离、P2P Mesh 与中心转发、子网路由共享（`LocalRoutes`）及自动 SNAT、动态 DNS 与故障自动降级重试。 |
| **全平台覆盖与 C SDK** | 官方 Release 覆盖 Windows、Linux、macOS、Android、iOS 与 HarmonyOS 客户端，并提供统一 C ABI SDK（[`include/fastp2p.h`](include/fastp2p.h)）。 |

```mermaid
flowchart LR
    A["本地节点 (FastP2P Client)"] <-->|"WSS / TLS 信令协调"| G["FastP2P Gateway"]
    G <-->|"WSS / TLS 信令协调"| B["远端节点 (FastP2P Client)"]
    A <==>|"优先直连：QUIC (UDP) / TCP 打洞 (AES-256-GCM)"| B
    A -.->|"直连受限时自动回退：中继节点转发"| B
```

## 支持平台

| 平台 | 架构 / 产物 | 说明 |
| :--- | :--- | :--- |
| **Windows** | `x86_64`、`arm64`（单文件 `.exe`） | 内置对应架构官方签名的 Wintun 驱动，支持安装为 Windows 服务 |
| **Linux** | `x86_64`、`aarch64`、`armv7`、`riscv64`、`mips64el` | musl 静态二进制，自动适配 `systemd`、`procd`（OpenWrt）与 `OpenRC` |
| **macOS** | `arm64`、`x86_64`（`.tar.gz`） | 原生二进制，使用系统内置 `utun` 与 PF SNAT，无需额外驱动 |
| **Android** | `APK` | `root` 下直连内核 `tun`、免 `root` 自动切换系统 VPN，支持网关推送更新 |
| **iOS** | `arm64`（`.tipa` / `.ipa`） | 基于 `NEPacketTunnelProvider` 系统 VPN，详见 [`ios/README.md`](ios/README.md) |
| **HarmonyOS** | `.hap` | 基于 `VpnExtensionAbility` 系统 VPN，支持网关拓扑下发与动态 DNS |
| **C SDK** | `libfastp2p`（Linux `x86_64` / macOS） | 提供头文件 [`include/fastp2p.h`](include/fastp2p.h) 与嵌入示例 [`examples/embed.c`](examples/embed.c) |

## 安装与卸载

### 快速安装

1. 在网关控制台选择对应的操作系统并复制一键安装命令。
2. 安装脚本会按系统自动注册守护服务：`systemd`、`procd` 或 `OpenRC`。
3. 具有 `root` 权限的移动端设备支持直接通过网关推送更新安装包。

> [!NOTE]
> **Linux 运行依赖**：`curl`、`wget`、`sudo`、`iproute2`、`tun`

### 卸载客户端

**Windows（管理员 PowerShell）**

```powershell
& 'C:\Program Files\fastp2p\fastp2p.exe' --uninstall
```

**macOS**

```bash
sudo /usr/local/fastp2p/fastp2p --uninstall
```

**Linux**

```bash
sudo /usr/local/fastp2p/fastp2p --uninstall
```

> 如需在卸载时保留本地配置文件，可在上述命令末尾追加 `--keep-config`。

## 查看日志

| 平台 | 查看 / 导出方式 |
| :--- | :--- |
| **Linux** | `tail -f /tmp/fastp2p/fastp2p.log` |
| **macOS** | `tail -f ~/Library/Logs/fastp2p.log` |
| **Windows (PowerShell)** | `Get-Content "$env:SystemRoot\Temp\fastp2p\fastp2p.log" -Wait` |
| **Android** | 应用内点击「运行日志」查看或一键导出 `fastp2p.log` |
| **iOS** | 应用内查看运行日志或一键导出 `fastp2p.log` 到「下载」目录 |
| **HarmonyOS** | 应用内点击「运行日志」查看或一键导出 `fastp2p.log` |

## SD-WAN

SD-WAN 通过虚拟网卡（Linux 下为 TUN 接口 `fastp2p0`）在 FastP2P 的加密隧道（QUIC / TCP，支持 IPv4 / IPv6 双栈）中传输 IPv4 流量；即使仅具备到网关及对端的 IPv6 路径，也可以直接组建 IPv4 虚拟局域网。默认虚拟网段为 `10.3.2.0/24`，可在控制台按需创建并命名多个独立虚拟网络，为同一 FastP2P 账号下的节点分配唯一虚拟地址并下发组网拓扑。

### 平台依赖与权限

| 平台 | 依赖与说明 |
| :--- | :--- |
| **Linux** | 需要 `root` 权限及内核 `tun` 模块，支持共享子网。安装脚本会自动检测依赖与 TUN 创建权限，缺失时提示并退出。 |
| **Windows (`x86_64` / `arm64`)** | 单文件 EXE 已内置对应架构官方签名的 Wintun 驱动；安装为 Windows 服务后，可在网关控制台将设备加入 SD-WAN 并分配虚拟 IPv4。 |
| **macOS** | 使用系统内置 `utun`（自动分配空闲 `utunN`），需要 `root` 权限以创建虚拟网卡并配置 IP / 路由，无需额外驱动。 |
| **Android** | 已获取 `root`（`su`）权限时直接使用内核 `tun` 模块；无 `root` 权限时自动调用系统 VPN 接口。 |
| **iOS** | 通过 `NEPacketTunnelProvider` 调用系统 VPN 接口，支持网关拓扑下发、本机局域网冲突过滤、动态 DNS 挂载及远程配置热更新。 |
| **HarmonyOS** | 通过 `VpnExtensionAbility` 调用系统 VPN 接口（受沙箱限制不支持发布子网 `LocalRoutes`），支持网关下发组网拓扑、本机局域网冲突过滤、动态 DNS 切换及 TUN 失效自动重建。 |

### 子网路由与自检

* **子网声明（`LocalRoutes`）**：用于声明本机负责转发的子网，所声明网段必须从本机可达。TUN 接口支持单播 IPv4，仅安装配置中指定的对端地址及子网路由。
* **放行与中继要求**：使用 IPv6 直连时，需放行对端访问本节点的 UDP 业务端口；若流量经中继转发，中继节点也必须运行支持 SD-WAN 的客户端。
* **自动转发与 SNAT**：
  * **Linux**：配置 `LocalRoutes` 时自动开启 `net.ipv4.ip_forward=1`，并优先通过 `iptables`（兼容 `iptables-legacy` 与 `iptables-nft`）或 `nftables` 自动配置转发放行与 SNAT；客户端停止时自动清理规则（不回滚 `ip_forward`）。
  * **macOS**：自动设置 `net.inet.ip.forwarding=1`（不回滚），并通过内置 `com.apple/fastp2p` PF 子 anchor + `pfctl -E/-X` 自动配置 SNAT；客户端停止时自动清空规则并释放 PF 引用计数（若切换 Wi-Fi / 有线导致出接口变化，重启或重新下发 SD-WAN 即可刷新）。
* **自检与自动降级**：可执行 `fastp2p --check-sdwan` 检查本机 TUN 与权限依赖。若启动时 SD-WAN 初始化失败，客户端会记录详细错误并降级继续运行端口转发 / SOCKS5；对瞬时故障会自动按 `30 s → 600 s` 退避重试。

## 业务端口与公网映射

* **端口选择**：客户端在 `1024–9999` 范围内按设备身份选择可用端口，TCP 与 UDP 共用同一端口号，IPv4 与 IPv6 同样共用该端口。
* **冲突回退**：若指定端口已被占用或被系统保留，客户端会在 `1024–9999` 中重新挑选一个 TCP / UDP 均可用的端口并上报网关；下次启动仍优先尝试原配置端口。若指定端口仅能绑定 TCP，设备详情会显示 TCP，QUIC 则改走打洞建链。
* **公网 IPv4 映射**：当路由器 WAN 地址与客户端探测到的公网 IPv4 一致时，设备详情的「公网 IPv4 映射」会展示当前租约对应的外部 TCP / UDP 端口并随租约更新（实际入站可达性仍取决于防火墙策略）。

## NAT 等级的来源与显示

> [!IMPORTANT]
> 控制台展示的 **UDP** 与 **TCP** NAT 等级是两套独立结论，**请勿混读**。

| 控制台列 | 上报字段 | 判定依据 |
| :---: | :--- | :--- |
| `UDP` | `natLevel` (`0–7`) | 映射探测 + 公共 / 自建 STUN 过滤探测 |
| `TCP` | `tcpNatLevel` (`1–4`) | 映射探测 + **回调 SYN** 过滤探测 |

### UDP：`natLevel` 取值说明

| 值 | 含义 |
| :---: | :--- |
| `1` / `2` / `3` | 全锥 / 地址受限 / 端口受限（仅在过滤探测有明确证据时给出） |
| `4` | 对称 NAT（映射随目标变化，过滤探测已无意义） |
| `5` | 锥形 NAT，但过滤策略无法判定（不猜测） |
| `6` | **无 NAT**：STUN 返回的映射地址与本机地址一致 |
| `7` | 无 NAT 但入站过滤全丢（对称 UDP 防火墙） |
| `0` | 未测得 |

### TCP：`tcpNatLevel` 取值与回调原理

| 值 | 含义 |
| :---: | :--- |
| `1` | 两次回调均通（无外部过滤） |
| `2` | 仅同 IP 新端口回调通（地址受限） |
| `3` | 两次回调均不通（端口受限） |
| `4` | 映射对称（随目标变化） |

由于 STUN 的 `CHANGE-REQUEST` 不适用于 TCP，FastP2P 采用真实回调 SYN 探测：客户端使用**同一本地端口**先拨出建立映射并保持监听，再由探测服务器分别从**同 IP 的另一端口**与**另一个公网 IP** 回连，根据握手结果判定过滤等级（配置项 `network.TCPNatProbe`，例如 `"stun.fastp2p.top:3479"`）。

* 探测尚未完成时该列留空，控制台回退显示映射语义（`映射稳定` / `映射随目标`），不会谎报等级。
* 当 UDP 或 TCP 过滤探测刷新后仍无结论时，客户端会立即清除该协议的旧过滤等级，并在 30 秒后重试。

### TCP 预测兼容性诊断

默认使用自适应打洞策略。复现旧版预测时，可在两端启动客户端前设置 `FASTP2P_TCP_BOUNDED_PREDICTION=1`。IPv4 点对点打洞会固定本地端口向多个目标采样，按映射方向尝试有限窗口或同时打开，再尝试对端报告的端口。此模式限制了扩大探测的范围，可能增加中继回退。诊断后取消该变量并重启客户端。

## 社区与交流

* **QQ 交流群**：`1130016201`
* **问题反馈**：欢迎前往 [GitHub Issues](https://github.com/windows0041/fastp2p/issues) 提交 Bug 反馈、NAT 穿透日志或功能建议。

## 开源许可

本项目采用 **GNU AGPLv3 + 商业双许可**（含 Windows 官方签名 `wintun.dll` 的 AGPLv3 第 7 条附加例外），详见仓库根目录的 [LICENSE](LICENSE) 与 [LICENSE-AGPL-3.0](LICENSE-AGPL-3.0)。

如需闭源集成、OEM 或商业授权，请联系 `a16673997618@gmail.com`。
