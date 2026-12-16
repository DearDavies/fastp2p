# FastP2P iOS 客户端（系统 VPN · NEPacketTunnelProvider）

本目录包含 FastP2P 的 iOS 客户端工程，复用同一套 `libfastp2p` C 核心，仅通过 iOS 系统 VPN（`NEPacketTunnelProvider`）运行。

## 架构概览

| 组件 | 路径 | 说明 |
| --- | --- | --- |
| C 核心桥接 | `ios/CoreBridge/` | 封装 `libfastp2p` + 内置网关 `bootstrap` + 规则热更新 + `SOCK_DGRAM socketpair` |
| 共享模块 | `ios/Shared/` | App Group 凭据/状态/日志存储、`SdwanPlan` 路由规划与冲突过滤、`fastp2p.log` 日志导出快照 |
| 系统 VPN 扩展 | `ios/PacketTunnel/` | `NEPacketTunnelProvider`，桥接 `NEPacketTunnelFlow` ↔ `libfastp2p`，支持 SD-WAN、动态 DNS 挂载、网关远程配置热更新/重启、端口转发与 SOCKS5 |
| SwiftUI 主应用 | `ios/App/` | 单页极简界面：手动输入/粘贴 16 位数字 Token 后点击「连接」，以网关实际鉴权连接状态判断「已连接 / 未连接」，支持查看并导出 `fastp2p.log` 到用户「下载」目录 |

## 产物与安装方式

GitHub Actions (`macos-15-intel`) 自动产出两类安装包：

1. **TrollStore（iOS 14.0–17.0）**：`fastp2p-ios-trollstore.tipa`
   - 已内置 `NetworkExtension` 与 `App Group` 权限声明（ad-hoc 签名），直接通过 TrollStore 安装即可使用系统 VPN。
2. **付费 Apple Developer 账号 / TestFlight**：`fastp2p-ios-unsigned.ipa` 或在 macOS 上用 Xcode 打开 `ios/FastP2P.xcodeproj`
   - 为 `FastP2P` 与 `FastP2PPacketTunnel` 两个 Target 勾选 **Network Extensions (Packet Tunnel)** 和 **App Groups (`group.top.fastp2p.ios`)** 并选择你的开发 Team 即可签名安装。
   - *(注意：免费 7 天个人 Apple ID 不允许签发 `NetworkExtension` 权限。)*

## 在 macOS 上本地构建

```bash
brew install xcodegen ninja cmake
bash scripts/package-ios.sh
```
