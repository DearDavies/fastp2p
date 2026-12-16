# FastP2P iOS 客户端（越狱 + 非越狱双模式）

本目录包含 FastP2P 的完整 iOS 客户端工程，复用同一套 `libfastp2p` C 核心，同时支持 **越狱设备（Rootless / Rootful 原生 `utun` 后台守护）** 与 **非越狱设备（标准 `NEPacketTunnelProvider` 系统 VPN）**。

## 架构概览

| 组件 | 路径 | 说明 |
| --- | --- | --- |
| C 核心桥接 | `ios/CoreBridge/` | 封装 `libfastp2p` + 内置网关 `bootstrap` + 规则热更新 + `SOCK_DGRAM socketpair` |
| 越狱原生守护 | `ios/daemon/fastp2p_ios_daemon.c` | Rootless (`/var/jb`) & Rootful 自适应 `LaunchDaemon`，纯 BSD `ioctl`/`PF_ROUTE` 原生 `utun`，免 VPN 图标、不受 50 MB 限制、支持 UNIX Socket IPC 与 SSH CLI |
| 共享模块 | `ios/Shared/` | App Group 凭据/状态/日志存储、`SdwanPlan` 路由规划与冲突过滤、越狱守护 IPC 客户端 |
| 系统 VPN 扩展 | `ios/PacketTunnel/` | `NEPacketTunnelProvider`，纯公开 API 桥接 `NEPacketTunnelFlow` ↔ `libfastp2p`，支持 SD-WAN、动态 DNS 挂载、网关远程配置热更新/重启、端口转发与 SOCKS5 |
| SwiftUI 主应用 | `ios/App/` | 统一控制面板，自动识别越狱守护进程，支持「越狱原生守护」与「系统 VPN」模式切换与 `fastp2p://install?token=...` 深度链接 |

## 产物与安装方式

GitHub Actions (`macos-15-intel`) 自动产出三类安装包：

1. **越狱设备（iOS 15–16 Dopamine / palera1n Rootless）**：`fastp2p-ios-rootless-arm64.deb`
   - 通过 Sileo / Zebra 或 SSH `dpkg -i fastp2p-ios-rootless-arm64.deb` 安装。
   - 自动安装 `/var/jb/usr/bin/fastp2p-daemon`、`/var/jb/Library/LaunchDaemons/top.fastp2p.daemon.plist` 和 `/var/jb/Applications/FastP2P.app` 并拉起后台守护进程。
   - 既可在 App 里粘贴 16 位安装 Token 一键绑定，也可通过 SSH 操作：
     ```sh
     /var/jb/usr/bin/fastp2p-daemon --enroll <16位Token>
     /var/jb/usr/bin/fastp2p-daemon --status
     /var/jb/usr/bin/fastp2p-daemon --check-sdwan
     ```
2. **非越狱设备（TrollStore，iOS 14.0–17.0）**：`fastp2p-ios-trollstore.tipa`
   - 已内置 `NetworkExtension` 与 `App Group` 权限声明（ad-hoc 签名），直接通过 TrollStore 安装即可使用完整系统 VPN SD-WAN，无需付费苹果开发者账号。
3. **非越狱设备（付费 Apple Developer 账号 / TestFlight / App Store）**：`fastp2p-ios-unsigned.ipa` 或在 macOS 上用 Xcode 打开 `ios/FastP2P.xcodeproj`
   - 为 `FastP2P` 与 `FastP2PPacketTunnel` 两个 Target 勾选 **Network Extensions (Packet Tunnel)** 和 **App Groups (`group.top.fastp2p.ios`)** 并选择你的开发 Team 即可签名安装。
   - *(注意：免费 7 天个人 Apple ID 不允许签发 `NetworkExtension` 权限。)*

## 在 macOS 上本地构建

```bash
brew install xcodegen ninja cmake
bash scripts/package-ios.sh
```
