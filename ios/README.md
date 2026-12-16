# FastP2P iOS 客户端（无界面激活 · 越狱 + 非越狱双模式）

本目录包含 FastP2P 的完整 iOS 客户端工程，复用同一套 `libfastp2p` C 核心，采用与 Android 端一致的 **无主界面 URL 链接激活方式**（`fastp2p://install?token=<16位Token>`），同时支持 **越狱设备（Rootless / Rootful 原生 `utun` 后台守护）** 与 **非越狱设备（标准 `NEPacketTunnelProvider` 系统 VPN）**。

## 架构概览

| 组件 | 路径 | 说明 |
| --- | --- | --- |
| C 核心桥接 | `ios/CoreBridge/` | 封装 `libfastp2p` + 内置网关 `bootstrap` + 规则热更新 + `SOCK_DGRAM socketpair` |
| 越狱原生守护 | `ios/daemon/fastp2p_ios_daemon.c` | Rootless (`/var/jb`) & Rootful 自适应 `LaunchDaemon`，纯 BSD `ioctl`/`PF_ROUTE` 原生 `utun`，免 VPN 图标、不受 50 MB 限制、支持 UNIX Socket IPC 与 SSH CLI |
| 共享模块 | `ios/Shared/` | App Group 凭据/状态/日志存储、`SdwanPlan` 路由规划与冲突过滤、越狱守护 IPC 客户端 |
| 系统 VPN 扩展 | `ios/PacketTunnel/` | `NEPacketTunnelProvider`，纯公开 API 桥接 `NEPacketTunnelFlow` ↔ `libfastp2p`，支持 SD-WAN、动态 DNS 挂载、网关远程配置热更新/重启、端口转发与 SOCKS5 |
| 无界面激活壳 | `ios/App/` | 极简 UIKit URL 触发器，无主页面；接管 `fastp2p://install?token=...` 自动写入凭据并拉起越狱守护或系统 VPN（开启 On-Demand 自动保活），发一条状态通知后自动退回后台 |

## 激活与更换 Token 规则

- 浏览器点击网关控制台提供的 `fastp2p://install?token=<16位数字>` 链接即可完成绑定并自动连接。
- 未绑定时直接点击桌面图标，仅提示「请使用网关控制台提供的安装链接接入」并退回后台；已绑定时点击图标会确保后台连接处于运行状态。
- **不弹出替换确认框**：设备已绑定某个安装 Token 后，再次打开其他 Token 的安装链接会被直接拒绝，需**卸载应用 / 卸载 `.deb` 后重新安装再绑定**（`.deb` 卸载脚本 `postrm` 在 `remove`/`purge` 时会自动清理 `/var/jb/etc/fastp2p/` 下的旧凭据，升级时保留）。

## 产物与安装方式

GitHub Actions (`macos-15-intel`) 自动产出三类安装包：

1. **越狱设备（iOS 15–16 Dopamine / palera1n Rootless）**：`fastp2p-ios-rootless-arm64.deb`
   - 通过 Sileo / Zebra 或 SSH `dpkg -i fastp2p-ios-rootless-arm64.deb` 安装。
   - 自动安装 `/var/jb/usr/bin/fastp2p-daemon`、`/var/jb/Library/LaunchDaemons/top.fastp2p.daemon.plist` 和 `/var/jb/Applications/FastP2P.app` 并拉起后台守护进程。
   - 在 Safari 打开网关控制台的 `fastp2p://install?token=...` 链接激活，也可通过 SSH 操作：
     ```sh
     /var/jb/usr/bin/fastp2p-daemon --enroll <16位Token>
     /var/jb/usr/bin/fastp2p-daemon --status
     /var/jb/usr/bin/fastp2p-daemon --check-sdwan
     ```
2. **非越狱设备（TrollStore，iOS 14.0–17.0）**：`fastp2p-ios-trollstore.tipa`
   - 已内置 `NetworkExtension` 与 `App Group` 权限声明（ad-hoc 签名），安装后在 Safari 打开 `fastp2p://install?token=...` 链接即可激活系统 VPN SD-WAN，无需付费苹果开发者账号。
3. **非越狱设备（付费 Apple Developer 账号 / TestFlight）**：`fastp2p-ios-unsigned.ipa` 或在 macOS 上用 Xcode 打开 `ios/FastP2P.xcodeproj`
   - 为 `FastP2P` 与 `FastP2PPacketTunnel` 两个 Target 勾选 **Network Extensions (Packet Tunnel)** 和 **App Groups (`group.top.fastp2p.ios`)** 并选择你的开发 Team 即可签名安装。
   - *(注意：免费 7 天个人 Apple ID 不允许签发 `NetworkExtension` 权限。)*

## 在 macOS 上本地构建

```bash
brew install xcodegen ninja cmake
bash scripts/package-ios.sh
```
