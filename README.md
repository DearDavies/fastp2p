# fastp2p C 客户端

本项目基于[OpenP2P](https://github.com/openp2p-cn/openp2p), 尝试移植到C语言的时候，又学习了[Easytier](https://github.com/EasyTier/EasyTier)这类优秀的开源项目。

基于公开的 CGNAT相关论文和发明专利 用于测试在现网环境下实现 Nat4打洞。本项目仅用于计算机网络学习！欢迎各位大佬来提PR一起学习进步(^ v ^)

FastP2P 核心提供 WSS 协调、QUIC、TCP 打洞、中继回退、TCP/UDP 转发和 SOCKS5。隧道帧用 AES-256-GCM 保护：发起端生成 256 位会话密钥并经网关的 TLS 通道送达对端，两个方向各自派生密钥，接收端维护重放窗口。


## 安装与运行

在网关控制台选择 自身系统 并复制安装命令。脚本会识别 CPU架构，从网关通过 HTTPS 下载程序，并校验长度、SHA-256 和版本。
安装脚本根据系统选择 systemd、procd 或 OpenRC。OpenWrt 和 ImmortalWrt 由 procd 保活。
当前官方 Release 提供 Windows Linux Macos Android（如果有root权限，则可以在网关推送更新安装包）。

linux依赖：curl wget sudo iproute2 tun

## 日志

Linux系统使用：tail -f /tmp/fastp2p/fastp2p.log
windows系统使用：Get-Content "$env:SystemRoot\Temp\fastp2p\fastp2p.log" -Wait
android系统使用：tail -f /data/user/0/top.fastp2p.cclient/cache/fastp2p/fastp2p.log
macos系统使用：tail -f ~/Library/Logs/fastp2p.log

QQ交流群：**1130016201**

### SD-WAN

SD-WAN 使用 Linux TUN 接口 `fastp2p0`，在 FastP2P 的 QUIC 隧道里传输 IPv4。两端有到网关及对端的 IPv6 路径即可建立 IPv4 网络。默认虚拟网段为 `10.3.2.0/24`，每个节点手动分配一个唯一虚拟地址。两端使用同一 FastP2P 账号下的节点名，并在各自客户端配置中列出对端。

**依赖**

- Linux 需要root权限、tun模块，可以使用共享子网。

- Windows x86_64 客户端随单文件 EXE 打包官方签名的 Wintun。安装为 Windows 服务后，可在网关控制台将设备加入 SD-WAN 并分配虚拟 IPv4。

- Android 支持 root su 使用tun模块，没有root权限会调用系统的VPN。

- 脚本会检查依赖和 TUN 创建权限，缺失时提示并退出。


**子网路由**

`LocalRoutes` 声明本机负责转发的子网，必须从本机可达。
TUN 支持单播 IPv4，只安装配置中的对端地址及子网路由。
IPv6 直连需让对端访问节点的 UDP 业务端口；
若使用中继，中继节点也须运行支持 SD-WAN 的客户端。


### 业务端口

客户端在 `1024–9999` 中按设备身份选择可用端口，TCP 和 UDP 共用端口号，IPv4 和 IPv6 也用同一个端口。

如果指定的 TCP 端口已占用或被系统保留，客户端会尝试在 `1024–9999` 中选择一个 TCP 和 UDP 都可用的端口，并把实际端口上报网关。下次启动仍优先尝试原配置端口。如果指定端口只能绑定 TCP，详情显示 TCP，QUIC 通过打洞连接。


路由器 WAN 地址与客户端探测到的公网 IPv4 一致时，设备详情的「公网 IPv4 映射」会显示当前租约的外部 TCP、UDP 端口。映射状态会随租约更新，入站可达性还取决于防火墙。


### NAT 等级的来源与显示

控制台显示的是两个独立的结论，**不要混读**：

| 列 | 字段 | 判定依据 |
|---|---|---|
| `UDP` | `natLevel` 1–7 | 映射探测 + 公共/自建 STUN 的过滤探测 |
| `TCP` | `tcpNatLevel` 1–4 | 映射探测 + **回调 SYN** 过滤探测 |

`natLevel` 的取值：

| 值 | 含义 |
|---|---|
| 1 / 2 / 3 | 全锥 / 地址受限 / 端口受限（过滤探测有证据时才给）|
| 4 | 对称（映射随目标变化，过滤探测已无意义）|
| 5 | 锥形但过滤无法判定（不猜）|
| 6 | **无 NAT**：STUN 报告的映射与本机地址一致 |
| 7 | 无 NAT 但过滤全丢：对称 UDP 防火墙 |
| 0 | 未测得 |

`tcpNatLevel` 的取值：1 两个回调都通 / 2 只有同地址新端口通 / 3 都不同（端口受限）/ 4 映射对称。STUN 的 `CHANGE-REQUEST` 对 TCP 不存在，所以 TCP 过滤改用真实回调：客户端用**同一本地端口**既拨出（建立映射）又监听，再由探测服务器分别从**同 IP 的另一端口**和**另一个公网 IP** 回连，看哪个能握手。配置项 `network.TCPNatProbe`（如 `"stun.fastp2p.top:3479"`）。探测未完成时该列为空，控制台回退显示映射语义（`映射稳定` / `映射随目标`），不会谎报等级。

UDP 或 TCP 的过滤探测刷新后仍无结论时，客户端会立即清除该协议的旧过滤等级，并在 30 秒后重试。
