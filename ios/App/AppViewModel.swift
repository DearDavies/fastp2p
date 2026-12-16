import Combine
import Foundation
import NetworkExtension
import SwiftUI

struct ManagedRuleSummary: Identifiable {
    let id = UUID()
    let title: String
    let subtitle: String
    let badge: String
}

@MainActor
final class AppViewModel: ObservableObject {
    @Published var preferredMode: FastP2PRunMode = SharedStore.shared.preferredRunMode()
    @Published var isJailbreakDetected = false
    @Published var isDaemonReachable = false
    @Published var daemonRootless = true

    @Published var enrolled = false
    @Published var tokenInput = ""
    @Published var pendingReplaceToken: String?
    @Published var showReplaceConfirm = false

    @Published var isRunning = false
    @Published var connectionState: Int = 0
    @Published var statusText = "未连接"
    @Published var nodeName = ""
    @Published var deviceID = ""
    @Published var publicPort: Int = 0
    @Published var sdwanIP = ""
    @Published var dnsMounted = false
    @Published var lastError = ""
    @Published var bannerMessage: String?

    @Published var sdwanPeers: [ManagedRuleSummary] = []
    @Published var forwardRules: [ManagedRuleSummary] = []
    @Published var socks5Rules: [ManagedRuleSummary] = []
    @Published var logs: [String] = []

    let coreVersion = SharedStore.coreVersion()
    private var tunnelManager: NETunnelProviderManager?

    var effectiveMode: FastP2PRunMode {
        switch preferredMode {
        case .auto:
            return isDaemonReachable ? .jailbreakDaemon : .systemVPN
        case .jailbreakDaemon:
            return .jailbreakDaemon
        case .systemVPN:
            return .systemVPN
        }
    }

    init() {
        refreshEnvironment()
        loadTunnelManager()
        refreshNow()
    }

    func runPollingLoop() async {
        while !Task.isCancelled {
            refreshNow()
            try? await Task.sleep(nanoseconds: 2_000_000_000)
        }
    }

    func setPreferredMode(_ mode: FastP2PRunMode) {
        preferredMode = mode
        SharedStore.shared.setPreferredRunMode(mode)
        refreshNow()
    }

    func handleIncomingURL(_ url: URL) {
        guard url.scheme?.lowercased() == FastP2PConstants.urlScheme,
              let extracted = SharedStore.extractToken(from: url.absoluteString) else {
            bannerMessage = "无效的 FastP2P 安装链接"
            return
        }
        tokenInput = extracted
        submitEnrollment(rawInput: extracted)
    }

    func submitEnrollment(rawInput: String) {
        guard let token = SharedStore.extractToken(from: rawInput) else {
            bannerMessage = SharedStoreError.invalidToken.localizedDescription
            return
        }
        if enrolled {
            let existingToken = SharedStore.shared.loadEnrollment()?.token
            if existingToken != token {
                pendingReplaceToken = token
                showReplaceConfirm = true
                return
            }
        }
        applyEnrollment(token: token)
    }

    func confirmReplaceToken() {
        guard let token = pendingReplaceToken else { return }
        pendingReplaceToken = nil
        showReplaceConfirm = false
        applyEnrollment(token: token)
    }

    private func applyEnrollment(token: String) {
        bannerMessage = nil
        do {
            let record = try SharedStore.shared.buildEnrollment(token: token)
            try SharedStore.shared.saveEnrollment(record)
            SharedStore.shared.clearManaged()
            SharedStore.shared.appendLog("enrolled token into App Group store")
        } catch {
            bannerMessage = error.localizedDescription
            return
        }

        if effectiveMode == .jailbreakDaemon {
            Task.detached {
                let resp = JailbreakDaemonClient.shared.enroll(token: token)
                await MainActor.run {
                    if let resp, resp.ok {
                        self.bannerMessage = "已绑定并通知越狱守护进程连接"
                    } else {
                        self.bannerMessage = resp?.error ?? "无法连接越狱守护进程，已保存配置"
                    }
                    self.tokenInput = ""
                    self.refreshNow()
                }
            }
        } else {
            tokenInput = ""
            bannerMessage = "已保存安装 Token，正在连接系统 VPN"
            startConnection()
        }
    }

    func startConnection() {
        bannerMessage = nil
        if effectiveMode == .jailbreakDaemon {
            Task.detached {
                let resp = JailbreakDaemonClient.shared.start()
                await MainActor.run {
                    if resp?.ok != true {
                        self.bannerMessage = resp?.error ?? "无法连接越狱守护进程 (/var/jb/var/run/fastp2p.sock)"
                    }
                    self.refreshNow()
                }
            }
            return
        }

        guard SharedStore.shared.loadEnrollment() != nil else {
            bannerMessage = "请先绑定 16 位安装 Token"
            return
        }

        ensureTunnelManager { [weak self] manager, error in
            guard let self else { return }
            if let error {
                self.bannerMessage = "系统 VPN 配置失败：\(error.localizedDescription)（非越狱设备需使用支持 NetworkExtension 的签名或 TrollStore 安装）"
                return
            }
            guard let manager else { return }
            do {
                try manager.connection.startVPNTunnel()
                self.statusText = "正在启动 VPN"
            } catch {
                self.bannerMessage = "启动系统 VPN 失败：\(error.localizedDescription)"
            }
        }
    }

    func stopConnection() {
        bannerMessage = nil
        if effectiveMode == .jailbreakDaemon {
            Task.detached {
                _ = JailbreakDaemonClient.shared.stop()
                await MainActor.run { self.refreshNow() }
            }
            return
        }
        tunnelManager?.connection.stopVPNTunnel()
        statusText = "正在停止"
    }

    func restartConnection() {
        bannerMessage = nil
        if effectiveMode == .jailbreakDaemon {
            Task.detached {
                _ = JailbreakDaemonClient.shared.restart()
                await MainActor.run { self.refreshNow() }
            }
            return
        }
        if let session = tunnelManager?.connection as? NETunnelProviderSession,
           session.status == .connected || session.status == .connecting {
            let payload = Data("{\"cmd\":\"reload\"}".utf8)
            try? session.sendProviderMessage(payload) { _ in }
            bannerMessage = "已通知隧道热重载"
        } else {
            startConnection()
        }
    }

    func unenrollDevice() {
        stopConnection()
        SharedStore.shared.clearEnrollment()
        if isDaemonReachable {
            Task.detached {
                _ = JailbreakDaemonClient.shared.unenroll()
                await MainActor.run { self.refreshNow() }
            }
        } else {
            refreshNow()
        }
        bannerMessage = "已清除本地绑定凭据"
    }

    func clearLogs() {
        SharedStore.shared.clearLogs()
        logs = []
    }

    func refreshNow() {
        refreshEnvironment()
        loadManagedRuleSummaries()

        if effectiveMode == .jailbreakDaemon {
            Task.detached {
                let status = JailbreakDaemonClient.shared.fetchStatus()
                let daemonLogs = JailbreakDaemonClient.shared.fetchLogs()
                await MainActor.run {
                    if let st = status, st.ok {
                        self.isDaemonReachable = true
                        self.daemonRootless = st.rootless ?? true
                        self.enrolled = st.enrolled ?? (SharedStore.shared.loadEnrollment() != nil)
                        self.isRunning = st.running ?? false
                        self.connectionState = st.state ?? 0
                        self.statusText = st.status ?? "已停止"
                        self.nodeName = st.node ?? ""
                        self.deviceID = st.deviceId ?? ""
                        self.publicPort = st.publicPort ?? 0
                        self.sdwanIP = st.sdwanIp ?? ""
                        self.dnsMounted = false
                        self.lastError = st.lastError ?? ""
                        self.logs = daemonLogs
                    } else {
                        self.isDaemonReachable = false
                        self.isRunning = false
                        self.statusText = "越狱守护未运行"
                        self.logs = SharedStore.shared.readLogs()
                    }
                }
            }
            return
        }

        enrolled = SharedStore.shared.loadEnrollment() != nil
        if deviceID.isEmpty {
            deviceID = SharedStore.shared.loadEnrollment()?.deviceID ?? ""
        }
        logs = SharedStore.shared.readLogs()

        let vpnStatus = tunnelManager?.connection.status ?? .disconnected
        if let session = tunnelManager?.connection as? NETunnelProviderSession,
           vpnStatus == .connected || vpnStatus == .connecting || vpnStatus == .reasserting {
            let req = Data("{\"cmd\":\"status\"}".utf8)
            try? session.sendProviderMessage(req) { [weak self] data in
                Task { @MainActor in
                    guard let self else { return }
                    if let data, let live = try? JSONDecoder().decode(TunnelLiveStatus.self, from: data) {
                        self.applyLiveStatus(live, vpnConnected: true)
                    } else {
                        self.applyLiveStatus(SharedStore.shared.loadStatus(), vpnConnected: true)
                    }
                }
            }
        } else {
            let saved = SharedStore.shared.loadStatus()
            applyLiveStatus(saved, vpnConnected: false)
        }
    }

    private func applyLiveStatus(_ live: TunnelLiveStatus, vpnConnected: Bool) {
        isRunning = vpnConnected && live.running
        connectionState = vpnConnected ? live.state : 0
        statusText = vpnConnected ? live.statusText : (enrolled ? "未连接" : "未绑定安装 Token")
        nodeName = live.node
        if !live.deviceId.isEmpty { deviceID = live.deviceId }
        publicPort = vpnConnected ? live.publicPort : 0
        sdwanIP = vpnConnected ? live.sdwanIp : ""
        dnsMounted = vpnConnected && live.dnsMounted
        lastError = live.lastError
    }

    private func refreshEnvironment() {
        isJailbreakDetected = JailbreakDaemonClient.shared.isJailbreakEnvironment
        if isJailbreakDetected {
            isDaemonReachable = JailbreakDaemonClient.shared.socketPath != nil
        } else {
            isDaemonReachable = false
        }
    }

    private func loadTunnelManager() {
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, _ in
            Task { @MainActor in
                self?.tunnelManager = managers?.first(where: {
                    ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == FastP2PConstants.tunnelBundleID
                })
            }
        }
    }

    private func ensureTunnelManager(completion: @escaping (NETunnelProviderManager?, Error?) -> Void) {
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, loadError in
            if let loadError {
                Task { @MainActor in completion(nil, loadError) }
                return
            }
            let existing = managers?.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == FastP2PConstants.tunnelBundleID
            })
            let manager = existing ?? NETunnelProviderManager()
            let proto = (manager.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
            proto.providerBundleIdentifier = FastP2PConstants.tunnelBundleID
            proto.serverAddress = "FastP2P"
            manager.protocolConfiguration = proto
            manager.localizedDescription = FastP2PConstants.tunnelLocalizedName
            manager.isEnabled = true

            manager.saveToPreferences { saveError in
                if let saveError {
                    Task { @MainActor in completion(nil, saveError) }
                    return
                }
                manager.loadFromPreferences { reloadError in
                    Task { @MainActor in
                        self?.tunnelManager = manager
                        completion(manager, reloadError)
                    }
                }
            }
        }
    }

    private func loadManagedRuleSummaries() {
        let managedStr: String
        if effectiveMode == .jailbreakDaemon {
            let prefix = FileManager.default.fileExists(atPath: "/var/jb") ? "/var/jb" : ""
            let path = "\(prefix)/etc/fastp2p/managed.json"
            managedStr = (try? String(contentsOfFile: path, encoding: .utf8)) ?? SharedStore.shared.loadManagedJSON()
        } else {
            managedStr = SharedStore.shared.loadManagedJSON()
        }

        guard let data = managedStr.data(using: .utf8),
              let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let fields = root["fields"] as? [String: Any] else {
            sdwanPeers = []
            forwardRules = []
            socks5Rules = []
            return
        }

        var peersOut: [ManagedRuleSummary] = []
        if let sd = fields["sdwan"] as? [String: Any] {
            if let addr = sd["Address"] as? String {
                let mode = (sd["Mode"] as? String) ?? "mesh"
                let tr = (sd["Transport"] as? String) ?? "quic"
                peersOut.append(ManagedRuleSummary(title: "本机虚拟地址: \(addr)", subtitle: "模式: \(mode) · 传输: \(tr)", badge: "本机"))
            }
            if let peers = sd["Peers"] as? [[String: Any]] {
                for p in peers {
                    let name = (p["Node"] as? String) ?? "-"
                    let ip = (p["Address"] as? String) ?? "-"
                    let routes = (p["Routes"] as? [String])?.joined(separator: ", ") ?? ""
                    let sub = routes.isEmpty ? "对端虚拟 IP: \(ip)" : "虚拟 IP: \(ip) · 子网: \(routes)"
                    peersOut.append(ManagedRuleSummary(title: name, subtitle: sub, badge: "对端"))
                }
            }
        }
        sdwanPeers = peersOut

        var fwOut: [ManagedRuleSummary] = []
        if let apps = fields["apps"] as? [[String: Any]] {
            for a in apps {
                let name = (a["AppName"] as? String) ?? "转发"
                let proto = ((a["Protocol"] as? String) ?? "tcp").uppercased()
                let src = (a["SrcPort"] as? NSNumber)?.intValue ?? 0
                let peer = (a["PeerNode"] as? String) ?? "-"
                let dstHost = (a["DstHost"] as? String) ?? "127.0.0.1"
                let dstPort = (a["DstPort"] as? NSNumber)?.intValue ?? 0
                let enabled = (a["Enabled"] as? Bool) ?? true
                fwOut.append(ManagedRuleSummary(
                    title: "\(name) (:\(src))",
                    subtitle: "\(proto) -> \(peer) (\(dstHost):\(dstPort))",
                    badge: enabled ? "启用" : "停用"
                ))
            }
        }
        forwardRules = fwOut

        var s5Out: [ManagedRuleSummary] = []
        if let socks = fields["socks5"] as? [[String: Any]] {
            for s in socks {
                let name = (s["Name"] as? String) ?? "SOCKS5"
                let port = (s["SrcPort"] as? NSNumber)?.intValue ?? 0
                let peer = (s["PeerNode"] as? String) ?? "-"
                let enabled = (s["Enabled"] as? Bool) ?? true
                s5Out.append(ManagedRuleSummary(
                    title: "\(name) (127.0.0.1:\(port))",
                    subtitle: "出口节点: \(peer)",
                    badge: enabled ? "启用" : "停用"
                ))
            }
        }
        socks5Rules = s5Out
    }
}
