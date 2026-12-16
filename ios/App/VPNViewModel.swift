import Combine
import Foundation
import NetworkExtension
import UIKit

enum GatewayConnectionPhase: Equatable {
    case disconnected
    case connecting
    case reconnecting
    case connected
    case disconnecting
}

@MainActor
final class VPNViewModel: ObservableObject {
    @Published var tokenInput: String = ""
    @Published var phase: GatewayConnectionPhase = .disconnected
    @Published var nodeName: String = ""
    @Published var sdwanIP: String = ""
    @Published var publicPort: Int = 0
    @Published var dnsMounted: Bool = false
    @Published var lastError: String = ""
    @Published var uptimeText: String = "00:00:00"
    @Published var logs: [String] = []
    @Published var exportNotice: String?

    private var tunnelManager: NETunnelProviderManager?
    private var vpnObserver: NSObjectProtocol?
    private var connectedAt: TimeInterval?

    var isValidToken: Bool {
        SharedStore.isValidToken(tokenInput)
    }

    var isInputLocked: Bool {
        phase == .connecting || phase == .reconnecting || phase == .connected || phase == .disconnecting
    }

    var isActiveSession: Bool {
        phase == .connecting || phase == .reconnecting || phase == .connected
    }

    var statusTitle: String {
        switch phase {
        case .disconnected:
            return "未连接"
        case .connecting:
            return "正在连接…"
        case .reconnecting:
            return "未连接（重连中）"
        case .connected:
            return "已连接"
        case .disconnecting:
            return "正在断开…"
        }
    }

    var statusSubtitle: String {
        switch phase {
        case .disconnected:
            if !lastError.isEmpty {
                return "网关连接失败，请检查 Token 后重试"
            }
            return isValidToken ? "尚未连接网关，点击下方按钮开始连接" : "输入 16 位 Token 后点击连接"
        case .connecting:
            return "VPN 隧道已启动，正在等待网关鉴权上线…"
        case .reconnecting:
            return "与网关连接中断，正在自动重连…"
        case .connected:
            return "已与网关建立加密通道并保持心跳"
        case .disconnecting:
            return "正在关闭系统 VPN 隧道…"
        }
    }

    init() {
        if let saved = SharedStore.shared.loadEnrollment() {
            tokenInput = saved.token
        }
        logs = SharedStore.shared.readLogs()
        loadTunnelManager()
        vpnObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                self?.refreshStatus()
            }
        }
    }

    deinit {
        if let vpnObserver {
            NotificationCenter.default.removeObserver(vpnObserver)
        }
    }

    func sanitizeTokenInput(_ raw: String) {
        let digitsOnly = String(raw.filter { $0.isASCII && $0.isNumber }.prefix(16))
        if digitsOnly != tokenInput {
            tokenInput = digitsOnly
        }
        if phase == .disconnected && !lastError.isEmpty {
            lastError = ""
            SharedStore.shared.saveStatus(.idle)
        }
    }

    func pasteTokenFromClipboard() {
        guard !isInputLocked else { return }
        guard let raw = UIPasteboard.general.string else { return }
        sanitizeTokenInput(raw)
    }

    func clearTokenInput() {
        guard !isInputLocked else { return }
        tokenInput = ""
        lastError = ""
        SharedStore.shared.saveStatus(.idle)
    }

    func runPollingLoop() async {
        refreshStatus()
        while !Task.isCancelled {
            try? await Task.sleep(nanoseconds: 1_000_000_000)
            refreshStatus()
        }
    }

    func toggleConnection() {
        if isActiveSession {
            disconnect()
        } else {
            connect()
        }
    }

    func connect() {
        let token = tokenInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard SharedStore.isValidToken(token) else {
            lastError = SharedStoreError.invalidToken.localizedDescription
            return
        }

        lastError = ""
        let store = SharedStore.shared
        let previousToken = store.loadEnrollment()?.token

        do {
            let record = try store.buildEnrollment(token: token)
            try store.saveEnrollment(record)
            if previousToken != token {
                store.clearManaged()
            }
            store.saveStatus(.idle)
            store.appendLog("saved enrollment token and starting system VPN")
        } catch {
            lastError = error.localizedDescription
            return
        }

        phase = .connecting
        connectedAt = nil
        uptimeText = "00:00:00"

        ensureTunnelManager { [weak self] manager, error in
            guard let self else { return }
            if let error {
                self.phase = .disconnected
                self.lastError = "系统 VPN 配置失败：\(error.localizedDescription)"
                store.appendLog("saveToPreferences failed: \(error.localizedDescription)")
                self.logs = store.readLogs()
                return
            }
            guard let manager else {
                self.phase = .disconnected
                self.lastError = "无法获取系统 VPN 管理器"
                return
            }
            do {
                try manager.connection.startVPNTunnel()
                self.refreshStatus()
            } catch {
                self.phase = .disconnected
                self.lastError = "启动系统 VPN 失败：\(error.localizedDescription)"
                store.appendLog("startVPNTunnel failed: \(error.localizedDescription)")
                self.logs = store.readLogs()
            }
        }
    }

    func disconnect() {
        lastError = ""
        phase = .disconnecting
        connectedAt = nil
        uptimeText = "00:00:00"
        SharedStore.shared.appendLog("user requested VPN disconnect")
        tunnelManager?.connection.stopVPNTunnel()
        refreshStatus()
    }

    func clearLogs() {
        SharedStore.shared.clearLogs()
        logs = []
    }

    func makeExportLogURL() -> URL? {
        do {
            return try SharedStore.shared.exportLogSnapshot()
        } catch {
            showExportNotice("导出日志失败：\(error.localizedDescription)")
            return nil
        }
    }

    func showExportNotice(_ message: String) {
        exportNotice = message
        Task { @MainActor in
            try? await Task.sleep(nanoseconds: 3_000_000_000)
            if self.exportNotice == message {
                self.exportNotice = nil
            }
        }
    }

    func refreshStatus() {
        logs = SharedStore.shared.readLogs()
        let vpnStatus = tunnelManager?.connection.status ?? .disconnected

        switch vpnStatus {
        case .disconnected, .invalid:
            let saved = SharedStore.shared.loadStatus()
            phase = .disconnected
            nodeName = ""
            sdwanIP = ""
            publicPort = 0
            dnsMounted = false
            connectedAt = nil
            uptimeText = "00:00:00"
            if !saved.lastError.isEmpty && lastError.isEmpty {
                lastError = saved.lastError
            }
            return

        case .disconnecting:
            phase = .disconnecting
            connectedAt = nil
            uptimeText = "00:00:00"
            return

        case .connecting, .reasserting:
            phase = .connecting
            connectedAt = nil
            uptimeText = "00:00:00"
            return

        case .connected:
            if let session = tunnelManager?.connection as? NETunnelProviderSession {
                let req = Data("{\"cmd\":\"status\"}".utf8)
                do {
                    try session.sendProviderMessage(req) { [weak self] data in
                        Task { @MainActor in
                            guard let self else { return }
                            guard self.tunnelManager?.connection.status == .connected else { return }
                            if let data,
                               let live = try? JSONDecoder().decode(TunnelLiveStatus.self, from: data) {
                                self.applyGatewayStatus(live)
                            } else {
                                self.applyGatewayStatus(SharedStore.shared.loadStatus())
                            }
                        }
                    }
                    return
                } catch {
                    // Fall back to App Group shared status snapshot below.
                }
            }
            applyGatewayStatus(SharedStore.shared.loadStatus())

        @unknown default:
            phase = .disconnected
        }
    }

    private func applyGatewayStatus(_ live: TunnelLiveStatus) {
        // Strictly judge "已连接" vs "未连接/连接中" by gateway authentication state (state == 2).
        if live.running && live.state == 2 {
            phase = .connected
            nodeName = live.node
            sdwanIP = live.sdwanIp
            publicPort = live.publicPort
            dnsMounted = live.dnsMounted
            lastError = ""
            let since = live.connectedAt ?? connectedAt ?? Date().timeIntervalSince1970
            connectedAt = since
            uptimeText = Self.formatDuration(max(0, Int(Date().timeIntervalSince1970 - since)))
        } else if live.running && live.state == 3 {
            phase = .reconnecting
            nodeName = live.node
            sdwanIP = live.sdwanIp
            publicPort = live.publicPort
            dnsMounted = false
            connectedAt = nil
            uptimeText = "00:00:00"
            lastError = live.lastError
        } else {
            phase = .connecting
            nodeName = ""
            sdwanIP = ""
            publicPort = 0
            dnsMounted = false
            connectedAt = nil
            uptimeText = "00:00:00"
            lastError = live.lastError
        }
    }

    private func loadTunnelManager() {
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, _ in
            Task { @MainActor in
                guard let self else { return }
                self.tunnelManager = managers?.first(where: {
                    ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier
                        == FastP2PConstants.tunnelBundleID
                })
                self.refreshStatus()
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
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier
                    == FastP2PConstants.tunnelBundleID
            })
            let manager = existing ?? NETunnelProviderManager()
            let proto = (manager.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
            proto.providerBundleIdentifier = FastP2PConstants.tunnelBundleID
            proto.serverAddress = "FastP2P"
            manager.protocolConfiguration = proto
            manager.localizedDescription = FastP2PConstants.tunnelLocalizedName
            manager.isEnabled = true
            manager.isOnDemandEnabled = false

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

    private static func formatDuration(_ totalSeconds: Int) -> String {
        let h = totalSeconds / 3600
        let m = (totalSeconds % 3600) / 60
        let s = totalSeconds % 60
        return String(format: "%02d:%02d:%02d", h, m, s)
    }
}
