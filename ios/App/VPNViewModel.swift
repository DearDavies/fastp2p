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

enum ActiveTransportMode: Equatable {
    case none
    case direct
    case systemVPN
}

@MainActor
final class VPNViewModel: ObservableObject {
    @Published var tokenInput: String = ""
    @Published var phase: GatewayConnectionPhase = .disconnected
    @Published var transportMode: ActiveTransportMode = .none
    @Published var vpnPermissionPending: Bool = false
    @Published var vpnNotice: String = ""
    @Published var nodeName: String = ""
    @Published var sdwanIP: String = ""
    @Published var publicPort: Int = 0
    @Published var dnsMounted: Bool = false
    @Published var lastError: String = ""
    @Published var uptimeText: String = "00:00:00"
    @Published var logs: [String] = []
    @Published var exportNotice: String?

    private let directRunner = DirectClientRunner()
    private var tunnelManager: NETunnelProviderManager?
    private var vpnObserver: NSObjectProtocol?
    private var connectedAt: TimeInterval?
    private var upgradingToVPN = false
    private var vpnPromptedInSession = false

    var isValidToken: Bool {
        SharedStore.isValidToken(tokenInput)
    }

    var isInputLocked: Bool {
        phase == .connecting || phase == .reconnecting || phase == .connected || phase == .disconnecting
    }

    var isActiveSession: Bool {
        phase == .connecting || phase == .reconnecting || phase == .connected
    }

    var modeSubtitle: String {
        if vpnPermissionPending {
            return "等待 VPN 授权 · 端口转发 / SOCKS5 运行中"
        }
        switch transportMode {
        case .systemVPN:
            return "系统 VPN · 异地组网"
        case .direct:
            return "直连模式 · 端口转发 / SOCKS5"
        case .none:
            return "端口转发 / SOCKS5 · 按需系统 VPN"
        }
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
            return transportMode == .systemVPN
                ? "系统 VPN 隧道已启动，正在等待网关鉴权上线…"
                : "正在拨号并等待网关鉴权上线…"
        case .reconnecting:
            return "与网关连接中断，正在自动重连…"
        case .connected:
            if vpnPermissionPending {
                return "已连接网关（端口转发 / SOCKS5）· 异地组网待授权 VPN"
            }
            return transportMode == .systemVPN
                ? "已连接网关 · 系统 VPN"
                : "已连接网关 · 端口转发 / SOCKS5"
        case .disconnecting:
            return transportMode == .systemVPN ? "正在关闭系统 VPN 隧道…" : "正在断开网关连接…"
        }
    }

    init() {
        if let saved = SharedStore.shared.loadEnrollment() {
            tokenInput = saved.token
        }
        logs = SharedStore.shared.readLogs()

        directRunner.onStatusChange = { [weak self] live in
            Task { @MainActor in
                guard let self, self.transportMode == .direct else { return }
                self.applyDirectStatus(live)
            }
        }
        directRunner.onSdwanRequested = { [weak self] in
            Task { @MainActor in
                self?.handleSdwanRequestedInDirectMode()
            }
        }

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
        vpnNotice = ""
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
        vpnNotice = ""
        vpnPermissionPending = false
        vpnPromptedInSession = false
        upgradingToVPN = false

        let store = SharedStore.shared
        let previousToken = store.loadEnrollment()?.token

        let record: EnrollmentRecord
        do {
            record = try store.buildEnrollment(token: token)
            try store.saveEnrollment(record)
            if previousToken != token {
                store.clearManaged()
            }
            store.saveStatus(.idle)
        } catch {
            lastError = error.localizedDescription
            return
        }

        phase = .connecting
        connectedAt = nil
        uptimeText = "00:00:00"

        // Only request system VPN permission when SD-WAN is actually configured.
        if store.hasEffectiveSdwan(for: record) {
            vpnPromptedInSession = true
            store.appendLog("saved enrollment token with SD-WAN config; requesting system VPN")
            startSystemVPNOrFallbackToDirect()
        } else {
            store.appendLog("saved enrollment token (no SD-WAN); starting direct mode without VPN")
            startDirectMode()
        }
    }

    func authorizeSystemVPN() {
        guard isActiveSession, !upgradingToVPN else { return }
        vpnNotice = ""
        SharedStore.shared.appendLog("user tapped authorize System VPN for SD-WAN")
        tryUpgradeToSystemVPN()
    }

    func disconnect() {
        lastError = ""
        vpnNotice = ""
        vpnPermissionPending = false
        vpnPromptedInSession = false
        upgradingToVPN = false
        phase = .disconnecting
        connectedAt = nil
        uptimeText = "00:00:00"

        let currentMode = transportMode
        SharedStore.shared.appendLog("user requested disconnect (mode=\(currentMode))")

        if currentMode == .systemVPN {
            tunnelManager?.connection.stopVPNTunnel()
            refreshStatus()
        } else {
            transportMode = .none
            DispatchQueue.global(qos: .userInitiated).async { [directRunner] in
                directRunner.stop()
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    self.phase = .disconnected
                    self.nodeName = ""
                    self.sdwanIP = ""
                    self.publicPort = 0
                    self.dnsMounted = false
                    self.connectedAt = nil
                    self.uptimeText = "00:00:00"
                    self.logs = SharedStore.shared.readLogs()
                }
            }
        }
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

    private func startDirectMode() {
        transportMode = .direct
        phase = .connecting
        directRunner.start()
        logs = SharedStore.shared.readLogs()
    }

    private func startSystemVPNOrFallbackToDirect() {
        upgradingToVPN = true
        transportMode = .systemVPN
        let store = SharedStore.shared
        ensureTunnelManager { [weak self] manager, error in
            guard let self else { return }
            self.upgradingToVPN = false
            if let error {
                store.appendLog("system VPN unavailable (\(error.localizedDescription)); falling back to direct mode")
                self.vpnPermissionPending = true
                self.vpnNotice = "异地组网需要系统 VPN 权限（\(error.localizedDescription)）；当前已自动使用直连模式运行端口转发与 SOCKS5。"
                self.startDirectMode()
                return
            }
            guard let manager else {
                self.vpnPermissionPending = true
                self.vpnNotice = "无法获取系统 VPN 管理器，当前已自动使用直连模式运行端口转发与 SOCKS5。"
                self.startDirectMode()
                return
            }
            do {
                try manager.connection.startVPNTunnel()
                self.vpnPermissionPending = false
                self.vpnNotice = ""
                self.refreshStatus()
            } catch {
                store.appendLog("startVPNTunnel failed (\(error.localizedDescription)); falling back to direct mode")
                self.vpnPermissionPending = true
                self.vpnNotice = "启动系统 VPN 失败（\(error.localizedDescription)）；当前已自动使用直连模式运行端口转发与 SOCKS5。"
                self.startDirectMode()
            }
        }
    }

    private func handleSdwanRequestedInDirectMode() {
        guard transportMode == .direct, isActiveSession else { return }
        vpnPermissionPending = true
        if vpnPromptedInSession || upgradingToVPN {
            return
        }
        vpnPromptedInSession = true
        tryUpgradeToSystemVPN()
    }

    private func tryUpgradeToSystemVPN() {
        guard !upgradingToVPN else { return }
        upgradingToVPN = true
        let store = SharedStore.shared

        // Save VPN preferences FIRST while direct mode stays online; if permission is denied,
        // port forwarding and SOCKS5 experience zero interruption.
        ensureTunnelManager { [weak self] manager, error in
            guard let self else { return }
            if let error {
                self.upgradingToVPN = false
                self.vpnPermissionPending = true
                self.vpnNotice = "异地组网需要系统 VPN 权限（\(error.localizedDescription)）；端口转发与 SOCKS5 仍正常运行。"
                store.appendLog("system VPN authorization declined/failed: \(error.localizedDescription)")
                self.logs = store.readLogs()
                return
            }
            guard let manager else {
                self.upgradingToVPN = false
                self.vpnPermissionPending = true
                self.vpnNotice = "无法获取系统 VPN 管理器，端口转发与 SOCKS5 仍正常运行。"
                return
            }

            // Permission succeeded: switch mode before stopping direct runner so its stop callback
            // does not flash disconnected, then hand the gateway session over to PacketTunnel.
            self.transportMode = .systemVPN
            self.phase = .connecting
            self.connectedAt = nil
            self.uptimeText = "00:00:00"
            DispatchQueue.global(qos: .userInitiated).async { [directRunner] in
                directRunner.stop()
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    self.upgradingToVPN = false
                    do {
                        try manager.connection.startVPNTunnel()
                        self.vpnPermissionPending = false
                        self.vpnNotice = ""
                        store.appendLog("upgraded from direct mode to System VPN for SD-WAN")
                        self.refreshStatus()
                    } catch {
                        store.appendLog("startVPNTunnel failed after upgrade (\(error.localizedDescription)); resuming direct mode")
                        self.vpnPermissionPending = true
                        self.vpnNotice = "启动系统 VPN 失败（\(error.localizedDescription)）；已恢复直连模式运行端口转发与 SOCKS5。"
                        self.startDirectMode()
                    }
                }
            }
        }
    }

    func refreshStatus() {
        logs = SharedStore.shared.readLogs()

        if transportMode == .direct {
            applyDirectStatus(directRunner.snapshot())
            return
        }

        let vpnStatus = tunnelManager?.connection.status ?? .disconnected
        if transportMode == .none && (vpnStatus == .connected || vpnStatus == .connecting || vpnStatus == .reasserting) {
            transportMode = .systemVPN
        }

        if transportMode != .systemVPN {
            if phase == .disconnected && !directRunner.isRunning {
                let saved = SharedStore.shared.loadStatus()
                if !saved.lastError.isEmpty && lastError.isEmpty {
                    lastError = saved.lastError
                }
            }
            return
        }

        switch vpnStatus {
        case .disconnected, .invalid:
            if upgradingToVPN { return }
            let saved = SharedStore.shared.loadStatus()
            transportMode = .none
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
                            guard let self, self.transportMode == .systemVPN else { return }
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
            transportMode = .none
            phase = .disconnected
        }
    }

    private func applyDirectStatus(_ live: TunnelLiveStatus) {
        if !live.running && !directRunner.isRunning {
            transportMode = .none
            phase = .disconnected
            nodeName = ""
            sdwanIP = ""
            publicPort = 0
            dnsMounted = false
            connectedAt = nil
            uptimeText = "00:00:00"
            if !live.lastError.isEmpty {
                lastError = live.lastError
            }
            return
        }
        applyGatewayStatus(live)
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
                if let st = self.tunnelManager?.connection.status,
                   st == .connected || st == .connecting || st == .reasserting {
                    self.transportMode = .systemVPN
                }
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
