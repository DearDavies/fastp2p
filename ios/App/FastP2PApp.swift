import Foundation
import NetworkExtension
import UIKit
import UserNotifications

@main
final class AppDelegate: UIResponder, UIApplicationDelegate, UNUserNotificationCenterDelegate {
    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        UNUserNotificationCenter.current().delegate = self
        return true
    }

    func application(
        _ application: UIApplication,
        configurationForConnecting connectingSceneSession: UISceneSession,
        options: UIScene.ConnectionOptions
    ) -> UISceneConfiguration {
        let config = UISceneConfiguration(
            name: "Default Configuration",
            sessionRole: connectingSceneSession.role
        )
        config.delegateClass = SceneDelegate.self
        return config
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.banner, .list])
    }
}

final class SceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?
    private var enteredBackground = false
    private var handledURLInForeground = false

    func scene(
        _ scene: UIScene,
        willConnectTo session: UISceneSession,
        options connectionOptions: UIScene.ConnectionOptions
    ) {
        guard let windowScene = scene as? UIWindowScene else { return }
        let win = UIWindow(windowScene: windowScene)
        let blank = UIViewController()
        blank.view.backgroundColor = .systemBackground
        win.rootViewController = blank
        win.makeKeyAndVisible()
        self.window = win

        enteredBackground = false
        handledURLInForeground = false

        if let url = connectionOptions.urlContexts.first?.url {
            handledURLInForeground = true
            HeadlessActivator.shared.handle(url: url)
        } else {
            HeadlessActivator.shared.handleDirectLaunch()
        }
    }

    func scene(_ scene: UIScene, openURLContexts URLContexts: Set<UIOpenURLContext>) {
        guard let url = URLContexts.first?.url else { return }
        handledURLInForeground = true
        enteredBackground = false
        HeadlessActivator.shared.handle(url: url)
    }

    func sceneDidEnterBackground(_ scene: UIScene) {
        enteredBackground = true
        handledURLInForeground = false
    }

    func sceneDidBecomeActive(_ scene: UIScene) {
        guard enteredBackground else { return }
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            guard self.enteredBackground, !self.handledURLInForeground, !HeadlessActivator.shared.isBusy else {
                return
            }
            self.enteredBackground = false
            HeadlessActivator.shared.handleDirectLaunch()
        }
    }
}

@MainActor
final class HeadlessActivator {
    static let shared = HeadlessActivator()

    private(set) var isBusy = false
    private var pendingURL: URL?

    private init() {}

    func handle(url: URL) {
        if isBusy {
            pendingURL = url
            return
        }
        guard url.scheme?.lowercased() == FastP2PConstants.urlScheme,
              url.host?.lowercased() == "install",
              let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let rawToken = components.queryItems?.first(where: { $0.name.lowercased() == "token" })?.value?
                .trimmingCharacters(in: .whitespacesAndNewlines),
              SharedStore.isValidToken(rawToken) else {
            SharedStore.shared.appendLog("headless activate rejected: invalid URL or token")
            runFlow {
                await self.notifyAndSuspend(body: "安装 Token 无效")
            }
            return
        }

        runFlow {
            await self.activate(token: rawToken)
        }
    }

    func handleDirectLaunch() {
        runFlow {
            await self.activate(token: nil)
        }
    }

    private func runFlow(_ work: @escaping @MainActor () async -> Void) {
        guard !isBusy else { return }
        isBusy = true
        Task { @MainActor in
            await self.requestNotificationPermissionIfNeeded()
            await work()
        }
    }

    private func activate(token: String?) async {
        let daemonStatus = await Task.detached(priority: .userInitiated) { () -> JailbreakDaemonStatus? in
            let client = JailbreakDaemonClient.shared
            guard client.isJailbreakEnvironment, client.socketPath != nil else { return nil }
            let status = client.fetchStatus()
            return status?.ok == true ? status : nil
        }.value

        if let daemonStatus {
            await activateJailbreakDaemon(token: token, currentStatus: daemonStatus)
        } else {
            await activateSystemVPN(token: token)
        }
    }

    private func activateJailbreakDaemon(token: String?, currentStatus: JailbreakDaemonStatus) async {
        if let token {
            let resp = await Task.detached(priority: .userInitiated) {
                JailbreakDaemonClient.shared.enroll(token: token)
            }.value

            if resp?.alreadyEnrolled == true {
                SharedStore.shared.appendLog("jailbreak enroll rejected: already bound to another token")
                await notifyAndSuspend(body: "设备已绑定其他安装 Token，请卸载后重新安装再绑定")
                return
            }
            if resp?.ok == true {
                SharedStore.shared.appendLog("jailbreak daemon activated via fastp2p://install")
                let node = resp?.node ?? ""
                let msg = node.isEmpty ? "已接入并启动后台守护进程" : "已接入 · 节点 \(node)"
                await notifyAndSuspend(body: msg)
                return
            }
            let err = resp?.error ?? "无法连接后台守护进程"
            SharedStore.shared.appendLog("jailbreak enroll failed: \(err)")
            await notifyAndSuspend(body: "接入失败：\(err)")
            return
        }

        if currentStatus.enrolled != true {
            await notifyAndSuspend(body: "请使用网关控制台提供的安装链接接入")
            return
        }

        let finalStatus: JailbreakDaemonStatus
        if currentStatus.running != true {
            let started = await Task.detached(priority: .userInitiated) {
                JailbreakDaemonClient.shared.start()
            }.value
            finalStatus = started ?? currentStatus
        } else {
            finalStatus = currentStatus
        }

        let stateText = finalStatus.status ?? "运行中"
        let node = finalStatus.node ?? ""
        let body = node.isEmpty ? stateText : "\(stateText) · \(node)"
        await notifyAndSuspend(body: body)
    }

    private func activateSystemVPN(token: String?) async {
        let store = SharedStore.shared
        let existing = store.loadEnrollment()

        if let token {
            if let existing, existing.token != token {
                store.appendLog("enroll rejected: already bound to another token")
                await notifyAndSuspend(body: "设备已绑定其他安装 Token，请卸载后重新安装再绑定")
                return
            }
            if existing == nil {
                do {
                    let record = try store.buildEnrollment(token: token)
                    try store.saveEnrollment(record)
                    store.clearManaged()
                    store.appendLog("enrolled token via fastp2p://install")
                } catch {
                    store.appendLog("enroll failed: \(error.localizedDescription)")
                    await notifyAndSuspend(body: "接入失败：\(error.localizedDescription)")
                    return
                }
            }
        } else if existing == nil {
            await notifyAndSuspend(body: "请使用网关控制台提供的安装链接接入")
            return
        }

        do {
            let statusText = try await ensureAndStartTunnel()
            await notifyAndSuspend(body: statusText)
        } catch {
            store.appendLog("start VPN failed: \(error.localizedDescription)")
            await notifyAndSuspend(body: "系统 VPN 启动失败：\(error.localizedDescription)")
        }
    }

    private func ensureAndStartTunnel() async throws -> String {
        let managers = try await loadAllManagers()
        let manager = managers.first(where: {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier
                == FastP2PConstants.tunnelBundleID
        }) ?? NETunnelProviderManager()

        let proto = (manager.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
        proto.providerBundleIdentifier = FastP2PConstants.tunnelBundleID
        proto.serverAddress = "FastP2P"
        manager.protocolConfiguration = proto
        manager.localizedDescription = FastP2PConstants.tunnelLocalizedName
        manager.isEnabled = true

        let onDemand = NEOnDemandRuleConnect()
        onDemand.interfaceTypeMatch = .any
        manager.onDemandRules = [onDemand]
        manager.isOnDemandEnabled = true

        try await saveManager(manager)
        try await reloadManager(manager)

        let status = manager.connection.status
        if status == .connected {
            let saved = SharedStore.shared.loadStatus()
            return saved.node.isEmpty ? "已连接" : "已连接 · \(saved.node)"
        }
        if status != .connecting && status != .reasserting {
            try manager.connection.startVPNTunnel()
        }
        return "已接入，正在后台连接"
    }

    private func loadAllManagers() async throws -> [NETunnelProviderManager] {
        try await withCheckedThrowingContinuation { cont in
            NETunnelProviderManager.loadAllFromPreferences { managers, error in
                if let error {
                    cont.resume(throwing: error)
                } else {
                    cont.resume(returning: managers ?? [])
                }
            }
        }
    }

    private func saveManager(_ manager: NETunnelProviderManager) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            manager.saveToPreferences { error in
                if let error {
                    cont.resume(throwing: error)
                } else {
                    cont.resume(returning: ())
                }
            }
        }
    }

    private func reloadManager(_ manager: NETunnelProviderManager) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            manager.loadFromPreferences { error in
                if let error {
                    cont.resume(throwing: error)
                } else {
                    cont.resume(returning: ())
                }
            }
        }
    }

    private func requestNotificationPermissionIfNeeded() async {
        let center = UNUserNotificationCenter.current()
        let status = await withCheckedContinuation { (cont: CheckedContinuation<UNAuthorizationStatus, Never>) in
            center.getNotificationSettings { settings in
                cont.resume(returning: settings.authorizationStatus)
            }
        }
        guard status == .notDetermined else { return }
        await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
            center.requestAuthorization(options: [.alert, .sound]) { _, _ in
                cont.resume(returning: ())
            }
        }
    }

    private func notifyAndSuspend(body: String) async {
        let content = UNMutableNotificationContent()
        content.title = "fastp2p"
        content.body = body

        let request = UNNotificationRequest(
            identifier: "top.fastp2p.ios.status",
            content: content,
            trigger: nil
        )
        await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
            UNUserNotificationCenter.current().add(request) { _ in
                cont.resume(returning: ())
            }
        }

        try? await Task.sleep(nanoseconds: 250_000_000)
        isBusy = false

        if let nextURL = pendingURL {
            pendingURL = nil
            handle(url: nextURL)
            return
        }

        let selector = #selector(URLSessionTask.suspend)
        if UIApplication.shared.responds(to: selector) {
            UIApplication.shared.perform(selector)
        }
    }
}
