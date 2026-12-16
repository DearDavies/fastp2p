import FastP2PCore
import Foundation

private func fpDirectEventCallback(
    type: Int32,
    state: Int32,
    code: Int32,
    id: UInt64,
    message: UnsafePointer<CChar>?,
    ctx: UnsafeMutableRawPointer?
) {
    guard let ctx else { return }
    let runner = Unmanaged<DirectClientRunner>.fromOpaque(ctx).takeUnretainedValue()
    let text = message.map { String(cString: $0) } ?? ""
    runner.handleNativeEvent(type: Int(type), state: Int(state), code: Int(code), id: id, message: text)
}

private func fpDirectConfigCallback(
    bridge: OpaquePointer?,
    fieldsJSON: UnsafePointer<CChar>?,
    revision: UInt64,
    ctx: UnsafeMutableRawPointer?
) -> Int32 {
    guard let ctx, let fieldsJSON else { return -1 }
    let runner = Unmanaged<DirectClientRunner>.fromOpaque(ctx).takeUnretainedValue()
    let json = String(cString: fieldsJSON)
    return Int32(runner.handleGatewayConfig(bridge: bridge, fieldsJSON: json, revision: revision))
}

private func fpDirectRestartCallback(ctx: UnsafeMutableRawPointer?) {
    guard let ctx else { return }
    let runner = Unmanaged<DirectClientRunner>.fromOpaque(ctx).takeUnretainedValue()
    runner.handleGatewayRestart()
}

/// Runs libfastp2p directly inside the app process for port forwarding and SOCKS5
/// without requesting iOS system VPN permission. When the gateway pushes an `sdwan`
/// configuration, the runner saves it, keeps forwarding/SOCKS5 alive (stripping `sdwan`),
/// and notifies the host ViewModel to request system VPN on demand.
final class DirectClientRunner {
    private let stateLock = NSLock()
    private var workerThread: Thread?
    private var workerDone: DispatchSemaphore?
    private var stopping = false
    private var wantReload = false
    private var reloadAtUptime: TimeInterval = 0
    private var sdwanEscalationNotified = false

    private var currentStatus = TunnelLiveStatus.idle
    private var configBase: [String: Any] = [:]
    private var managedFields: [String: Any] = [:]
    private var effectiveManaged: [String: Any] = [:]
    private var configSourceHash = ""
    private var configToken = ""
    private var managedRevision: UInt64 = 0
    private var managedRejected = false
    private var managedReady = false

    var onStatusChange: ((TunnelLiveStatus) -> Void)?
    var onSdwanRequested: (() -> Void)?

    var isRunning: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return workerThread != nil && !stopping
    }

    func snapshot() -> TunnelLiveStatus {
        stateLock.lock()
        defer { stateLock.unlock() }
        return currentStatus
    }

    func start() {
        stop()

        let store = SharedStore.shared
        let deviceId = store.loadEnrollment()?.deviceID ?? ""
        let doneSem = DispatchSemaphore(value: 0)

        stateLock.lock()
        stopping = false
        wantReload = false
        reloadAtUptime = 0
        sdwanEscalationNotified = false
        workerDone = doneSem
        currentStatus = TunnelLiveStatus(
            running: true,
            state: 1,
            statusText: "正在连接网关",
            node: "",
            deviceId: deviceId,
            publicPort: 0,
            sdwanIp: "",
            sdwanActive: false,
            dnsMounted: false,
            lastError: "",
            version: SharedStore.coreVersion(),
            updatedAt: Date().timeIntervalSince1970,
            connectedAt: nil
        )
        let initial = currentStatus
        stateLock.unlock()

        store.saveStatus(initial)
        store.appendLog("direct client starting (port forwarding / SOCKS5, no VPN required, v\(SharedStore.coreVersion()))")
        onStatusChange?(initial)

        let thread = Thread { [self] in
            self.runWorkerLoop(doneSem: doneSem)
        }
        thread.name = "fastp2p-direct-owner"
        thread.qualityOfService = .userInitiated

        stateLock.lock()
        workerThread = thread
        stateLock.unlock()

        thread.start()
    }

    func stop() {
        stateLock.lock()
        let thread = workerThread
        let doneSem = workerDone
        stopping = true
        stateLock.unlock()

        if thread != nil, let doneSem {
            _ = doneSem.wait(timeout: .now() + .seconds(5))
        }

        stateLock.lock()
        workerThread = nil
        workerDone = nil
        currentStatus.running = false
        currentStatus.state = 0
        currentStatus.statusText = "未连接"
        currentStatus.sdwanActive = false
        currentStatus.dnsMounted = false
        currentStatus.connectedAt = nil
        currentStatus.updatedAt = Date().timeIntervalSince1970
        let copy = currentStatus
        stateLock.unlock()

        SharedStore.shared.saveStatus(copy)
        onStatusChange?(copy)
    }

    private func runWorkerLoop(doneSem: DispatchSemaphore) {
        defer {
            stateLock.lock()
            let wasStoppedByUser = stopping
            workerThread = nil
            workerDone = nil
            currentStatus.running = false
            currentStatus.state = 0
            if wasStoppedByUser {
                currentStatus.statusText = "未连接"
            }
            currentStatus.sdwanActive = false
            currentStatus.dnsMounted = false
            currentStatus.connectedAt = nil
            currentStatus.updatedAt = Date().timeIntervalSince1970
            let finalCopy = currentStatus
            stateLock.unlock()

            SharedStore.shared.saveStatus(finalCopy)
            onStatusChange?(finalCopy)
            doneSem.signal()
        }

        let store = SharedStore.shared
        let selfOpaque = Unmanaged.passUnretained(self).toOpaque()

        while !isStopping() {
            guard let enrollment = store.loadEnrollment(),
                  let baseData = enrollment.configJSON.data(using: .utf8),
                  let baseObj = (try? JSONSerialization.jsonObject(with: baseData)) as? [String: Any] else {
                updateStatus { s in
                    s.running = false
                    s.state = 0
                    s.statusText = "缺少接入配置"
                    s.lastError = "未找到已保存的接入凭据"
                }
                return
            }

            let sourceHash = SharedStore.sha256Hex("\(enrollment.gatewayFingerprint)\n\(enrollment.token)")
            var savedRecord: [String: Any] = [:]
            if let mdata = store.loadManagedJSON().data(using: .utf8),
               let mobj = (try? JSONSerialization.jsonObject(with: mdata)) as? [String: Any] {
                savedRecord = mobj
            }

            var loadedFields: [String: Any] = [:]
            var loadedRev: UInt64 = 0
            var loadedRejected = false
            var loadedFallback: [String: Any]?
            if (savedRecord["source"] as? String) == sourceHash,
               let f = savedRecord["fields"] as? [String: Any] {
                loadedFields = f
                loadedRev = (savedRecord["revision"] as? NSNumber)?.uint64Value ?? 0
                loadedRejected = loadedRev != 0 && ((savedRecord["rejected"] as? Bool) ?? false)
                loadedFallback = savedRecord["fallback"] as? [String: Any]
            }
            let effective = (loadedRejected ? loadedFallback : nil) ?? loadedFields

            var nativeConfig = SharedStore.mergeManaged(base: baseObj, managed: effective)
            var hasSdwanInConfig = false
            if let sd = nativeConfig["sdwan"] as? [String: Any], !sd.isEmpty {
                hasSdwanInConfig = true
                // Direct mode does not own a VPN TUN; strip sdwan so port forwarding & SOCKS5 stay active.
                nativeConfig.removeValue(forKey: "sdwan")
            }

            stateLock.lock()
            configBase = baseObj
            managedFields = loadedFields
            effectiveManaged = effective
            configSourceHash = sourceHash
            configToken = enrollment.token
            managedRevision = loadedRev
            managedRejected = loadedRejected
            managedReady = !hasSdwanInConfig
            wantReload = false
            reloadAtUptime = 0
            stateLock.unlock()

            guard let cfgData = try? JSONSerialization.data(withJSONObject: nativeConfig),
                  let cfgString = String(data: cfgData, encoding: .utf8) else {
                updateStatus { s in
                    s.statusText = "初始化失败"
                    s.lastError = "接入配置序列化失败"
                }
                return
            }

            let bridge = fp_ios_bridge_create(
                cfgString,
                enrollment.token,
                nil,
                fpDirectEventCallback,
                fpDirectConfigCallback,
                fpDirectRestartCallback,
                selfOpaque
            )
            guard let bridge else {
                if rejectManagedIfFallback(savedRecord: savedRecord) {
                    continue
                }
                updateStatus { s in
                    s.statusText = "初始化失败"
                    s.lastError = "接入配置无效"
                }
                return
            }

            let startRC = fp_ios_bridge_start(bridge)
            if startRC != 0 {
                let errText = fp_ios_bridge_last_error(bridge).map { String(cString: $0) } ?? "启动失败"
                store.appendLog("direct bridge start failed (\(startRC)): \(errText)")
                fp_ios_bridge_destroy(bridge)
                if rejectManagedIfFallback(savedRecord: savedRecord) {
                    continue
                }
                updateStatus { s in
                    s.statusText = "启动失败"
                    s.lastError = errText
                }
                return
            }

            updateStatus { s in
                s.running = true
                s.state = 1
                s.statusText = "正在连接网关"
                s.connectedAt = nil
                s.sdwanIp = ""
                s.sdwanActive = false
                s.dnsMounted = false
                s.publicPort = Int(fp_ios_bridge_public_port(bridge))
                if let did = fp_ios_bridge_device_id(bridge) {
                    s.deviceId = String(cString: did)
                }
                s.lastError = ""
            }

            var portSaved = false
            var lastStatusWrite: TimeInterval = 0
            var lastSyncedState = -1

            while !isStopping() {
                if shouldReloadNow() {
                    break
                }
                let stepRC = fp_ios_bridge_step(bridge, 10)
                if stepRC == Int32(FP_IOS_STEP_RESTART) {
                    break
                }
                if stepRC < 0 {
                    let errText = fp_ios_bridge_last_error(bridge).map { String(cString: $0) } ?? "连接中断"
                    store.appendLog("direct bridge step failed (\(stepRC)): \(errText)")
                    updateStatus { s in
                        s.state = 3
                        s.statusText = "正在重连网关"
                        s.connectedAt = nil
                        s.lastError = errText
                    }
                    break
                }

                let now = ProcessInfo.processInfo.systemUptime
                let st = Int(fp_ios_bridge_state(bridge))
                if !portSaved && st == 2 {
                    let pub = Int(fp_ios_bridge_public_port(bridge))
                    if pub > 0 {
                        store.updateSavedPublicPort(pub)
                        portSaved = true
                    }
                }

                if now - lastStatusWrite >= 1.0 || st != lastSyncedState {
                    lastStatusWrite = now
                    lastSyncedState = st
                    let nodeStr = fp_ios_bridge_node(bridge).map { String(cString: $0) } ?? ""
                    let pubPort = Int(fp_ios_bridge_public_port(bridge))
                    updateStatus { s in
                        s.state = st
                        s.node = nodeStr
                        s.publicPort = pubPort
                        if st == 2 {
                            if s.connectedAt == nil {
                                s.connectedAt = Date().timeIntervalSince1970
                            }
                            s.statusText = "已连接"
                            s.lastError = ""
                        } else {
                            s.connectedAt = nil
                            s.statusText = st == 3 ? "正在重连网关" : st == 1 ? "正在连接网关" : "未连接"
                        }
                    }
                }
            }

            fp_ios_bridge_destroy(bridge)
            if !isStopping() {
                Thread.sleep(forTimeInterval: 0.25)
            }
        }
    }

    private func rejectManagedIfFallback(savedRecord: [String: Any]) -> Bool {
        stateLock.lock()
        let rev = managedRevision
        let alreadyRejected = managedRejected
        stateLock.unlock()
        guard !alreadyRejected, rev != 0, savedRecord["fallback"] != nil else { return false }
        var next = savedRecord
        next["rejected"] = true
        if let data = try? JSONSerialization.data(withJSONObject: next),
           let str = String(data: data, encoding: .utf8) {
            SharedStore.shared.saveManagedJSON(str)
            SharedStore.shared.appendLog("direct client rejected gateway config rev=\(rev), rolling back")
            return true
        }
        return false
    }

    func handleNativeEvent(type: Int, state: Int, code: Int, id: UInt64, message: String) {
        SharedStore.shared.appendLog("event type=\(type) state=\(state) code=\(code) id=\(id) \(message)")
        updateStatus { s in
            s.state = state
            if state == 2 {
                if s.connectedAt == nil {
                    s.connectedAt = Date().timeIntervalSince1970
                }
                s.lastError = ""
            } else {
                s.connectedAt = nil
            }
            if type == 0 {
                s.statusText = state == 2 ? "已连接" : state == 3 ? "正在重连网关" : state == 1 ? "正在连接网关" : "未连接"
            }
            if type == 1 && !message.isEmpty {
                s.lastError = message
            }
        }
    }

    func handleGatewayConfig(bridge: OpaquePointer?, fieldsJSON: String, revision: UInt64) -> Int {
        stateLock.lock()
        let base = configBase
        let currentEffective = effectiveManaged
        let currentManaged = managedFields
        let currentRev = managedRevision
        let rejected = managedRejected
        let ready = managedReady
        let reloading = reloadAtUptime != 0
        let source = configSourceHash
        let token = configToken
        stateLock.unlock()

        if revision == 0 || base.isEmpty { return -1 }
        if reloading { return 1 }

        guard let pdata = fieldsJSON.data(using: .utf8),
              let patch = (try? JSONSerialization.jsonObject(with: pdata)) as? [String: Any] else {
            return -1
        }

        var desired = currentEffective
        for key in FastP2PConstants.managedKeys {
            if let value = patch[key] {
                desired[key] = value
            }
        }

        if SharedStore.canonicalJSON(desired) == SharedStore.canonicalJSON(currentManaged)
            && revision == currentRev {
            return rejected ? -1 : (ready ? 0 : 1)
        }

        let candidate = SharedStore.mergeManaged(base: base, managed: desired)
        let wantSdwan: Bool = {
            if let sd = candidate["sdwan"] as? [String: Any], !sd.isEmpty {
                return true
            }
            return false
        }()

        guard let candData = try? JSONSerialization.data(withJSONObject: candidate),
              let candStr = String(data: candData, encoding: .utf8) else {
            return -1
        }

        var record: [String: Any] = [
            "source": source,
            "revision": revision,
            "fields": desired,
        ]

        // Non-SD-WAN config (apps / socks5 only): hot-apply directly without requesting VPN.
        if !wantSdwan, let bridge {
            let rc = Int(fp_ios_bridge_prepare_rules(bridge, candStr))
            if rc != 0 { return rc }
            if let rdata = try? JSONSerialization.data(withJSONObject: record),
               let rstr = String(data: rdata, encoding: .utf8) {
                SharedStore.shared.saveManagedJSON(rstr)
            }
            stateLock.lock()
            managedFields = desired
            effectiveManaged = desired
            managedRevision = revision
            managedRejected = false
            managedReady = true
            stateLock.unlock()
            SharedStore.shared.appendLog("gateway rules hot-applied in direct mode rev=\(revision)")
            return 0
        }

        // SD-WAN config pushed: validate with probe, persist managed config, and ask UI to upgrade to System VPN.
        guard let probe = fp_ios_bridge_create(candStr, token, nil, nil, nil, nil, nil) else {
            return -1
        }
        fp_ios_bridge_destroy(probe)

        record["fallback"] = currentEffective
        if let rdata = try? JSONSerialization.data(withJSONObject: record),
           let rstr = String(data: rdata, encoding: .utf8) {
            SharedStore.shared.saveManagedJSON(rstr)
        }

        // Reload after a brief delay so any updated apps/socks5 rules take effect
        // in direct mode (with sdwan stripped) if System VPN is unavailable or denied.
        var shouldNotifyEscalation = false
        stateLock.lock()
        managedFields = desired
        effectiveManaged = desired
        managedRevision = revision
        managedRejected = false
        managedReady = false
        reloadAtUptime = ProcessInfo.processInfo.systemUptime + 0.2
        if !sdwanEscalationNotified {
            sdwanEscalationNotified = true
            shouldNotifyEscalation = true
        }
        stateLock.unlock()

        SharedStore.shared.appendLog("gateway pushed SD-WAN rev=\(revision); System VPN authorization needed for SD-WAN")
        if shouldNotifyEscalation {
            onSdwanRequested?()
        }
        return 1
    }

    func handleGatewayRestart() {
        SharedStore.shared.appendLog("gateway requested restart")
        stateLock.lock()
        wantReload = true
        stateLock.unlock()
    }

    private func isStopping() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return stopping
    }

    private func shouldReloadNow() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        if wantReload { return true }
        if reloadAtUptime != 0 && ProcessInfo.processInfo.systemUptime >= reloadAtUptime {
            return true
        }
        return false
    }

    private func updateStatus(_ mutate: (inout TunnelLiveStatus) -> Void) {
        stateLock.lock()
        mutate(&currentStatus)
        currentStatus.updatedAt = Date().timeIntervalSince1970
        let copy = currentStatus
        stateLock.unlock()
        SharedStore.shared.saveStatus(copy)
        onStatusChange?(copy)
    }
}
